"""Pair and publish as a write-only v2 source."""

import http.client
import json
import os
import platform
import re
import secrets
import sqlite3
import time
from concurrent.futures import Future, TimeoutError as ScanTimeout
from threading import Thread
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.hazmat.primitives.asymmetric import ec

from .. import __version__
from ..canonical import timestamp
from ..state import _parse_timestamp
from ..scanner import UsageScanner
from . import handshake, records, roster, wire
from .local import Local, database_path
from .payloads import HARNESSES, utc_hour
from .usage import hour_start

INTERVAL = 600
STOPPED = {"revoked", "identity_in_use", "roster_fork", "keys_unavailable"}


class RelayError(Exception):
    def __init__(self, status, body):
        self.status, self.body = status, body
        code = body.get("error")
        self.code = code if isinstance(code, str) and re.fullmatch(r"[a-z_]{1,64}", code) else "relay_error"
        super().__init__(f"HTTP {status} {self.code}")


class Relay:
    def __init__(self, origin):
        self.origin = urlsplit(origin)

    def request(self, method, path, *, raw=None, token=None):
        # Direct connections never follow redirects with bearer credentials.
        connect = http.client.HTTPSConnection if self.origin.scheme == "https" else http.client.HTTPConnection
        headers = {}
        if raw is not None:
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        connection = connect(self.origin.hostname, self.origin.port, timeout=15)
        try:
            connection.request(method, path, raw, headers)
            response = connection.getresponse()
            data = response.read((8 << 20) + 1)
            wire.require(len(data) <= 8 << 20, "response_size")
            if not 200 <= response.status < 300:
                try:
                    body = json.loads(data)
                except ValueError:
                    body = {}
                raise RelayError(response.status, body if isinstance(body, dict) else {})
            body = wire.parse(data)
            wire.require(isinstance(body, dict) and bool(body), "invalid_response")
            return body
        except (OSError, http.client.HTTPException) as exc:
            raise wire.Rejected("relay_unreachable") from exc
        finally:
            connection.close()


def scalar():
    key = ec.generate_private_key(ec.SECP256R1())
    return wire.b64(key.private_numbers().private_value.to_bytes(32, "big"))


def private(encoded):
    return wire.private(int.from_bytes(wire.unb64(encoded, 32), "big"))


def workspace_request(relay, identity, method, route, raw=None):
    return relay.request(method, f"/v2/workspaces/{identity['workspace']}/{route}",
                         raw=raw, token=identity["token"])


def observe(pin, workspace, candidate):
    roster.validate(candidate)
    wire.require(candidate["workspace"] == workspace, "wrong_workspace")
    # The reference ignores old versions. Check a conflicting replay against
    # the historical predecessor so a signed fork below the tip still stops us.
    number = candidate["version"]
    if number in pin.history:
        if roster.name(candidate) != roster.name(pin.history[number]):
            roster.verify_roster(candidate, pin.history.get(number - 1))
            raise wire.Rejected("roster_fork")
        return
    pin.observe(candidate)


def follow(relay, identity, pin, cursor, save):
    while True:
        page = workspace_request(relay, identity, "GET", "changes?" + urlencode({"after": cursor}))
        wire.shape(page, ("changes", "next_after", "drained"))
        wire.require(isinstance(page["changes"], list) and type(page["drained"]) is bool, "invalid_feed")
        next_cursor = page["next_after"]
        wire.string(next_cursor)
        for change in page["changes"]:
            wire.shape(change, ("type", "object", "sequence", "ordinal"))
            wire.integer(change["sequence"], 1)
            wire.integer(change["ordinal"])
            wire.require(change["type"] == "roster", "invalid_feed")
            observe(pin, identity["workspace"], change["object"])
        wire.require(page["drained"] or next_cursor != cursor, "stuck_cursor")
        save(pin, next_cursor)
        if page["drained"]:
            return
        cursor = next_cursor


def require_writer(snapshot, identity, device):
    entry = roster.devices(snapshot).get(device)
    wire.require(entry is not None, "wrong_device")
    wire.require(entry["status"] == "active", "revoked")
    wire.require(entry["kind"] == "source" and entry["grants"] == handshake.ROLE_GRANTS["source"],
                 "wrong_grants")
    wire.require(all(entry[key] == wire.point(private(identity[key])) for key in ("signing", "agreement")),
                 "keys_unavailable")


def settings(config_path):
    """Read only local scanner settings and the prior enrollment's public id."""
    try:
        try:
            raw = json.loads(Path(config_path).read_text())
        except FileNotFoundError:
            raw = {}
        prior = str(UUID(raw["device_id"])) if raw.get("schema") == 1 and raw.get("device_id") else None
        tier = raw.get("codex_service_tier")
        return {
            "home_directory": os.path.abspath(os.path.expanduser(raw.get("home_directory", "~"))),
            "codex_service_tier": tier if tier in ("standard", "fast") else None,
            "scan_interval_seconds": max(15, min(60, int(raw.get("scan_interval_seconds", 60)))),
            "prior": prior,
        }
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise wire.Rejected("configuration_error") from exc


def legacy_handoff(state_path, *, override=None):
    """Read v1 receipts and normalized timestamps without opening the uploader."""
    if override is not None:
        hour_start(override)
    try:
        wire.require(state_path is not None, "migration_needs_hour")
        with sqlite_read(Path(state_path)) as local, local.db:
            local.db.execute("BEGIN")
            metadata = dict(local.db.execute(
                "SELECT key, value FROM metadata WHERE key IN ('last_scan_at', 'last_scan_started_at', 'last_status_batch_at')"
            ))
            pending = []
            delivered = {}
            seen_batches = set()
            all_hours = []
            sources = {key: (identity, generation) for key, identity, generation in local.db.execute(
                "SELECT source_key, file_identity, generation FROM sources"
            )}
            for key, raw, sequence, receipt in local.db.execute("""
                SELECT operation_key, operation_json, queued_sequence, outbox.delivered_at
                FROM operations LEFT JOIN outbox ON outbox.sequence = operations.queued_sequence
            """):
                operation = json.loads(raw)
                if sequence is not None:
                    seen_batches.add(sequence)
                kind = operation["op"]
                if kind == "source_reset":
                    continue
                wire.require(kind == "usage_upsert", "migration_needs_hour")
                at = _parse_timestamp(operation["occurred_at"])
                hour = utc_hour(at)
                all_hours.append(hour)
                if receipt is None:
                    pending.append(hour)
                else:
                    tokens = operation.get("tokens") or {}
                    components = [tokens.get(name) for name in ("input", "output", "cache_read", "cache_creation")]
                    total = tokens.get("total_only")
                    identity, generation = sources.get(operation.get("source_key"), (None, None))
                    if operation.get("source_generation") != generation:
                        identity = None
                    group = HARNESSES[operation["tool"]] + "/" + hour
                    delivered[key] = [group, identity, at, components, total]
            # Old envelopes may contain only a heartbeat. If a pending
            # envelope has lost its operation links, err toward replaying the
            # earliest retained hour rather than claiming its data is sent.
            unlinked = any(sequence not in seen_batches for (sequence,) in local.db.execute(
                "SELECT sequence FROM outbox WHERE delivered_at IS NULL"
            ))
            if unlinked and all_hours:
                pending.append(min(all_hours))
            if override is not None:
                floor = override
            elif pending:
                floor = min(pending)
            elif unlinked:
                raise wire.Rejected("migration_needs_hour")
            elif "last_scan_started_at" in metadata:
                floor = utc_hour(_parse_timestamp(metadata["last_scan_started_at"]))
            elif "last_scan_at" in metadata or metadata.get("last_status_batch_at"):
                checkpoint = (_parse_timestamp(metadata["last_scan_at"]) if "last_scan_at" in metadata
                              else int(metadata["last_status_batch_at"]))
                # Older releases did not store scan start. Revisit the
                # retained interval instead of trusting a completion hour.
                floor = min([utc_hour(checkpoint - 3600), *all_hours])
            elif all_hours:
                floor = min(all_hours)
            elif not local.db.execute("SELECT 1 FROM outbox LIMIT 1").fetchone():
                # An initialized ledger that has never scanned has no
                # prior bridge to replace, so replay its full retention.
                floor = utc_hour(int(time.time()) - 400 * 86400)
            else:
                raise wire.Rejected("migration_needs_hour")
            required = {key: entry for key, entry in delivered.items() if entry[0].split("/", 1)[1] >= floor}
            return {"hour": floor, "covered": sorted({entry[0] for entry in required.values()}),
                    "required": required}
    except sqlite3.Error as exc:
        if sqlite_status(exc) == "state_busy":
            raise wire.Rejected("state_busy") from exc
        if override is None:
            raise wire.Rejected("migration_needs_hour") from exc
    except (OSError, ValueError, TypeError, KeyError) as exc:
        if override is None:
            raise wire.Rejected("migration_needs_hour") from exc
    # Explicit operator choice when v1 receipts are unavailable. Publish the
    # scanned interval before making it replace any unknown bridged history.
    return {"hour": override, "covered": [], "required": {}, "coverage_unknown": True}


def join(local, invitation, name, config_path, announce=print, pause=time.sleep, home_directory=None, discard_revoked=False):
    invite = handshake.parse_invite(invitation)
    pairing = wire.b64(invite["pairing_id"])
    identity = local.get("identity")
    if identity is not None and identity["pairing"] != pairing:
        if local.get("accept") and not local.get("joined"):
            wire.require(discard_revoked, "approved_pairing_pending")
            try:
                workspace_request(Relay(identity["relay"]), identity, "GET", "changes?after=0")
            except RelayError as exc:
                wire.require(exc.status == 401, "approved_pairing_pending")
            else:
                raise wire.Rejected("approved_pairing_pending")
        if local.get("joined") and local.get("status") != "revoked":
            try:
                Writer(local).sync()
            except RelayError as exc:
                wire.require(exc.status == 401, "different_pairing")
            except wire.Rejected as exc:
                wire.require(exc.code == "revoked", "different_pairing")
            else:
                raise wire.Rejected("different_pairing")
            with local.db:
                local.set("status", "revoked")
        identity = None
    if identity is None:
        previous = local.get("identity") or {}
        scan = settings(config_path)
        if home_directory is not None:
            scan["home_directory"] = os.path.abspath(os.path.expanduser(home_directory))
        identity = {
            "workspace": invite["workspace"], "relay": invite["relay"], "pairing": pairing,
            "genesis": invite["genesis_hash"], "name": name or "VibeBar Probe",
            "signing": scalar(), "agreement": scalar(), "token": wire.b64(secrets.token_bytes(32)),
            "record_secret": wire.b64(secrets.token_bytes(32)), "settings": scan,
        }
        with local.db:
            keep = {"legacy_retired"}
            published_handoff = local.get("migration_published") or (
                not local.get("migration_plan") and local.get("cutover_hour") and local.get("head:device")
            )
            same_workspace = previous.get("workspace") == invite["workspace"]
            prior = previous.get("settings", {}).get("prior")
            if same_workspace and prior and not published_handoff:
                identity["settings"]["prior"] = prior
                keep.update(("migration_plan", "migration_override"))
            if local.get("status") == "revoked":
                if published_handoff:
                    identity["settings"]["prior"] = None
                if published_handoff or local.get("head:usage"):
                    local.set("legacy_retired", True)
                for table in ("sources", "locations", "event_sources", "events", "dirty", "desired", "published", "pending"):
                    local.db.execute(f"DELETE FROM {table}")
            local.db.execute(
                "DELETE FROM meta WHERE key NOT IN (" + ",".join("?" for _ in keep) + ")", tuple(keep)
            )
            local.set("identity", identity)
    wire.require(all(identity[key] == invite[field] for key, field in (
        ("workspace", "workspace"), ("relay", "relay"), ("genesis", "genesis_hash")
    )), "different_pairing")
    if local.get("joined"):
        return status(local)

    relay = Relay(identity["relay"])
    path = f"/v2/pairings/{pairing}"
    slot_args = invite["secret"], invite["pairing_id"]
    request = {
        "name": identity["name"], "kind": "source",
        "signing": wire.point(private(identity["signing"])),
        "agreement": wire.point(private(identity["agreement"])),
        "token": wire.token_hash(wire.unb64(identity["token"], 32)),
    }
    def read_accept():
        try:
            slot = relay.request("GET", path + "/accept")
        except RelayError as exc:
            if exc.status == 404:
                return None
            raise
        return handshake.open_slot(*slot_args, "accept", slot)

    accept = local.get("accept")
    if accept is None:
        try:
            relay.request("PUT", path + "/join",
                          raw=wire.canonical(handshake.seal_slot(*slot_args, "join", request)))
        except RelayError as exc:
            if exc.code != "slot_taken":
                raise
            accept = read_accept()
            if accept is None:
                with_slot = relay.request("GET", path + "/join")
                try:
                    same = handshake.open_slot(*slot_args, "join", with_slot) == request
                except wire.Rejected:
                    same = False
                wire.require(same, "slot_taken")
        if accept is None:
            announce("Pairing check: " + handshake.check_digits(request))
        while accept is None:
            accept = read_accept()
            if accept is None:
                pause(2)
        with local.db:
            local.set("accept", accept)
    pin = roster.RosterPin(identity["genesis"])
    # The first authenticated request may consume the slot. Its opened value
    # already lives on disk, so a crash can restart this verification safely.
    follow(relay, identity, pin, "0", lambda *_: None)
    pin, floors = handshake.accept_pairing(accept, list(pin.history.values()),
        genesis_hash=identity["genesis"], workspace=identity["workspace"], join=request)
    for snapshot in (pin.history[accept["roster"]], pin.latest):
        require_writer(snapshot, identity, accept["device"])
    wire.require(not floors.get(accept["device"]), "identity_in_use")
    # Start at zero on the first cycle too. It rechecks the pinned history
    # before publishing and saves the cursor with any newly observed pages.
    with local.db:
        local.set("chain", list(pin.history.values()))
        local.set("floors", floors)
        local.set("joined", accept["device"])
        local.set("status", "current")
    return status(local)


def status(local):
    chain = local.get("chain", [])
    plan = local.get("migration_plan") or {}
    state = local.get("status", "pairing_pending" if local.get("legacy_retired") else "not_configured")
    return {"protocol_version": 2, "device_id": local.get("joined"),
            "events_skipped": local.get("events_skipped", 0),
            "fields_truncated": local.get("fields_truncated", 0),
            "migration_missing_events": local.get("migration_missing_events", 0),
            "sources": local.get("sources", {}),
            "migration_hour": plan.get("hour"),
            **({"migration_action": "Run migrate --from-hour YYYY-MM-DDTHH:00:00Z"}
               if state == "migration_needs_hour" else {}),
            "roster_version": chain[-1]["version"] if chain else None,
            "last_commit_at": local.get("last_commit"), "state": state}


def read_status(state):
    path = database_path(state)
    try:
        wire.require(path.lstat().st_mode & 0o077 == 0 and not path.is_symlink(), "keys_unavailable")
        with sqlite_read(path) as local:
            result = status(local)
            identity = local.get("identity")
            if result["device_id"]:
                wire.require(identity is not None, "keys_unavailable")
                for key in ("token", "record_secret"):
                    wire.unb64(identity[key], 32)
                for key in ("signing", "agreement"):
                    private(identity[key])
            return result
    except sqlite3.Error as exc:
        failure = sqlite_status(exc)
    except wire.Rejected as exc:
        failure = "keys_unavailable" if exc.code == "keys_unavailable" else "protocol_error"
    except (OSError, KeyError, ValueError):
        failure = "keys_unavailable"
    return {"protocol_version": 2, "device_id": None, "roster_version": None,
            "last_commit_at": None, "state": failure}


def sqlite_status(exc):
    code = getattr(exc, "sqlite_errorcode", 0) or 0
    # 5 and 6 are SQLITE_BUSY and SQLITE_LOCKED; sqlite3 names them only from Python 3.11.
    if (code & 255) in (5, 6) or str(exc) in (
        "database is locked", "database table is locked"
    ):
        return "state_busy"
    return "state_error"



@contextmanager
def sqlite_read(path):
    local = Local.__new__(Local)
    local.db = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)
    with local:
        yield local


def record_entry(record):
    key = wire.unb64(record["key"], 32)
    return key, key + record["head"].to_bytes(8, "big") + wire.sha(wire.canonical(record))


def digest(local, collection, changes):
    entries = dict(local.db.execute("SELECT key, part FROM published WHERE collection = ?", (collection,)))
    entries.update(record_entry(record) for record in changes)
    buckets = [bytearray() for _ in range(256)]
    for key in sorted(entries):
        buckets[key[0]].extend(entries[key])
    return len(entries), wire.b64(wire.sha(b"".join(wire.sha(bucket) for bucket in buckets)))


class Writer:
    def __init__(self, local):
        self.local = local
        self.identity = local.get("identity")
        self.device = local.get("joined")
        self.stopping = lambda: False
        try:
            self.signing = private(self.identity["signing"])
            self.secret = wire.unb64(self.identity["record_secret"], 32)
            wire.unb64(self.identity["token"], 32)
        except (TypeError, ValueError, KeyError) as exc:
            raise wire.Rejected("keys_unavailable") from exc
        self.relay = Relay(self.identity["relay"])
        self.pin = roster.RosterPin(self.identity["genesis"])
        for snapshot in local.get("chain", []):
            observe(self.pin, self.identity["workspace"], snapshot)

    def sync(self):
        def save(pin, cursor):
            with self.local.db:
                self.local.set("chain", list(pin.history.values()))
                self.local.set("cursor", cursor)

        follow(self.relay, self.identity, self.pin, self.local.get("cursor", "0"), save)
        require_writer(self.pin.latest, self.identity, self.device)

    def prepare(self, collection, items, *, complete=True):
        previous = self.local.get("head:" + collection)
        number = previous["head"] + 1 if previous else 1
        ring = roster.generations(self.pin.latest)[collection]
        scope = {"v": 2, "workspace": self.identity["workspace"], "collection": collection,
                 "owner": self.device, "head": number}
        changes = [
            records.make_record(dict(scope, generation=len(ring), key=records.record_key(self.secret, identifier),
                                     deleted=payload is None), ring[-1], {} if payload is None else payload,
                                compress=not (collection == "device" and "reserved" in payload))
            for identifier, payload in items
        ]
        count, checksum = digest(self.local, collection, changes)
        head = dict(scope, previous=records.head_hash(previous) if previous else None,
                    base=previous["base"] if previous else 0, complete=complete, count=count, digest=checksum,
                    roster=self.pin.latest["version"], roster_hash=roster.name(self.pin.latest))
        head["signature"] = wire.sign(self.signing, records.HEAD, head)
        raw = wire.canonical({"head": head, "records": changes})
        wire.require(len(raw) <= records.COMMIT_LIMIT, "commit_size")
        with self.local.db:
            self.local.db.execute("INSERT OR REPLACE INTO pending VALUES (?, ?, ?)",
                                  (collection, raw, wire.canonical(items)))
            if collection == "usage":
                self.local.set("usage_rejected_507", False)

    def send(self, collection):
        pending = self.local.db.execute("SELECT raw, plaintext FROM pending WHERE collection = ?",
                                        (collection,)).fetchone()
        if pending is None:
            return True
        raw, plaintext = pending
        body = wire.parse(raw)
        head = body["head"]
        items = wire.parse(plaintext)
        marker = collection == "device" and "replaces" in items[0][1]
        initial_marker = marker and self.local.get("migration_plan") and not self.local.get("migration_published")
        first_commit = collection == "usage" and self.local.get("head:usage") is None
        if first_commit:
            # A lost response leaves cutover ambiguous. Fence v1 until an
            # exact retry establishes whether the Relay accepted the usage.
            with self.local.db:
                self.local.set("cutover_pending", True)
        try:
            reply = workspace_request(self.relay, self.identity, "POST", "commits", raw)
        except RelayError as exc:
            if first_commit and (exc.status == 507 or exc.code == "stale_generation"):
                with self.local.db:
                    self.local.set("cutover_pending", False)
            if exc.status == 409 and exc.code == "stale_generation":
                self.sync()
                latest = len(roster.generations(self.pin.latest)[collection])
                if any(record["generation"] != latest for record in body["records"]):
                    items = wire.parse(plaintext)
                    if collection == "device":
                        items[0][1]["roster"] = self.pin.latest["version"]
                    self.prepare(collection, items, complete=head["complete"])
                return False
            if exc.status == 409 and exc.code == "head_conflict":
                # Even a valid signature cannot establish that this local
                # writer created an unknown head (a cloned identity can sign).
                raise wire.Rejected("identity_in_use") from exc
            if exc.status == 507:
                if collection == "device":
                    with self.local.db:
                        self.local.set("device_pressure", True)
                if initial_marker:
                    with self.local.db:
                        self.local.set("marker_pressure", True)
                        self.local.set("migration_rollback", True)
                        self.local.db.execute("DELETE FROM pending WHERE collection = 'device'")
                if collection == "usage":
                    with self.local.db:
                        self.local.set("usage_rejected_507", True)
                return False
            raise
        wire.require(reply.get("head") == head["head"] and reply.get("hash") == records.head_hash(head),
                     "invalid_receipt")
        with self.local.db:
            for (identifier, payload), record in zip(items, body["records"]):
                key, part = record_entry(record)
                checksum = wire.sha(wire.canonical(payload)) if payload is not None else None
                self.local.db.execute("INSERT OR REPLACE INTO published VALUES (?, ?, ?, ?, ?)",
                                      (collection, key, part, identifier, checksum))
                if collection == "usage" and payload is None:
                    self.local.db.execute("DELETE FROM desired WHERE id = ? AND body IS NULL", (identifier,))
            self.local.set("head:" + collection, head)
            self.local.set("last_commit", timestamp())
            if collection == "device":
                self.local.set("heartbeat", int(time.time()))
                self.local.set("device_pressure", False)
                if marker:
                    self.local.set("migration_published", True)
                    self.local.set("marker_pressure", False)
            if collection == "usage":
                self.local.set("cutover_pending", False)
                self.local.set("usage_rejected_507", False)
            self.local.db.execute("DELETE FROM pending WHERE collection = ?", (collection,))
        return True

    def heartbeat(self, sources, now):
        usage = self.local.get("head:usage")
        zone = os.environ.get("TZ") or "Etc/UTC"
        try:
            # zoneinfo accepts only relative zone keys. A state or filesystem
            # path is never a device time zone.
            ZoneInfo(zone)
        except (ValueError, ZoneInfoNotFoundError):
            zone = "Etc/UTC"
        payload = {
            "name": self.identity["name"], "platform": platform.system().lower(),
            "app_version": __version__, "time_zone": zone, "sources": sources,
            "roster": self.pin.latest["version"], "sleep": False, "interval": INTERVAL,
            "heads": {"usage": usage["head"]} if usage else {}, "at": now,
        }
        prior = self.identity["settings"]["prior"]
        plan = self.local.get("migration_plan")
        if prior and plan and (self.local.get("migration_published") or (
            self.local.get("marker_ready") and self.local.get("marker_coverage_verified")
            and not self.local.get("migration_rollback")
        )):
            payload["replaces"] = {"via": prior, "hour": plan["hour"]}
        elif prior and not plan and self.local.get("cutover_hour"):
            payload["replaces"] = {"via": prior, "hour": self.local.get("cutover_hour")}
        elif prior:
            # Reserve ample space before writing usage. The Relay only
            # checks capacity for growing commits; replacing this record
            # with the compact marker also pays for its longer head.
            payload["reserved"] = " " * 2048
        self.prepare("device", [["device", payload]])
        return self.send("device")

    def service_heartbeat(self, sources, *, force=False):
        now = int(time.time())
        if not force and now - self.local.get("heartbeat", 0) < INTERVAL - 60:
            return True
        pending = self.local.db.execute("SELECT plaintext FROM pending WHERE collection = 'device'").fetchone()
        if pending and "replaces" in wire.parse(pending[0])[0][1] and self.local.get("migration_plan"):
            if not (self.local.get("marker_coverage_verified")
                    or self.local.get("migration_published")):
                return False
        return self.send("device") if pending else self.heartbeat(sources, now)

    def scan(self, config, *, allow_heartbeat=True, stopping=None):
        stopping = stopping or self.stopping
        plan = self.local.source_plan()
        task = Future()
        def collect():
            try:
                result = UsageScanner(config, self.secret, plan.register, v2=True).scan()
                task.set_result((result, plan))
            except BaseException as exc:
                task.set_exception(exc)

        sources = self.local.get("sources", {})
        started = time.monotonic()
        # The worker reads source files and an in-memory registry snapshot.
        # It owns no database connection, lock or publishing capability.
        Thread(target=collect, daemon=True, name="probe-source-scan").start()
        while not stopping():
            try:
                result = task.result(timeout=1)
                wire.require(not stopping(), "stopping")
                return result
            except ScanTimeout:
                if task.done():
                    raise
                if allow_heartbeat and (self.local.get("heartbeat") or time.monotonic() - started >= 10):
                    self.service_heartbeat(sources)
        raise wire.Rejected("stopping")

    def withdraw_unmarked_usage(self):
        # A definitive marker rejection leaves the old bridge authoritative.
        # Withdraw the overlap so a prolonged quota failure cannot double it.
        if not self.retry_usage():
            return
        for _ in range(8):
            rows = self.local.db.execute("""
                SELECT id FROM published WHERE collection = 'usage' AND payload_hash IS NOT NULL ORDER BY id
            """)
            batch, _ = usage_batch((identifier, None, 0) for (identifier,) in rows)
            if not batch:
                with self.local.db:
                    self.local.set("migration_rollback", False)
                    self.local.set("marker_ready", False)
                    self.local.set("marker_coverage_verified", False)
                return
            # Tombstones are deletions, but they replace the displayed
            # snapshot immediately rather than withholding those deletions.
            self.prepare("usage", batch, complete=True)
            if not self.send("usage"):
                return

    def retry_usage(self):
        if self.local.get("usage_rejected_507"):
            # An explicit rejection establishes the old bytes were never
            # accepted. The desired ledger still holds the positive updates.
            deletions, complete = usage_batch(self.local.changed_usage(deletions_only=True))
            if deletions:
                previous = self.local.get("head:usage")
                self.prepare("usage", deletions, complete=complete and (not previous or previous["complete"]))
        return self.send("usage")

    def cycle(self):
        config = SimpleNamespace(**self.identity["settings"])
        plan = self.local.get("migration_plan")
        prior_marker = not plan and self.local.get("cutover_hour") and self.local.get("head:device")
        migrating = bool(config.prior and not self.local.get("migration_published") and not prior_marker)
        relay_error = None
        try:
            self.sync()
        except wire.Rejected as exc:
            if exc.code != "relay_unreachable":
                raise
            relay_error = exc
        if self.stopping():
            raise wire.Rejected("stopping")
        if self.local.get("heartbeat") and relay_error is None:
            self.service_heartbeat(self.local.get("sources", {}))
        if migrating and plan is None:
            if relay_error:
                raise relay_error
            self.service_heartbeat(self.local.get("sources", {}))
            return self.local.get("migration_blocked", "migration_needs_hour")
        result, sources_plan = self.scan(config, allow_heartbeat=relay_error is None)
        floor = (plan or {}).get("hour") or self.local.get("cutover_hour", "")
        cutoff = floor if migrating else max(floor, utc_hour(int(time.time()) - 400 * 86400))
        skipped = result.skipped_events + self.local.ingest(
            result.facts, cutoff, plan=sources_plan, sources=result.sources)
        sources = {HARNESSES[tool]: value for tool, value in result.statuses.items()}
        grok = [fact.total_only_tokens for fact in result.facts if fact.tool == "grok"]
        if sources.get("grokBuild") == "ok" and grok and all(total is not None for total in grok):
            sources["grokBuild"] = "unsupported"
        with self.local.db:
            self.local.set("sources", sources)
            self.local.set("events_skipped", skipped)
            self.local.set("fields_truncated", result.truncated_fields)
        if relay_error:
            raise relay_error

        device_ready = self.service_heartbeat(sources)
        if migrating and self.local.get("migration_published"):
            migrating = False
        if migrating and self.local.get("migration_rollback"):
            self.withdraw_unmarked_usage()
            return "migration_marker_storage_pressure"
        if migrating and self.local.get("marker_ready") and self.local.get("marker_coverage_verified"):
            if self.service_heartbeat(sources, force=True):
                if self.local.get("migration_published"):
                    return "current"
            if self.local.get("migration_rollback"):
                self.withdraw_unmarked_usage()
            return "migration_marker_storage_pressure" if self.local.get("marker_pressure") else "commit_deferred"

        if self.local.get("cutover_pending") and not self.retry_usage():
            return "commit_deferred"
        groups = set(plan.get("covered", ())) if migrating else set()
        if migrating:
            desired = {f"{harness}/{hour}" for harness, hour in self.local.db.execute(
                "SELECT DISTINCT harness, hour FROM desired WHERE body IS NOT NULL"
            )}
            missing = self.local.missing_legacy_events(plan)
            with self.local.db:
                self.local.set("migration_missing_events", missing)
            if missing or not groups.issubset(desired) or plan.get("coverage_unknown"):
                if self.local.get("head:usage") and self.local.get("head:usage")["count"]:
                    self.withdraw_unmarked_usage()
                return "migration_waiting_for_logs"
            if not device_ready and self.local.get("marker_ready") and not self.local.get("marker_coverage_verified"):
                return "migration_marker_unverified"
            if not desired:
                return "migration_waiting_for_usage"
            if not device_ready or not self.local.get("head:device"):
                return "migration_heartbeat_storage_pressure" if self.local.get("device_pressure") else "commit_deferred"
            if plan.get("coverage_unknown"):
                groups = desired
            elif not groups:
                first_hour = min(group.split("/", 1)[1] for group in desired)
                groups = {group for group in desired if group.endswith("/" + first_hour)}
        if not self.retry_usage():
            return "commit_deferred"

        for _ in range(8):
            if self.stopping():
                raise wire.Rejected("stopping")
            changed = self.local.changed_usage()
            if migrating:
                changed = (row for row in changed if row[1] is None or
                           f"{row[1]['harness']}/{row[1]['hour']}" in groups)
            batch, complete = usage_batch(changed)
            previous = self.local.get("head:usage")
            if not batch and (not previous or previous["complete"]):
                if migrating:
                    with self.local.db:
                        self.local.set("marker_ready", True)
                        self.local.set("marker_coverage_verified", True)
                    device_ready = self.service_heartbeat(sources, force=True)
                    if self.local.get("migration_rollback"):
                        self.withdraw_unmarked_usage()
                    if not device_ready and self.local.get("marker_pressure"):
                        return "migration_marker_storage_pressure"
                    # Leave the remaining backlog for the next cycle.
                return "current" if device_ready else "commit_deferred"
            self.prepare("usage", batch, complete=complete)
            if not self.send("usage"):
                return "commit_deferred"
            device_ready = self.service_heartbeat(sources) and device_ready
        return "commit_deferred" if migrating else "current"


def usage_batch(changed):
    batch, size = [], 0
    for identifier, payload, length in changed:
        if batch and (size + length > 2_500_000 or len(batch) == 128):
            # Keep the last verified view until all parts of the hour are in.
            return batch, identifier.rsplit("/", 1)[0] != batch[-1][0].rsplit("/", 1)[0]
        batch.append([identifier, payload])
        size += length
    return batch, True


def run_cycle(local, *, legacy_state=None, stopping=lambda: False):
    if local.get("status") not in STOPPED:
        try:
            identity = local.get("identity") or {}
            prior = identity.get("settings", {}).get("prior")
            previous_plan = local.get("migration_plan") or {}
            if prior and not local.get("migration_published") and not local.get("cutover_hour") and (
                "required" not in previous_plan or previous_plan.get("coverage_unknown")
            ):
                try:
                    plan = legacy_handoff(legacy_state, override=previous_plan.get("hour") or local.get("migration_override"))
                except wire.Rejected as exc:
                    with local.db:
                        local.set("migration_blocked", exc.code)
                else:
                    with local.db:
                        local.set("migration_plan", plan)
                        local.set("migration_blocked", None)
            writer = Writer(local)
            writer.stopping = stopping
            state = writer.cycle()
        except RelayError as exc:
            state = "revoked" if exc.status == 401 else "relay_unreachable" if exc.status >= 500 else "relay_rejected"
        except wire.Rejected as exc:
            state = exc.code if exc.code in STOPPED | {"relay_unreachable", "configuration_error", "stopping"} else "protocol_error"
        with local.db:
            local.set("status", state)
    return status(local)
