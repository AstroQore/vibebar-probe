"""Pair and publish as a write-only v2 source."""

import http.client
import json
import os
import platform
import re
import secrets
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as ScanTimeout
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.hazmat.primitives.asymmetric import ec

from .. import __version__
from ..canonical import timestamp
from ..scanner import UsageScanner
from . import handshake, records, roster, wire
from .local import Local, database_path
from .payloads import HARNESSES, utc_hour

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


def join(local, invitation, name, config_path, announce=print, pause=time.sleep, home_directory=None):
    invite = handshake.parse_invite(invitation)
    pairing = wire.b64(invite["pairing_id"])
    identity = local.get("identity")
    if identity is not None and identity["pairing"] != pairing:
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
            if local.get("status") == "revoked":
                switched = local.get("last_commit") is not None
                if switched:
                    # Never reactivate the legacy producer for a previous cutover.
                    identity["settings"]["prior"] = None
                    local.set("legacy_retired", True)
                for table in ("sources", "locations", "events", "dirty", "desired", "published", "pending"):
                    local.db.execute(f"DELETE FROM {table}")
            local.db.execute("DELETE FROM meta WHERE key != 'legacy_retired'")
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
    legacy = local.get("migration_v1", {})
    state = local.get("status", "pairing_pending" if local.get("legacy_retired") else "not_configured")
    return {"protocol_version": 2, "device_id": local.get("joined"),
            "events_skipped": local.get("events_skipped", 0),
            **{f"v1_{key}": value for key, value in legacy.items()},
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
    if (code & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or str(exc) in (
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
                                compress=True)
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
        first_commit = self.local.get("last_commit") is None
        if first_commit:
            # A lost response leaves cutover ambiguous. Fence v1 until an
            # exact retry establishes whether the Relay accepted the marker.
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
                if collection == "usage":
                    with self.local.db:
                        self.local.set("usage_rejected_507", True)
                return False
            raise
        wire.require(reply.get("head") == head["head"] and reply.get("hash") == records.head_hash(head),
                     "invalid_receipt")
        with self.local.db:
            items = wire.parse(plaintext)
            for (identifier, payload), record in zip(items, body["records"]):
                key, part = record_entry(record)
                checksum = wire.sha(wire.canonical(payload)) if payload is not None else None
                self.local.db.execute("INSERT OR REPLACE INTO published VALUES (?, ?, ?, ?, ?)",
                                      (collection, key, part, identifier, checksum))
                if collection == "usage" and payload is None:
                    self.local.db.execute("DELETE FROM desired WHERE id = ? AND body IS NULL", (identifier,))
            self.local.set("head:" + collection, head)
            self.local.set("last_commit", timestamp())
            self.local.set("cutover_pending", False)
            if collection == "device":
                self.local.set("heartbeat", int(time.time()))
            if collection == "usage":
                self.local.set("usage_rejected_507", False)
                if self.local.get("migration_floor") and not self.local.get("cutover_hour"):
                    hours = [payload["hour"] for _, payload in items if payload is not None]
                    if hours:
                        self.local.set("cutover_hour", min(hours))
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
        if prior:
            payload["replaces"] = {"via": prior, "hour": self.local.get("cutover_hour")}
        self.prepare("device", [["device", payload]])
        return self.send("device")

    def service_heartbeat(self, sources, *, force=False):
        now = int(time.time())
        if not force and now - self.local.get("heartbeat", 0) < INTERVAL - 60:
            return True
        pending = self.local.db.execute("SELECT 1 FROM pending WHERE collection = 'device'").fetchone()
        return self.send("device") if pending else self.heartbeat(sources, now)

    def scan(self, config, *, allow_heartbeat=True):
        def collect():
            with Local(self.local.path) as scan_state:
                return UsageScanner(config, self.secret, scan_state.register_source, v2=True).scan()

        sources = self.local.get("sources", {})
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=1) as worker:
            task = worker.submit(collect)
            while True:
                try:
                    return task.result(timeout=10)
                except ScanTimeout:
                    if task.done():
                        raise
                    if allow_heartbeat and (self.local.get("heartbeat") or time.monotonic() - started >= 10):
                        self.service_heartbeat(sources)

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
        migrating = bool(config.prior and not self.local.get("head:device"))
        relay_error = None
        try:
            self.sync()
        except wire.Rejected as exc:
            if exc.code != "relay_unreachable":
                raise
            relay_error = exc
        if not migrating and self.local.get("heartbeat") and relay_error is None:
            self.service_heartbeat(self.local.get("sources", {}))
        result = self.scan(config, allow_heartbeat=not migrating and relay_error is None)
        now = int(time.time())
        floor = self.local.get("migration_floor") or self.local.get("cutover_hour") or (utc_hour(now) if migrating else "")
        cutoff = max(floor, utc_hour(now - 400 * 86400))
        skipped = result.skipped_events + self.local.ingest(result.facts, cutoff)
        sources = {HARNESSES[tool]: value for tool, value in result.statuses.items()}
        grok = [fact.total_only_tokens for fact in result.facts if fact.tool == "grok"]
        if grok and all(total is not None for total in grok):
            sources["grokBuild"] = "unsupported"
        with self.local.db:
            self.local.set("sources", sources)
            self.local.set("events_skipped", skipped)
        if relay_error:
            raise relay_error

        device_ready = True if migrating else self.service_heartbeat(sources)
        if not self.retry_usage():
            return "commit_deferred"

        # Keep daemon cycles bounded, including after a large initial replay.
        for _ in range(8):
            batch, complete = usage_batch(self.local.changed_usage())
            previous = self.local.get("head:usage")
            if not batch and (not previous or previous["complete"]):
                if migrating:
                    if not self.local.get("cutover_hour"):
                        return "migration_waiting_for_usage"
                    device_ready = self.service_heartbeat(sources, force=True)
                return "current" if device_ready else "commit_deferred"
            if migrating and not self.local.get("migration_floor"):
                with self.local.db:
                    self.local.set("migration_floor", floor)
            self.prepare("usage", batch, complete=complete)
            if not self.send("usage"):
                return "commit_deferred"
            if not migrating:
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


def run_cycle(local, drain=None):
    extra = {}
    if local.get("status") not in STOPPED:
        try:
            identity = local.get("identity") or {}
            prior = identity.get("settings", {}).get("prior")
            if prior and not local.get("last_commit") and not local.get("cutover_pending"):
                extra = drain() if drain is not None else {"outbox_pending": 1}
            if extra.get("outbox_pending") or extra.get("unbatched_operations") or extra.get("drain_error"):
                state = "migration_waiting_for_v1"
            else:
                state = Writer(local).cycle()
        except RelayError as exc:
            state = "revoked" if exc.status == 401 else "relay_unreachable" if exc.status >= 500 else "relay_rejected"
        except wire.Rejected as exc:
            state = exc.code if exc.code in STOPPED | {"relay_unreachable", "configuration_error"} else "protocol_error"
        with local.db:
            local.set("status", state)
            local.set("migration_v1", extra)
    return status(local)
