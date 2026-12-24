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
from ..scanner import ScanGuard, ScanStopped, UsageScanner, validate_state_directory
from . import handshake, records, roster, wire
from .local import Local, database_path, usage_spool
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


class RequestNotSent(wire.Rejected):
    """The connection failed before any request bytes could be transmitted."""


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
            try:
                connection.connect()
            except OSError as exc:
                raise RequestNotSent("relay_unreachable") from exc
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
        grace = int(raw.get("migration_grace_seconds", DEFAULT_GRACE_SECONDS))
        wire.integer(grace, 0, 30 * 86400)
        return {
            "home_directory": os.path.abspath(os.path.expanduser(raw.get("home_directory", "~"))),
            "codex_service_tier": tier if tier in ("standard", "fast") else None,
            "scan_interval_seconds": max(15, min(60, int(raw.get("scan_interval_seconds", 60)))),
            "prior": prior,
            "migration_grace_seconds": grace,
        }
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise wire.Rejected("configuration_error") from exc


DEFAULT_GRACE_SECONDS = 6 * 3600


def clock():
    return time.time()


def future_hour(now):
    return utc_hour((int(now) // 3600 + 2) * 3600)


def migration_phase(local):
    identity = local.get("identity") or {}
    if not identity.get("settings", {}).get("prior"):
        return None
    plan = local.get("migration_plan")
    if not plan:
        return "needs_hour"
    if not local.get("migration_published"):
        return "marker_pending"
    if clock() < hour_start(plan["hour"]):
        return "waiting_for_hour"
    if not local.get("legacy_retired"):
        return "draining_v1"
    return "complete"


def legacy_file_check(state_path, hour, snapshot):
    """Read v1 evidence and compare it with the latest complete source scan."""
    start = hour_start(hour)
    observed = {source.file_identity: source.size for source in snapshot.sources if source.complete}
    report = {"checked_files": 0, "missing_files": 0, "short_files": 0,
              "unknown_source_events": 0, "grok_total_only": 0, "other_total_only": 0,
              "v2_incomplete_sources": snapshot.incomplete_sources,
              "v2_skipped_events": snapshot.skipped_events,
              "v2_inherited_history": snapshot.inherited_events,
              "v2_truncated_fields": snapshot.truncated_fields, "ledger_unreadable": False, "ledger_absent": False}
    report["v2_grok_total_only_observed"] = snapshot.omitted_total_only
    report["v2_grok_total_only"] = sum(
        fact.tool == "grok" and fact.total_only_tokens is not None and _parse_timestamp(fact.occurred_at) >= start
        for fact in snapshot.facts
    )
    report["v2_other_total_only"] = sum(
        fact.tool != "grok" and fact.total_only_tokens is not None and _parse_timestamp(fact.occurred_at) >= start
        for fact in snapshot.facts
    )
    required = {}
    try:
        path = Path(state_path)
        try:
            path.lstat()
        except FileNotFoundError:
            report["ledger_absent"] = True
        if report["ledger_absent"]:
            report["possible_gap"] = False
            return report
        with sqlite_read(path) as state, state.db:
            state.db.execute("BEGIN")
            sources = {key: (identity, size, generation) for key, identity, size, generation in state.db.execute(
                "SELECT source_key, file_identity, size, generation FROM sources"
            )}
            has_snapshots = state.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='outbox_source_snapshots'"
            ).fetchone()
            receipts = {}
            if has_snapshots:
                receipts = {(sequence, key, generation): (identity, size, generation)
                            for sequence, key, generation, identity, size in state.db.execute(
                    "SELECT sequence, source_key, generation, file_identity, size FROM outbox_source_snapshots"
                )}
            for raw, sequence in state.db.execute("""
                SELECT operation_json, outbox.sequence FROM operations JOIN outbox ON outbox.sequence = operations.queued_sequence
                WHERE delivered_at IS NOT NULL
            """):
                operation = json.loads(raw)
                if operation["op"] == "source_reset":
                    continue
                wire.require(operation["op"] == "usage_upsert", "invalid_legacy_operation")
                if _parse_timestamp(operation["occurred_at"]) < start:
                    continue
                if operation["tokens"].get("total_only") is not None:
                    key = "grok_total_only" if operation["tool"] == "grok" else "other_total_only"
                    report[key] += 1
                key, generation = operation["source_key"], operation["source_generation"]
                source = receipts.get((sequence, key, generation)) or sources.get(key)
                if not source or source[2] != operation["source_generation"]:
                    report["unknown_source_events"] += 1
                    continue
                identity, size, _ = source
                required[identity] = max(size, required.get(identity, 0))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, sqlite3.Error):
        report["ledger_unreadable"] = True
    report["checked_files"] = len(required)
    for identity, size in required.items():
        if identity not in observed:
            report["missing_files"] += 1
        elif size > observed[identity]:
            report["short_files"] += 1
    report["possible_gap"] = any(report[key] for key in (
        "ledger_unreadable", "unknown_source_events", "missing_files", "short_files",
        "grok_total_only", "other_total_only", "v2_grok_total_only", "v2_other_total_only",
    ))
    return report


def set_manual_hour(local, state_path, hour, *, accept_gap=False, announce=print):
    hour_start(hour)
    normalize_handoff(local)
    identity = local.get("identity") or {}
    wire.require(local.get("joined") and identity.get("settings", {}).get("prior"), "migration_override_unavailable")
    wire.require(not local.get("migration_locked") and not local.get("migration_published"), "migration_hour_immutable")
    wire.require(hour_start(hour) <= clock() or not local.get("legacy_retired"), "migration_future_without_v1")
    writer = Writer(local)
    pending = local.db.execute("SELECT plaintext FROM pending WHERE collection = 'device'").fetchone()
    if pending and local.get("device_pending_sent") and not local.get("device_pending_rejected"):
        # Resolve an ambiguous submission with the exact same bytes. A
        # positive receipt fixes H even if the original response was lost.
        try:
            writer.send("device")
        except (RelayError, wire.Rejected) as exc:
            if not local.get("device_pending_rejected"):
                raise wire.Rejected("migration_marker_receipt_unknown") from exc
        wire.require(not local.get("migration_locked"), "migration_hour_immutable")
        wire.require(not local.db.execute("SELECT 1 FROM pending WHERE collection='device'").fetchone()
                     or local.get("device_pending_rejected"), "migration_marker_receipt_unknown")
    if hour_start(hour) < clock():
        snapshot, _ = writer.scan(SimpleNamespace(**identity["settings"]), allow_heartbeat=False)
        report = legacy_file_check(state_path, hour, snapshot)
        report["from_hour"] = hour
        report["through"] = timestamp(clock())
        report["gap_accepted"] = bool(report["possible_gap"] and accept_gap)
        announce(report)
        wire.require(not report["possible_gap"] or accept_gap, "migration_gap_requires_acceptance")
    keep_legacy = bool(local.get("migration_plan") and not local.get("legacy_retired"))
    with local.db:
        local.db.execute("DELETE FROM pending WHERE collection = 'device'")
        local.set("migration_plan", {"hour": hour, "mode": "manual"})
        local.set("migration_usage_floor", None)
        local.set("device_pending_rejected", False)
        local.set("migration_marker_sent", False)
        local.set("device_pending_sent", False)
        local.set("legacy_retired", not keep_legacy)
        local.set("status", "migration_pending")
    return status(local)


def rejoin_floor(local, hour=""):
    last = local.get("last_usage_hour")
    pending = local.db.execute("SELECT plaintext FROM pending WHERE collection='usage'").fetchone()
    hours = []
    if pending and local.get("usage_pending_uncertain", True):
        hours.extend(payload["hour"] for _, payload in wire.parse(pending[0]) if payload is not None)
    if last is not None or hours:
        if last is not None:
            hours.append(last)
        hours.extend(identifier.split("/")[2] + ":00:00Z" for identifier, _, _ in local.changed_usage())
        return max(hour, min(hours))
    return hour


def refresh_unsent_hour(local):
    plan = local.get("migration_plan")
    if not plan or plan.get("mode") != "scheduled" or local.get("migration_locked") or local.get("migration_published"):
        return
    if clock() < hour_start(plan["hour"]):
        return
    if local.get("device_pending_sent") and not local.get("device_pending_rejected"):
        return
    with local.db:
        local.db.execute("DELETE FROM pending WHERE collection = 'device'")
        local.set("migration_plan", plan | {"hour": future_hour(clock())})
        local.set("device_pending_sent", False)
        local.set("device_pending_rejected", False)
        local.set("migration_marker_sent", False)


def join(local, invitation, name, config_path, announce=print, pause=time.sleep, home_directory=None, discard_revoked=False, legacy_available=lambda: None):
    invite = handshake.parse_invite(invitation)
    normalize_handoff(local)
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
        validate_state_directory(Path(local.path).absolute().parent, Path(scan["home_directory"]).resolve())
        identity = {
            "workspace": invite["workspace"], "relay": invite["relay"], "pairing": pairing,
            "genesis": invite["genesis_hash"], "name": name or "VibeBar Probe",
            "signing": scalar(), "agreement": scalar(), "token": wire.b64(secrets.token_bytes(32)),
            "record_secret": wire.b64(secrets.token_bytes(32)), "settings": scan,
        }
        with local.db:
            keep = set()
            same_workspace = previous.get("workspace") == invite["workspace"]
            prior = previous.get("settings", {}).get("prior")
            if same_workspace and not prior:
                keep.add("migration_usage_floor")
                if previous.get("scanner_secret") or previous.get("record_secret"):
                    identity["scanner_secret"] = previous.get("scanner_secret") or previous["record_secret"]
                if local.get("status") == "revoked":
                    floor = max(local.get("migration_usage_floor") or "", rejoin_floor(local))
                    local.set("migration_usage_floor", floor)
                    local.keep_previous_owner_events(floor)
            else:
                local.db.execute("DELETE FROM previous_owner_events")
            if same_workspace and prior:
                identity["settings"]["prior"] = prior
                keep.update(("migration_plan", "migration_locked", "legacy_retired", "migration_usage_floor",
                             "migration_initialized", "last_usage_hour"))
                plan = local.get("migration_plan")
                if plan and local.get("status") == "revoked":
                    local.set("migration_usage_floor", rejoin_floor(local, plan["hour"]))
                    if local.get("migration_published") or (
                        not local.get("device_pending_rejected")
                        and local.db.execute("SELECT 1 FROM pending WHERE collection='device'").fetchone()
                        and local.get("migration_marker_sent")
                    ):
                        local.set("migration_locked", True)
            if local.get("status") == "revoked":
                for table in ("sources", "locations", "rollout_copies", "event_sources", "events", "dirty", "desired", "published", "pending", "accepted_usage"):
                    local.db.execute(f"DELETE FROM {table}")
            if keep:
                local.db.execute(
                    "DELETE FROM meta WHERE key NOT IN (" + ",".join("?" for _ in keep) + ")", tuple(keep)
                )
            else:
                local.db.execute("DELETE FROM meta")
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
    prior = identity["settings"]["prior"]
    assess = prior and not local.get("migration_initialized") and not local.get("migration_plan")
    available = legacy_available() if assess else None
    with local.db:
        if assess:
            local.set("migration_initialized", True)
            if available is True:
                local.set("migration_plan", {"hour": future_hour(clock()), "mode": "scheduled"})
            elif available is False:
                local.set("legacy_retired", True)
        local.set("chain", list(pin.history.values()))
        local.set("floors", floors)
        local.set("joined", accept["device"])
        local.set("status", "migration_pending" if prior and local.get("migration_plan")
                  else "migration_needs_hour" if prior else "current")
    return status(local)


def status(local):
    chain = local.get("chain", [])
    plan = local.get("migration_plan") or {}
    state = local.get("status", "pairing_pending" if local.get("legacy_retired") else "not_configured")
    return {"protocol_version": 2, "device_id": local.get("joined"),
            "events_skipped": local.get("events_skipped", 0),
            "oversized_non_usage": local.get("oversized_non_usage", 0),
            "quarantined_rows": local.get("quarantined_rows", {}),
            "incomplete_sources": local.get("incomplete_sources", {}),
            "grok_total_only_omitted": local.get("grok_total_only_omitted", 0),
            "fields_truncated": local.get("fields_truncated", 0),
            "migration_phase": migration_phase(local),
            "migration_usage_floor": local.get("migration_usage_floor"),
            "legacy_retired": local.get("legacy_retired", False),
            "v1_outbox_pending": None, "v1_unbatched_operations": None, "v1_error": None,
            **local.get("legacy_backlog", {}),
            "sources": local.get("sources", {}),
            "migration_hour": plan.get("hour"),
            "migration_marker_accepted": local.get("migration_published", False),
            "migration_device_storage_pressure": local.get("device_pressure", False),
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
            self.scan_secret = wire.unb64(self.identity.get("scanner_secret", self.identity["record_secret"]), 32)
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
        plan = self.local.get("migration_plan")
        prior = self.identity.get("settings", {}).get("prior")
        if collection == "device" and plan and prior:
            items = [[identifier, payload | {"replaces": {"via": prior, "hour": plan["hour"]}}]
                     for identifier, payload in items]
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
                self.local.set("usage_pending_uncertain", False)

    def send(self, collection):
        pending = self.local.db.execute("SELECT raw, plaintext FROM pending WHERE collection = ?",
                                        (collection,)).fetchone()
        if pending is None:
            return True
        if collection == "usage" and self.identity.get("settings", {}).get("prior"):
            plan = self.local.get("migration_plan")
            if not plan or not self.local.get("migration_published") or clock() < hour_start(plan["hour"]):
                return False
        raw, plaintext = pending
        body = wire.parse(raw)
        head = body["head"]
        items = wire.parse(plaintext)
        marker = collection == "device" and "replaces" in items[0][1]
        uncertain_device = self.local.get("device_pending_sent") and not self.local.get("device_pending_rejected")
        if collection == "device":
            with self.local.db:
                self.local.set("device_pending_sent", True)
                self.local.set("device_pending_rejected", False)
                if marker:
                    self.local.set("migration_marker_sent", True)
        if collection == "usage":
            with self.local.db:
                self.local.set("usage_pending_uncertain", True)
        try:
            reply = workspace_request(self.relay, self.identity, "POST", "commits", raw)
        except RequestNotSent:
            if collection == "device" and not uncertain_device:
                with self.local.db:
                    self.local.set("device_pending_rejected", True)
            raise
        except RelayError as exc:
            if collection == "device" and not uncertain_device and exc.status in (400, 403, 404, 410, 507):
                with self.local.db:
                    self.local.set("device_pending_rejected", True)
            if exc.status == 409 and exc.code == "stale_generation":
                self.sync()
                latest = len(roster.generations(self.pin.latest)[collection])
                if any(record["generation"] != latest for record in body["records"]):
                    items = wire.parse(plaintext)
                    if collection == "device":
                        items[0][1]["roster"] = self.pin.latest["version"]
                    self.prepare(collection, items, complete=head["complete"])
                if collection == "device":
                    with self.local.db:
                        self.local.set("device_pending_rejected", True)
                return False
            if exc.status == 409 and exc.code == "head_conflict":
                # Even a valid signature cannot establish that this local
                # writer created an unknown head (a cloned identity can sign).
                raise wire.Rejected("identity_in_use") from exc
            if exc.status == 507:
                if collection == "device":
                    with self.local.db:
                        self.local.set("device_pressure", True)
                if collection == "usage":
                    with self.local.db:
                        self.local.set("usage_rejected_507", True)
                        self.local.set("usage_pending_uncertain", False)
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
                if collection == "usage":
                    self.local.remember_usage_receipt(identifier, payload)
                    if payload is None:
                        self.local.db.execute("DELETE FROM desired WHERE id = ? AND body IS NULL", (identifier,))
            self.local.set("head:" + collection, head)
            self.local.set("last_commit", timestamp())
            if collection == "device":
                self.local.set("heartbeat", int(clock()))
                self.local.set("device_pending_sent", False)
                self.local.set("device_pressure", False)
                if marker:
                    self.local.set("migration_published", True)
                    self.local.set("migration_locked", True)
                    self.local.set("device_pending_rejected", False)
            if collection == "usage":
                hours = [payload["hour"] for _, payload in items if payload and "hour" in payload]
                if hours:
                    self.local.set("last_usage_hour", max(*hours, self.local.get("last_usage_hour", "")))
                self.local.set("usage_rejected_507", False)
                self.local.set("usage_pending_uncertain", False)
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
        self.prepare("device", [["device", payload]])
        return self.send("device")

    def service_heartbeat(self, sources, *, force=False):
        now = int(clock())
        if not force and now - self.local.get("heartbeat", 0) < INTERVAL - 60:
            return True
        pending = self.local.db.execute("SELECT 1 FROM pending WHERE collection = 'device'").fetchone()
        return self.send("device") if pending else self.heartbeat(sources, now)

    def scan(self, config, *, allow_heartbeat=True, stopping=None, consume=None):
        stopping = stopping or self.stopping
        plan = self.local.source_plan()
        copies = dict(self.local.db.execute("SELECT source, digest FROM rollout_copies"))
        guard = getattr(self, "scan_guard", None)
        task = Future()
        def collect():
            try:
                scanner = UsageScanner(
                    config, getattr(self, "scan_secret", self.secret), plan.register, v2=True, rollout_copies=copies,
                    state_directory=Path(self.local.path).absolute().parent,
                    antigravity_cache=getattr(self, "antigravity_cache", None),
                    # Rejoin may preserve the scanner secret while resetting the ledger.
                    writer_id=getattr(self, "device", None), scan_guard=guard,
                    scan_cache=getattr(self, "scan_cache", None),
                )
                result = scanner.scan(consume=consume) if consume is not None else scanner.scan()
                task.set_result((result, plan))
            except BaseException as exc:
                task.set_exception(exc)

        sources = self.local.get("sources", {})
        started = time.monotonic()
        # The worker reads source files and an in-memory registry snapshot.
        # It owns no database connection, lock or publishing capability.
        worker = Thread(target=collect, daemon=True, name="probe-source-scan")
        worker.start()
        while not stopping():
            try:
                result = task.result(timeout=1)
                wire.require(not stopping(), "stopping")
                return result
            except ScanStopped as exc:
                raise wire.Rejected("stopping") from exc
            except ScanTimeout:
                if task.done():
                    raise
                if allow_heartbeat and (self.local.get("heartbeat") or time.monotonic() - started >= 10):
                    try:
                        self.service_heartbeat(sources)
                    except (RelayError, wire.Rejected) as exc:
                        if not _relay_offline(exc):
                            raise
                        allow_heartbeat = False
        if guard is not None:
            guard.finish_stop()
            worker.join(timeout=1)
        raise wire.Rejected("stopping")

    def retry_usage(self):
        if self.local.get("usage_rejected_507"):
            # An explicit rejection establishes the old bytes were never
            # accepted. The desired ledger still holds the positive updates.
            deletions, complete = usage_batch(self.local.changed_usage(deletions_only=True))
            if deletions:
                previous = self.local.get("head:usage")
                self.prepare("usage", deletions, complete=complete and (not previous or previous["complete"]))
        return self.send("usage")

    def cycle(self, *, marker_only=False):
        config = SimpleNamespace(**self.identity["settings"])
        refresh_unsent_hour(self.local)
        plan = self.local.get("migration_plan")
        relay_error = None
        try:
            self.sync()
        except (RelayError, wire.Rejected) as exc:
            if not _relay_offline(exc):
                raise
            relay_error = exc
        if self.stopping():
            raise wire.Rejected("stopping")
        device_ready = True
        if relay_error is None and (config.prior or self.local.get("heartbeat")):
            try:
                device_ready = self.service_heartbeat(
                    self.local.get("sources", {}), force=bool(plan and not self.local.get("migration_published"))
                )
            except (RelayError, wire.Rejected) as exc:
                if not _relay_offline(exc):
                    raise
                relay_error = exc
        if config.prior:
            if relay_error and (not plan or not self.local.get("migration_published")
                                or clock() < hour_start(plan["hour"])):
                raise relay_error
            if not plan:
                return "migration_needs_hour"
            if not self.local.get("migration_published"):
                return "migration_pending"
            if clock() < hour_start(plan["hour"]):
                return "migration_waiting_for_hour"
            if marker_only:
                return "migration_draining_v1" if not self.local.get("legacy_retired") else "current"

        directory = validate_state_directory(Path(self.local.path).absolute().parent,
                                             Path(config.home_directory).resolve())
        with usage_spool(directory) as (store, read):
            floor = max((plan or {}).get("hour", ""), self.local.get("migration_usage_floor") or "")
            cutoff = max(floor, utc_hour(int(clock()) - 400 * 86400))
            if getattr(self, "scan_cache", None) is not None:
                self.scan_cache.set_cutoff(cutoff)
            result, sources_plan = self.scan(config, allow_heartbeat=relay_error is None, consume=store)
            store(result.facts)
            skipped = result.skipped_events + self.local.ingest(
                read(), cutoff, plan=sources_plan, sources=result.sources)
        if getattr(self, "scan_cache", None) is not None and skipped == result.skipped_events and sources_plan.accepted:
            self.scan_cache.acknowledge()
        sources = {HARNESSES[tool]: value for tool, value in result.statuses.items()}
        with self.local.db:
            self.local.set("sources", sources)
            self.local.set("events_skipped", skipped)
            self.local.set("oversized_non_usage", result.oversized_non_usage)
            self.local.set("quarantined_rows", result.quarantined_rows)
            self.local.set("incomplete_sources", {HARNESSES[tool]: count for tool, count in result.incomplete_sources.items()})
            self.local.set("grok_total_only_omitted", result.omitted_total_only)
            self.local.set("fields_truncated", result.truncated_fields)
        if relay_error:
            raise relay_error
        device_ready = self.service_heartbeat(sources) and device_ready
        if not self.retry_usage():
            return "commit_deferred"

        for _ in range(8):
            if self.stopping():
                raise wire.Rejected("stopping")
            batch, complete = usage_batch(self.local.changed_usage())
            previous = self.local.get("head:usage")
            if not batch and (not previous or previous["complete"]):
                if not device_ready:
                    return "commit_deferred"
                return "migration_draining_v1" if migration_phase(self.local) == "draining_v1" else "current"
            self.prepare("usage", batch, complete=complete)
            if not self.send("usage"):
                return "commit_deferred"
            device_ready = self.service_heartbeat(sources) and device_ready
        return "commit_deferred"


def _relay_offline(error):
    return (error.status >= 500 if isinstance(error, RelayError)
            else error.code == "relay_unreachable")


def usage_batch(changed):
    batch, size = [], 0
    for identifier, payload, length in changed:
        if batch and (size + length > 2_500_000 or len(batch) == 128):
            # Keep the last verified view until all parts of the hour are in.
            return batch, identifier.rsplit("/", 1)[0] != batch[-1][0].rsplit("/", 1)[0]
        batch.append([identifier, payload])
        size += length
    return batch, True


def normalize_handoff(local):
    """Keep the hour from provisional writer builds, without their receipt inventory."""
    obsolete = ("migration_override", "migration_blocked", "migration_missing_events",
                "marker_ready", "marker_coverage_verified", "marker_pressure",
                "migration_rollback", "cutover_pending", "cutover_hour")
    old_keys = {key for (key,) in local.db.execute("SELECT key FROM meta") if key in obsolete}
    plan = local.get("migration_plan")
    if not old_keys and (not plan or "mode" in plan):
        return
    with local.db:
        if plan and "mode" not in plan:
            local.set("migration_plan", {"hour": plan["hour"],
                                        "mode": "manual" if local.get("migration_override") else "scheduled"})
        elif not plan and local.get("cutover_hour"):
            local.set("migration_plan", {"hour": local.get("cutover_hour"), "mode": "manual"})
        if local.get("migration_published"):
            local.set("migration_locked", True)
        if local.db.execute("SELECT 1 FROM pending WHERE collection='device'").fetchone():
            local.set("device_pending_sent", True)
            if local.get("marker_ready"):
                local.set("migration_marker_sent", True)
        local.db.executemany("DELETE FROM meta WHERE key = ?", ((key,) for key in old_keys))


def run_cycle(local, *, stopping=lambda: False, marker_only=False, antigravity_cache=None, scan_guard=None, scan_cache=None):
    if local.get("status") not in STOPPED:
        try:
            normalize_handoff(local)
            writer = Writer(local)
            writer.stopping = stopping
            writer.antigravity_cache = antigravity_cache
            writer.scan_guard = scan_guard
            writer.scan_cache = scan_cache
            state = writer.cycle(marker_only=marker_only)
        except RelayError as exc:
            state = "revoked" if exc.status == 401 else "relay_unreachable" if exc.status >= 500 else "relay_rejected"
        except wire.Rejected as exc:
            state = exc.code if exc.code in STOPPED | {"relay_unreachable", "configuration_error", "stopping"} else "protocol_error"
        with local.db:
            local.set("status", state)
    return status(local)
