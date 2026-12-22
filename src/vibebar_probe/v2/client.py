"""Pair and publish as a write-only v2 source."""

import http.client
import json
import os
import platform
import re
import secrets
import sqlite3
import time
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
            try:
                body = json.loads(data)
            except ValueError:
                body = {}
            if not 200 <= response.status < 300:
                raise RelayError(response.status, body if isinstance(body, dict) else {})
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
            if change["type"] == "roster":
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


def join(local, invitation, name, config_path, announce=print, pause=time.sleep, home_directory=None):
    invite = handshake.parse_invite(invitation)
    pairing = wire.b64(invite["pairing_id"])
    identity = local.get("identity")
    if identity is not None and identity["pairing"] != pairing:
        wire.require(local.get("join_error") in ("pairing_expired", "slot_taken", "not_found"),
                     "different_pairing")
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
            local.set("identity", identity)
            local.set("join_error", None)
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
    accept = local.get("accept")
    if accept is None:
        try:
            try:
                relay.request("PUT", path + "/join",
                              raw=wire.canonical(handshake.seal_slot(*slot_args, "join", request)))
            except RelayError as exc:
                if exc.code != "slot_taken":
                    raise
                # A retry may be resuming its own slot after an interrupted PUT.
                with_slot = relay.request("GET", path + "/join")
                try:
                    same = handshake.open_slot(*slot_args, "join", with_slot) == request
                except wire.Rejected:
                    same = False
                wire.require(same, "slot_taken")
            announce("Pairing check: " + handshake.check_digits(request))
            while accept is None:
                try:
                    slot = relay.request("GET", path + "/accept")
                except RelayError as exc:
                    if exc.status != 404:
                        raise
                    pause(2)
                    continue
                accept = handshake.open_slot(*slot_args, "accept", slot)
                with local.db:
                    local.set("accept", accept)
        except (RelayError, wire.Rejected) as exc:
            if exc.code in ("pairing_expired", "slot_taken", "not_found"):
                with local.db:
                    local.set("join_error", exc.code)
            raise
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
    return {"protocol_version": 2, "device_id": local.get("joined"),
            "roster_version": chain[-1]["version"] if chain else None,
            "last_commit_at": local.get("last_commit"), "state": local.get("status", "not_configured")}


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
    except (OSError, ValueError, KeyError, sqlite3.Error):
        return {"protocol_version": 2, "device_id": None, "roster_version": None,
                "last_commit_at": None, "state": "keys_unavailable"}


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

    def prepare(self, collection, items):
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
                    base=previous["base"] if previous else 0, complete=True, count=count, digest=checksum,
                    roster=self.pin.latest["version"], roster_hash=roster.name(self.pin.latest))
        head["signature"] = wire.sign(self.signing, records.HEAD, head)
        raw = wire.canonical({"head": head, "records": changes})
        wire.require(len(raw) <= records.COMMIT_LIMIT, "commit_size")
        with self.local.db:
            self.local.db.execute("INSERT OR REPLACE INTO pending VALUES (?, ?, ?)",
                                  (collection, raw, wire.canonical(items)))

    def send(self, collection):
        pending = self.local.db.execute("SELECT raw, plaintext FROM pending WHERE collection = ?",
                                        (collection,)).fetchone()
        if pending is None:
            return True
        raw, plaintext = pending
        body = wire.parse(raw)
        head = body["head"]
        first_device = collection == "device" and head["head"] == 1
        if first_device:
            # A lost response leaves cutover ambiguous. Fence v1 until an
            # exact retry establishes whether the Relay accepted the marker.
            with self.local.db:
                self.local.set("cutover_pending", True)
        try:
            reply = workspace_request(self.relay, self.identity, "POST", "commits", raw)
        except RelayError as exc:
            if first_device and (exc.status == 507 or exc.code == "stale_generation"):
                with self.local.db:
                    self.local.set("cutover_pending", False)
            if exc.status == 409 and exc.code == "stale_generation":
                self.sync()
                latest = len(roster.generations(self.pin.latest)[collection])
                if any(record["generation"] != latest for record in body["records"]):
                    items = wire.parse(plaintext)
                    if collection == "device":
                        items[0][1]["roster"] = self.pin.latest["version"]
                    self.prepare(collection, items)
                return False
            if exc.status == 409 and exc.code == "head_conflict":
                # Even a valid signature cannot establish that this local
                # writer created an unknown head (a cloned identity can sign).
                raise wire.Rejected("identity_in_use") from exc
            if exc.status == 507:
                return False
            raise
        wire.require(reply.get("head") == head["head"] and reply.get("hash") == records.head_hash(head),
                     "invalid_receipt")
        with self.local.db:
            for (identifier, payload), record in zip(wire.parse(plaintext), body["records"]):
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
                self.local.set("cutover_pending", False)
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

    def cycle(self):
        now = int(time.time())
        config = SimpleNamespace(**self.identity["settings"])
        if config.prior and self.local.get("cutover_hour") is None:
            with self.local.db:
                self.local.set("cutover_hour", utc_hour(now))
        cutoff = max(self.local.get("cutover_hour", ""), utc_hour(now - 400 * 86400))
        scanner = UsageScanner(config, self.secret, self.local.register_source, v2=True)
        result = scanner.scan()
        self.local.ingest(result.facts, cutoff)
        sources = {HARNESSES[tool]: value for tool, value in result.statuses.items()}
        if any(fact.total_only_tokens is not None for fact in result.facts):
            sources["grokBuild"] = "unsupported"
        self.sync()
        device_ready = self.send("device")
        if device_ready and now - self.local.get("heartbeat", 0) >= INTERVAL - config.scan_interval_seconds:
            device_ready = self.heartbeat(sources, now)
        # Publish the replacement marker before any overlapping v2 usage.
        if self.local.get("head:device") is None:
            return "commit_deferred"
        if not self.send("usage"):
            return "commit_deferred"

        # Keep daemon cycles bounded, including after a large initial replay.
        for _ in range(8):
            batch, size = [], 0
            for identifier, payload, length in self.local.changed_usage():
                if batch and (size + length > 2_500_000 or len(batch) == 128):
                    break
                batch.append([identifier, payload])
                size += length
            if not batch:
                return "current" if device_ready else "commit_deferred"
            self.prepare("usage", batch)
            if not self.send("usage"):
                return "commit_deferred"
        return "current"


def run_cycle(local):
    if local.get("status") not in STOPPED:
        try:
            state = Writer(local).cycle()
        except RelayError as exc:
            state = "revoked" if exc.status == 401 else "relay_unreachable" if exc.status >= 500 else "relay_rejected"
        except wire.Rejected as exc:
            state = exc.code if exc.code in STOPPED | {"relay_unreachable"} else "protocol_error"
        with local.db:
            local.set("status", state)
    return status(local)
