"""Probe entry points against synthetic state and a disposable loopback Relay."""

import io
import json
import sqlite3
import time
from contextlib import closing, redirect_stdout
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from vibebar_probe import cli
from vibebar_probe.crypto import decrypt_ingest_for_test
from vibebar_probe.identity import create_identity
from vibebar_probe.state import ProbeState
from vibebar_probe.v2 import client, roster, wire
from vibebar_probe.v2.local import Local, database_path, identity_lock
from vibebar_probe.v2.payloads import hour_records

RELAY = os.environ.get("VIBEBAR_RELAY_SOURCE")
PROTOCOL = os.environ.get("VIBEBAR_PROTOCOL_SOURCE")


class WriterTests(unittest.TestCase):
    def test_lock_and_owner_only_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "probe.sqlite3"
            with identity_lock(state), Local(database_path(state)):
                with self.assertRaisesRegex(wire.Rejected, "identity_in_use"):
                    with identity_lock(state):
                        self.fail("acquired the second lock")
            self.assertEqual(database_path(state).stat().st_mode & 0o777, 0o600)

    def test_hour_parts_are_bounded_and_unique(self):
        hour = "2030-01-01T00:00:00Z"
        event = {"id": None, "t": 1893456000, "s": "synthetic-session", "in": 1,
                 "out": 1, "cr": 0, "cw": 0, "cw1h": 0, "project": None}
        rows = [(str(i), 1, wire.canonical(dict(event, m="x" * 128))) for i in range(6000)]
        parts = list(hour_records("codex", hour, rows))
        self.assertGreater(len(parts), 1)
        self.assertEqual(sum(len(payload["events"]) for _, payload in parts), len(rows))
        for index, (identifier, payload) in enumerate(parts):
            self.assertEqual(identifier, f"-/codex/2030-01-01T00/{index}")
            self.assertLess(len(wire.canonical(payload)), 750 * 1024)

    def test_roster_fork_below_tip(self):
        path = Path(__file__).parent / "vectors/v2/roster.json"
        vector = json.loads(path.read_text())
        pin = roster.RosterPin(vector["genesis_hash"])
        for name in ("genesis", "admitted", "rotated", "revoked"):
            pin.observe(vector["chain"][name])
        self.assertEqual(pin.latest["version"], 4)
        fork = vector["fork"]["object"]
        with self.assertRaisesRegex(wire.Rejected, "roster_fork"):
            client.observe(pin, fork["workspace"], fork)

    def test_storage_pressure_preserves_exact_bytes_and_conflict_stops(self):
        with tempfile.TemporaryDirectory() as temporary:
            with Local(Path(temporary) / "writer.sqlite") as local:
                writer = client.Writer.__new__(client.Writer)
                writer.local, writer.relay, writer.identity = local, None, {}
                raw = wire.canonical({"head": {}, "records": []})
                plaintext = wire.canonical([["synthetic", {"synthetic": True}]])
                with local.db:
                    local.db.execute("INSERT INTO pending VALUES ('usage', ?, ?)", (raw, plaintext))
                pressure = client.RelayError(507, {"error": "storage_pressure"})
                with patch.object(client, "workspace_request", side_effect=pressure) as send:
                    self.assertFalse(writer.send("usage"))
                    self.assertEqual(send.call_args.args[-1], raw)
                    self.assertEqual(local.db.execute("SELECT raw, plaintext FROM pending").fetchone(), (raw, plaintext))
                conflict = client.RelayError(409, {"error": "head_conflict", "head": {}})
                with patch.object(client, "workspace_request", side_effect=conflict):
                    with self.assertRaisesRegex(wire.Rejected, "identity_in_use"):
                        writer.send("usage")


@unittest.skipUnless(RELAY and PROTOCOL, "set VIBEBAR_RELAY_SOURCE and VIBEBAR_PROTOCOL_SOURCE")
class RelayIntegrationTests(unittest.TestCase):
    def test_future_handoff_and_manual_bridge_against_relay(self):
        protocol = Path(PROTOCOL)
        sys.path[:0] = [str(protocol / "reference"), str(protocol / "interop")]
        try:
            from relay import RelayProcess, Scenario, expect
            from vibebar_v2 import handshake, keys, records as reference_records, roster as reference_roster, usage
        finally:
            del sys.path[:2]

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relay = RelayProcess(Path(RELAY), root)
            self.addCleanup(relay.stop)
            relay.start()
            scenario = Scenario(relay)
            full = scenario.bootstrap()
            core_key = client.private(client.scalar())
            legacy_receipts, legacy_codes = [], [200]
            class LegacyRelay(BaseHTTPRequestHandler):
                def do_POST(self):
                    envelope = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    if legacy_codes[0] == 200:
                        legacy_receipts.append(json.loads(decrypt_ingest_for_test(envelope, core_key)))
                    self.send_response(legacy_codes[0])
                    self.end_headers()
                    self.wfile.write(b'{"accepted":true}' if legacy_codes[0] == 200 else b'{"error":"v1_disabled"}')

                def log_message(self, *_):
                    pass

            legacy_relay = HTTPServer(("127.0.0.1", 0), LegacyRelay)
            thread = Thread(target=legacy_relay.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(legacy_relay.server_close)
            self.addCleanup(legacy_relay.shutdown)

            def profile(name, *, enrolled, native=False):
                directory = root / name
                directory.mkdir()
                state = directory / "probe.sqlite3"
                config = directory / "config.json"
                identity = directory / "identity.json"
                home = directory / "home/example"
                prior = str(uuid4())
                settings = {"schema": 1, "device_id": prior, "home_directory": str(home)}
                if native:
                    settings.pop("device_id")
                if enrolled:
                    with closing(ProbeState(str(state))) as legacy:
                        self.assertEqual(legacy.status()["outbox_pending"], 0)
                    create_identity(str(identity))
                    credential = directory / "credential.json"
                    credential.write_text(json.dumps({"schema": 1, "role": "probe", "workspace_id": scenario.workspace,
                        "device_id": prior, "bearer_token": "synthetic" * 4}))
                    credential.chmod(0o600)
                    import base64
                    settings.update(workspace_id=scenario.workspace, credential_file=str(credential),
                        alias="Synthetic probe", key_id="synthetic", core_public_key=base64.b64encode(
                            wire.unb64(wire.point(core_key), 65)).decode(),
                        relay_url=f"http://127.0.0.1:{legacy_relay.server_port}")
                config.write_text(json.dumps(settings))
                return SimpleNamespace(state=state, config=config, identity=identity, home=home,
                                       prior=prior, db=database_path(state))

            def command(probe, *arguments, failure=False):
                stdout, stderr = io.StringIO(), io.StringIO()
                from contextlib import redirect_stderr
                args = ["probe", "--state", str(probe.state), "--config", str(probe.config),
                        "--identity", str(probe.identity), *arguments]
                with patch.object(sys, "argv", args), redirect_stdout(stdout), redirect_stderr(stderr):
                    if failure:
                        with self.assertRaises(SystemExit) as exit_:
                            cli.main()
                        self.assertEqual(exit_.exception.code, 1)
                    else:
                        cli.main()
                rows = [json.loads(line) for line in stdout.getvalue().splitlines() if line.startswith("{")]
                return rows, stderr.getvalue()

            def pair(probe):
                full.sync()
                pairing, secret = os.urandom(16), os.urandom(16)
                invite = handshake.invite_text(workspace=scenario.workspace, pairing_id=pairing,
                    secret=secret, genesis_hash=full.pin.genesis_hash, relay=relay.address)
                expect(full.write("pairings", {"pairing": wire.b64(pairing)}))
                prefix = "/v2/pairings/" + wire.b64(pairing)
                with Local(probe.db) as local:
                    with self.assertRaises(KeyboardInterrupt):
                        client.join(local, invite, None, probe.config,
                                    announce=lambda _: (_ for _ in ()).throw(KeyboardInterrupt()))
                request = handshake.open_slot(secret, pairing, "join", expect(relay.request("GET", prefix + "/join")))
                owner = str(uuid4())
                entry = {key: request[key] for key in ("kind", "signing", "agreement")}
                entry.update(id=owner, status="active", grants={"device": "w", "usage": "w"})
                previous = full.pin.latest
                new = scenario.successor(previous, full, lambda value: value["devices"].append(entry))
                accept = {"device": owner, "roster": new["version"], "roster_hash": reference_roster.name(new), "heads": {}}
                expect(full.write("approvals", {"pairing": wire.b64(pairing), "roster": new, "device": owner,
                    "token": request["token"], "key_packets": scenario.packets(previous, new),
                    "accept": handshake.seal_slot(secret, pairing, "accept", accept)}))
                # An approved accept must survive the expiry of its join slot.
                with closing(sqlite3.connect(relay.db)) as db, db:
                    db.execute("UPDATE v2_pairings SET expires = ?", (int(time.time()) - 60,))
                self.assertEqual(relay.request("GET", prefix + "/join")[0], 410)
                self.assertEqual(relay.request("GET", prefix + "/accept")[0], 200)
                rows, _ = command(probe, "join", invite)
                self.assertEqual(rows[-1]["device_id"], owner)
                return SimpleNamespace(id=owner)

            def read(collection, source):
                full.sync()
                if (collection, source.id) not in full.readers:
                    return []
                return [json.loads(raw) for raw in full.read(collection, source)]

            def add_log(probe, name, at, tokens):
                path = probe.home / ".codex/sessions" / (name + ".jsonl")
                path.parent.mkdir(parents=True, exist_ok=True)
                stamp = datetime.fromtimestamp(at, timezone.utc).isoformat()
                with path.open("a") as handle:
                    for row in ({"type": "event_msg", "payload": {"type": "task_started"}},
                                {"type": "token_usage_record", "timestamp": stamp, "payload": {
                                    "response_id": name, "usage": {"input_tokens": tokens}}},
                                {"type": "event_msg", "timestamp": stamp, "payload": {"type": "token_count",
                                    "info": {"last_token_usage": {"input_tokens": tokens}}}}):
                        handle.write(json.dumps(row) + "\n")
                return path

            boundary = int(time.time()) // 3600 * 3600
            now = boundary + 600
            with patch.object(client, "clock", side_effect=lambda: now):
                healthy = profile("healthy", enrolled=True)
                old_file = add_log(healthy, "before", boundary + 1, 12)
                self.assertEqual(command(healthy, "run-once")[0][-1]["protocol_version"], 1)
                floor = boundary + 7200
                h = client.utc_hour(floor)
                marker = {"via": healthy.prior, "hour": h}

                sent = []
                request = client.workspace_request
                def lose_marker_receipt(relay_, identity, method, route, raw=None):
                    receipt = request(relay_, identity, method, route, raw)
                    if route == "commits" and wire.parse(raw)["head"]["collection"] == "device":
                        sent.append(raw)
                        if len(sent) == 1:
                            raise wire.Rejected("relay_unreachable")
                    return receipt

                with patch.object(client, "workspace_request", side_effect=lose_marker_receipt):
                    writer = pair(healthy)
                    self.assertEqual(command(healthy, "status")[0][-1]["state"], "relay_unreachable")
                    now += 3700
                    self.assertEqual(command(healthy, "run-once")[0][-1]["state"], "migration_waiting_for_hour")
                self.assertEqual(len(sent), 2)
                self.assertEqual(sent[0], sent[1])
                self.assertEqual(read("device", writer)[0]["replaces"], marker)
                self.assertEqual(read("usage", writer), [])
                _, error = command(healthy, "migrate", "--from-hour", client.utc_hour(boundary), failure=True)
                self.assertIn("migration_hour_immutable", error)

                # Old logs can be renamed or rewritten, and may contain
                # inherited history or times that differ from old receipts.
                archive = old_file.parent.parent / "archived_sessions"
                archive.mkdir()
                old_file.rename(archive / old_file.name)
                replacement = archive / "replacement.tmp"
                content = (archive / old_file.name).read_text()
                old_date = datetime.fromtimestamp(boundary + 1, timezone.utc).isoformat()
                shifted = datetime.fromtimestamp(boundary + 2, timezone.utc).isoformat()
                replacement.write_text(json.dumps({"type": "event_msg", "timestamp": shifted, "payload": {
                    "type": "token_count", "info": {"total_token_usage": {"input_tokens": 5}}}}) + "\n"
                    + content.replace(old_date, shifted))
                replacement.replace(archive / old_file.name)
                add_log(healthy, "late", floor - 1, 3)
                add_log(healthy, "new", floor + 1, 7)
                now = floor + 610
                row = command(healthy, "run-once")[0][-1]
                self.assertEqual(row["migration_phase"], "draining_v1")
                self.assertFalse(row["legacy_retired"])
                exported = [op for batch in legacy_receipts for op in batch["operations"]
                            if op["op"] == "usage_upsert"]
                self.assertTrue(any(op["tokens"]["input"] == 3 for op in exported))
                self.assertTrue(any(op["tokens"]["input"] == 7 for op in exported))
                published = read("usage", writer)
                self.assertEqual([(item["hour"], [e["in"] for e in item["events"]]) for item in published], [(h, [7])])
                self.assertEqual(read("device", writer)[0]["replaces"], marker)

                # Crossing grace with an undelivered batch keeps the v1
                # scanner active. The next accepted upload retires it.
                add_log(healthy, "late-again", floor - 2, 8)
                add_log(healthy, "second-hour", floor + 3601, 9)
                now = floor + 6 * 3600 + 1
                legacy_codes[0] = 503
                row = command(healthy, "run-once")[0][-1]
                self.assertGreater(row["v1_outbox_pending"], 0)
                self.assertFalse(row["legacy_retired"])
                with closing(sqlite3.connect(healthy.state)) as db, db:
                    db.execute("UPDATE outbox SET next_attempt_at = 0 WHERE delivered_at IS NULL")
                legacy_codes[0] = 200
                drain = cli.LegacyDrain()
                with patch.object(cli, "LegacyDrain", return_value=drain):
                    # Reuse the same daemon's drain tracker across simulated cycles.
                    for offset in (0, 300, 600):
                        with patch.object(cli.time, "monotonic", return_value=100 + offset):
                            retired = command(healthy, "run-once")[0][-1]["legacy_retired"]
                        self.assertEqual(retired, offset == 600)
                self.assertEqual(read("device", writer)[0]["replaces"], marker)
                scenario.revoke(full, writer)
                self.assertEqual(command(healthy, "run-once")[0][-1]["state"], "revoked")
                replacement_writer = pair(healthy)
                command(healthy, "run-once")
                self.assertEqual(read("device", replacement_writer)[0]["replaces"], marker)
                self.assertEqual([r["hour"] for r in read("usage", replacement_writer)], [client.utc_hour(floor + 3600)])
                self.assertEqual(command(healthy, "status")[0][-1]["migration_usage_floor"],
                                 client.utc_hour(floor + 3600))

                disabled = profile("disabled", enrolled=True)
                legacy_codes[0] = 410
                pair(disabled)
                self.assertEqual(command(disabled, "run-once")[0][-1]["state"], "migration_needs_hour")
                with closing(ProbeState(str(disabled.state))) as db:
                    self.assertEqual(db.connection.execute("SELECT last_error FROM outbox").fetchone()[0],
                                     "http_410")
                disabled_hour = client.utc_hour(boundary - 3600)
                self.assertEqual(command(disabled, "migrate", "--from-hour", disabled_hour)[0][-1]["state"],
                                 "migration_pending")
                legacy_codes[0] = 200

                # Equivalent to DeviceSyncProbeWriterTests' second probe,
                # which has a v1 device ID and no local delivery ledger.
                manual = profile("manual", enrolled=False)
                old = boundary - 3600
                add_log(manual, "before", old - 1, 40)
                add_log(manual, "after", old + 1, 20)
                source = pair(manual)
                self.assertEqual(command(manual, "run-once")[0][-1]["state"], "migration_needs_hour")
                hour = client.utc_hour(old)
                rows, _ = command(manual, "migrate", "--from-hour", hour)
                self.assertTrue(rows[0]["ledger_absent"])
                self.assertFalse(rows[0]["possible_gap"])
                self.assertEqual(command(manual, "run-once")[0][-1]["state"], "current")
                self.assertEqual(read("device", source)[0]["replaces"], {"via": manual.prior, "hour": hour})
                self.assertEqual([(r["hour"], [e["in"] for e in r["events"]]) for r in read("usage", source)],
                                 [(hour, [20])])
                payload = read("usage", source)[0]
                bridge = payload | {"via": manual.prior, "id": manual.prior + payload["id"][1:]}
                result = usage.count_events([
                    {"device": source.id, "kind": "source", "payload": payload},
                    {"device": full.id, "kind": "full", "payload": bridge},
                ], replacements={manual.prior: hour})
                self.assertEqual(result["totals"]["in"], 20)

                # Keep existing writer reliability coverage with the new
                # handoff order: exact retry and stale-generation rebuild.
                with Local(manual.db) as local:
                    writer = client.Writer(local)
                    writer.prepare("usage", [[payload["id"], payload]])
                    raw = local.db.execute("SELECT raw FROM pending WHERE collection='usage'").fetchone()[0]
                    self.assertFalse(client.workspace_request(writer.relay, writer.identity,
                                                               "POST", "commits", raw)["duplicate"])
                    token = wire.unb64(writer.identity["token"], 32)
                self.assertEqual(command(manual, "run-once")[0][-1]["state"], "current")
                receipt = expect(scenario.request("POST", "commits", raw=raw, token=token))
                self.assertTrue(receipt["duplicate"])
                with Local(manual.db) as local:
                    client.Writer(local).prepare("usage", [[payload["id"], payload]])
                full.sync()
                previous = full.pin.latest
                rotated = scenario.successor(previous, full, lambda value: scenario.rotate(value, {"usage"}))
                packets = scenario.packets(previous, rotated)
                keys.verify_publication(previous, rotated, packets)
                expect(full.write("roster", {"roster": rotated, "key_packets": packets}))
                self.assertEqual(command(manual, "run-once")[0][-1]["state"], "commit_deferred")
                with Local(manual.db) as local:
                    rebuilt = local.db.execute("SELECT raw FROM pending WHERE collection='usage'").fetchone()[0]
                    self.assertEqual(wire.parse(rebuilt)["records"][0]["generation"], 2)
                self.assertEqual(command(manual, "run-once")[0][-1]["state"], "current")
                full.sync()
                current = full.readers["usage", source.id]
                reference_records.verify_state(current.visible_head, current.visible, full.pin)
                self.assertEqual(read("device", source)[0]["replaces"], {"via": manual.prior, "hour": hour})


                native = profile("native", enrolled=False, native=True)
                native_path = native.home / ".codex/sessions/anonymous.jsonl"
                native_path.parent.mkdir(parents=True)
                native_path.write_text(json.dumps({"type": "event_msg",
                    "timestamp": datetime.fromtimestamp(now, timezone.utc).isoformat(),
                    "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 12}}}}) + "\n")
                original = pair(native)
                self.assertEqual(command(native, "run-once")[0][-1]["state"], "current")
                self.assertEqual(read("usage", original)[0]["events"][0]["in"], 12)
                scenario.revoke(full, original)
                self.assertEqual(command(native, "run-once")[0][-1]["state"], "revoked")
                replacement = pair(native)
                self.assertEqual(command(native, "run-once")[0][-1]["state"], "current")
                self.assertEqual(read("usage", replacement), [])
