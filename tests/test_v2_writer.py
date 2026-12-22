"""Probe entry points against synthetic state and a disposable loopback Relay."""

import io
import json
import sqlite3
import time
from contextlib import closing, redirect_stdout
import os
import subprocess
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
from unittest.mock import patch

from vibebar_probe import cli
from vibebar_probe.config import ProbeConfig
from vibebar_probe.transport import RelayClient
from vibebar_probe.state import ProbeState
from vibebar_probe.scanner import _observation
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
    def test_disabled_v1_cross_hour_marker_pressure_retry_rotate_revoke(self):
        import jsonschema

        protocol = Path(PROTOCOL)
        sys.path[:0] = [str(protocol / "reference"), str(protocol / "interop")]
        try:
            from relay import RelayProcess, Scenario, expect
            from vibebar_v2 import handshake as reference_handshake, keys, records as reference_records
            from vibebar_v2 import roster as reference_roster, usage
        finally:
            del sys.path[:2]

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relay = RelayProcess(Path(RELAY), root)
            try:
                relay.start()
                scenario = Scenario(relay)
                full = scenario.bootstrap()
                previous = full.pin.latest
                pairing, secret = os.urandom(16), os.urandom(16)
                code = reference_handshake.invite_text(workspace=scenario.workspace, pairing_id=pairing,
                    secret=secret, genesis_hash=full.pin.genesis_hash, relay=relay.address)
                slot = "/v2/pairings/" + wire.b64(pairing)
                expect(full.write("pairings", {"pairing": wire.b64(pairing)}))

                state = root / "probe.sqlite3"
                legacy = ProbeState(str(state))
                try:
                    with legacy.connection:
                        legacy.connection.execute(
                            "INSERT INTO outbox VALUES (1, ?, 1, NULL, 0, 1, NULL)", ('{"synthetic":true}',)
                        )
                    legacy._set_metadata("next_sequence", "2")
                    legacy.connection.commit()
                    old_rows = [tuple(row) for row in legacy.connection.execute("SELECT * FROM outbox")]
                finally:
                    legacy.close()
                config = root / "config.json"
                home = root / "home/example"
                prior = str(uuid4())
                config.write_text(json.dumps({"schema": 1, "device_id": prior, "home_directory": str(home)}))
                db_path = database_path(state)

                def interrupt(_digits):
                    raise KeyboardInterrupt

                with identity_lock(state), Local(db_path) as local:
                    with self.assertRaises(KeyboardInterrupt):
                        client.join(local, code, "Synthetic Probe", config, announce=interrupt)
                    saved = local.get("identity")
                opened = reference_handshake.open_slot(secret, pairing, "join", expect(relay.request("GET", slot + "/join")))
                owner = str(uuid4())
                entry = {key: opened[key] for key in ("kind", "signing", "agreement")}
                entry.update(id=owner, status="active", grants={"device": "w", "usage": "w"})
                candidate = scenario.successor(previous, full, lambda value: value["devices"].append(entry))
                accept = {"device": owner, "roster": 2, "roster_hash": reference_roster.name(candidate), "heads": {}}
                packets = scenario.packets(previous, candidate)
                self.assertEqual(packets, [])
                source = SimpleNamespace(id=owner)
                expect(full.write("approvals", {"pairing": wire.b64(pairing), "roster": candidate, "device": owner,
                    "token": opened["token"], "key_packets": packets,
                    "accept": reference_handshake.seal_slot(secret, pairing, "accept", accept)}))

                def command(*arguments):
                    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
                    return subprocess.run(
                        [sys.executable, "-m", "vibebar_probe.cli", "--state", str(state),
                         "--config", str(config), *arguments], env=env, check=True,
                        text=True, capture_output=True, timeout=30,
                    ).stdout

                with closing(sqlite3.connect(relay.db)) as connection, connection:
                    connection.execute("UPDATE v2_pairings SET expires = ?", (int(time.time()) - 60,))
                self.assertEqual(relay.request("GET", slot + "/join")[0], 410)
                self.assertEqual(relay.request("GET", slot + "/accept")[0], 200)
                joined = command("join", code)
                self.assertEqual(json.loads(joined.splitlines()[-1])["device_id"], owner)
                with Local(db_path) as local:
                    self.assertEqual(local.get("identity"), saved)
                self.assertEqual(relay.request("GET", slot + "/accept")[0], 410)

                path = home / ".codex/sessions/synthetic.jsonl"
                path.parent.mkdir(parents=True)
                boundary = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
                previous_hour = client.utc_hour(boundary.timestamp() - 1)
                earlier = (boundary - timedelta(seconds=3)).isoformat()
                tail = (boundary - timedelta(seconds=1)).isoformat()
                next_hour = (boundary + timedelta(seconds=1)).isoformat()
                # v1 had already handed off 10 tokens, had 2 queued, and
                # never observed the 3 tokens immediately before midnight.
                with closing(sqlite3.connect(state)) as connection, connection:
                    connection.execute("INSERT INTO outbox VALUES (2, '{}', 1, 2, 0, 1, NULL)")
                    connection.execute("INSERT OR REPLACE INTO metadata VALUES ('last_scan_at', ?)",
                                       ((boundary - timedelta(seconds=2)).isoformat(),))
                    for key, when, sequence in (("sent", earlier, 2), ("queued", earlier, 1)):
                        connection.execute("INSERT INTO operations VALUES (?, ?, 1, ?)", (key,
                            json.dumps({"op": "usage_upsert", "tool": "codex", "occurred_at": when}), sequence))
                disabled_requests = []
                class DisabledV1(BaseHTTPRequestHandler):
                    def do_POST(self):
                        disabled_requests.append(self.path)
                        self.send_response(410)
                        self.end_headers()
                        self.wfile.write(b'{"error":"v1_disabled"}')

                    def log_message(self, *_):
                        pass

                with HTTPServer(("127.0.0.1", 0), DisabledV1) as legacy_relay:
                    legacy_relay.timeout = 5
                    server = Thread(target=legacy_relay.handle_request, daemon=True)
                    server.start()
                    legacy_config = ProbeConfig(scenario.workspace, prior,
                        f"http://127.0.0.1:{legacy_relay.server_port}", "synthetic" * 4,
                        bytes(65), 1, "synthetic", "Synthetic Probe", str(home), None, 60, 30)
                    legacy = ProbeState(str(state))
                    try:
                        self.assertEqual(RelayClient(legacy_config, timeout_seconds=5).upload_ready(legacy).permanent_errors, 1)
                        row = legacy.connection.execute("SELECT last_error FROM outbox WHERE sequence = 1").fetchone()
                        self.assertEqual(row["last_error"], "http_410")
                    finally:
                        legacy.close()
                        server.join(timeout=6)
                    self.assertEqual(disabled_requests, [f"/v1/workspaces/{scenario.workspace}/streams/ingest/batches"])

                def snapshot(when, tokens):
                    return {"type": "event_msg", "timestamp": when, "payload": {"type": "token_count",
                            "info": {"total_token_usage": {"input_tokens": tokens}}}}
                path.with_name("legacy.jsonl").write_text("".join(json.dumps(line) + "\n" for line in (
                    snapshot(earlier, 10), snapshot(earlier, 12), snapshot(tail, 15),
                )))
                path.write_text("\n".join(json.dumps(line) for line in (
                    {"type": "session_meta", "payload": {"id": "synthetic-private-session",
                                                        "cwd": "/home/example/synthetic-project"}},
                    {"type": "token_usage_record", "timestamp": next_hour, "payload": {
                        "response_id": "synthetic-response", "model": "synthetic-model",
                        "usage": {"input_tokens": 12, "cached_input_tokens": 2, "output_tokens": 3}}},
                )) + "\n")

                missing_path = path.with_name("second-source.jsonl")
                missing_path.write_text("{malformed}\n")
                missing_source = _observation("codex", missing_path, bytes(32))
                observed = _observation("codex", path.with_name("legacy.jsonl"), bytes(32))
                legacy = ProbeState(str(state))
                try:
                    legacy.register_source(observed)
                    legacy.register_source(missing_source)
                    with legacy.connection:
                        legacy.connection.execute("INSERT INTO operations VALUES (?, ?, 1, 2)",
                            ("second-sent", json.dumps({"op": "usage_upsert", "tool": "codex", "occurred_at": earlier,
                                "source_key": missing_source.source_key, "source_generation": 1,
                                "tokens": {"input": 4, "output": 0, "cache_read": 0, "cache_creation": 0}})))
                        legacy.connection.execute("UPDATE operations SET operation_json = ? WHERE operation_key = 'sent'",
                            (json.dumps({"op": "usage_upsert", "tool": "codex", "occurred_at": earlier,
                                         "source_key": observed.source_key, "source_generation": 1,
                                         "tokens": {"input": 10, "output": 0, "cache_read": 0,
                                                    "cache_creation": 0}}),))
                finally:
                    legacy.close()

                args = cli.parse_arguments(["run-once", "--state", str(state), "--config", str(config)])
                blocked = json.loads(command("run-once"))
                self.assertEqual(blocked["state"], "migration_waiting_for_logs")
                self.assertEqual(blocked["migration_missing_events"], 1)
                full.sync()
                self.assertNotIn("replaces", json.loads(full.read("device", source)[0]))
                self.assertIsNone(full.readers.get(("usage", owner)))
                missing_path.write_text(json.dumps(snapshot(earlier, 4)) + "\n")
                output = io.StringIO()
                real_request = client.workspace_request
                rejected = []
                def marker_507(relay_client, identity, method, route, raw=None):
                    if route == "commits":
                        head = wire.parse(raw)["head"]
                        if head["collection"] == "device" and head["head"] > 1:
                            rejected.append(head["head"])
                            raise client.RelayError(507, {"error": "storage_pressure"})
                    return real_request(relay_client, identity, method, route, raw)

                # v1 is permanently unavailable. Its local receipt ledger
                # alone drives the handoff, without constructing a v1 client.
                with patch.object(cli, "RelayClient", side_effect=AssertionError("v1 Relay disabled")), \
                     patch.object(client, "workspace_request", side_effect=marker_507), redirect_stdout(output):
                    cli._run(args, db_path)
                self.assertTrue(rejected)
                self.assertEqual(json.loads(output.getvalue())["state"], "migration_marker_storage_pressure")
                full.sync()
                self.assertEqual(full.read("usage", source), [])
                self.assertNotIn("replaces", json.loads(full.read("device", source)[0]))
                self.assertEqual(json.loads(command("status"))["migration_hour"], previous_hour)
                # Saturate the writer's actual quota immediately after the
                # covered usage commit. Its reserved heartbeat makes the
                # signed marker a shrinking commit, so the real Relay takes it.
                def cap_on_marker(relay_client, identity, method, route, raw=None):
                    if route == "commits":
                        head = wire.parse(raw)["head"]
                        if head["collection"] == "device" and head["head"] > 1:
                            with closing(sqlite3.connect(relay.db)) as conn, conn:
                                used = conn.execute("SELECT stored_bytes FROM v2_devices WHERE id = ?", (owner,)).fetchone()[0]
                                conn.execute("UPDATE v2_workspaces SET source_max_bytes = ? WHERE id = ?",
                                             (used, scenario.workspace))
                    return real_request(relay_client, identity, method, route, raw)
                output = io.StringIO()
                with patch.object(client, "workspace_request", side_effect=cap_on_marker), redirect_stdout(output):
                    cli._run(args, db_path)
                self.assertEqual(json.loads(output.getvalue())["state"], "current")
                full.sync()
                covered_payloads = [json.loads(raw) for raw in full.read("usage", source)]
                self.assertEqual([item["hour"] for item in covered_payloads], [previous_hour])
                device = json.loads(full.read("device", source)[0])
                self.assertEqual(device["replaces"], {"via": prior, "hour": previous_hour})
                # Counting with the prior bridge discards only the replaced
                # interval, including any portion of its first hour already sent.
                bridge = covered_payloads[0] | {"via": prior, "id": prior + covered_payloads[0]["id"][1:],
                          "events": [covered_payloads[0]["events"][0] | {"in": 10}]}
                with closing(sqlite3.connect(relay.db)) as conn, conn:
                    conn.execute("UPDATE v2_workspaces SET source_max_bytes = ?", (1 << 18,))
                self.assertEqual(json.loads(command("run-once"))["state"], "current")
                full.sync()
                all_usage = [json.loads(raw) for raw in full.read("usage", source)]
                reports = [{"device": owner, "kind": "source", "payload": item} for item in all_usage]
                reports.append({"device": full.id, "kind": "full", "payload": bridge})
                totals = usage.count_events(reports, replacements={prior: previous_hour})["totals"]
                self.assertEqual((totals["in"], totals["cr"], totals["out"]), (29, 2, 3))
                self.assertIsNotNone(json.loads(command("status"))["last_commit_at"])
                views = full.sync(limit=2)
                self.assertEqual(views["usage", owner], ("current", None))
                self.assertEqual(views["device", owner], ("current", None))
                scoped = scenario.feed(wire.unb64(saved["token"], 32))
                self.assertEqual({entry["type"] for entry in scoped["changes"]}, {"roster"})
                usage_payload = next(item for item in all_usage if item["hour"] != previous_hour)
                device_payload = json.loads(full.read("device", source)[0])
                for collection, payload, check in (
                    ("usage_hour", usage_payload, usage.validate_hour),
                    ("device", device_payload, usage.validate_device),
                ):
                    schema = Path(__file__).parent / "schemas" / f"{collection}-v2.schema.json"
                    jsonschema.validate(payload, json.loads(schema.read_text()))
                    check(payload)
                registry = json.loads((protocol / "usage-identity.json").read_text())
                event = usage_payload["events"][0]
                self.assertEqual(event["id"], usage.usage_id(registry, "codex", {"response_id": "synthetic-response"}))
                self.assertEqual((event["in"], event["cr"], event["out"]), (10, 2, 3))
                self.assertIsNone(event["project"])
                self.assertNotIn("synthetic-private-session", wire.canonical(event).decode())
                self.assertEqual(device_payload["replaces"], {"via": prior, "hour": previous_hour})

                with Local(db_path) as local:
                    writer = client.Writer(local)
                    writer.prepare("usage", [[usage_payload["id"], usage_payload]])
                    raw = local.db.execute("SELECT raw FROM pending WHERE collection='usage'").fetchone()[0]
                    first = client.workspace_request(writer.relay, saved, "POST", "commits", raw)
                    self.assertFalse(first["duplicate"])
                # Simulate process death after Relay accepted, before local receipt.
                self.assertEqual(json.loads(command("run-once"))["state"], "current")
                duplicate = expect(scenario.request("POST", "commits", raw=raw, token=wire.unb64(saved["token"], 32)))
                self.assertTrue(duplicate["duplicate"])

                with Local(db_path) as local:
                    writer = client.Writer(local)
                    writer.prepare("usage", [[usage_payload["id"], usage_payload]])
                    raw = local.db.execute("SELECT raw FROM pending WHERE collection='usage'").fetchone()[0]
                full.sync()
                previous = full.pin.latest
                rotated = scenario.successor(previous, full, lambda value: scenario.rotate(value, {"usage"}))
                packets = scenario.packets(previous, rotated)
                keys.verify_publication(previous, rotated, packets)
                expect(full.write("roster", {"roster": rotated, "key_packets": packets}))
                self.assertEqual(json.loads(command("run-once"))["state"], "commit_deferred")
                with Local(db_path) as local:
                    rebuilt = local.db.execute("SELECT raw FROM pending WHERE collection='usage'").fetchone()[0]
                    self.assertNotEqual(rebuilt, raw)
                    self.assertEqual(wire.parse(rebuilt)["records"][0]["generation"], 2)
                self.assertEqual(json.loads(command("run-once"))["state"], "current")
                self.assertEqual(full.sync()["usage", owner], ("current", None))
                current = full.readers["usage", owner]
                reference_records.verify_state(current.visible_head, current.visible, full.pin)
                self.assertIn(usage_payload, [json.loads(raw) for raw in full.read("usage", source)])
                scenario.revoke(full, source)
                self.assertEqual(json.loads(command("run-once"))["state"], "revoked")
                self.assertEqual(json.loads(command("status"))["state"], "revoked")
                legacy = ProbeState(str(state))
                try:
                    self.assertEqual(legacy.status()["outbox_pending"], 1)
                    preserved = legacy.connection.execute("SELECT sequence, envelope_json FROM outbox WHERE sequence = 1").fetchone()
                    self.assertEqual(tuple(preserved), old_rows[0][:2])
                finally:
                    legacy.close()
            finally:
                relay.stop()
