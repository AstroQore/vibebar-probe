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
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
from unittest.mock import patch

from vibebar_probe import cli
from vibebar_probe.config import ProbeConfig
from vibebar_probe.identity import create_identity
from vibebar_probe.state import ProbeState
from vibebar_probe.transport import UploadResult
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
    def test_expired_accept_migration_order_retry_rotate_revoke(self):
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
                now = datetime.now(timezone.utc).isoformat()
                path.write_text("\n".join(json.dumps(line) for line in (
                    {"type": "session_meta", "payload": {"id": "synthetic-private-session",
                                                        "cwd": "/home/example/synthetic-project"}},
                    {"type": "event_msg", "timestamp": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
                     "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 12}}}},
                    {"type": "token_usage_record", "timestamp": now, "payload": {
                        "response_id": "synthetic-response", "model": "synthetic-model",
                        "usage": {"input_tokens": 12, "cached_input_tokens": 2, "output_tokens": 3}}},
                )) + "\n")
                identity_path = root / "probe-identity.json"
                create_identity(str(identity_path))
                legacy_config = ProbeConfig(scenario.workspace, prior, relay.address, "synthetic" * 4,
                    wire.unb64(wire.point(client.private(client.scalar())), 65), 1, "synthetic",
                    "Synthetic Probe", str(home), None, 60, 30)
                uploads = []
                def deliver(legacy):
                    rows = legacy.ready_outbox()
                    for row in rows:
                        uploads.append(row.sequence)
                        legacy.mark_delivered(row.sequence)
                    return UploadResult(len(rows), 0, 0)

                args = cli.parse_arguments(["run-once", "--state", str(state),
                    "--config", str(config), "--identity", str(identity_path)])
                output = io.StringIO()
                with patch.object(cli, "load_config", return_value=legacy_config), patch.object(cli, "RelayClient") as uploader:
                    uploader.return_value.upload_ready.return_value = UploadResult(0, 1, 0)
                    with redirect_stdout(output):
                        cli._run(args, db_path)
                    self.assertEqual(json.loads(output.getvalue())["state"], "migration_waiting_for_v1")
                    self.assertFalse(any(change["type"] == "head" for change in scenario.feed(full.token)["changes"]))
                    uploader.return_value.upload_ready.side_effect = deliver
                    output = io.StringIO()
                    with redirect_stdout(output):
                        cli._run(args, db_path)
                self.assertIn(1, uploads)
                summary = json.loads(output.getvalue())
                heads = [change["object"]["collection"] for change in scenario.feed(full.token)["changes"]
                         if change["type"] == "head"]
                self.assertEqual(heads, ["usage", "device"])
                self.assertEqual(summary["state"], "current")
                self.assertIsNotNone(json.loads(command("status"))["last_commit_at"])
                views = full.sync(limit=2)
                self.assertEqual(views["usage", owner], ("current", None))
                self.assertEqual(views["device", owner], ("current", None))
                scoped = scenario.feed(wire.unb64(saved["token"], 32))
                self.assertEqual({entry["type"] for entry in scoped["changes"]}, {"roster"})
                usage_payload = json.loads(full.read("usage", source)[0])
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
                self.assertEqual(device_payload["replaces"], {"via": prior, "hour": usage_payload["hour"]})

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
                self.assertEqual(json.loads(full.read("usage", source)[0]), usage_payload)
                scenario.revoke(full, source)
                self.assertEqual(json.loads(command("run-once"))["state"], "revoked")
                self.assertEqual(json.loads(command("status"))["state"], "revoked")
                legacy = ProbeState(str(state))
                try:
                    self.assertEqual(legacy.status()["outbox_pending"], 0)
                    preserved = legacy.connection.execute("SELECT sequence, envelope_json FROM outbox WHERE sequence = 1").fetchone()
                    self.assertEqual(tuple(preserved), old_rows[0][:2])
                finally:
                    legacy.close()
            finally:
                relay.stop()
