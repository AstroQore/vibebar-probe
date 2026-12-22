"""Regression cases for the writer review."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
import sqlite3
from contextlib import closing

from vibebar_probe.scanner import UsageScanner
from vibebar_probe import cli
from vibebar_probe.models import ScanResult
from vibebar_probe.state import ProbeState
from vibebar_probe.v2 import client, handshake, wire
from vibebar_probe.v2.local import Local


class WriterReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.settings = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)

    def test_schedule_uses_second_future_utc_hour(self):
        start = client.hour_start("2030-01-01T12:00:00Z")
        self.assertEqual(client.future_hour(start + 600), "2030-01-01T14:00:00Z")
        self.assertEqual(client.future_hour(start), "2030-01-01T14:00:00Z")

    def test_rejoin_preserves_handoff_after_only_device_heartbeat(self):
        workspace, prior = str(uuid4()), str(uuid4())
        def invite():
            return handshake.invite_text(workspace=workspace, pairing_id=uuid4().bytes,
                secret=bytes(16), genesis_hash=wire.b64(bytes(32)), relay="http://127.0.0.1:1")
        config = self.root / "config.json"
        config.write_text(json.dumps({"schema": 1, "device_id": prior}))
        with Local(self.root / "probe.sqlite3.v2") as local, patch.object(
            client.Relay, "request", side_effect=wire.Rejected("relay_unreachable")
        ):
            with self.assertRaises(wire.Rejected):
                client.join(local, invite(), None, config)
            saved_plan = {"hour": "2030-01-01T12:00:00Z", "mode": "scheduled"}
            with local.db:
                local.set("joined", str(uuid4()))
                local.set("status", "revoked")
                local.set("last_commit", "2030-01-01T12:00:00Z")
                local.set("head:device", {"head": 1})
                local.set("migration_plan", saved_plan)
            with patch.object(client, "clock", return_value=client.hour_start("2030-01-01T14:00:00Z")):
                with self.assertRaises(wire.Rejected):
                    client.join(local, invite(), None, config)
            self.assertEqual(local.get("migration_usage_floor"), "2030-01-01T12:00:00Z")
            self.assertEqual(local.get("identity")["settings"]["prior"], prior)
            self.assertEqual(local.get("migration_plan"), saved_plan)

    def test_antigravity_skips_bad_row_and_counts_it(self):
        root = self.root / ".gemini/antigravity/conversations"
        root.mkdir(parents=True)
        for filename, blobs in (("mixed.db", [b"bad", b"good"]), ("healthy.db", [b"good"])):
            db = sqlite3.connect(root / filename)
            try:
                db.execute("CREATE TABLE gen_metadata (idx INTEGER, data BLOB)")
                db.executemany("INSERT INTO gen_metadata VALUES (?, ?)", enumerate(blobs))
                db.commit()
            finally:
                db.close()
        good = {"input": 2, "output": 1, "cache": 0, "reasoning": 0, "tool": 0,
                "epoch": 1893499201, "request_id": None, "model": "synthetic"}
        with patch("vibebar_probe.scanner._decode_antigravity_turn", side_effect=lambda blob, **_: good if blob == b"good" else None):
            result = UsageScanner(self.settings, bytes(32), lambda _: 1, v2=True).scan()
        self.assertEqual(len(result.facts), 2)
        self.assertEqual(result.skipped_events, 1)
        self.assertEqual(result.statuses["antigravity"], "error")
        self.assertEqual(result.incomplete_sources["antigravity"], 1)

    def test_long_claude_fields_keep_both_events(self):
        path = self.root / ".claude/projects/synthetic.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text("".join(json.dumps({"type": "assistant", "message": {
            "model": model, "usage": {"input_tokens": 2, "speed": tier}}}) + "\n"
            for model, tier in (("m" * 2000, "t" * 2000), ("synthetic", "fast"))))
        result = UsageScanner(self.settings, bytes(32), lambda _: 1, v2=True).scan()
        self.assertCountEqual([(len(f.model), len(f.service_tier)) for f in result.facts], [(128, 64), (9, 4)])
        self.assertEqual(result.truncated_fields, 2)

    def test_long_grok_model_keeps_turn_and_portable_id(self):
        path = self.root / ".grok/sessions/synthetic/updates.jsonl"
        path.parent.mkdir(parents=True)
        model = "m" * 1000
        row = {"params": {"_meta": {"eventId": "synthetic", "agentTimestampMs": 1893499200000},
                          "update": {"sessionUpdate": "turn_completed",
                                     "usage": {"modelUsage": {model: {"inputTokens": 12}}}}}}
        path.write_text(json.dumps(row) + "\n")
        result = UsageScanner(self.settings, bytes(32), lambda _: 1, v2=True).scan()
        self.assertEqual(len(result.facts[0].model), 128)
        self.assertEqual(result.facts[0].portable_id,
                         UsageScanner._native_id("grokBuild", event_id="synthetic", model=model))
        self.assertEqual(result.truncated_fields, 1)

    def test_manual_file_check_flags_missing_grok_and_total_only_rows(self):
        from vibebar_probe.models import UsageFact
        from vibebar_probe.scanner import _observation

        hour = "2030-01-01T12:00:00Z"
        paths = [self.root / f".grok/sessions/synthetic-{n}/updates.jsonl" for n in (1, 2)]
        event = {"params": {"_meta": {"agentTimestampMs": 1893499200000},
                           "update": {"sessionUpdate": "turn_completed",
                                      "usage": {"inputTokens": 12}}}}
        for path in paths:
            path.parent.mkdir(parents=True)
            path.touch()
        paths[0].write_text(json.dumps(event) + "\n")
        paths[1].write_text(json.dumps({"sessionUpdate": "turn_completed", "synthetic": "x" * 2048}) + "\n")
        observations = [_observation("grok", path, bytes(32)) for path in paths]
        legacy = ProbeState(str(self.root / "legacy.sqlite"))
        try:
            with legacy.connection:
                legacy.connection.execute("INSERT INTO outbox VALUES (1, '{}', 1, 2, 0, 1, NULL)")
                legacy._set_metadata("last_scan_started_at", hour)
            old = []
            for n, source in enumerate(observations):
                legacy.register_source(source)
                old.append(UsageFact(source.source_key, 1, str(n)*32, "grok", hour, hour,
                                     "synthetic", total_only_tokens=12))
            legacy.record_facts(old)
            with legacy.connection:
                legacy.connection.execute("UPDATE operations SET queued_sequence = 1")
        finally:
            legacy.close()
        for count in (1, 2):
            if count == 2:
                paths[1].write_text(json.dumps(event) + "\n")
            with patch("vibebar_probe.scanner.MAX_USAGE_LINE_BYTES", 1024):
                result = UsageScanner(self.settings, bytes(32), lambda _: 1, v2=True).scan()
            report = client.legacy_file_check(self.root / "legacy.sqlite", hour, result)
            self.assertEqual(report["missing_files"], 2 - count)
            self.assertEqual(report["grok_total_only"], 2)
            self.assertTrue(report["possible_gap"])


    def test_connect_failure_is_known_not_to_have_sent_the_marker(self):
        with patch.object(client.http.client, "HTTPConnection") as connection:
            connection.return_value.connect.side_effect = ConnectionRefusedError()
            with self.assertRaises(client.RequestNotSent):
                client.Relay("http://127.0.0.1:1").request("POST", "/test", raw=b"{}")
            connection.return_value.request.assert_not_called()

    def test_prepared_but_unsent_future_intent_can_be_overridden(self):
        state_path = self.root / "does-not-exist"
        with Local(self.root / "probe.sqlite3.v2") as local:
            local.set("joined", "synthetic")
            local.set("identity", {"settings": {"prior": "synthetic"}})
            local.set("migration_plan", {"hour": "2030-01-01T15:00:00Z", "mode": "scheduled"})
            with local.db:
                local.db.execute("INSERT INTO pending VALUES ('device', ?, ?)", (b"{}", b"[]"))
            with patch.object(client, "Writer") as writer, patch.object(
                client, "clock", return_value=client.hour_start("2030-01-01T12:00:00Z")
            ):
                result = client.set_manual_hour(local, state_path, "2030-01-01T14:00:00Z")
            self.assertEqual(result["migration_hour"], "2030-01-01T14:00:00Z")
            self.assertFalse(result["legacy_retired"])
            writer.return_value.send.assert_not_called()
            self.assertIsNone(local.db.execute("SELECT 1 FROM pending").fetchone())


    def test_rejoin_floor_recovers_ambiguous_and_changed_hours(self):
        h = "2030-01-01T12:00:00Z"
        with Local(self.root / "writer.sqlite") as local:
            self.assertEqual(client.rejoin_floor(local, h), h)
            with local.db:
                local.set("last_usage_hour", "2030-01-01T16:00:00Z")
                local.db.execute("INSERT INTO pending VALUES ('usage', ?, ?)", (
                    b"{}", wire.canonical([["id", {"hour": "2030-01-01T13:00:00Z"}]])))
            self.assertEqual(client.rejoin_floor(local, h), "2030-01-01T13:00:00Z")
            with local.db:
                local.set("usage_pending_uncertain", False)
            with patch.object(local, "changed_usage", return_value=iter([
                ("-/codex/2030-01-01T14/0", None, 0),
            ])):
                self.assertEqual(client.rejoin_floor(local, h), "2030-01-01T14:00:00Z")

    def test_missing_ledger_and_report_only_scan_counts(self):
        h = "2030-01-01T12:00:00Z"
        scan = ScanResult((), (), {}, skipped_events=9, inherited_events=6)
        path = self.root / "legacy.sqlite"
        self.assertFalse(client.legacy_file_check(path, h, scan)["possible_gap"])
        legacy = ProbeState(str(path))
        legacy.close()
        self.assertFalse(client.legacy_file_check(path, h, scan)["possible_gap"])
        path.write_bytes(b"damaged")
        self.assertTrue(client.legacy_file_check(path, h, scan)["ledger_unreadable"])

    def test_expired_known_unsent_plan_reschedules_but_ambiguous_does_not(self):
        with Local(self.root / "writer.sqlite") as local:
            h = "2030-01-01T12:00:00Z"
            plan = {"hour": h, "mode": "scheduled"}
            with local.db:
                local.set("migration_plan", plan)
                local.set("device_pending_sent", True)
            with patch.object(client, "clock", return_value=client.hour_start(h)):
                client.refresh_unsent_hour(local)
                self.assertEqual(local.get("migration_plan"), plan)
                with local.db:
                    local.set("device_pending_rejected", True)
                client.refresh_unsent_hour(local)
                self.assertEqual(local.get("migration_plan")["hour"], "2030-01-01T14:00:00Z")

    def test_legacy_drain_requires_three_rounds_and_ten_monotonic_minutes(self):
        drain = cli.LegacyDrain()
        with patch.object(cli.time, "monotonic", side_effect=[0, 300, 599, 600, 900, 1800]):
            self.assertFalse(drain.confirm("hour", True))
            self.assertFalse(drain.confirm("hour", True))
            self.assertFalse(drain.confirm("hour", True))
            self.assertTrue(drain.confirm("hour", True))
            self.assertFalse(drain.confirm("hour", False))
            self.assertFalse(drain.confirm("hour", True))
            self.assertFalse(cli.LegacyDrain().confirm("hour", True))

    def test_marker_retry_gateway_errors_preserve_ambiguity(self):
        with Local(self.root / "writer.sqlite") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.identity, writer.relay = local, {}, None
            raw = wire.canonical({"head": {}, "records": []})
            with local.db:
                local.db.execute("INSERT INTO pending VALUES ('device', ?, ?)", (
                    raw, wire.canonical([["device", {"replaces": {"hour": "2030-01-01T12:00:00Z"}}]])))
                local.set("device_pending_sent", True)
            for status in (400, 403, 404, 410):
                with patch.object(client, "workspace_request", side_effect=client.RelayError(status, {})):
                    with self.assertRaises(client.RelayError):
                        writer.send("device")
                self.assertFalse(local.get("device_pending_rejected"))
                self.assertEqual(local.db.execute("SELECT raw FROM pending").fetchone()[0], raw)

    def test_manual_future_hour_is_rejected_without_v1(self):
        with Local(self.root / "writer.sqlite") as local:
            with local.db:
                local.set("identity", {"settings": {"prior": "synthetic"}})
                local.set("joined", "synthetic")
                local.set("legacy_retired", True)
            with patch.object(client, "clock", return_value=client.hour_start("2030-01-01T12:00:00Z")):
                with self.assertRaisesRegex(wire.Rejected, "migration_future_without_v1"):
                    client.set_manual_hour(local, self.root / "absent", "2030-01-01T13:00:00Z")


    def test_wall_jump_cannot_bypass_daemon_monotonic_deadline(self):
        drain = cli.LegacyDrain()
        with patch.object(client, "clock", side_effect=[1000, 20000]), patch.object(
            cli.time, "monotonic", side_effect=[0, 1, 300, 601, 7000]
        ):
            self.assertFalse(drain.confirm("plan", False, deadline=8000))
            for _ in range(4):
                self.assertFalse(drain.confirm("plan", True, deadline=8000))

    def test_other_workspace_discards_old_plan_and_schedules_again(self):
        workspace, prior = str(uuid4()), str(uuid4())
        code = handshake.invite_text(workspace=workspace, pairing_id=uuid4().bytes, secret=bytes(16),
            genesis_hash=wire.b64(bytes(32)), relay="http://127.0.0.1:1")
        config = self.root / "config.json"
        config.write_text(json.dumps({"schema": 1, "device_id": prior}))
        with Local(self.root / "writer.sqlite") as local:
            with local.db:
                local.set("identity", {"pairing": "old", "workspace": str(uuid4()), "settings": {"prior": prior}})
                local.set("joined", str(uuid4()))
                local.set("status", "revoked")
                local.set("legacy_retired", True)
                local.set("migration_plan", {"hour": "2030-01-01T10:00:00Z", "mode": "scheduled"})
            accept = {"device": str(uuid4()), "roster": 1}
            pin = SimpleNamespace(history={1: {"version": 1}}, latest={"version": 1})
            with patch.object(client.Relay, "request"), patch.object(client, "follow"), patch.object(
                client.handshake, "open_slot", return_value=accept
            ), patch.object(client.handshake, "accept_pairing", return_value=(pin, {})), patch.object(
                client, "require_writer"
            ), patch.object(client, "clock", return_value=client.hour_start("2030-01-01T12:00:00Z")):
                result = client.join(local, code, None, config, announce=lambda _: None, legacy_available=lambda: True)
            self.assertEqual(result["migration_hour"], "2030-01-01T14:00:00Z")
            self.assertFalse(result["legacy_retired"])

    def test_device_paths_use_same_marker_through_retry_and_rebuild(self):
        from vibebar_probe.v2 import records, roster

        vectors = Path(__file__).parent / "vectors/v2/roster.json"
        vector = json.loads(vectors.read_text())
        with Local(self.root / "writer.sqlite") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.secret, writer.relay = local, bytes(32), None
            writer.pin = roster.RosterPin(vector["genesis_hash"])
            writer.pin.observe(vector["chain"]["genesis"])
            workspace = writer.pin.latest["workspace"]
            writer.identity = {"workspace": workspace, "settings": {"prior": str(uuid4())}, "name": "Synthetic"}
            writer.device, writer.signing = str(uuid4()), client.private(client.scalar())
            h = "2030-01-01T12:00:00Z"
            expected = {"via": writer.identity["settings"]["prior"], "hour": h}
            with local.db:
                local.set("migration_plan", {"hour": h, "mode": "scheduled"})
            observed = []
            def receipt(_relay, _identity, _method, _route, raw):
                body = wire.parse(raw)
                payload = wire.parse(local.db.execute("SELECT plaintext FROM pending").fetchone()[0])[0][1]
                observed.append((raw, payload["replaces"]))
                if len(observed) == 1:
                    raise client.RelayError(507, {})
                if len(observed) == 3:
                    raise client.RelayError(409, {"error": "stale_generation"})
                return {"head": body["head"]["head"], "hash": records.head_hash(body["head"])}
            original = roster.generations
            generation = original(writer.pin.latest)
            def rotate():
                generation["device"].append(generation["device"][-1])
            with patch.object(client, "workspace_request", side_effect=receipt), patch.object(
                roster, "generations", return_value=generation
            ), patch.object(writer, "sync", side_effect=rotate):
                self.assertFalse(writer.heartbeat({}, 123))
                self.assertTrue(writer.service_heartbeat({}, force=True))
                self.assertFalse(writer.heartbeat({}, 124))
                self.assertTrue(writer.service_heartbeat({}, force=True))
                writer.stopping = lambda: False
                now = local.get("heartbeat") + client.INTERVAL
                with patch.object(client, "clock", return_value=now), patch.object(client, "Thread"), patch.object(
                    client, "Future"
                ) as future:
                    future.return_value.done.return_value = False
                    future.return_value.result.side_effect = [client.ScanTimeout(), ("scan", None)]
                    self.assertEqual(writer.scan(SimpleNamespace())[0], "scan")
            self.assertEqual([marker for _, marker in observed], [expected] * 5)
            self.assertEqual(observed[0][0], observed[1][0])
            self.assertNotEqual(observed[2][0], observed[3][0])


    def test_v1_join_keeps_transient_incomplete_response_and_rejects_409(self):
        import http.client

        path = self.root / "legacy.sqlite"
        with closing(ProbeState(str(path))) as state, state.connection:
            state.connection.execute("INSERT INTO outbox VALUES (1, '{}', 1, NULL, 0, 1, NULL)")
        args = SimpleNamespace(state=str(path), config="synthetic", identity="synthetic")
        config = SimpleNamespace(relay_url="http://127.0.0.1:1", workspace_id="synthetic",
                                 device_id="synthetic", bearer_token="synthetic")
        with patch.object(cli, "load_config", return_value=config), patch.object(cli, "load_identity"), patch(
            "urllib.request.OpenerDirector.open", side_effect=http.client.IncompleteRead(b"")
        ):
            self.assertTrue(cli._legacy_available(args))
        with closing(ProbeState(str(path))) as state, state.connection:
            self.assertEqual(state.connection.execute("SELECT last_error FROM outbox").fetchone()[0], "transport_error")
            state.connection.execute("UPDATE outbox SET last_error='http_409'")
        self.assertFalse(cli._legacy_available(args))

    def test_permanently_stuck_v1_can_retire_after_confirmed_grace(self):
        with Local(self.root / "writer.sqlite") as local:
            with local.db:
                local.set("identity", {"settings": {"prior": "synthetic", "migration_grace_seconds": 0}})
                local.set("migration_plan", {"hour": "2030-01-01T12:00:00Z"})
                local.set("migration_published", True)
            legacy = lambda: {"state": {"outbox_pending": 3, "unbatched_operations": 1},
                              "sources": {}, "last_upload_error": "http_409"}
            timer = cli.LegacyDrain()
            with patch.object(client, "clock", return_value=1893499200), patch.object(
                cli.time, "monotonic", side_effect=[0, 300, 600]
            ):
                for _ in range(3):
                    cli._continue_legacy(local, legacy, timer)
            self.assertTrue(local.get("legacy_retired"))
            self.assertEqual(local.get("legacy_backlog")["v1_outbox_pending"], 3)
            self.assertTrue(local.get("legacy_backlog")["v1_stuck"])

    def test_v2_database_failure_does_not_stop_active_v1(self):
        from contextlib import redirect_stdout
        from io import StringIO

        state_path = self.root / "legacy.sqlite"
        v2_path = Path(str(state_path) + ".v2")
        with Local(v2_path) as local, local.db:
            local.set("identity", {"settings": {"prior": "synthetic"}})
            local.set("joined", "synthetic")
            local.set("migration_plan", {"hour": "2030-01-01T12:00:00Z"})
        args = SimpleNamespace(command="run-once", state=str(state_path), config="synthetic", identity="synthetic")
        legacy = {"state": {"outbox_pending": 1, "unbatched_operations": 0}, "sources": {}}
        output = StringIO()
        with patch.object(cli, "load_config", return_value=SimpleNamespace(scan_interval_seconds=60)), patch.object(
            cli, "load_identity"
        ), patch.object(cli, "_cycle", return_value=(None, legacy)) as cycle, patch.object(
            client, "run_cycle", side_effect=sqlite3.OperationalError("synthetic failure")
        ), redirect_stdout(output):
            cli._run(args, v2_path)
        cycle.assert_called_once()
        self.assertEqual(json.loads(output.getvalue())["v1_outbox_pending"], 1)
