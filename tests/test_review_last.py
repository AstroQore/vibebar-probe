"""Regression cases for the final writer review."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, patch

from vibebar_probe import cli
from vibebar_probe.models import ScanResult, SourceObservation, UsageFact
from vibebar_probe.scanner import UsageScanner, _iso_datetime
from vibebar_probe.state import ProbeState
from vibebar_probe.v2 import client, wire
from vibebar_probe.v2.local import Local, database_path

HOUR = "2030-01-01T12:00:00Z"
NOW = client.hour_start(HOUR)


class LastReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_migrated_writer_scans_offline_and_uses_rolling_retention(self):
        with Local(self.root / "writer.sqlite") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.stopping = local, lambda: False
            writer.identity = {"settings": {"prior": "synthetic", "home_directory": str(self.root)}}
            with local.db:
                local.set("migration_plan", {"hour": "2020-01-01T00:00:00Z"})
                local.set("migration_published", True)
                local.set("legacy_retired", True)
            recent = UsageFact("s" * 32, 1, "r" * 32, "codex", HOUR, HOUR, "synthetic", input_tokens=3)
            old = UsageFact("s" * 32, 1, "o" * 32, "codex", "2020-01-01T00:00:00Z", HOUR, "synthetic", input_tokens=8)
            local.ingest([old], "")
            with patch.object(client, "clock", return_value=NOW), patch.object(
                writer, "sync", side_effect=wire.Rejected("relay_unreachable")
            ), patch.object(writer, "scan", return_value=(ScanResult((recent,), (), {}), None)) as scan:
                with self.assertRaisesRegex(wire.Rejected, "relay_unreachable"):
                    writer.cycle()
                scan.assert_called_once_with(SimpleNamespace(prior="synthetic", home_directory=str(self.root)), allow_heartbeat=False, consume=ANY)
            self.assertEqual(local.db.execute("SELECT key FROM events").fetchall(), [("r" * 32,)])
            self.assertEqual(local.db.execute("SELECT body FROM desired WHERE hour=?", (old.occurred_at,)).fetchone(), (None,))

    def test_join_probes_oldest_v1_batch_despite_backoff(self):
        path = self.root / "legacy.sqlite"
        with closing(ProbeState(str(path))) as state, state.connection:
            state.connection.execute("INSERT INTO outbox VALUES (1, '{}', 1, NULL, 1, ?, 'http_503')", (NOW + 10**9,))
            state.connection.execute("INSERT INTO outbox VALUES (2, '{}', 1, NULL, 0, 1, NULL)")
        args = SimpleNamespace(state=str(path), config="synthetic", identity="synthetic")
        config = SimpleNamespace(relay_url="http://127.0.0.1:1", workspace_id="synthetic",
                                 device_id="synthetic", bearer_token="synthetic")
        from urllib.error import HTTPError
        failure = HTTPError(config.relay_url, 410, "disabled", {}, io.BytesIO())
        with patch.object(cli, "load_config", return_value=config), patch.object(cli, "load_identity"), patch(
            "urllib.request.OpenerDirector.open", side_effect=failure
        ) as request:
            self.assertFalse(cli._legacy_available(args))
            request.assert_called_once()
        with closing(ProbeState(str(path))) as state:
            rows = state.connection.execute("SELECT envelope_json,last_error FROM outbox ORDER BY sequence")
            self.assertEqual([tuple(row) for row in rows], [("{}", "http_410"), ("{}", None)])

    def test_codex_archive_copy_remains_deduplicated_after_live_removal(self):
        live = self.root / ".codex/sessions/synthetic.jsonl"
        archive = self.root / ".codex/archived_sessions/synthetic.jsonl"
        live.parent.mkdir(parents=True)
        archive.parent.mkdir(parents=True)
        live.write_text(json.dumps({"timestamp": HOUR, "type": "event_msg", "payload": {
            "type": "token_count", "info": {"total_token_usage": {"input_tokens": 12}}}}) + "\n")
        with Local(self.root / "writer.sqlite") as local:
            def scan():
                plan = local.source_plan()
                copies = dict(local.db.execute("SELECT source,digest FROM rollout_copies"))
                config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)
                result = UsageScanner(config, bytes(32), plan.register, v2=True, rollout_copies=copies).scan()
                local.ingest(result.facts, "", plan=plan, sources=result.sources)
                return local.db.execute("SELECT count(*) FROM events").fetchone()[0]
            self.assertEqual(scan(), 1)
            archive.write_bytes(live.read_bytes())
            self.assertEqual(scan(), 1)
            live.unlink()
            self.assertEqual(scan(), 1)

    def test_grok_fractional_time_preserves_mac_boundary_and_fallback(self):
        folder = self.root / ".grok/sessions/synthetic"
        folder.mkdir(parents=True)
        (folder / "summary.json").write_text(json.dumps({
            "parent_session_id": "synthetic-parent", "created_at": "2030-01-01T12:00:00.123456789Z",
            "current_model_id": "synthetic-current"
        }))
        (folder / "events.jsonl").write_text(json.dumps({"timestamp": "2030-01-01T12:01:00Z", "model_id": "later"}) + "\n")
        rows = [{"timestamp": when, "params": {"update": {"sessionUpdate": "turn_completed",
                 "usage": {"inputTokens": 12}}}} for when in (
                     "2030-01-01T11:59:59.12345Z", "2030-01-01T12:00:00.1234Z")]
        (folder / "updates.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
        result = UsageScanner(SimpleNamespace(home_directory=str(self.root), codex_service_tier=None),
                              bytes(32), lambda _: 1, v2=True).scan()
        self.assertEqual([fact.model for fact in result.facts], ["synthetic-current"])
        self.assertEqual(result.inherited_events, 1)
        for fraction in ("1234", "12345", "1234567", "12345678", "123456789"):
            self.assertEqual(_iso_datetime("2030-01-01T12:00:00." + fraction + "Z").second, 0)

    def test_reconcile_removes_event_that_moved_before_cutoff(self):
        with Local(self.root / "writer.sqlite") as local:
            source = SourceObservation("grok", str(self.root / "synthetic"), "s"*32, "1:2", 10)
            fact = UsageFact(source.source_key, 1, "e"*32, "grok", HOUR, HOUR, "synthetic", input_tokens=1)
            local.ingest((fact,), HOUR, sources=(source,))
            local.ingest((UsageFact(source.source_key, 1, fact.event_key, "grok",
                                    "2030-01-01T11:00:00Z", HOUR, "synthetic", input_tokens=1),),
                         HOUR, sources=(source,))
            self.assertEqual(local.db.execute("SELECT count(*) FROM events").fetchone()[0], 0)
            self.assertIsNone(local.db.execute("SELECT body FROM desired").fetchone()[0])

    def test_rejoin_uses_earlier_dirty_hour_and_replan_clears_old_send(self):
        with Local(self.root / "writer.sqlite") as local:
            with local.db:
                local.set("migration_plan", {"hour": "2030-01-01T10:00:00Z", "mode": "scheduled"})
                local.set("migration_marker_sent", True)
                local.set("device_pending_rejected", True)
                local.db.execute("INSERT INTO pending VALUES ('usage', '{}', ?)",
                                 (wire.canonical([["synthetic", {"hour": HOUR}]]),))
            with patch.object(local, "changed_usage", return_value=iter([("-/codex/2030-01-01T11/0", None, 0)])):
                self.assertEqual(client.rejoin_floor(local), "2030-01-01T11:00:00Z")
            with patch.object(client, "clock", return_value=NOW):
                client.refresh_unsent_hour(local)
            self.assertFalse(local.get("migration_marker_sent"))
            self.assertEqual(local.get("migration_plan")["hour"], "2030-01-01T14:00:00Z")

    def test_unopenable_v2_uses_only_durably_active_v1(self):
        path = self.root / "legacy.sqlite"
        with closing(ProbeState(str(path))):
            pass
        args = SimpleNamespace(command="run-once", state=str(path), config="synthetic", identity="synthetic")
        v2path = database_path(path)
        v2path.touch()
        legacy = {"state": {"outbox_pending": 1, "unbatched_operations": 0}, "sources": {}}
        for mark, calls in (("active", 1), ("retired", 0)):
            cli._legacy_continuation(path, mark)
            with patch.object(cli, "Local", side_effect=sqlite3.OperationalError("synthetic")), patch.object(
                cli, "_cycle", return_value=(None, legacy)
            ) as cycle, patch.object(cli, "load_config", return_value=SimpleNamespace(scan_interval_seconds=60)), patch.object(
                cli, "load_identity"
            ), redirect_stdout(io.StringIO()):
                cli._run(args, v2path)
            self.assertEqual(cycle.call_count, calls)

    def test_partial_scan_cannot_retire_and_rejection_sets_deadline(self):
        with Local(self.root / "writer.sqlite") as local, local.db:
            local.set("identity", {"settings": {"prior": "synthetic", "migration_grace_seconds": 3600}})
            local.set("migration_plan", {"hour": HOUR})
            local.set("migration_published", True)
        with Local(self.root / "writer.sqlite") as local:
            drain = cli.LegacyDrain()
            with patch.object(client, "clock", return_value=NOW), patch.object(cli.time, "monotonic", return_value=10):
                def reject():
                    raise wire.Rejected("synthetic")
                cli._continue_legacy(local, reject, drain)
            self.assertEqual(drain.not_before, 3610)
            partial = dict(state={"outbox_pending": 0, "unbatched_operations": 0},
                           sources={"antigravity": "ok"}, incomplete_sources={"antigravity": 1})
            with patch.object(client, "clock", return_value=NOW + 5000), patch.object(
                cli.time, "monotonic", side_effect=[4000, 4300, 4600]
            ):
                for _ in range(3):
                    cli._continue_legacy(local, lambda: partial, drain)
            self.assertFalse(local.get("legacy_retired"))

    def test_v1_rejected_cycle_sets_monotonic_deadline(self):
        with Local(self.root / "writer.sqlite") as local, local.db:
            local.set("identity", {"settings": {"prior": "synthetic", "migration_grace_seconds": 3600}})
            local.set("migration_plan", {"hour": HOUR})
        with Local(self.root / "writer.sqlite") as local:
            drain = cli.LegacyDrain()
            def rejected():
                raise wire.Rejected("configuration_error")
            with patch.object(cli.time, "monotonic", return_value=20), patch.object(client, "clock", return_value=NOW):
                cli._continue_legacy(local, rejected, drain)
            self.assertEqual(drain.not_before, 3620)

    def test_partial_v1_scan_does_not_advance_retirement_confirmation(self):
        with Local(self.root / "writer.sqlite") as local:
            with local.db:
                local.set("identity", {"settings": {"prior": "synthetic", "migration_grace_seconds": 0}})
                local.set("migration_plan", {"hour": HOUR})
                local.set("migration_published", True)
            drain = cli.LegacyDrain()
            result = {"state": {"outbox_pending": 0, "v1_unbatched_operations": 0, "unbatched_operations": 0},
                      "sources": {"antigravity": "error"}, "incomplete_sources": {"antigravity": 1}}
            with patch.object(client, "clock", return_value=NOW + 9000), patch.object(
                cli.time, "monotonic", side_effect=[0, 300, 600, 900]
            ):
                for _ in range(4):
                    cli._continue_legacy(local, lambda: result, drain)
            self.assertFalse(local.get("legacy_retired"))
            self.assertIsNone(drain.first)

    def test_zero_step_clock_is_unset_but_mac_accepts_explicit_absolute_zero(self):
        from test_v2_parser_parity import turn
        from vibebar_probe.scanner import _decode_antigravity_turn, _protobuf_timestamp

        # A zero step does not enter the lookup table, so base + relative wins.
        self.assertIsNone(_protobuf_timestamp(b"\x08\x00", positive=True))
        self.assertEqual(_decode_antigravity_turn(turn(), base=NOW)["epoch"], NOW + 2)
        self.assertEqual(_decode_antigravity_turn(turn(absolute=0), base=NOW)["epoch"], 0)

    def test_v1_long_claude_label_and_nonbytes_row_remain_tolerated(self):
        folder = self.root / ".claude/projects"
        folder.mkdir(parents=True)
        (folder / "synthetic.jsonl").write_text(json.dumps({"type": "assistant", "message": {
            "model": "m" * 129, "usage": {"input_tokens": 2, "service_tier": "t" * 65}}}) + "\n")
        directory = self.root / ".gemini/antigravity-cli/conversations"
        directory.mkdir(parents=True)
        from test_v2_parser_parity import turn
        with closing(sqlite3.connect(directory / "synthetic.db")) as db, db:
            db.execute("CREATE TABLE gen_metadata (idx INTEGER, data BLOB)")
            db.executemany("INSERT INTO gen_metadata VALUES (?, ?)", [(1, "not-bytes"), (2, turn(absolute=NOW))])
        config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)
        scan = UsageScanner(config, bytes(32), lambda _: 1).scan()
        self.assertEqual(scan.truncated_fields, 2)
        self.assertEqual(scan.incomplete_sources["antigravity"], 1)
        self.assertEqual({fact.tool for fact in scan.facts}, {"antigravity", "claude"})

    def test_v1_partial_antigravity_replacement_does_not_enqueue_reset(self):
        from test_v2_parser_parity import turn

        folder = self.root / ".gemini/antigravity-cli/conversations"
        folder.mkdir(parents=True)
        source = folder / "synthetic.db"
        replacement = folder / "replacement.tmp"
        for path, values in ((source, [turn(absolute=NOW)]),
                             (replacement, [turn(absolute=NOW), "nonbytes"])):
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
                db.executemany("INSERT INTO gen_metadata VALUES (?, ?)", enumerate(values))
        config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)
        with closing(ProbeState(str(self.root / "legacy.sqlite"))) as state:
            scanner = UsageScanner(config, bytes(32), state.register_source)
            state.record_facts(scanner.scan().facts)
            replacement.replace(source)
            report = scanner.scan()
            self.assertEqual(report.statuses["antigravity"], "error")
            self.assertEqual(report.facts, ())
            rows = state.connection.execute("SELECT operation_json FROM operations")
            self.assertEqual([json.loads(row[0])["op"] for row in rows], ["usage_upsert"])
