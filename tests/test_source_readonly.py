"""Source reads use synthetic WAL images and bounded JSONL framing."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_v2_parser_parity import EPOCH, turn
from vibebar_probe.scanner import AntigravityCache, UsageScanner, _copy_snapshot_file
from vibebar_probe.v2.local import Local


class ReadOnlySourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.source = self.home / ".gemini/antigravity-cli/conversations"
        self.source.mkdir(parents=True)
        self.config = SimpleNamespace(home_directory=str(self.home), codex_service_tier=None)
        self.cache = AntigravityCache()

    def scan(self, v2, local=None):
        plan = local.source_plan() if local else None
        result = UsageScanner(self.config, bytes(32), plan.register if plan else lambda _: 1, v2=v2,
                              state_directory=self.state, antigravity_cache=self.cache).scan()
        if local:
            local.ingest(result.facts, "", plan=plan, sources=result.sources)
        return result

    def snapshot(self):
        return self.source.stat().st_mtime_ns, {
            path.name: (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).digest())
            for path in self.source.iterdir()
        }

    def test_wal_mode_without_sidecars_is_immutable_in_both_permissions(self):
        path = self.source / "synthetic.db"
        with closing(sqlite3.connect(path)) as db, db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            db.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
            db.execute("INSERT INTO gen_metadata VALUES (0, ?)", (turn(absolute=EPOCH),))
        self.assertEqual([p.name for p in self.source.iterdir()], [path.name])
        connect = sqlite3.connect
        for v2 in (False, True):
            for mode in (0o755, 0o555):
                with self.subTest(v2=v2, mode=mode):
                    self.source.chmod(mode)
                    self.cache = AntigravityCache()
                    try:
                        before = self.snapshot()
                        with patch("vibebar_probe.scanner.sqlite3.connect", wraps=connect) as opened:
                            report = self.scan(v2)
                        self.assertIn("mode=ro&immutable=1", opened.call_args.args[0])
                        self.assertEqual(report.statuses["antigravity"], "ok")
                        self.assertEqual(len(report.facts), 1)
                        self.assertEqual(self.snapshot(), before)
                    finally:
                        self.source.chmod(0o755)

    def test_live_wal_snapshot_no_source_side_effects_cached_and_retried(self):
        live = self.root / "live.db"
        path = self.source / "synthetic.db"
        source_wal = path.with_name(path.name + "-wal")
        live_wal = live.with_name(live.name + "-wal")
        with closing(sqlite3.connect(live)) as db, Local(self.state / "probe.sqlite3.v2") as local:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with db:
                db.execute("INSERT INTO gen_metadata VALUES (1, ?)", (turn(absolute=EPOCH, request="first"),))
            shutil.copyfile(live, path)
            shutil.copyfile(live_wal, source_wal)
            self.assertGreater(source_wal.stat().st_size, 0)
            self.assertFalse(path.with_name(path.name + "-shm").exists())
            self.source.chmod(0o555)
            try:
                before = self.snapshot()
                with patch("vibebar_probe.scanner._copy_snapshot_file", wraps=_copy_snapshot_file) as copied:
                    self.assertEqual(len(self.scan(False).facts), 1)
                    self.assertEqual(len(self.scan(True, local).facts), 1)
                    self.assertEqual(copied.call_count, 2)
                    for call in copied.call_args_list:
                        self.assertTrue(call.args[1].is_relative_to(self.state.resolve()))
                self.assertEqual(self.snapshot(), before)
                self.assertFalse(any(self.state.glob("anti-gravity-*")))
            finally:
                self.source.chmod(0o755)

            with db:
                db.execute("INSERT INTO gen_metadata VALUES (2, ?)", (turn(absolute=EPOCH, request="second"),))
            shutil.copyfile(live_wal, source_wal)
            before = self.snapshot()
            with patch("vibebar_probe.scanner._copy_snapshot_file", side_effect=OSError("copy blocked")):
                self.assertEqual(self.scan(False).incomplete_sources["antigravity"], 1)
                result = self.scan(True, local)
            self.assertEqual(result.incomplete_sources["antigravity"], 1)
            self.assertEqual(local.db.execute("SELECT count(*) FROM events").fetchone()[0], 1)
            self.assertEqual(len(self.scan(True, local).facts), 2)
            self.assertEqual(self.snapshot(), before)
            self.assertFalse(any(self.state.glob("anti-gravity-*")))

    def test_long_usage_and_nonusage_rows_in_both_protocols(self):
        now = "2030-01-01T12:00:00Z"
        rows = {
            "grok": (".grok/sessions/example/updates.jsonl", {"timestamp": now, "params": {
                "_meta": {"totalTokens": 12, "agentTimestampMs": EPOCH * 1000},
                "update": {"sessionUpdate": "turn_completed", "usage": {"inputTokens": 12}}}}),
            "codex": (".codex/sessions/example.jsonl", {"type": "event_msg", "timestamp": now,
                "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 12}}}}),
            "claude": (".claude/projects/example.jsonl", {"type": "assistant", "timestamp": now,
                "message": {"usage": {"input_tokens": 12}}}),
        }
        for tool, (relative, usage) in rows.items():
            path = self.home / relative
            path.parent.mkdir(parents=True)
            for v2 in (False, True):
                for candidate_over_cap in (False, True):
                    with self.subTest(tool=tool, v2=v2, over_cap=candidate_over_cap):
                        long_usage = {"padding": "x" * (4096 if candidate_over_cap else 512), **usage}
                        document = [{"irrelevant": "y" * 5000}, long_usage]
                        with path.open("w", encoding="utf-8") as output:
                            output.write(json.dumps(document[0]) + "\n")
                            output.write("{broken JSON}\n")
                            output.write(json.dumps(long_usage) + "\n")
                        with patch("vibebar_probe.scanner.MAX_JSONL_LINE_BYTES", 128), patch(
                            "vibebar_probe.scanner.MAX_USAGE_LINE_BYTES", 2048
                        ):
                            report = self.scan(v2)
                        facts = [fact for fact in report.facts if fact.tool == tool]
                        self.assertEqual(len(facts), 0 if candidate_over_cap else 1)
                        self.assertEqual(report.oversized_non_usage, 1)
                        self.assertEqual(report.skipped_events, 2 if candidate_over_cap else 1)
                        incomplete = candidate_over_cap or (v2 and tool in ("codex", "claude"))
                        self.assertEqual(report.statuses[tool], "error" if incomplete else "ok")
                        self.assertEqual(report.incomplete_sources[tool], int(incomplete))
            path.unlink()
