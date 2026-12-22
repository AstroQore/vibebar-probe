"""Regression tests for bounded scanning and progress after restarts."""

from contextlib import closing
import errno
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_probe import ProbeFixture
from vibebar_probe import cli
from vibebar_probe.models import SourceObservation, UsageFact
from vibebar_probe.scanner import (AntigravityCache, ScanGuard, UsageScanner, clean_antigravity_snapshots,
                                  validate_state_directory)
from vibebar_probe.state import ProbeState
from vibebar_probe.transport import UploadResult


class ReleaseMemoryTests(ProbeFixture):
    def test_upload_precedes_interrupted_scan_and_quarantines_inode_on_restart(self):
        path = self.home / ".grok/sessions/example/updates.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text('{"_meta":{"totalTokens":12}}\n')
        stat = path.stat()
        key = f"{stat.st_dev}:{stat.st_ino}"
        self.state.enqueue(config=self.config, identity=self.identity, source_statuses={},
                           last_scan_at="2030-01-01T12:00:00Z", force_heartbeat=True)
        calls = []
        class Relay:
            def __init__(self, _):
                pass

            def upload_ready(self, state, limit=25):
                calls.append("upload")
                state.mark_delivered(1)
                return UploadResult(1, 0, 0)

        def interrupted(*_, **__):
            calls.append("scan")
            # A hard process death leaves only the atomically written marker.
            Path(str(self.state_path) + ".scan-guard").write_text(json.dumps({"active": key, "blocked": []}))
            raise RuntimeError("synthetic interruption")

        with patch.object(cli, "RelayClient", Relay), patch.object(UsageScanner, "scan", side_effect=interrupted):
            with self.assertRaisesRegex(RuntimeError, "synthetic interruption"):
                cli._cycle(self.config, str(self.identity_path), self.state)
        self.assertEqual(calls, ["upload", "scan"])
        self.assertEqual(self.state.status()["outbox_pending"], 0)
        guard = ScanGuard(self.state_path)
        report = UsageScanner(self.config, bytes(32), lambda _: 1, scan_guard=guard).scan()
        self.assertEqual(report.statuses["grok"], "error")
        self.assertEqual(report.incomplete_sources["grok"], 1)
        self.assertTrue(ScanGuard(self.state_path).blocked(key))

    def test_partial_replacement_opt_in_keeps_sealed_batch_and_queues_reset_first(self):
        base = SourceObservation("antigravity", "/home/example/example.db", "s" * 32, "1:2", 50)
        self.state.register_source(base)
        enqueue = lambda: self.state.enqueue(config=self.config, identity=self.identity,
            source_statuses={}, last_scan_at="2030-01-01T12:00:00Z", force_heartbeat=True)
        self.assertEqual(enqueue(), 1)
        first = self.state.connection.execute("SELECT envelope_json FROM outbox WHERE sequence=1").fetchone()[0]
        replacement = SourceObservation(base.tool, base.path, base.source_key, "1:3", 50, complete=False)
        self.assertIsNone(self.state.register_source(replacement))
        self.state.accept_antigravity_partial_replacements = True
        self.assertEqual(self.state.register_source(replacement), 2)
        self.state.record_facts((UsageFact(base.source_key, 2, "a" * 32, "antigravity",
                                          "2030-01-01T12:00:00Z", "2000-01-01T00:00:00Z", None),))
        from vibebar_probe.state import encrypt_ingest
        with patch("vibebar_probe.state.encrypt_ingest", wraps=encrypt_ingest) as seal:
            self.assertEqual(enqueue(), 2)
        ops = seal.call_args.args[0]["operations"]
        self.assertEqual([value["op"] for value in ops], ["source_reset", "usage_upsert"])
        self.assertEqual(self.state.connection.execute("SELECT envelope_json FROM outbox WHERE sequence=1").fetchone()[0], first)

    def test_timeline_eio_falls_back_without_hiding_grok_usage(self):
        folder = self.home / ".grok/sessions/example"
        folder.mkdir(parents=True)
        (folder / "updates.jsonl").write_text(json.dumps({"params": {"_meta": {
            "agentTimestampMs": 1893499200000, "totalTokens": 12}, "update": {
            "sessionUpdate": "turn_completed", "usage": {"inputTokens": 12}}}}) + "\n")
        from vibebar_probe.scanner import _jsonl
        def fail_timeline(path):
            if path.name == "events.jsonl":
                raise OSError(errno.EIO, "synthetic")
            yield from _jsonl(path)
        for v2 in (False, True):
            with patch("vibebar_probe.scanner._jsonl", side_effect=fail_timeline):
                result = UsageScanner(self.config, bytes(32), lambda _: 1, v2=v2).scan()
            self.assertEqual(result.statuses["grok"], "ok")
            self.assertEqual(len(result.facts), 1)

    def test_v2_bad_framed_rows_make_codex_and_claude_incomplete(self):
        for relative in (".codex/sessions/example.jsonl", ".claude/projects/example.jsonl"):
            path = self.home / relative
            path.parent.mkdir(parents=True)
            path.write_text("{malformed}\n")
        report = UsageScanner(self.config, bytes(32), lambda _: 1, v2=True).scan()
        for tool in ("codex", "claude"):
            self.assertEqual(report.statuses[tool], "error")
            self.assertEqual(report.incomplete_sources[tool], 1)


class SnapshotBudgetTests(unittest.TestCase):
    def test_compact_cache_can_retain_1400_databases(self):
        cache = AntigravityCache()
        rows = [(i, {"model": "synthetic", "request_id": str(i), "input": 8, "output": 4}) for i in range(31)]
        for path in range(1400):
            cache.put(path, "fingerprint", rows)
        self.assertEqual(len(cache.entries), 1400)
        self.assertLess(cache.bytes, cache.MAX_BYTES)
        self.assertEqual(sum(cache.get(path, "fingerprint") is not None for path in range(1400)), 1400)

    def test_state_cannot_be_under_any_source_root_and_cleanup_leaves_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            source = base / ".grok/sessions"
            source.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "outside all"):
                validate_state_directory(source / "nested", base)
            directory = base / "state"
            directory.mkdir()
            dead = directory / "anti-gravity-12345-abcdef12"
            dead.mkdir(mode=0o700)
            (dead / "snapshot.db").write_bytes(b"synthetic")
            symlink = directory / "anti-gravity-12346-abcdef12"
            symlink.symlink_to(source, target_is_directory=True)
            with patch("vibebar_probe.scanner.os.kill", side_effect=ProcessLookupError(errno.ESRCH, "synthetic")):
                clean_antigravity_snapshots(directory)
            self.assertFalse(dead.exists())
            self.assertTrue(symlink.is_symlink())
            self.assertTrue(source.is_dir())


    def test_large_projection_preserves_usage_and_escaped_strings(self):
        from vibebar_probe.scanner import _project_large_usage_row

        row = {"padding": "😀\"\n" * 20000, "params": {"update": {
            "sessionUpdate": "turn_completed", "usage": {"inputTokens": 12}},
            "_meta": {"eventId": 'synthetic"event', "agentTimestampMs": 1893499200000}}}
        result = json.loads(_project_large_usage_row(json.dumps(row, ensure_ascii=False).encode()))
        self.assertEqual(result["padding"], "")
        self.assertEqual(result["params"], row["params"])
