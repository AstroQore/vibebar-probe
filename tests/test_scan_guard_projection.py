"""Line-level crash recovery, projection parity and bounded metadata."""

import io
import json
import random
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_probe import ProbeFixture
from vibebar_probe import cli
from vibebar_probe.scanner import ScanGuard, ScanStopped, UsageScanner
from vibebar_probe.scanner import GROK_METADATA_BYTES, _project_large_usage_row
from vibebar_probe.transport import UploadResult
from vibebar_probe.v2 import client, wire
from vibebar_probe.v2.local import Local


def grok(total, at, padding=None):
    row = {"params": {"_meta": {"totalTokens": total, "agentTimestampMs": at, "eventId": f"request-{at}"},
                      "update": {"sessionUpdate": "turn_completed", "usage": {"inputTokens": total}}}}
    if padding is not None:
        row["padding"] = padding
    return row


def line(value):
    return (json.dumps(value, ensure_ascii=False) + "\n").encode()


class GuardAndProjectionTests(ProbeFixture):
    def test_row_is_only_quarantined_after_three_interruptions_and_append_is_read(self):
        path = self.home / ".grok/sessions/example/updates.jsonl"
        path.parent.mkdir(parents=True)
        first = line(grok(12, 1893499200000, "x" * (1024 * 1024)))
        second = line(grok(13, 1893499201000))
        path.write_bytes(first + second)
        info = path.stat()
        key = f"{info.st_dev}:{info.st_ino}:0:{len(first)}"
        state_file = Path(str(self.state_path) + ".scan-guard")
        for count in (1, 2, 3):
            previous = json.loads(state_file.read_text()) if state_file.exists() else {"version": 2, "attempts": {}}
            previous["active"] = [key, "grok"]
            state_file.write_text(json.dumps(previous))
            self.assertEqual(ScanGuard(self.state_path).blocked(key), count == 3)
        with path.open("ab") as handle:
            handle.write(line(grok(14, 1893499202000)))
        result = UsageScanner(self.config, bytes(32), lambda _: 1, v2=True, scan_guard=ScanGuard(self.state_path)).scan()
        self.assertEqual([fact.input_tokens for fact in result.facts], [13, 14])
        self.assertEqual(result.statuses["grok"], "error")
        self.assertEqual(result.quarantined_rows, {"grok": 1})

    def test_success_clears_a_strike_and_sigterm_worker_does_not_count(self):
        key = "1:2:3:4"
        state_file = Path(str(self.state_path) + ".scan-guard")
        state_file.write_text(json.dumps({"version": 2, "active": [key, "grok"], "attempts": {}}))
        guard = ScanGuard(self.state_path)
        self.assertEqual(guard.state["attempts"][key], [1, "grok"])
        with guard.processing(key, "grok"):
            pass
        self.assertEqual(guard.state["attempts"], {})
        entered, stop = threading.Event(), threading.Event()
        with Local(self.root / "writer.sqlite") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.secret, writer.scan_guard = local, bytes(32), guard

            def scan(_):
                with guard.processing(key, "grok"):
                    entered.set()
                    while not guard.stopping:
                        stop.wait(0.01)
                    raise ScanStopped()

            def stopping():
                return entered.is_set()

            with patch.object(UsageScanner, "scan", scan):
                with self.assertRaisesRegex(wire.Rejected, "stopping"):
                    writer.scan(self.config, stopping=stopping)
        self.assertIsNone(ScanGuard(self.state_path).state["active"])
        self.assertEqual(ScanGuard(self.state_path).state["attempts"], {})

    def test_bad_guard_does_not_block_v1_upload_or_scan(self):
        path = self.home / ".grok/sessions/example/updates.jsonl"
        path.parent.mkdir(parents=True)
        path.write_bytes(line(grok(4, 1893499200000)))
        state_file = Path(str(self.state_path) + ".scan-guard")
        for bad in (b"", b"{}", b"{broken", b" " * 65537):
            with self.subTest(length=len(bad)):
                state_file.write_bytes(bad)
                calls = []
                class Relay:
                    def __init__(self, _):
                        pass
                    def upload_ready(self, state, limit=25):
                        batches = state.ready_outbox(limit=limit)
                        for batch in batches:
                            state.mark_delivered(batch.sequence)
                        calls.extend(batch.sequence for batch in batches)
                        return UploadResult(len(batches), 0, 0)
                self.state.enqueue(config=self.config, identity=self.identity, source_statuses={},
                                   last_scan_at="2030-01-01T12:00:00Z", force_heartbeat=True)
                with patch.object(cli, "RelayClient", Relay), self.assertLogs("vibebar_probe.scanner", level="WARNING"):
                    _, summary = cli._cycle(self.config, str(self.identity_path), self.state)
                self.assertTrue(calls)
                self.assertEqual(summary["facts_observed"], 1)
                self.assertTrue(list(self.root.glob("*.scan-guard.invalid-*")))

    def test_guard_write_failure_removes_stale_active_marker(self):
        key = "1:2:3:4"
        guard = ScanGuard(self.state_path)
        with self.assertLogs("vibebar_probe.scanner", level="WARNING"):
            with guard.processing(key, "codex"):
                self.assertTrue(guard.path.exists())
                with patch.object(Path, "replace", side_effect=OSError("synthetic disk full")):
                    guard._save()
                    self.assertFalse(guard.path.exists())
        self.assertFalse(ScanGuard(self.state_path).blocked(key))

    def test_v1_grok_preserves_upserts_for_preupgrade_cumulative_rows(self):
        path = self.home / ".grok/sessions/example/updates.jsonl"
        path.parent.mkdir(parents=True)
        rows = (grok(100, 1893499200000), grok(250, 1893499201000, ["x" * 4000] * 750),
                grok(400, 1893499202000))
        path.write_bytes(b"".join(map(line, rows)))
        scanner = UsageScanner(self.config, self.identity.identifier_secret, self.state.register_source)
        # Construct the old ledger through the same full-json row gate that
        # 0.2.1 used (projection disabled for all three legacy rows).
        with patch("vibebar_probe.scanner.PROJECT_USAGE_AT_BYTES", 8 * 1024 * 1024):
            old = scanner.scan().facts
        self.state.record_facts(old)
        fixed = scanner.scan().facts
        self.assertEqual([(f.event_key, f.total_only_tokens) for f in old],
                         [(f.event_key, f.total_only_tokens) for f in fixed])
        self.assertEqual(self.state.record_facts(fixed), 0)
        self.assertEqual([f.total_only_tokens for f in fixed], [100, 150, 150])

    def test_reported_long_structures_preserve_counted_fields_in_both_modes(self):
        folder = self.home / ".grok/sessions/example"
        folder.mkdir(parents=True)
        path = folder / "updates.jsonl"
        for pad in ([{"type": "text"}, "x" * 1_100_000], {"type": "x" * 1_100_000},
                    ["x" * 2000] * 1100, [1] * 1_100_000):
            path.write_bytes(line(grok(20, 1893499200000, pad)))
            for v2 in (False, True):
                with self.subTest(v2=v2, shape=type(pad)):
                    report = UsageScanner(self.config, bytes(32), lambda _: 1, v2=v2).scan()
                    self.assertEqual(report.statuses["grok"], "ok")
                    fact, = report.facts
                    self.assertEqual(fact.input_tokens if v2 else fact.total_only_tokens, 20)
        project = self.home / ".claude/projects/example.jsonl"
        project.parent.mkdir(parents=True)
        project.write_bytes(line({"type": "assistant", "message": {
            "content": [{"type": "tool_use", "input": {"id": "x" * 1_100_000}}],
            "usage": {"input_tokens": 5}}}))
        for v2 in (False, True):
            report = UsageScanner(self.config, bytes(32), lambda _: 1, v2=v2).scan()
            self.assertEqual([fact.input_tokens for fact in report.facts if fact.tool == "claude"], [5])

    def test_projection_property_preserves_usage_for_random_nested_padding(self):
        rng = random.Random(1203)

        def arbitrary(depth):
            if depth == 0:
                return rng.choice(["x" * 6000, "😀" * 2000, "".join(map(chr, (0xD800,))), 3, False])
            if rng.randrange(2):
                return [arbitrary(depth - 1), arbitrary(depth - 1)]
            return {rng.choice(("type", "id", "inputTokens")): arbitrary(depth - 1), "pad": arbitrary(depth - 1)}

        for _ in range(28):
            row = grok(12, 1893499200000, arbitrary(3))
            raw = json.dumps(row, ensure_ascii=False).encode("utf-8", "surrogatepass")
            self.assertEqual(json.loads(_project_large_usage_row(raw, "grok"))["params"],
                             json.loads(raw)["params"])

    def test_oversized_grok_metadata_uses_default_without_losing_turn(self):
        folder = self.home / ".grok/sessions/example"
        folder.mkdir(parents=True)
        (folder / "updates.jsonl").write_bytes(line(grok(7, 1893499200000)))
        for name in ("summary.json", "signals.json", "events.jsonl"):
            (folder / name).write_text('{"modelId":"would-be-wrong","pad":"' + "x" * GROK_METADATA_BYTES + '"}\n')
        for v2 in (False, True):
            result = UsageScanner(self.config, bytes(32), lambda _: 1, v2=v2).scan()
            self.assertEqual(result.statuses["grok"], "ok")
            fact, = result.facts
            self.assertEqual(fact.model, "grok-build")
