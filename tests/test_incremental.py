"""Synthetic regression checks for the long-lived scanner and its SQLite consumer."""
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vibebar_probe import cli, scanner
from vibebar_probe.state import ProbeState
from vibebar_probe.v2.client import Writer
from vibebar_probe.v2.local import Local


def line(kind, n):
    return json.dumps({
        "codex": {"type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": n}}}},
        "claude": {"type": "assistant", "message": {"usage": {"input_tokens": n}}},
        "grok": {"params": {"_meta": {"eventId": f"turn-{n}", "totalTokens": n,
                                      "agentTimestampMs": 1893499200000 + n * 1000},
                             "update": {"sessionUpdate": "turn_completed", "usage": {"inputTokens": n}}}},
    }[kind] | {"timestamp": "2030-01-01T12:00:00Z"}) + "\n"


class IncrementalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.home = self.root / "home"
        self.config = SimpleNamespace(home_directory=str(self.home), codex_service_tier=None)
        self.cache = scanner.ScanCache()
        self.local = Local(self.root / "state.db")
        self.addCleanup(self.local.db.close)
        self.paths = {
            "codex": self.home / ".codex/sessions/example.jsonl",
            "claude": self.home / ".claude/projects/example.jsonl",
            "grok": self.home / ".grok/sessions/example/updates.jsonl",
        }
        for kind, path in self.paths.items():
            path.parent.mkdir(parents=True)
            path.write_text(line(kind, 3))
        self.summary = self.paths["grok"].with_name("summary.json")
        self.summary.write_text('{"modelId":"grok-example"}')

    def scan(self, *, commit=True, legacy=None):
        plan = None if legacy else self.local.source_plan()
        collect = scanner.UsageScanner(self.config, bytes(32), legacy.register_source if legacy else plan.register,
                                       v2=not legacy, state_directory=self.root, scan_cache=self.cache)
        facts = []
        result = collect.scan(datetime(2030, 1, 1, tzinfo=timezone.utc), consume=facts.extend)
        if commit:
            if legacy:
                legacy.record_facts(facts)
            else:
                self.local.ingest(facts, "", plan=plan, sources=result.sources)
            self.cache.acknowledge()
        return result, facts

    def test_idle_opens_no_sources_and_preserves_ledger(self):
        host = self.home / ".grok/agent-host/sessions/new/usage.json"
        host.parent.mkdir(parents=True)
        host.write_text(json.dumps({"sessionId": "new", "turns": [{"turnId": "example",
                        "endedAt": "2030-01-01T12:00:00Z", "primaryModelId": "grok-build", "inputTokens": 9}]}))
        first, facts = self.scan()
        self.assertEqual(len(facts), 4)
        with patch.object(scanner, "_open_regular", side_effect=AssertionError("unexpected read")):
            second, facts = self.scan()
        self.assertEqual(second.statuses, first.statuses)
        self.assertEqual(facts, [])
        self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], 4)
        host.write_text(host.read_text().replace("9}", "8}"))
        _, facts = self.scan()
        self.assertIn(8, [fact.input_tokens for fact in facts])

    def test_append_only_decodes_suffix_and_keeps_prefix(self):
        self.scan()
        for kind, path in self.paths.items():
            with path.open("a") as stream:
                stream.write(line(kind, 7))
        offsets = {}
        original = scanner._usage_jsonl

        def trace(path, markers, read, *args, **kwargs):
            offsets[path] = read.start
            yield from original(path, markers, read, *args, **kwargs)

        with patch.object(scanner, "_usage_jsonl", trace), patch.object(
            scanner.UsageScanner, "_grok_session_model", side_effect=AssertionError("metadata reread")
        ):
            _, facts = self.scan()
        self.assertEqual(offsets, {path: len(line(kind, 3).encode()) for kind, path in self.paths.items()})
        self.assertEqual([fact.input_tokens for fact in facts if fact.tool == "codex"], [3, 4])
        self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], 6)

    def test_truncation_rotation_rewrite_and_regrowth(self):
        self.scan()
        path = self.paths["codex"]
        for values in ([8], [2, 5], [4]):
            path.write_text("".join(line("codex", n) for n in values))
            _, facts = self.scan()
            self.assertEqual(sum(f.input_tokens for f in facts), values[-1])
        replacement = path.with_suffix(".tmp")
        replacement.write_text(line("codex", 9))
        replacement.replace(path)
        _, facts = self.scan()
        self.assertEqual([f.input_tokens for f in facts], [9])
        path.rename(path.with_name("archive.jsonl"))
        path.write_text(line("codex", 1))
        _, facts = self.scan()
        self.assertEqual(sorted(f.input_tokens for f in facts), [1, 9])

    def test_rebuilt_middle_with_identical_edges_and_growth(self):
        padding = json.dumps({"padding": "x" * 8192}) + "\n"
        path = self.paths["claude"]
        path.write_text(padding + line("claude", 3) + padding)
        self.scan()
        path.write_text(padding + line("claude", 8) + padding + line("claude", 1))
        _, facts = self.scan()
        self.assertEqual(sorted(f.input_tokens for f in facts), [1, 8])

    def test_append_and_truncate_during_prefix_verification(self):
        path = self.paths["claude"]
        self.scan()
        original = scanner._prefix_hash

        def append(n):
            with path.open("a") as stream:
                stream.write(line("claude", n))

        def concurrent_append(*args):
            digest = original(*args)
            append(9)
            return digest

        append(7)
        with patch.object(scanner, "_prefix_hash", concurrent_append):
            result, facts = self.scan()
        self.assertEqual(result.statuses["claude"], "ok")
        self.assertEqual(sorted(f.input_tokens for f in facts), [3, 7])
        with patch.object(scanner, "_prefix_hash", wraps=original) as check:
            self.assertEqual(sorted(f.input_tokens for f in self.scan()[1]), [3, 7, 9])
            check.assert_called_once()

        def concurrent_truncate(*args):
            path.write_text(line("claude", 2))
            return original(*args)

        append(4)
        with patch.object(scanner, "_prefix_hash", concurrent_truncate):
            result, facts = self.scan()
        self.assertEqual(result.statuses["claude"], "ok")
        self.assertEqual([f.input_tokens for f in facts], [2])

    def test_invalidated_prefix_reparses_through_current_end(self):
        path = self.paths["claude"]
        self.scan()
        path.write_text(line("claude", 3) + line("claude", 4))
        original = scanner._prefix_hash

        def rebuild(*args):
            path.write_text("".join(line("claude", n) for n in (5, 6, 7)))
            return original(*args)

        with patch.object(scanner, "_prefix_hash", rebuild):
            result, facts = self.scan()
        self.assertEqual(result.statuses["claude"], "ok")
        self.assertEqual(sorted(f.input_tokens for f in facts), [5, 6, 7])

    def test_retry_partial_line_and_metadata_invalidation(self):
        self.scan(commit=False)
        self.assertEqual(len(self.scan()[1]), 3)
        self.summary.write_text('{"modelId":"grok-second"}')
        self.assertEqual([f.model for f in self.scan()[1]], ["grok-second"])
        path = self.paths["claude"]
        with path.open("a") as stream:
            stream.write(line("claude", 6).rstrip())
        self.assertEqual(self.scan()[0].statuses["claude"], "error")
        with patch.object(scanner, "_usage_jsonl", side_effect=AssertionError("partial prefix reread")):
            self.assertEqual(self.scan()[0].statuses["claude"], "error")
        with path.open("a") as stream:
            stream.write("\n")
        self.assertEqual(sorted(f.input_tokens for f in self.scan()[1]), [3, 6])

    def test_legacy_append_and_idle(self):
        with closing(ProbeState(self.root / "legacy.db")) as state:
            self.assertEqual(len(self.scan(legacy=state)[1]), 3)
            with patch.object(scanner, "_open_regular", side_effect=AssertionError("unexpected read")):
                self.assertEqual(self.scan(legacy=state)[1], [])
            with self.paths["grok"].open("a") as stream:
                stream.write(line("grok", 9))
            self.assertEqual([f.total_only_tokens for f in self.scan(legacy=state)[1]], [3, 6])

    def test_append_refreshes_missing_clocks_before_legacy_deltas(self):
        with closing(ProbeState(self.root / "legacy.db")) as state:
            for kind, path in self.paths.items():
                row = json.loads(line(kind, 3))
                row.pop("timestamp")
                if kind == "grok":
                    del row["params"]["_meta"]["agentTimestampMs"]
                path.write_text(json.dumps(row) + "\n")
                os.utime(path, (1893499100, 1893499100))
            self.scan(legacy=state)
            for kind, path in self.paths.items():
                with path.open("a") as stream:
                    stream.write(line(kind, 7))
                os.utime(path, (1893499300, 1893499300))
            _, resumed = self.scan(legacy=state)
            self.cache = scanner.ScanCache()
            _, cold = self.scan(legacy=state)
            self.assertEqual(resumed, cold)
            self.assertEqual([f.total_only_tokens for f in resumed if f.tool == "grok"], [7, 3])

    def test_rejoin_replays_unchanged_files_with_same_scanner_secret(self):
        writer = SimpleNamespace(local=self.local, stopping=lambda: False, scan_cache=self.cache,
                                 scan_secret=bytes(32), secret=bytes(32), device="first")

        def cycle():
            facts = []
            result, plan = Writer.scan(writer, self.config, allow_heartbeat=False, consume=facts.extend)
            self.local.ingest(facts, "", plan=plan, sources=result.sources)
            self.cache.acknowledge()
            return len(facts)

        self.assertEqual(cycle(), 3)
        self.assertEqual(cycle(), 0)
        with self.local.db:
            for table in ("sources", "locations", "events", "event_sources"):
                self.local.db.execute(f"DELETE FROM {table}")
        writer.device = "second"
        self.assertEqual(cycle(), 3)
        self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], 3)

    def test_daemon_waits_after_overrun(self):
        self.assertEqual(cli._next_scan(10, 20, 60), 70)
        for finish in (70, 220):
            self.assertEqual(cli._next_scan(10, finish, 60) - finish, 60)
