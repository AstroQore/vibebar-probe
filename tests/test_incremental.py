"""Synthetic regression checks for the long-lived scanner and its SQLite consumer."""
from contextlib import closing
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vibebar_probe import cli, scanner
from vibebar_probe.state import ProbeState
from vibebar_probe.v2 import client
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
        self.assertEqual(sorted(f.input_tokens for f in facts), [3, 7, 9])
        # The next inventory sees the additional append, already parsed in full.
        self.assertEqual(sorted(f.input_tokens for f in self.scan()[1]), [3, 7, 9])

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

    def test_rewrite_after_prefix_hash(self):
        path = self.paths["claude"]
        self.scan()
        with path.open("a") as stream:
            stream.write(line("claude", 7))
        original = scanner._prefix_hash

        def rewrite(*args):
            digest = original(*args)
            path.write_text("".join(line("claude", n) for n in (8, 7, 9)))
            return digest

        with patch.object(scanner, "_prefix_hash", rewrite):
            result, facts = self.scan()
        self.assertEqual(result.statuses["claude"], "ok")
        self.assertEqual(sorted(f.input_tokens for f in facts), [7, 8, 9])

    def test_rewrite_during_suffix_read(self):
        path = self.paths["claude"]
        self.scan()
        with path.open("a") as stream:
            stream.write(line("claude", 7))
        original = scanner._usage_jsonl

        def rewrite(path, markers, read, *args, **kwargs):
            yield from original(path, markers, read, *args, **kwargs)
            if read.start:
                path.write_text(line("claude", 8))

        with patch.object(scanner, "_usage_jsonl", rewrite):
            result, facts = self.scan()
        self.assertEqual(result.statuses["claude"], "ok")
        self.assertEqual([f.input_tokens for f in facts], [8])

    def test_grok_failed_inventory_refreshes_metadata(self):
        original = scanner._inventory

        def fail(home, tool, state, guard, stats, directories):
            if tool == "grok":
                path = self.paths[tool]
                stats[path] = path.stat()
                raise OSError("synthetic inventory failure")
            return original(home, tool, state, guard, stats, directories)

        with patch.object(scanner, "_inventory", fail):
            for model in ("first", "second", "third"):
                self.summary.write_text(json.dumps({"modelId": model}))
                _, facts = self.scan()
                self.assertEqual([f.model for f in facts if f.tool == "grok"], [model])

    def test_large_directory_over_budget(self):
        self.cache = scanner.ScanCache(max_bytes=16 * 1024, index_bytes=1024)
        directory = self.paths["claude"].parent
        files = [directory / f"session-{n:04}.jsonl" for n in range(1200)]
        for n, path in enumerate(files):
            path.write_text(line("claude", 3))
            os.utime(path, (1900000000 + n,) * 2)
        self.scan()
        self.assertLess(len(self.cache.entries), len(files))
        self.assertIn(files[-1], self.cache.entries)
        self.assertNotIn(files[0], self.cache.entries)
        self.assertTrue(self.cache.committed["claude"][-1].stream._rolled)
        for target in (files[-1], files[0]):
            with target.open("a") as stream:
                stream.write(line("claude", 8))
            with patch.object(scanner, "_open_regular", wraps=scanner._open_regular) as opened:
                result, facts = self.scan()
            self.assertEqual({c.args[0] for c in opened.call_args_list}, {target})
            self.assertEqual(len(result.sources), 1)
            self.assertEqual(sorted(f.input_tokens for f in facts), [3, 8])
            self.assertLessEqual(self.cache.bytes, self.cache.max_bytes)
        self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], len(files) + 5)

    def test_grok_large_models_charged_by_bytes(self):
        self.cache = scanner.ScanCache(max_bytes=64 * 1024)
        path = self.paths["grok"]
        row = json.loads(line("grok", 3))
        row["params"]["_meta"]["modelId"] = "m" * (128 * 1024)
        path.write_text((json.dumps(row) + "\n") * 2)
        with closing(ProbeState(self.root / "legacy.db")) as state:
            self.scan(legacy=state)
            self.assertNotIn(path, self.cache.entries)
            self.assertLessEqual(self.cache.bytes, self.cache.max_bytes)

    def test_partial_and_bad_rows_are_idle_until_changed(self):
        self.cache = scanner.ScanCache(max_bytes=1)
        path = self.paths["claude"]
        for n in range(49):
            path.with_name(f"other-{n}.jsonl").write_text(line("claude", 4))
        for bad in ("{", "{bad}\n"):
            path.write_text(line("claude", 3) + bad)
            first, _ = self.scan()
            self.assertEqual(first.statuses["claude"], "error")
            with patch.object(scanner, "_open_regular", side_effect=AssertionError("idle read")):
                second, facts = self.scan()
            self.assertEqual(second.statuses, first.statuses)
            self.assertEqual(second.incomplete_sources, first.incomplete_sources)
            self.assertEqual(second.skipped_events, first.skipped_events)
            self.assertEqual(facts, [])
            sibling = path.with_name("other-0.jsonl")
            with sibling.open("a") as stream:
                stream.write(line("claude", 7))
            with patch.object(scanner, "_open_regular", wraps=scanner._open_regular) as opened:
                result, facts = self.scan()
            self.assertEqual(result.statuses["claude"], "error")
            self.assertEqual({c.args[0] for c in opened.call_args_list}, {sibling})
            self.assertTrue(all(f.input_tokens != 3 for f in facts))
        path.write_text(line("claude", 5))
        self.assertEqual(self.scan()[0].statuses["claude"], "ok")

    def test_evicted_claude_duplicate_promoted(self):
        self.cache = scanner.ScanCache(max_bytes=1)
        path = self.paths["claude"]
        other = path.with_name("other.jsonl")
        for source, value in ((path, 4), (other, 8)):
            row = json.loads(line("claude", value))
            row["message"]["id"] = "example"
            row.update(requestId="same", isSidechain=source == other)
            source.write_text(json.dumps(row) + "\n")
        _, facts = self.scan()
        self.assertEqual([f.input_tokens for f in facts if f.tool == "claude"], [4])
        path.unlink()
        with patch.object(scanner, "_open_regular", side_effect=AssertionError("unchanged duplicate")):
            _, facts = self.scan()
        self.assertEqual([f.input_tokens for f in facts], [8])

    def test_daemon_near_overrun_and_stop(self):
        args = SimpleNamespace(command="run", config=str(self.root / "missing"), state=str(self.root / "db"),
                               home_directory=str(self.home))
        now, starts, handlers, sleeps = [0.0], [], {}, []

        def cycle(_):
            starts.append(now[0])
            now[0] += 59.9
            return self.root

        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds
            if len(starts) == 2:
                handlers[cli.signal.SIGTERM](None, None)
            self.assertLess(len(sleeps), 100)

        with patch.object(cli.signal, "signal", handlers.__setitem__), patch.object(
            cli, "_checked_state_directory", cycle
        ), patch.object(cli.time, "monotonic", lambda: now[0]), patch.object(
            cli.time, "sleep", sleep
        ), patch.object(cli.ScanGuard, "request_stop") as stop, patch("builtins.print"):
            cli._run(args, self.root / "missing.v2")
        self.assertEqual(len(starts), 2)
        self.assertAlmostEqual(starts[1], 119.8)
        self.assertLessEqual(max(sleeps), 1)
        self.assertEqual(len(sleeps), 61)
        self.assertEqual(stop.call_count, 2)  # handler and finish_stop

    def test_legacy_recreated_or_replaced_database(self):
        path = self.root / "legacy.db"
        for action in ("initial", "delete", "replace"):
            if action == "delete":
                path.unlink()
            if action == "replace":
                fresh = self.root / "fresh.db"
                ProbeState(fresh).close()
                fresh.replace(path)
            with closing(ProbeState(path)) as state:
                self.assertEqual(len(self.scan(legacy=state)[1]), 3)
                self.assertEqual(state.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 3)
            with closing(ProbeState(path)) as state:
                self.assertEqual(self.scan(legacy=state)[1], [])

    def test_writer_cutoff_rollback_restores_events(self):
        writer = Writer.__new__(Writer)
        writer.local, writer.scan_cache = self.local, self.cache
        writer.identity = {"settings": dict(vars(self.config), prior=False)}
        writer.secret, writer.device = bytes(32), "synthetic"
        writer.stopping = lambda: False
        writer.sync = lambda: None
        writer.service_heartbeat = lambda *a, **kw: True
        writer.retry_usage = lambda: False
        for days, expected in ((0, 3), (402, 0), (0, 3)):
            with patch.object(client, "clock", return_value=1893499200 + days * 86400):
                writer.cycle()
            self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], expected)

    def test_evicted_siblings_and_unacknowledged_append(self):
        self.cache = scanner.ScanCache(max_bytes=1, index_bytes=1)
        for tool, path in self.paths.items():
            sibling = path.with_name("other.jsonl")
            if tool == "grok":
                sibling = path.parent.parent / "other/updates.jsonl"
                sibling.parent.mkdir()
            sibling.write_text(line(tool, 2))
        self.scan()
        for tool, path in self.paths.items():
            with path.open("a") as stream:
                stream.write(line(tool, 8))
        for commit in (False, True):
            with patch.object(scanner, "_usage_jsonl", wraps=scanner._usage_jsonl) as reads:
                result, facts = self.scan(commit=commit)
            touched = {call.args[0] for call in reads.call_args_list}
            self.assertEqual(touched, set(self.paths.values()))
            if not commit:
                self.assertEqual(len(facts), 6)
            self.assertNotIn("error", result.statuses.values())
        self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], 9)
        self.assertEqual(self.scan()[1], [])

    def test_transient_open_failure_is_retried(self):
        path = self.paths["claude"]
        original = scanner._open_regular
        with patch.object(scanner, "_open_regular", lambda p: None if p == path else original(p)):
            self.assertEqual(self.scan()[0].statuses["claude"], "error")
        result, facts = self.scan()
        self.assertEqual(result.statuses["claude"], "ok")
        self.assertEqual([f.input_tokens for f in facts], [3])

    def test_retry_discards_replaced_partial_source_plan(self):
        a = self.paths["claude"]
        b = a.with_name("second.jsonl")
        b.write_text(line("claude", 4))
        self.scan()
        replacement = self.root / "new"
        replacement.write_text(line("claude", 8) + "{")
        replacement.replace(a)
        with b.open("a") as stream:
            stream.write(line("claude", 5))
        original = scanner._usage_jsonl

        def race(path, markers, read, *args, **kwargs):
            yield from original(path, markers, read, *args, **kwargs)
            if path == b and read.start:
                with b.open("a") as stream:
                    stream.write(line("claude", 6))

        with patch.object(scanner, "_usage_jsonl", race):
            self.scan()
        for _ in range(2):
            rows = self.local.db.execute("SELECT body FROM events WHERE harness='claudeCode'")
            self.assertEqual(sorted(json.loads(body)["in"] for body, in rows), [3, 4, 5, 6])
            self.scan()

    def test_legacy_retry_rolls_back_unconfirmed_growth(self):
        path = self.paths["claude"]
        original = scanner._usage_jsonl
        with closing(ProbeState(self.root / "legacy.db")) as state:
            self.scan(legacy=state)
            with path.open("a") as stream:
                stream.write(line("claude", 8))

            def rollback(path, markers, read, *args, **kwargs):
                yield from original(path, markers, read, *args, **kwargs)
                if read.start:
                    path.write_text(line("claude", 3))

            with patch.object(scanner, "_usage_jsonl", rollback):
                self.scan(legacy=state)
            self.assertEqual(state.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 3)
            self.assertEqual(state.connection.execute("SELECT max(generation) FROM sources").fetchone()[0], 1)

    def test_hardlink_truncated_partial_retries_rejected_generation(self):
        path = self.paths["claude"]
        path.write_text("".join(line("claude", n) for n in (3, 4, 5)))
        os.link(path, path.with_name("second.jsonl"))
        self.scan()
        path.write_text(line("claude", 8) + "{")
        counts = []
        for _ in range(4):
            self.scan()
            counts.append(self.local.db.execute(
                "SELECT count(*) FROM events WHERE harness='claudeCode'").fetchone()[0])
        self.assertEqual(counts, [3, 4, 4, 4])

    def test_rejected_duplicate_cannot_displace_valid_owner(self):
        owner = self.paths["claude"]
        other = owner.with_name("second.jsonl")

        def shared(n, side):
            row = json.loads(line("claude", n))
            row["message"]["id"] = "example"
            row.update(requestId="same", isSidechain=side)
            return json.dumps(row) + "\n"

        owner.write_text(shared(3, True))
        other.write_text(line("claude", 4))
        self.scan()
        replacement = self.root / "new"
        replacement.write_text(shared(8, False) + "{")
        replacement.replace(other)
        for cache in (self.cache, scanner.ScanCache()):
            self.cache = cache
            self.scan()
            rows = self.local.db.execute("SELECT body FROM events WHERE harness='claudeCode'")
            self.assertEqual(sorted(json.loads(body)["in"] for body, in rows), [3, 4])

    def test_restore_previous_commit_same_ledger(self):
        import sqlite3
        with closing(ProbeState(self.root / "legacy.db")) as state:
            for legacy in (state, None):
                db = state.connection if legacy else self.local.db
                with closing(sqlite3.connect(":memory:")) as snapshot:
                    db.backup(snapshot)
                    self.assertEqual(len(self.scan(legacy=legacy)[1]), 3)
                    self.assertFalse(self.scan(legacy=legacy)[1])
                    snapshot.backup(db)
                    self.assertEqual(len(self.scan(legacy=legacy)[1]), 3)
                    self.assertFalse(self.scan(legacy=legacy)[1])

    def test_unreadable_sibling_retries_in_isolation(self):
        path = self.paths["claude"]
        for i in range(49):
            path.with_name(f"other-{i}.jsonl").write_text(line("claude", 4))
        original = scanner._open_regular
        with patch.object(scanner, "_open_regular", lambda p: None if p == path else original(p)):
            self.scan()
            with patch.object(scanner, "_usage_jsonl", wraps=scanner._usage_jsonl) as reads:
                result, facts = self.scan()
            self.assertEqual(result.statuses["claude"], "error")
            self.assertEqual([c.args[0] for c in reads.call_args_list], [path])
            self.assertFalse(facts)
        self.assertEqual([f.input_tokens for f in self.scan()[1]], [3])

    def test_index_close_ignores_disk_full(self):
        index = scanner._Receipts(self.root, 1)
        with patch.object(index.stream, "close", side_effect=OSError(errno.ENOSPC, "full")):
            index.__del__()

    def test_legacy_grok_preflight_replays_skips_once(self):
        path = self.paths["grok"]
        path.write_text("")
        with closing(ProbeState(self.root / "legacy.db")) as state:
            self.scan(legacy=state)
            host = self.home / ".grok/agent-host/sessions/example/usage.json"
            host.parent.mkdir(parents=True)
            host.write_text('{"sessionId":"example","turns":[]}')
            path.write_text('{"totalTokens":bad}\n' + line("grok", 5))
            self.assertEqual(self.scan(legacy=state)[0].skipped_events, 1)
            for i in range(2):
                host.touch()
                self.assertEqual(self.scan(legacy=state)[0].skipped_events, 1)

    def test_shared_append_uses_committed_span_and_new_clock(self):
        self.cache = scanner.ScanCache(index_bytes=1)
        path = self.paths["claude"]
        row = json.loads(line("claude", 3))
        del row["timestamp"]
        row["requestId"] = "example"
        row["message"]["id"] = "message"
        path.write_text(json.dumps(row) + "\n")
        os.utime(path, (1893499100,) * 2)
        self.scan()
        with path.open("a") as stream:
            row["requestId"] = "second"
            stream.write(json.dumps(row) + "\n")
        os.utime(path, (1893499300,) * 2)
        with patch.object(scanner, "_usage_jsonl", wraps=scanner._usage_jsonl) as reads:
            _, facts = self.scan()
        self.assertGreater(reads.call_args.args[2].start, 0)
        self.assertEqual([f.occurred_at for f in facts], [scanner.timestamp(1893499300)] * 2)

    def test_spill_failure_retries_without_index(self):
        path = self.paths["claude"]
        row = json.loads(line("claude", 8))
        row["requestId"] = "example"
        row["message"]["id"] = "message"
        path.write_text(json.dumps(row) + "\n")
        with patch.object(scanner._Receipts, "write", side_effect=OSError(errno.ENOSPC, "full")):
            self.assertEqual(len(self.scan()[1]), 3)
        self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], 3)
        self.scan()
        self.assertEqual(self.local.db.execute("SELECT count(*) FROM events").fetchone()[0], 3)

    def test_same_writer_fresh_v2_ledger_replays_sources(self):
        self.scan()
        old_id = self.local.source_plan().ledger_id
        with Local(self.root / "other.db") as other:
            self.local = other
            self.assertNotEqual(self.local.source_plan().ledger_id, old_id)
            self.assertEqual(len(self.scan()[1]), 3)
            self.assertFalse(self.scan()[1])

    def test_grok_legacy_pin_refreshes_idle_diagnostics(self):
        host = self.home / ".grok/agent-host/sessions/example/usage.json"
        host.parent.mkdir(parents=True)
        host.write_text(json.dumps({"sessionId": "example", "turns": [{
            "turnId": "example", "endedAt": "2030-01-01T12:00:00Z",
            "primaryModelId": "example", "inputTokens": 3,
        }]}))
        with closing(ProbeState(self.root / "legacy.db")) as state:
            self.assertEqual(self.scan(legacy=state)[0].skipped_events, 1)
            for _ in range(2):
                result, facts = self.scan(legacy=state)
                self.assertEqual(result.skipped_events, 0)
                self.assertFalse(facts)

    def test_legacy_unreadable_grok_retries_only_failed_file(self):
        path = self.paths["grok"]
        sibling = path.parent.parent / "sibling/updates.jsonl"
        sibling.parent.mkdir()
        sibling.write_text(line("grok", 5))
        original = scanner._open_regular
        with closing(ProbeState(self.root / "legacy.db")) as state:
            with patch.object(scanner, "_open_regular", lambda p: None if p == path else original(p)):
                self.scan(legacy=state)
                with patch.object(scanner, "_usage_jsonl", wraps=scanner._usage_jsonl) as reads:
                    result, facts = self.scan(legacy=state)
                self.assertEqual(result.statuses["grok"], "error")
                self.assertEqual([c.args[0] for c in reads.call_args_list], [path])
                self.assertFalse(facts)
            self.assertEqual([f.total_only_tokens for f in self.scan(legacy=state)[1]], [3])

    def test_legacy_unacknowledged_append_keeps_sibling_receipts(self):
        self.cache = scanner.ScanCache(max_bytes=1, index_bytes=1)
        path = self.paths["claude"]
        path.with_name("sibling.jsonl").write_text(line("claude", 4))
        with closing(ProbeState(self.root / "legacy.db")) as state:
            self.scan(legacy=state)
            with path.open("a") as stream:
                stream.write(line("claude", 8))
            for commit in (False, True):
                with patch.object(scanner, "_usage_jsonl", wraps=scanner._usage_jsonl) as reads:
                    self.scan(legacy=state, commit=commit)
                self.assertEqual([c.args[0] for c in reads.call_args_list], [path])
            self.assertEqual(state.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 5)

    def test_resolution_failure_retries_without_inventory_change(self):
        path = self.paths["claude"]
        path.with_name("sibling.jsonl").write_text(line("claude", 4))
        original = Path.resolve

        def resolve(candidate, *args, **kwargs):
            if candidate == path:
                raise PermissionError()
            return original(candidate, *args, **kwargs)

        with patch.object(Path, "resolve", resolve):
            self.assertEqual(self.scan()[0].statuses["claude"], "error")
            self.assertFalse(self.scan()[1])
        with patch.object(scanner, "_usage_jsonl", wraps=scanner._usage_jsonl) as reads:
            result, facts = self.scan()
        self.assertEqual(result.statuses["claude"], "ok")
        self.assertEqual([c.args[0] for c in reads.call_args_list], [path])
        self.assertEqual([f.input_tokens for f in facts], [3])
        self.assertFalse(self.scan()[1])
