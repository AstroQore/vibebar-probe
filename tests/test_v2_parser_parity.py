"""Synthetic parity fixtures for the v2 usage projection."""

from contextlib import closing
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from test_probe import proto_field as f
from vibebar_probe.scanner import UsageScanner, _decode_antigravity_turn
from vibebar_probe.v2.local import Local
from unittest.mock import patch


EPOCH = 1893499200


def turn(*, absolute=None, relative=2000, cache=5, output=0, request="request"):
    when = f(4, f(1, absolute)) if absolute is not None else (
        f(10, f(1, relative)) if relative is not None else b"")
    usage = b"".join(f(key, value) for key, value in (
        (2, 10), (3, output), (5, cache), (7, "message"), (9, 2), (10, 3), (11, request)))
    return f(1, f(4, usage) + f(9, when)) + f(4, "step")


class ParserParityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)

    def scan(self, *, v2=True, local=None):
        plan = local.source_plan() if local else None
        result = UsageScanner(self.config, bytes(32), plan.register if plan else lambda _: 1,
                              v2=v2, state_directory=self.root).scan()
        if local:
            local.ingest(result.facts, "", plan=plan, sources=result.sources)
        return result

    def test_antigravity_clock_precedence_and_zero_output(self):
        dates = {(b"step", b"message"): EPOCH + 9}
        self.assertEqual(_decode_antigravity_turn(turn(absolute=EPOCH + 1),
                         base=EPOCH, step_dates=dates)["epoch"], EPOCH + 1)
        self.assertEqual(_decode_antigravity_turn(turn(), base=EPOCH,
                         step_dates=dates)["epoch"], EPOCH + 9)
        decoded = _decode_antigravity_turn(turn(), base=EPOCH)
        self.assertEqual((decoded["epoch"], decoded["output"]), (EPOCH + 2, 5))
        self.assertIsNone(_decode_antigravity_turn(turn()))
        zero = f(1, f(4, f(2, 0)))
        self.assertEqual(_decode_antigravity_turn(zero)["output"], 0)

    def test_antigravity_wal_partial_database_and_nonmonotonic_cache(self):
        directory = self.root / ".gemini/antigravity-cli/conversations"
        directory.mkdir(parents=True)
        good = directory / "good.db"
        bad = directory / "bad.db"
        with closing(sqlite3.connect(good)) as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA wal_autocheckpoint=0;
                CREATE TABLE gen_metadata(idx INTEGER, data BLOB);
                CREATE TABLE trajectory_metadata_blob(id INTEGER, data BLOB);
                CREATE TABLE steps(metadata BLOB);
            """)
            with db:
                db.execute("INSERT INTO trajectory_metadata_blob VALUES (1, ?)", (f(2, f(1, EPOCH)),))
                db.execute("INSERT INTO steps VALUES (?)", (
                    f(1, f(1, EPOCH + 9)) + f(12, "step") + f(9, f(7, "message")),))
                db.executemany("INSERT INTO gen_metadata VALUES (?, ?)", enumerate((
                    turn(cache=8), turn(cache=5, request="other"), turn(cache=9))))
            with closing(sqlite3.connect(bad)) as other, other:
                other.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
                other.execute("INSERT INTO gen_metadata VALUES (1, ?)", (turn(absolute=EPOCH),))
            with Local(self.root / "probe.sqlite3.v2") as local:
                directory.chmod(0o555)
                try:
                    first = self.scan(local=local)
                finally:
                    directory.chmod(0o755)
                self.assertEqual(sorted(fact.cache_read_tokens for fact in first.facts), [5, 5, 9])
                self.assertEqual(first.incomplete_sources["antigravity"], 0)
                bad.write_bytes(b"damage")
                second = self.scan(local=local)
                self.assertEqual(second.statuses["antigravity"], "error")
                self.assertEqual(second.incomplete_sources["antigravity"], 1)
                self.assertEqual(local.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 3)
                legacy = self.scan(v2=False)
                self.assertEqual(legacy.statuses["antigravity"], "error")
                self.assertEqual(legacy.incomplete_sources["antigravity"], 1)
                self.assertEqual(sorted(fact.cache_read_tokens for fact in legacy.facts), [5, 9])
                with db:
                    db.execute("UPDATE steps SET metadata = ?", (
                        f(1, f(1, 0)) + f(12, "step") + f(9, f(7, "message")),))
                self.assertTrue(all(fact.occurred_at == "2030-01-01T12:00:02Z"
                                    for fact in self.scan().facts))

    @staticmethod
    def grok_row(at, name, count=12):
        return json.dumps({"params": {"_meta": {"agentTimestampMs": at * 1000, "eventId": name},
            "update": {"sessionUpdate": "turn_completed", "usage": {"inputTokens": count}}}}) + "\n"

    def test_grok_skips_long_bad_and_partial_rows_with_fork_dedup(self):
        root = self.root / ".grok/sessions"
        parent, fork = root / "parent", root / "fork"
        parent.mkdir(parents=True)
        fork.mkdir()
        copied = self.grok_row(EPOCH, "copied")
        (parent / "summary.json").write_text(json.dumps({"created_at": "2030-01-01T11:59:59Z"}))
        (parent / "updates.jsonl").write_text(copied + "{" + "x" * 2048 + "}\n"
            + "{bad}\n" + self.grok_row(EPOCH + 1, "shared") + "{unfinished")
        (parent / "events.jsonl").write_text("{" + "x" * 2048 + "}\n")
        (parent / "signals.json").write_text("{broken")
        (fork / "summary.json").write_text(json.dumps({"parent_session_id": "parent",
                                                      "created_at": "2030-01-01T12:00:01.900Z"}))
        (fork / "updates.jsonl").write_text(copied + self.grok_row(EPOCH + 1, "shared")
            + self.grok_row(EPOCH + 1, "fresh") + '{"_meta":{"totalTokens":12345}}\n')
        with patch("vibebar_probe.scanner.MAX_JSONL_LINE_BYTES", 1024):
            result = self.scan()
        self.assertEqual([fact.input_tokens for fact in result.facts], [12, 12, 12])
        self.assertTrue(all(fact.portable_id is None for fact in result.facts))
        self.assertEqual(result.statuses["grok"], "error")
        self.assertEqual(result.skipped_events, 1)
        self.assertEqual(result.oversized_non_usage, 1)
        self.assertEqual(result.inherited_events, 1)
        self.assertEqual(result.omitted_total_only, 1)
        self.assertEqual(result.incomplete_sources["grok"], 1)

    def test_grok_failed_file_preserves_its_events_while_sibling_updates(self):
        from vibebar_probe.scanner import _open_regular

        first = self.root / ".grok/sessions/first/updates.jsonl"
        second = self.root / ".grok/sessions/second/updates.jsonl"
        for path, name in ((first, "first"), (second, "second")):
            path.parent.mkdir(parents=True)
            path.write_text(self.grok_row(EPOCH, name))
        with Local(self.root / "probe.sqlite3.v2") as local:
            self.scan(local=local)
            with second.open("a") as file:
                file.write(self.grok_row(EPOCH + 1, "new"))
            with patch("vibebar_probe.scanner._open_regular", side_effect=lambda path:
                       None if path == first.resolve() else _open_regular(path)):
                result = self.scan(local=local)
            self.assertEqual(result.statuses["grok"], "error")
            self.assertEqual(result.incomplete_sources["grok"], 1)
            self.assertEqual(local.db.execute("SELECT count(*) FROM events").fetchone()[0], 3)

    def test_claude_last_row_and_codex_plain_archive_copy(self):
        path = self.root / ".claude/projects/synthetic.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text("".join(json.dumps({"type": "assistant", "requestId": "request",
            "sessionId": "synthetic", "message": {"id": "message", "usage": {"input_tokens": tokens}}}) + "\n"
            for tokens in (3, 7)))
        for store in ("sessions", "archived_sessions"):
            rollout = self.root / ".codex" / store / "synthetic.jsonl"
            rollout.parent.mkdir(parents=True)
            rollout.write_text(json.dumps({"type": "event_msg", "payload": {"type": "token_count",
                "info": {"total_token_usage": {"input_tokens": 12}}}}) + "\n")
        for v2, expected in ((False, {"codex": [12, 12], "claude": [3]}), (True, {"codex": [12], "claude": [7]})):
            facts = self.scan(v2=v2).facts
            self.assertEqual({tool: [f.input_tokens for f in facts if f.tool == tool] for tool in expected}, expected)
