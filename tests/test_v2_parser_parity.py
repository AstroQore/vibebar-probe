"""Synthetic parity fixtures for the v2 usage projection."""

from contextlib import closing, redirect_stdout
from io import StringIO
from dataclasses import replace
from itertools import product
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from test_probe import proto_field as f
from vibebar_probe import cli
from vibebar_probe.canonical import canonical_json
from vibebar_probe.scanner import UsageScanner, _decode_antigravity_turn, _observation, opaque_key, validate_state_directory
from vibebar_probe.models import UsageFact
from vibebar_probe.state import ProbeState
from vibebar_probe.v2.local import Local
from vibebar_probe.v2.usage import validate_hour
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

    @staticmethod
    def _write_grok_host_usage(home: Path, session_id: str, turns: list[dict], *, extra: dict | None = None) -> Path:
        session_dir = home / ".grok/agent-host/sessions" / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        payload = {"sessionId": session_id, "turns": turns}
        if extra:
            payload.update(extra)
        path = session_dir / "usage.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_grok_unified_host_usage_parity_v1_and_v2(self):
        secret_prompt = "PROMPT-TEXT-MUST-NOT-SERIALIZE"
        secret_token = "vbr1.synthetic.credential-never-serialized"
        session_id = "session-unified-01"
        self._write_grok_host_usage(
            self.root,
            session_id,
            [
                {
                    "turnId": "turn-1",
                    "endedAt": "2030-01-01T12:05:00Z",
                    "modelCalls": 5,
                    "modelUsage": {
                        "grok-4": {
                            "inputTokens": 1000,
                            "outputTokens": 250,
                            "cachedReadTokens": 600,
                            "cacheCreationTokens": 150,
                            "reasoningTokens": 80,
                            "totalTokens": 1250,
                            "modelCalls": 3,
                        },
                        "grok-4-fast": {
                            "inputTokens": 400,
                            "outputTokens": 100,
                            "cachedReadTokens": 100,
                            "cacheCreationTokens": 0,
                            "reasoningTokens": 40,
                            "totalTokens": 500,
                            "modelCalls": 2,
                        },
                    },
                },
                {
                    "turnId": "turn-2",
                    "endedAt": "2030-01-01T12:10:00Z",
                    "primaryModelId": "grok-4",
                    "inputTokens": 300,
                    "outputTokens": 50,
                    "cachedReadTokens": 100,
                    "cacheCreationTokens": 50,
                    "reasoningTokens": 20,
                    "totalTokens": 350,
                    "modelCalls": 1,
                },
                {
                    "turnId": "turn-3-multi-no-per-model-calls",
                    "endedAt": "2030-01-01T12:15:00Z",
                    "modelCalls": 4,
                    "modelUsage": {
                        "grok-4": {"inputTokens": 50, "outputTokens": 10},
                        "grok-4-fast": {"inputTokens": 60, "outputTokens": 20},
                    },
                },
                {
                    "turnId": "turn-4-ten-calls",
                    "endedAt": "2030-01-01T12:20:00Z",
                    "modelUsage": {
                        "grok-4.7": {
                            "modelCalls": 10,
                            "inputTokens": 300000,
                            "cachedReadTokens": 200000,
                            "outputTokens": 40,
                            "reasoningTokens": 30,
                        }
                    },
                },
            ],
            extra={"summary": {"prompt": secret_prompt, "token": secret_token}},
        )
        # Sibling content that must never be serialized.
        session_dir = self.root / ".grok/agent-host/sessions" / session_id
        (session_dir / "session.sqlite").write_bytes(b"not-a-valid-sqlite-" + secret_prompt.encode())
        (session_dir / "meta.json").write_text(
            json.dumps({"sessionId": session_id, "workspacePaths": ["/home/example/private-repo"]}),
            encoding="utf-8",
        )

        v1_result = self.scan(v2=False)
        with Local(self.root / "probe.sqlite3.v2") as local:
            v2_result = self.scan(v2=True, local=local)
            changed = list(local.changed_usage())

        self.assertEqual(v1_result.statuses["grok"], "ok")
        self.assertEqual(v2_result.statuses["grok"], "ok")
        self.assertEqual(len(v1_result.facts), 6)
        self.assertEqual(len(v2_result.facts), 6)

        # v1 and v2 share the exact same parsed fact fields.
        def summary(facts):
            return [
                (
                    fact.tool,
                    fact.model,
                    fact.occurred_at,
                    fact.input_tokens,
                    fact.output_tokens,
                    fact.cache_read_tokens,
                    fact.cache_creation_tokens,
                    fact.reasoning_tokens,
                    fact.total_only_tokens,
                    fact.request_count,
                    fact.service_tier,
                    fact.portable_id,
                )
                for fact in facts
            ]

        self.assertEqual(summary(v1_result.facts), summary(v2_result.facts))
        by_turn_model = {(fact.occurred_at, fact.model): fact for fact in v2_result.facts}

        t1_g4 = by_turn_model[("2030-01-01T12:05:00Z", "grok-4")]
        self.assertEqual((t1_g4.input_tokens, t1_g4.output_tokens, t1_g4.cache_read_tokens, t1_g4.cache_creation_tokens), (250, 250, 600, 150))
        self.assertEqual((t1_g4.reasoning_tokens, t1_g4.total_only_tokens, t1_g4.request_count, t1_g4.service_tier), (0, None, 1, "turn-aggregate"))

        t1_fast = by_turn_model[("2030-01-01T12:05:00Z", "grok-4-fast")]
        self.assertEqual((t1_fast.input_tokens, t1_fast.output_tokens, t1_fast.cache_read_tokens, t1_fast.cache_creation_tokens), (300, 100, 100, 0))
        self.assertEqual((t1_fast.request_count, t1_fast.service_tier), (1, "turn-aggregate"))

        t2 = by_turn_model[("2030-01-01T12:10:00Z", "grok-4")]
        self.assertEqual((t2.input_tokens, t2.output_tokens, t2.cache_read_tokens, t2.cache_creation_tokens), (150, 50, 100, 50))
        self.assertEqual((t2.request_count, t2.service_tier), (1, None))

        # Turn-level modelCalls without per-model calls marks turn-aggregate without multiplying request_count.
        t3_g4 = by_turn_model[("2030-01-01T12:15:00Z", "grok-4")]
        t3_fast = by_turn_model[("2030-01-01T12:15:00Z", "grok-4-fast")]
        self.assertEqual((t3_g4.request_count, t3_g4.service_tier), (1, "turn-aggregate"))
        self.assertEqual((t3_fast.request_count, t3_fast.service_tier), (1, "turn-aggregate"))

        # Matches Mac UsageRecoveryTests: modelCalls=10 still counts as 1 request with turn-aggregate tier.
        t4 = by_turn_model[("2030-01-01T12:20:00Z", "grok-4.7")]
        self.assertEqual((t4.input_tokens, t4.output_tokens, t4.cache_read_tokens, t4.cache_creation_tokens), (100000, 40, 200000, 0))
        self.assertEqual((t4.request_count, t4.service_tier), (1, "turn-aggregate"))

        # Validate v2 wire schema and payload allowlist (no secrets/paths/raw sessionId).
        self.assertEqual(len(changed), 1)
        _, payload, _ = changed[0]
        validate_hour(payload)
        self.assertEqual(payload["harness"], "grokBuild")
        self.assertEqual(len(payload["events"]), 6)
        for serialized in (
            canonical_json([fact.operation() for fact in v1_result.facts]).decode(),
            canonical_json(payload).decode(),
        ):
            self.assertNotIn(secret_prompt, serialized)
            self.assertNotIn(secret_token, serialized)
            self.assertNotIn("private-repo", serialized)
            self.assertNotIn(session_id, serialized)

    def test_grok_unified_dedup_copied_and_migrated_sessions_and_legacy_coexistence(self):
        # 1. Original unified session + copied/forked unified session sharing turn-shared.
        original = self._write_grok_host_usage(
            self.root,
            "session-original",
            [
                {
                    "turnId": "turn-shared",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 200, "outputTokens": 40, "modelCalls": 2}},
                }
            ],
        )
        copied = self._write_grok_host_usage(
            self.root,
            "session-copied",
            [
                {
                    "turnId": "turn-shared",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 200, "outputTokens": 40, "modelCalls": 2}},
                },
                {
                    "turnId": "turn-only-in-copy",
                    "endedAt": "2030-01-01T12:01:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 90, "outputTokens": 10, "modelCalls": 1}},
                },
            ],
        )
        os.utime(original, (EPOCH, EPOCH))
        os.utime(copied, (EPOCH + 60, EPOCH + 60))

        # 2. Legacy stream for the same migrated sessionId must not double-count in v1 or v2.
        migrated_legacy = self.root / ".grok/sessions/session-original/updates.jsonl"
        migrated_legacy.parent.mkdir(parents=True, exist_ok=True)
        migrated_legacy.write_text(
            json.dumps({
                "_meta": {"totalTokens": 999, "agentTimestampMs": EPOCH * 1000},
                "params": {
                    "_meta": {"agentTimestampMs": EPOCH * 1000, "eventId": "turn-shared"},
                    "update": {"sessionUpdate": "turn_completed", "usage": {"modelUsage": {"grok-4": {"inputTokens": 200, "outputTokens": 40}}}},
                },
            }) + "\n",
            encoding="utf-8",
        )

        # 3. Distinct legacy-only session remains parsed unchanged alongside unified sessions.
        legacy_only = self.root / ".grok/sessions/session-legacy-only/updates.jsonl"
        legacy_only.parent.mkdir(parents=True, exist_ok=True)
        legacy_only.write_text(
            json.dumps({
                "_meta": {"totalTokens": 77, "agentTimestampMs": (EPOCH + 120) * 1000},
                "params": {
                    "_meta": {"agentTimestampMs": (EPOCH + 120) * 1000, "eventId": "turn-legacy"},
                    "update": {"sessionUpdate": "turn_completed", "usage": {"modelUsage": {"grok-3": {"inputTokens": 55, "outputTokens": 15}}}},
                },
            }) + "\n",
            encoding="utf-8",
        )

        v2_facts = [fact for fact in self.scan(v2=True).facts if fact.tool == "grok"]
        self.assertEqual(len(v2_facts), 3)
        self.assertEqual(
            sorted((fact.model, fact.input_tokens, fact.output_tokens) for fact in v2_facts),
            [("grok-3", 55, 15), ("grok-4", 90, 10), ("grok-4", 200, 40)],
        )

        v1_facts = [fact for fact in self.scan(v2=False).facts if fact.tool == "grok"]
        self.assertEqual(len(v1_facts), 3)
        exact_v1 = [fact for fact in v1_facts if fact.accounting == "exact"]
        legacy_v1 = [fact for fact in v1_facts if fact.accounting == "total_only_estimate"]
        self.assertEqual(len(exact_v1), 2)
        self.assertEqual(len(legacy_v1), 1)
        self.assertEqual(legacy_v1[0].total_only_tokens, 77)

    def test_grok_unified_corrupt_file_isolated_and_preserves_existing_events(self):
        good = self._write_grok_host_usage(
            self.root,
            "session-good",
            [{"turnId": "turn-a", "endedAt": "2030-01-01T12:00:00Z",
              "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}}}],
        )
        mismatched = self._write_grok_host_usage(
            self.root,
            "session-bad",
            [{"turnId": "turn-b", "endedAt": "2030-01-01T12:05:00Z",
              "modelUsage": {"grok-4": {"inputTokens": 50, "outputTokens": 10}}}],
        )
        with Local(self.root / "probe.sqlite3.v2") as local:
            first = self.scan(v2=True, local=local)
            self.assertEqual(first.statuses["grok"], "ok")
            self.assertEqual(local.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

            # Corrupt session-bad (mismatched sessionId) — sibling still scans and existing events stay.
            mismatched.write_text(json.dumps({"sessionId": "wrong-id", "turns": []}), encoding="utf-8")
            second = self.scan(v2=True, local=local)
            self.assertEqual(second.statuses["grok"], "error")
            self.assertEqual(second.incomplete_sources["grok"], 1)
            self.assertEqual(len(second.facts), 1)
            self.assertEqual(local.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
        self.assertTrue(good.is_file())

    def test_antigravity_three_clocks_output_cache_dedup_and_corrupt_isolation(self):
        def agy_blob(
            *,
            fresh: int,
            output: int,
            cache: int,
            reasoning: int,
            visible: int,
            request_id: str,
            absolute: int | None = None,
            relative_ms: int | None = None,
            step_id: str | None = None,
            model_msg_id: str | None = None,
            model_21: str | None = None,
            model_enum: str | None = None,
            model_19: str | None = None,
        ) -> bytes:
            usage_parts = [f(2, fresh), f(5, cache), f(9, reasoning), f(10, visible), f(11, request_id)]
            if output:
                usage_parts.append(f(3, output))
            if model_msg_id:
                usage_parts.append(f(7, model_msg_id))
            when = b""
            if absolute is not None:
                when += f(4, f(1, absolute))
            if relative_ms is not None:
                when += f(10, f(1, relative_ms) if relative_ms else b"")
            outer = f(4, b"".join(usage_parts)) + f(9, when)
            if model_21:
                outer += f(21, model_21)
            if model_enum:
                outer += f(20, f(1, "model_enum") + f(2, model_enum))
            if model_19:
                outer += f(19, model_19)
            blob = f(1, outer)
            if step_id:
                blob += f(4, step_id)
            return blob

        cli_dir = self.root / ".gemini/antigravity-cli/conversations"
        ide_dir = self.root / ".gemini/antigravity/conversations"
        cli_dir.mkdir(parents=True)
        ide_dir.mkdir(parents=True)

        db_path = cli_dir / "conv-clocks.db"
        with closing(sqlite3.connect(db_path)) as db, db:
            db.executescript("""
                CREATE TABLE gen_metadata(idx INTEGER, data BLOB);
                CREATE TABLE trajectory_metadata_blob(id INTEGER, data BLOB);
                CREATE TABLE steps(metadata BLOB);
            """)
            db.execute("INSERT INTO trajectory_metadata_blob VALUES (1, ?)", (f(2, f(1, EPOCH)),))
            # Unique step clock + ambiguous step clock (conflicting timestamps must fall back to relative).
            db.executemany("INSERT INTO steps VALUES (?)", [
                (f(1, f(1, EPOCH + 30)) + f(12, "step-ok") + f(9, f(7, "msg-ok")),),
                (f(1, f(1, EPOCH + 40)) + f(12, "step-amb") + f(9, f(7, "msg-amb")),),
                (f(1, f(1, EPOCH + 41)) + f(12, "step-amb") + f(9, f(7, "msg-amb")),),
            ])
            db.executemany("INSERT INTO gen_metadata VALUES (?, ?)", [
                # 1. Absolute clock, explicit field 3 output, cache=100, model field 21
                (0, agy_blob(fresh=10, output=15, cache=100, reasoning=6, visible=9,
                             request_id="req-abs", absolute=EPOCH + 10, model_21="Gemini Pro")),
                # 2. Step clock, missing field 3 -> fallback to reasoning(4)+visible(7)=11, cache=0 (non-monotonic!)
                (1, agy_blob(fresh=20, output=0, cache=0, reasoning=4, visible=7,
                             request_id="req-step", relative_ms=9000, step_id="step-ok", model_msg_id="msg-ok",
                             model_enum="MODEL_PLACEHOLDER_M1", model_19="gemini-default")),
                # 3. Relative clock (ambiguous step ignored -> base + 5000ms), cache=45, model field 19
                (2, agy_blob(fresh=30, output=25, cache=45, reasoning=10, visible=15,
                             request_id="req-rel", relative_ms=5000, step_id="step-amb", model_msg_id="msg-amb",
                             model_19="gemini-3-flash")),
                # 4. Duplicate request_id within file -> replaces earlier req-abs
                (3, agy_blob(fresh=12, output=18, cache=95, reasoning=7, visible=11,
                             request_id="req-abs", absolute=EPOCH + 10, model_21="Gemini Pro")),
            ])

        sibling_db = ide_dir / "conv-sibling.db"
        with closing(sqlite3.connect(sibling_db)) as db, db:
            db.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
            db.execute("INSERT INTO gen_metadata VALUES (0, ?)", (
                agy_blob(fresh=5, output=8, cache=12, reasoning=3, visible=5,
                         request_id="req-sib", absolute=EPOCH + 60),
            ))

        with Local(self.root / "probe.sqlite3.v2") as local:
            state = ProbeState(str(self.root / "probe.sqlite3"))
            self.addCleanup(state.close)
            v2_res = self.scan(v2=True, local=local)
            v1_res = UsageScanner(
                self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
            ).scan()
            state.record_facts(v1_res.facts)

            self.assertEqual(v2_res.statuses["antigravity"], "ok")
            self.assertEqual(v1_res.statuses["antigravity"], "ok")
            self.assertEqual(len(v2_res.facts), 4)
            self.assertEqual(len(v1_res.facts), 4)

            by_model = {fact.model: fact for fact in v2_res.facts}
            self.assertEqual(
                (by_model["Gemini Pro"].occurred_at, by_model["Gemini Pro"].input_tokens,
                 by_model["Gemini Pro"].output_tokens, by_model["Gemini Pro"].cache_read_tokens),
                ("2030-01-01T12:00:10Z", 12, 18, 95),
            )
            self.assertEqual(
                (by_model["gemini-default"].occurred_at, by_model["gemini-default"].input_tokens,
                 by_model["gemini-default"].output_tokens, by_model["gemini-default"].cache_read_tokens),
                ("2030-01-01T12:00:30Z", 20, 11, 0),
            )
            self.assertEqual(
                (by_model["gemini-3-flash"].occurred_at, by_model["gemini-3-flash"].input_tokens,
                 by_model["gemini-3-flash"].output_tokens, by_model["gemini-3-flash"].cache_read_tokens),
                ("2030-01-01T12:00:05Z", 30, 25, 45),
            )
            self.assertEqual(
                (by_model["antigravity-default"].occurred_at, by_model["antigravity-default"].output_tokens,
                 by_model["antigravity-default"].cache_read_tokens),
                ("2030-01-01T12:01:00Z", 8, 12),
            )
            # In v1, missing field 3 fallback must zero reasoning/tool so it is never double-counted.
            v1_step = next(f for f in v1_res.facts if f.model == "gemini-default")
            self.assertEqual((v1_step.output_tokens, v1_step.reasoning_tokens, v1_step.tool_tokens), (11, 0, 0))

            # Corrupt sibling_db -> conv-clocks.db still scans, existing data in v1 and v2 is not reset.
            sibling_db.write_bytes(b"corrupt-sqlite-image")
            v2_after = self.scan(v2=True, local=local)
            v1_after = UsageScanner(
                self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
            ).scan()
            self.assertEqual(v2_after.statuses["antigravity"], "error")
            self.assertEqual(v1_after.statuses["antigravity"], "error")
            self.assertEqual(len(v2_after.facts), 3)
            self.assertEqual(len(v1_after.facts), 3)
            self.assertEqual(local.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 4)
            self.assertEqual(state.connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 4)

    def test_non_root_home_directory_and_profile_discover_both_sources(self):
        from vibebar_probe.cli import parse_arguments

        non_root_home = self.root / "home/example-user"
        state_dir = self.root / "var/lib/vibebar-probe/profiles/workstation"
        state_dir.mkdir(parents=True)
        self._write_grok_host_usage(
            non_root_home,
            "session-nonroot",
            [{"turnId": "turn-nr", "endedAt": "2030-01-01T12:00:00Z",
              "modelUsage": {"grok-4": {"inputTokens": 80, "outputTokens": 20, "modelCalls": 2}}}],
        )
        agy_dir = non_root_home / ".gemini/antigravity-cli/conversations"
        agy_dir.mkdir(parents=True)
        with closing(sqlite3.connect(agy_dir / "nonroot.db")) as db, db:
            db.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
            db.execute("INSERT INTO gen_metadata VALUES (0, ?)", (turn(absolute=EPOCH, output=9),))

        # Verify profile path resolution and state-directory guard for the new source root.
        parsed = parse_arguments(["--profile", "workstation", "status"])
        self.assertIn("/profiles/workstation/", parsed.state)
        with self.assertRaises(ValueError):
            validate_state_directory(non_root_home / ".grok/agent-host/sessions/state", non_root_home)

        non_root_config = SimpleNamespace(home_directory=str(non_root_home), codex_service_tier=None)
        for v2 in (False, True):
            with self.subTest(v2=v2):
                res = UsageScanner(
                    non_root_config, bytes(32), lambda _: 1, v2=v2, state_directory=state_dir
                ).scan()
                self.assertEqual(res.statuses["grok"], "ok")
                self.assertEqual(res.statuses["antigravity"], "ok")
                tools = {fact.tool for fact in res.facts}
                self.assertEqual(tools, {"grok", "antigravity"})

    def test_grok_unified_portable_id_matches_mac_fixed_vectors(self):
        # Fixed vectors from VibeBarCoreTests/Fixtures/device-sync-v2/usage.json.
        self._write_grok_host_usage(
            self.root,
            "session-vectors",
            [
                {
                    "turnId": "synthetic-event",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {
                        "synthetic-model": {"outputTokens": 1},
                        "model-b": {"outputTokens": 1},
                    },
                }
            ],
        )
        facts = {fact.model: fact.portable_id for fact in self.scan(v2=True).facts if fact.tool == "grok"}
        self.assertEqual(
            facts,
            {
                "synthetic-model": "_cZqiQlIgKCN5WLiflaxtqgBGTsXGk-YYfRaPyvOL88",
                "model-b": "AFj5zvXAhTzPshU2LZasy113QHH77YSTnc_C_Wtb9K8",
            },
        )

    @staticmethod
    def _write_grok_v1_legacy_turn(home, session_id):
        path = home / ".grok/sessions" / session_id / "updates.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "_meta": {"totalTokens": 17, "agentTimestampMs": EPOCH * 1000},
            "params": {
                "sessionId": session_id,
                "update": {
                    "sessionUpdate": "turn_completed",
                    "usage": {"modelUsage": {"grok-4": {"inputTokens": 13, "outputTokens": 4}}},
                },
            },
        }) + "\n", encoding="utf-8")
        return path

    def _scan_v1_grok_state(self, state):
        return UsageScanner(self.config, bytes(32), state.register_source,
                            state_directory=self.root).scan()

    def _write_grok_v1_unified_turn(self, session_id):
        return self._write_grok_host_usage(self.root, session_id, [{
            "turnId": "shared-turn-" + session_id,
            "endedAt": "2030-01-01T12:00:00Z",
            "modelUsage": {"grok-4": {"inputTokens": 13, "outputTokens": 4}},
        }])

    def _register_detached_grok_source(self, state, evidence, observed_at=EPOCH):
        legacy = self._write_grok_v1_legacy_turn(self.root, "example/detached-legacy")
        source = _observation("grok", legacy, bytes(32))
        state.register_source(source, observed_at=observed_at)
        if evidence == "retained":
            state.record_facts([UsageFact(
                source.source_key, 1, "a" * 43, "grok", "2030-01-01T12:00:00Z",
                "2030-01-01T12:00:00Z", None, total_only_tokens=17,
            )])
        elif evidence == "pruned":
            with state.connection:
                state.connection.execute(
                    "INSERT INTO grok_v1_pruned_usage_sources VALUES(?)", (source.source_key,)
                )
        legacy.unlink()

    def test_v1_grok_detached_usage_allows_unrelated_newer_unified_sessions(self):
        for evidence in ("retained", "pruned"):
            with self.subTest(evidence=evidence), closing(ProbeState(str(self.root / (evidence + ".sqlite3")))) as state:
                self._register_detached_grok_source(state, evidence)
                for sid, ended in (
                    ("before", "2030-01-01T11:59:59Z"),
                    ("equal", "2030-01-01T12:00:00Z"),
                    ("after", "2030-01-01T12:00:00.001Z"),
                    ("meta-earlier", "2030-01-01T12:05:00Z"),
                    ("usage-root-earlier", "2030-01-01T12:05:00Z"),
                ):
                    extra = {"createdAt": "2030-01-01T11:00:00Z"} if sid == "usage-root-earlier" else None
                    path = self._write_grok_host_usage(self.root, sid, [{
                        "turnId": sid + "-turn", "endedAt": ended,
                        "modelUsage": {"grok-4": {"inputTokens": 13}},
                    }], extra=extra)
                    if sid == "meta-earlier":
                        path.with_name("meta.json").write_text(
                            json.dumps({"sessionId": sid, "createdAt": "2030-01-01T11:00:00Z"}),
                            encoding="utf-8",
                        )
                self._write_grok_host_usage(self.root, "no-time", [])
                scan = self._scan_v1_grok_state(state)
                self.assertEqual([fact.grok_v1_owner for fact in scan.facts], [
                    (opaque_key(bytes(32), "grok-v1-session", "after"), "unified"),
                ])
                self.assertEqual(
                    scan.grok_v1_withheld,
                    {"unattached_legacy_possible_match": 4, "unattached_legacy_unknown_creation": 1},
                )

    def test_v1_grok_detached_usage_does_not_interrupt_fact_backed_owners(self):
        self._write_grok_v1_legacy_turn(self.root, "already-legacy")
        self._write_grok_v1_unified_turn("already-unified")
        with closing(ProbeState(str(self.root / "probe.sqlite3"))) as state:
            self.assertEqual(state.record_facts(self._scan_v1_grok_state(state).facts), 2)
            self._register_detached_grok_source(state, "retained")
            scan = self._scan_v1_grok_state(state)
            self.assertCountEqual([fact.grok_v1_owner[1] for fact in scan.facts], ["legacy", "unified"])
            self.assertEqual(scan.incomplete_sources["grok"], 0)

    def test_v1_grok_detached_registration_without_usage_does_not_block_unified(self):
        self._write_grok_v1_unified_turn("unrelated")
        with closing(ProbeState(str(self.root / "probe.sqlite3"))) as state:
            self._register_detached_grok_source(state, None)
            scan = self._scan_v1_grok_state(state)
            self.assertEqual([fact.grok_v1_owner[1] for fact in scan.facts], ["unified"])
            self.assertEqual(scan.incomplete_sources["grok"], 0)

    def test_v1_grok_status_reports_withheld_counts_and_clears_after_scan(self):
        db_path = str(self.root / "probe.sqlite3")
        path = self._write_grok_v1_unified_turn("private-synthetic-session")
        args = SimpleNamespace(command="status", state=db_path,
                               config=str(self.root / "config.json"), identity="unused")
        self.config.replay_days = 14
        self.config.core_epoch = 1

        def status():
            output = StringIO()
            with patch.object(cli, "parse_arguments", return_value=args), redirect_stdout(output):
                cli.main()
            return json.loads(output.getvalue())

        with closing(ProbeState(db_path)) as state:
            self._register_detached_grok_source(state, "pruned")
            with (
                patch.object(cli, "load_identity", return_value=SimpleNamespace(identifier_secret=bytes(32))),
                patch.object(state, "enqueue", return_value=None),
                self.assertLogs("vibebar_probe.scanner", level="WARNING") as diagnostic,
            ):
                cli._cycle(self.config, args.identity, state)
            self.assertEqual(status()["grok_v1_withheld"], {"unattached_legacy_possible_match": 1})
            self.assertEqual(len(diagnostic.output), 1)
            self.assertIn("unattached_legacy_possible_match", diagnostic.output[0])
            self.assertNotIn(path.parent.name, diagnostic.output[0])
            self.assertNotIn(str(self.root), diagnostic.output[0])
            path.unlink()
            with (
                patch.object(cli, "load_identity", return_value=SimpleNamespace(identifier_secret=bytes(32))),
                patch.object(state, "enqueue", return_value=None),
            ):
                cli._cycle(self.config, args.identity, state)
            self.assertEqual(status()["grok_v1_withheld"], {})

    def test_v1_grok_ownership_decision_matrix(self):
        # Expand the table's legacy and existing-pin equivalence classes.
        legacy_cases = (
            ("unregistered", "none", True, False),
            ("unregistered_absent", "none", False, False),
            ("registered_empty", "empty", True, False),
            ("registered_usage", "file", True, False),
            ("nested_registered_usage", "file", True, True),
            ("retained_direct", "retained", True, False),
            ("retained_nested", "retained", True, True),
            ("retained_deleted_direct", "retained", False, False),
            ("retained_deleted_nested", "retained", False, True),
            ("pruned_direct", "pruned", True, False),
            ("pruned_nested", "pruned", True, True),
            ("pruned_deleted_direct", "pruned", False, False),
            ("pruned_deleted_nested", "pruned", False, True),
            ("unverified_deleted_direct", "empty", False, False),
            ("unverified_deleted_nested", "empty", False, True),
            ("unindexed_deleted_nested", "orphan", False, True),
        )
        unified_cases = ("absent", "empty", "partial", "usage", "duplicate")
        pins = (None, ("legacy", 0), ("unified", 0), ("legacy", 1), ("unified", 1))
        sid = "matrix-session"
        donor = "donor-session"
        secret = bytes(32)
        session_key = opaque_key(secret, "grok-v1-session", sid)
        turn = {
            "turnId": "matrix-turn", "endedAt": "2030-01-01T12:00:00Z",
            "modelUsage": {"grok-4": {"inputTokens": 13, "outputTokens": 4}},
        }
        for (case, evidence, present, nested), unified, pin in product(legacy_cases, unified_cases, pins):
            with self.subTest(legacy=case, unified=unified, pin=pin):
                with tempfile.TemporaryDirectory(dir=self.root) as temp:
                    home = Path(temp)
                    config = SimpleNamespace(home_directory=temp, codex_service_tier=None)
                    path = self._write_grok_v1_legacy_turn(home, ("example/" if nested else "") + sid)
                    if evidence == "empty":
                        path.write_text('{"_meta":{"totalTokens":0}}\n', encoding="utf-8")
                    source = _observation("grok", path, secret)
                    host = None
                    if unified != "absent":
                        turns = {
                            "empty": [],
                            "partial": [turn, {**turn, "turnId": "invalid", "modelUsage": []}],
                            "usage": [turn],
                            "duplicate": [turn],
                        }[unified]
                        host = self._write_grok_host_usage(home, sid, turns)
                    if unified == "duplicate":
                        self._write_grok_host_usage(home, donor, [turn])

                    with closing(ProbeState(str(home / "probe.sqlite3"))) as state:
                        if evidence != "none":
                            state.register_source(source, observed_at=EPOCH)
                        if evidence == "retained":
                            state.record_facts([UsageFact(
                                source.source_key, 1, "a" * 43, "grok", "2030-01-01T12:00:00Z",
                                "2030-01-01T12:00:00Z", None, total_only_tokens=17,
                            )])
                        if evidence in ("pruned", "orphan"):
                            state.connection.execute(
                                "INSERT INTO grok_v1_pruned_usage_sources VALUES(?)", (source.source_key,)
                            )
                        if not present:
                            if nested and evidence != "orphan":
                                state.index_grok_v1_sources({source.source_key: (session_key, "legacy")}, {})
                            path.unlink()
                        if unified == "duplicate":
                            state.connection.execute(
                                "INSERT INTO grok_v1_sessions VALUES (?, 'unified', 1)",
                                (opaque_key(secret, "grok-v1-session", donor),),
                            )
                        if pin is not None:
                            state.connection.execute(
                                "INSERT INTO grok_v1_sessions VALUES (?, ?, ?)", (session_key, *pin)
                            )
                        state.connection.commit()

                        scanner = UsageScanner(config, secret, state.register_source, state_directory=home)
                        with (
                            patch.object(scanner, "_grok_ownership_key",
                                         side_effect=lambda path, *_: path.parent.name != donor),
                            patch("vibebar_probe.scanner.logger.warning") as warning,
                        ):
                            scan = scanner.scan()
                        session_facts = [fact for fact in scan.facts
                                         if fact.grok_v1_owner and fact.grok_v1_owner[0] == session_key]
                        observed_paths = {Path(item.path).resolve() for item in scan.sources
                                          if Path(item.path).parent.name == sid}

                        backed = pin[0] if pin and pin[1] else None
                        durable_legacy = evidence in ("retained", "pruned")
                        legacy_has_usage = evidence != "empty" and present
                        blocked = not present and (evidence == "empty" or (evidence == "orphan" and backed is None))
                        # Weak file evidence is considered when the formats compete.
                        competing_legacy = durable_legacy or (evidence == "file" and host is not None)
                        if not present and host is None:
                            self.assertEqual(observed_paths, set())
                            self.assertEqual(session_facts, [])
                            expected_pin = pin
                        elif backed == "unified" and (competing_legacy or blocked):
                            self.assertEqual(observed_paths, set())
                            self.assertEqual(session_facts, [])
                            self.assertTrue(warning.called)
                            expected_pin = ("unified", 1)
                        elif backed == "unified":
                            self.assertEqual(observed_paths, {host.resolve()} if unified in ("usage", "duplicate") else set())
                            self.assertEqual([fact.grok_v1_owner[1] for fact in session_facts],
                                             ["unified"] if unified == "usage" else [])
                            expected_pin = ("unified", 1)
                        elif backed == "legacy" or competing_legacy or blocked:
                            self.assertEqual(observed_paths, {path.resolve()} if present else set())
                            self.assertEqual([fact.grok_v1_owner[1] for fact in session_facts],
                                             ["legacy"] if legacy_has_usage else [])
                            if blocked and backed is None and host is not None:
                                self.assertTrue(warning.called)
                            expected_pin = ("legacy", 1) if (
                                backed == "legacy" or durable_legacy or legacy_has_usage
                            ) else pin
                        else:
                            if unified == "usage" or (unified == "partial" and not present):
                                self.assertEqual(observed_paths, {host.resolve()})
                                self.assertEqual([fact.grok_v1_owner[1] for fact in session_facts], ["unified"])
                                expected_pin = ("unified", 1)
                            else:
                                expected_paths = {path.resolve()} if present else set()
                                if unified == "duplicate" or (unified == "empty" and not present):
                                    expected_paths.add(host.resolve())
                                self.assertEqual(observed_paths, expected_paths)
                                self.assertEqual([fact.grok_v1_owner[1] for fact in session_facts],
                                                 ["legacy"] if legacy_has_usage else [])
                                expected_pin = ("legacy", 1) if legacy_has_usage else pin
                        state.record_facts(scan.facts)
                        saved = state.connection.execute(
                            "SELECT kind, fact_backed FROM grok_v1_sessions WHERE session_key = ?",
                            (session_key,),
                        ).fetchone()
                        self.assertEqual(tuple(saved) if saved is not None else None, expected_pin)

    def test_v1_grok_conflicting_legacy_file_does_not_pin_inferred_unified_owner(self):
        sid = "conflicting-session"
        legacy = self._write_grok_v1_legacy_turn(self.root, sid)
        host = self._write_grok_v1_unified_turn(sid)
        with closing(ProbeState(str(self.root / "probe.sqlite3"))) as state:
            for path in (legacy, host):
                state.register_source(_observation("grok", path, bytes(32)))
            state.record_facts([UsageFact(
                _observation("grok", host, bytes(32)).source_key, 1, "a" * 43,
                "grok", "2030-01-01T12:00:00Z", "2030-01-01T12:00:00Z", None,
                input_tokens=13, output_tokens=4,
            )])
            with self.assertLogs("vibebar_probe.scanner", level="WARNING") as diagnostic:
                scan = self._scan_v1_grok_state(state)
            self.assertIn("conflict", diagnostic.output[0])
            self.assertFalse(scan.facts)
            self.assertFalse(scan.sources)
            self.assertEqual(state.connection.execute("SELECT COUNT(*) FROM grok_v1_sessions").fetchone()[0], 0)

    def test_v2_grok_ignores_v1_detached_ownership_and_retires_nested_legacy(self):
        path = self._write_grok_v1_legacy_turn(self.root, "example/v2-owned")
        with closing(ProbeState(str(self.root / "probe.sqlite3"))) as state:
            old = self._write_grok_v1_legacy_turn(self.root, "example/detached-old")
            source = _observation("grok", old, bytes(32))
            state.register_source(source, observed_at=EPOCH)
            with state.connection:
                state.connection.execute(
                    "INSERT INTO grok_v1_pruned_usage_sources VALUES(?)", (source.source_key,)
                )
            old.unlink()
            host = self._write_grok_v1_unified_turn("v2-owned")
            old_v1 = self._scan_v1_grok_state(state)
            self.assertTrue(all(fact.total_only_tokens is not None for fact in old_v1.facts))
            with patch.object(state, "index_grok_v1_sources", side_effect=AssertionError("v1 lookup in v2")):
                plan = UsageScanner(self.config, bytes(32), state.register_source,
                                    v2=True, state_directory=self.root).scan()
            self.assertEqual([fact.total_only_tokens for fact in plan.facts], [None])
            self.assertEqual([Path(source.path).resolve() for source in plan.sources], [host.resolve()])
            self.assertIn(_observation("grok", path, bytes(32)).source_key, plan.sources[0].retires)

    def test_v1_grok_deleted_unindexed_nested_usage_never_switches_to_unified(self):
        for pruned in (False, True):
            with self.subTest(pruned=pruned), tempfile.TemporaryDirectory(dir=self.root) as temp:
                home = Path(temp)
                config = SimpleNamespace(home_directory=temp, codex_service_tier=None)
                path = self._write_grok_v1_legacy_turn(home, "example/detached")
                with closing(ProbeState(str(home / "probe.sqlite3"))) as state:
                    # Build a pre-upgrade source row without any session index.
                    source = _observation("grok", path, bytes(32))
                    state.register_source(source, observed_at=EPOCH)
                    if pruned:
                        state.connection.execute(
                            "INSERT INTO grok_v1_pruned_usage_sources VALUES(?)", (source.source_key,)
                        )
                    else:
                        state.record_facts([UsageFact(
                            source.source_key, 1, "a" * 43, "grok", "2030-01-01T12:00:00Z",
                            "2030-01-01T12:00:00Z", None, total_only_tokens=17,
                        )])
                    state.connection.commit()
                    path.unlink()
                    self._write_grok_host_usage(home, "detached", [{
                        "turnId": "detached-turn", "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 13, "outputTokens": 4}},
                    }])
                    scan = UsageScanner(config, bytes(32), state.register_source,
                                        state_directory=home).scan()
                    self.assertFalse(scan.facts)
                    self.assertEqual(scan.incomplete_sources["grok"], 1)

    def test_v1_grok_legacy_precheck_rereads_replaced_or_truncated_file(self):
        for change, expected, generation in (("replace", [23], 2), ("truncate", [], 2), ("rewrite", [23], 1)):
            with self.subTest(change=change), tempfile.TemporaryDirectory(dir=self.root) as temp:
                home = Path(temp)
                config = SimpleNamespace(home_directory=temp, codex_service_tier=None)
                path = self._write_grok_v1_legacy_turn(home, "racing-session")
                with closing(ProbeState(str(home / "probe.sqlite3"))) as state:
                    state.register_source(_observation("grok", path, bytes(32)))
                    self._write_grok_host_usage(home, "racing-session", [{
                        "turnId": "racing-turn", "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 13, "outputTokens": 4}},
                    }])
                    scanner = UsageScanner(config, bytes(32), state.register_source, state_directory=home)
                    original = scanner._scan_one_grok_legacy_v1

                    def change_after_precheck(*args, **kwargs):
                        if change == "replace":
                            replacement = path.with_suffix(".replacement")
                            replacement.write_text(path.read_text().replace('"totalTokens": 17', '"totalTokens": 23'))
                            replacement.replace(path)
                        elif change == "truncate":
                            path.write_text("")
                        else:
                            path.write_text(path.read_text().replace('"totalTokens": 17', '"totalTokens": 23'))
                        return original(*args, **kwargs)

                    with patch.object(scanner, "_scan_one_grok_legacy_v1", side_effect=change_after_precheck):
                        scan = scanner.scan()
                    self.assertEqual([fact.total_only_tokens for fact in scan.facts], expected)
                    self.assertTrue(all(fact.source_generation == generation for fact in scan.facts))
                    self.assertEqual(state.connection.execute(
                        "SELECT generation FROM sources WHERE source_key = ?",
                        (_observation("grok", path, bytes(32)).source_key,),
                    ).fetchone()[0], generation)

    def test_v1_grok_finds_retained_usage_at_nested_legacy_path(self):
        session_id = "nested-session"
        self._write_grok_v1_legacy_turn(self.root, "example/" + session_id)
        db_path = str(self.root / "probe.sqlite3")
        with closing(ProbeState(db_path)) as state:
            first = self._scan_v1_grok_state(state)
            state.record_facts([replace(first.facts[0], grok_v1_owner=None)])
        self._write_grok_v1_unified_turn(session_id)
        with closing(ProbeState(db_path)) as state:
            after = self._scan_v1_grok_state(state)
            self.assertEqual([fact.event_key for fact in after.facts], [first.facts[0].event_key])
            self.assertEqual(state.record_facts(after.facts), 0)
            self.assertEqual(state.status()["unbatched_operations"], 1)

    def test_v1_grok_prune_preserves_preupgrade_usage_evidence(self):
        session_id = "pruned-session"
        legacy = self._write_grok_v1_legacy_turn(self.root, session_id)
        db_path = str(self.root / "probe.sqlite3")
        with closing(ProbeState(db_path)) as state:
            scan = self._scan_v1_grok_state(state)
            # Model a 0.3.0 upsert already delivered and eligible for pruning.
            state.record_facts([replace(scan.facts[0], grok_v1_owner=None)])
            with state.connection:
                state.connection.execute(
                    """INSERT INTO outbox(sequence, envelope_json, created_at, delivered_at,
                                          attempts, next_attempt_at)
                       VALUES (1, '{}', ?, ?, 0, 0)""",
                    (EPOCH, EPOCH),
                )
                state.connection.execute("UPDATE operations SET queued_sequence = 1")
            self.assertEqual(state.prune(1, now=4_102_444_800), {"outbox": 1, "operations": 1})
        legacy.unlink()
        self._write_grok_v1_unified_turn(session_id)
        with closing(ProbeState(db_path)) as state:
            after = self._scan_v1_grok_state(state)
            self.assertFalse(after.facts)
            self.assertEqual(state.grok_v1_session_kind(
                opaque_key(bytes(32), "grok-v1-session", session_id)
            ), "legacy")

    def test_v1_grok_recovers_already_pruned_usage_but_ignores_empty_registration(self):
        used = self._write_grok_v1_legacy_turn(self.root, "used-session")
        empty = self._write_grok_v1_legacy_turn(self.root, "empty-session")
        empty.write_text('{"_meta":{"totalTokens":0}}\n', encoding="utf-8")
        db_path = str(self.root / "probe.sqlite3")
        with closing(ProbeState(db_path)) as state:
            before = self._scan_v1_grok_state(state)
            self.assertCountEqual([Path(source.path) for source in before.sources], [empty.resolve(), used.resolve()])
            self.assertEqual(len(before.facts), 1)
            state.record_facts([replace(before.facts[0], grok_v1_owner=None)])
            # Simulate the old pruner, which kept registrations but no evidence.
            with state.connection:
                state.connection.execute("DELETE FROM operations")
        self._write_grok_v1_unified_turn("used-session")
        self._write_grok_v1_unified_turn("empty-session")
        with closing(ProbeState(db_path)) as state:
            after = self._scan_v1_grok_state(state)
            self.assertCountEqual([fact.grok_v1_owner for fact in after.facts], [
                (opaque_key(bytes(32), "grok-v1-session", "used-session"), "legacy"),
                (opaque_key(bytes(32), "grok-v1-session", "empty-session"), "unified"),
            ])
            self.assertEqual(state.record_facts(after.facts), 2)
            self.assertEqual(state.record_facts(self._scan_v1_grok_state(state).facts), 0)

    def test_v1_grok_registration_without_usage_does_not_own_session(self):
        db_path = str(self.root / "probe.sqlite3")
        for suffix, turns in (
            ("empty", []),
            ("incomplete", [{"turnId": "missing-usage", "endedAt": "2030-01-01T12:00:00Z",
                             "modelUsage": []}]),
        ):
            with self.subTest(suffix=suffix):
                session_id = "session-" + suffix
                host_path = self._write_grok_host_usage(self.root, session_id, turns)
                with closing(ProbeState(db_path)) as state:
                    scan = UsageScanner(self.config, bytes(32), state.register_source,
                                        state_directory=self.root).scan()
                    self.assertFalse(scan.facts)
                    self.assertTrue(state.has_source(scan.sources[0].source_key))
                    if suffix == "incomplete":
                        state.connection.executescript("""
                            DROP TABLE grok_v1_sessions;
                            CREATE TABLE grok_v1_sessions (
                                session_key TEXT PRIMARY KEY, kind TEXT NOT NULL
                            );
                        """)
                        with state.connection:
                            state.connection.execute(
                                "INSERT INTO grok_v1_sessions VALUES (?, 'unified')",
                                (opaque_key(bytes(32), "grok-v1-session", session_id),),
                            )
                legacy_path = self._write_grok_v1_legacy_turn(self.root, session_id)
                with closing(ProbeState(db_path)) as state:
                    scan = UsageScanner(self.config, bytes(32), state.register_source,
                                        state_directory=self.root).scan()
                    state.record_facts(scan.facts)
                    self.assertEqual([(fact.total_only_tokens or fact.input_tokens) for fact in scan.facts], [17])
                host_path.unlink()
                legacy_path.unlink()

    def test_v1_grok_fully_deduplicated_unified_source_leaves_legacy_eligible(self):
        turns = [{
            "turnId": "shared-turn",
            "endedAt": "2030-01-01T12:00:00Z",
            "modelUsage": {"grok-4": {"inputTokens": 7, "outputTokens": 2}},
        }]
        self._write_grok_host_usage(self.root, "first-session", turns)
        self._write_grok_host_usage(self.root, "second-session", turns)
        with closing(ProbeState(str(self.root / "probe.sqlite3"))) as state:
            def scan():
                return UsageScanner(self.config, bytes(32), state.register_source,
                                    state_directory=self.root).scan()

            before = scan()
            self.assertEqual(state.record_facts(before.facts), 1)
            duplicate = next(source for source in before.sources
                             if source.source_key != before.facts[0].source_key)
            self._write_grok_v1_legacy_turn(self.root, Path(duplicate.path).parent.name)
            for expected_changes in (1, 0):
                after = scan()
                self.assertCountEqual([(fact.total_only_tokens or fact.input_tokens) for fact in after.facts], [7, 17])
                self.assertEqual(state.record_facts(after.facts), expected_changes)

    def test_v1_grok_fact_write_failure_rolls_back_ownership_and_retries(self):
        for failing_format in ("unified", "legacy"):
            with self.subTest(failing_format=failing_format), tempfile.TemporaryDirectory(dir=self.root) as temp:
                home = Path(temp)
                config = SimpleNamespace(home_directory=temp, codex_service_tier=None)
                db_path = str(home / "probe.sqlite3")
                session_id = "changing-session"
                other_session = "other-unified-session"
                turns = [{
                    "turnId": "first-turn",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 7, "outputTokens": 2}},
                }]
                if failing_format == "unified":
                    source = self._write_grok_host_usage(home, session_id, turns)
                else:
                    source = self._write_grok_v1_legacy_turn(home, session_id)

                with closing(ProbeState(db_path)) as state:
                    # Abort the actual INSERT after scan-time source registration.
                    state.connection.executescript("""
                        CREATE TEMP TRIGGER fail_usage BEFORE INSERT ON operations
                        WHEN NEW.operation_json LIKE '%"op":"usage_upsert"%'
                        BEGIN SELECT RAISE(ABORT, 'injected usage write failure'); END;
                    """)
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "injected usage write failure"):
                        UsageScanner(config, bytes(32), state.register_source,
                                     state_directory=home).scan(consume=state.record_facts)

                with closing(ProbeState(db_path)) as state:
                    self.assertEqual(state.connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)
                    self.assertEqual(state.connection.execute("SELECT COUNT(*) FROM grok_v1_sessions").fetchone()[0], 0)
                    if failing_format == "unified":
                        self._write_grok_host_usage(home, session_id, [])
                        self._write_grok_v1_legacy_turn(home, session_id)
                        self._write_grok_host_usage(home, other_session, turns)
                    else:
                        source.unlink()
                        self._write_grok_host_usage(home, session_id, turns)
                        self._write_grok_v1_legacy_turn(home, "other-legacy-session")
                    for expected_changes in (2, 0):
                        retry = UsageScanner(config, bytes(32), state.register_source,
                                             state_directory=home).scan()
                        self.assertCountEqual([(fact.total_only_tokens or fact.input_tokens) for fact in retry.facts], [7, 17])
                        self.assertEqual(state.record_facts(retry.facts), expected_changes)
                    self.assertEqual(state.connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 2)

    def test_v1_keeps_registered_legacy_grok_session_and_ignores_unified_file(self):
        session_id = "11111111-2222-4333-8444-555555555555"
        legacy_path = self.root / ".grok/sessions" / session_id / "updates.jsonl"
        legacy_path.parent.mkdir(parents=True, exist_ok=True)
        legacy_path.write_text(
            "".join(
                json.dumps(row) + "\n"
                for row in (
                    {
                        "_meta": {"totalTokens": 120, "agentTimestampMs": EPOCH * 1000},
                        "params": {
                            "sessionId": session_id,
                            "_meta": {
                                "agentTimestampMs": EPOCH * 1000,
                                "eventId": "aaaaaaaa-1111-4222-8333-444444444444-0",
                            },
                            "update": {
                                "sessionUpdate": "turn_completed",
                                "usage": {"modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}}},
                            },
                        },
                    },
                    {
                        "_meta": {"totalTokens": 200, "agentTimestampMs": (EPOCH + 60) * 1000},
                        "params": {
                            "sessionId": session_id,
                            "_meta": {
                                "agentTimestampMs": (EPOCH + 60) * 1000,
                                "eventId": "bbbbbbbb-1111-4222-8333-444444444444-1",
                            },
                            "update": {
                                "sessionUpdate": "turn_completed",
                                "usage": {"modelUsage": {"grok-4": {"inputTokens": 60, "outputTokens": 20}}},
                            },
                        },
                    },
                )
            ),
            encoding="utf-8",
        )

        state = ProbeState(str(self.root / "probe.sqlite3"))
        self.addCleanup(state.close)

        # 1. Scan legacy session in v1 and record facts.
        v1_before = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(v1_before.facts)
        legacy_source_key = v1_before.sources[0].source_key
        self.assertEqual(len(v1_before.facts), 2)

        # 2. Unified usage.json appears for the same session id.
        self._write_grok_host_usage(
            self.root,
            session_id,
            [
                {
                    "turnId": "aaaaaaaa-1111-4222-8333-444444444444",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                },
                {
                    "turnId": "turn-bbbbbbbb-1111-4222-8333-444444444444",
                    "endedAt": "2030-01-01T12:01:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 60, "outputTokens": 20}},
                },
            ],
        )

        # 3. Rescan in v1: facts and token total unchanged, no source_reset, generation stays 1.
        for _ in range(2):
            v1_after = UsageScanner(
                self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
            ).scan()
            state.record_facts(v1_after.facts)
            self.assertEqual(v1_after.statuses["grok"], "ok")
            ops = [json.loads(row[0]) for row in state.connection.execute("SELECT operation_json FROM operations")]
            self.assertFalse(any(op["op"] == "source_reset" for op in ops))
            self.assertEqual(len(ops), 2)
            self.assertEqual(
                sum(
                    op["tokens"]["input"] + op["tokens"]["output"] + (op["tokens"]["total_only"] or 0)
                    for op in ops
                ),
                200,
            )
            source_rows = state.connection.execute(
                "SELECT source_key, generation FROM sources"
            ).fetchall()
            self.assertEqual([(row[0], row[1]) for row in source_rows], [(legacy_source_key, 1)])

    def test_v1_collects_unified_only_grok_session(self):
        self._write_grok_host_usage(
            self.root,
            "session-unified-only",
            [
                {
                    "turnId": "turn-u1",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 120, "outputTokens": 30}},
                }
            ],
        )
        state = ProbeState(str(self.root / "probe.sqlite3"))
        self.addCleanup(state.close)
        res = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(res.facts)
        self.assertEqual(res.statuses["grok"], "ok")
        ops = [json.loads(row[0]) for row in state.connection.execute("SELECT operation_json FROM operations")]
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]["op"], "usage_upsert")
        self.assertEqual((ops[0]["tokens"]["input"], ops[0]["tokens"]["output"]), (120, 30))

    def test_v2_grok_session_retirement_survives_moved_legacy_and_unavailable_unified(self):
        for unavailable, prior_ledger in product(("missing", "corrupt"), (False, True)):
            with self.subTest(unavailable=unavailable, prior_ledger=prior_ledger):
                session = f"moved-{unavailable}-{prior_ledger}"
                home = self.root / session
                config = SimpleNamespace(home_directory=str(home), codex_service_tier=None)
                db = home / "probe.v2"

                def scan(local):
                    plan = local.source_plan()
                    result = UsageScanner(config, bytes(32), plan.register, v2=True, state_directory=home).scan()
                    local.ingest(result.facts, "", plan=plan, sources=result.sources)
                    return result

                legacy = self._write_grok_v1_legacy_turn(home, "example/" + session)
                row = json.loads(legacy.read_text())
                row["params"]["_meta"] = {"agentTimestampMs": EPOCH * 1000, "eventId": "old-" + session}
                legacy.write_text(json.dumps(row) + "\n", encoding="utf-8")
                with Local(db) as local:
                    self.assertEqual(len(scan(local).facts), 1)
                    host = self._write_grok_host_usage(home, session, [{
                        "turnId": session + "-new-turn", "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 13, "outputTokens": 4}},
                    }])
                    self.assertEqual(len(scan(local).facts), 1)
                    if prior_ledger:
                        local.db.execute("DROP TABLE IF EXISTS retired_grok_sessions")
                moved = home / ".grok/sessions/archive" / session / legacy.name
                moved.parent.mkdir(parents=True, exist_ok=True)
                legacy.rename(moved)
                if unavailable == "missing":
                    host.unlink()
                else:
                    host.write_text("{corrupt", encoding="utf-8")

                with Local(db) as local:
                    with patch("vibebar_probe.scanner.logger.warning") as diagnosis:
                        result = scan(local)
                    self.assertFalse(result.facts)
                    self.assertEqual(result.statuses["grok"], "error")
                    self.assertIn("retired", repr(diagnosis.call_args_list))
                    self.assertEqual([json.loads(row[0])["in"] for row in local.db.execute(
                        "SELECT body FROM events"
                    )], [13])
                moved.unlink()
                host.unlink(missing_ok=True)

    def test_v2_grok_retires_deleted_nested_source_from_the_ledger(self):
        cases = ((False, False, False), (True, True, False), (True, False, False), (True, False, True))
        for pre_index, include_session, remove_directory in cases:
            with self.subTest(pre_index=pre_index, include_session=include_session, remove_directory=remove_directory):
                session = "migrating-session"
                other_session = "unrelated-session"
                home = self.root / f"{pre_index}-{include_session}-{remove_directory}"
                db = home / "nested-retirement.v2"
                config = SimpleNamespace(home_directory=str(home), codex_service_tier=None)

                def scan(local):
                    plan = local.source_plan()
                    result = UsageScanner(config, bytes(32), plan.register, v2=True, state_directory=home).scan()
                    local.ingest(result.facts, "", plan=plan, sources=result.sources)
                    return result

                def legacy_turn(sid, tokens, *, include_session):
                    path = home / ".grok/sessions/example" / sid / "updates.jsonl"
                    path.parent.mkdir(parents=True, exist_ok=True)
                    params = {
                        "_meta": {"eventId": sid + "-old-turn", "agentTimestampMs": EPOCH * 1000},
                        "update": {
                            "sessionUpdate": "turn_completed",
                            "usage": {"modelUsage": {"grok-4": {"inputTokens": tokens}}},
                        },
                    }
                    if include_session:
                        params["sessionId"] = sid
                    path.write_text(json.dumps({"params": params}) + "\n", encoding="utf-8")
                    return path

                legacy = legacy_turn(session, 100, include_session=include_session)
                other = legacy_turn(other_session, 40, include_session=True)
                legacy_key = _observation("grok", legacy, bytes(32)).source_key
                with Local(db) as local:
                    initial = scan(local)
                    self.assertCountEqual([fact.input_tokens for fact in initial.facts], [100, 40])
                    if pre_index:
                        local.db.execute("DROP TABLE IF EXISTS grok_source_sessions")
                # Keep the deleted inodes alive so this exercises ledger lookup,
                # rather than SourcePlan's replacement handling for a reused inode.
                with legacy.open("rb"), other.open("rb"), Local(db) as local:
                    legacy.unlink()
                    if remove_directory:
                        legacy.parent.rmdir()
                    other.unlink()
                    host = self._write_grok_host_usage(home, session, [{
                        "turnId": session + "-new-turn",
                        "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 100}},
                    }])
                    for _ in range(2):
                        if remove_directory:
                            with self.assertLogs("vibebar_probe.v2.local", level="WARNING") as diagnosis:
                                scan(local)
                            self.assertIn("unresolved Grok v2 legacy source", diagnosis.output[0])
                        else:
                            scan(local)
                        self.assertCountEqual(
                            [json.loads(row[0])["in"] for row in local.db.execute("SELECT body FROM events")],
                            [40, 100, 100] if remove_directory else [40, 100],
                        )
                        retired = local.db.execute(
                            "SELECT 1 FROM retired_sources WHERE path_key = ?", (legacy_key,)
                        ).fetchone()
                        self.assertEqual(retired is not None, not remove_directory)
                host.unlink()

    def test_v2_grok_migration_validates_before_retiring_and_stays_retired(self):
        session_id = "11111111-2222-4333-8444-555555555555"
        legacy_path = self.root / ".grok/sessions" / session_id / "updates.jsonl"
        legacy_path.parent.mkdir(parents=True, exist_ok=True)
        legacy_path.write_text(
            "".join(
                json.dumps(row) + "\n"
                for row in (
                    {
                        "_meta": {"totalTokens": 120, "agentTimestampMs": EPOCH * 1000},
                        "params": {
                            "sessionId": session_id,
                            "_meta": {
                                "agentTimestampMs": EPOCH * 1000,
                                "eventId": "aaaaaaaa-1111-4222-8333-444444444444-0",
                            },
                            "update": {
                                "sessionUpdate": "turn_completed",
                                "usage": {"modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}}},
                            },
                        },
                    },
                    {
                        "_meta": {"totalTokens": 200, "agentTimestampMs": (EPOCH + 60) * 1000},
                        "params": {
                            "sessionId": session_id,
                            "_meta": {
                                "agentTimestampMs": (EPOCH + 60) * 1000,
                                "eventId": "bbbbbbbb-1111-4222-8333-444444444444-1",
                            },
                            "update": {
                                "sessionUpdate": "turn_completed",
                                "usage": {"modelUsage": {"grok-4": {"inputTokens": 60, "outputTokens": 20}}},
                            },
                        },
                    },
                )
            ),
            encoding="utf-8",
        )

        with Local(self.root / "probe.sqlite3.v2") as local:
            # 1. Initial scan before migration: only legacy exists.
            v2_before = self.scan(v2=True, local=local)
            self.assertEqual(v2_before.statuses["grok"], "ok")
            before_events = [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")]
            self.assertEqual(len(before_events), 2)
            self.assertEqual(sum(ev["in"] + ev["out"] for ev in before_events), 200)
            before_sources = local.db.execute("SELECT key, identity, size, generation FROM sources").fetchall()

            # 2. Invalid unified file (out-of-range integer > MAX_SAFE_INTEGER) must NOT retire legacy or mutate state.
            usage_path = self._write_grok_host_usage(
                self.root,
                session_id,
                [
                    {
                        "turnId": "aaaaaaaa-1111-4222-8333-444444444444",
                        "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 10**20, "outputTokens": 20}},
                    }
                ],
            )
            v2_invalid = self.scan(v2=True, local=local)
            self.assertEqual(v2_invalid.statuses["grok"], "error")
            self.assertEqual(v2_invalid.incomplete_sources["grok"], 1)
            self.assertEqual(
                [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")],
                before_events,
            )
            self.assertEqual(
                local.db.execute("SELECT key, identity, size, generation FROM sources").fetchall(),
                before_sources,
            )

            # 3. Valid complete unified file retires legacy and replaces with unified events.
            self._write_grok_host_usage(
                self.root,
                session_id,
                [
                    {
                        "turnId": "aaaaaaaa-1111-4222-8333-444444444444",
                        "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                    },
                    {
                        "turnId": "turn-bbbbbbbb-1111-4222-8333-444444444444",
                        "endedAt": "2030-01-01T12:01:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 60, "outputTokens": 20}},
                    },
                ],
            )
            for _ in range(2):
                v2_after = self.scan(v2=True, local=local)
                self.assertEqual(v2_after.statuses["grok"], "ok")
                v2_events = [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")]
                self.assertEqual(len(v2_events), 2)
                self.assertEqual(sum(ev["in"] + ev["out"] for ev in v2_events), 200)

            # 4. Unified file becomes corrupt: legacy stays retired (no re-ingestion / duplicates).
            usage_path.write_text("{corrupt", encoding="utf-8")
            v2_corrupt = self.scan(v2=True, local=local)
            self.assertEqual(v2_corrupt.statuses["grok"], "error")
            v2_events_corrupt = [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")]
            self.assertEqual(len(v2_events_corrupt), 2)
            self.assertEqual(sum(ev["in"] + ev["out"] for ev in v2_events_corrupt), 200)

            # 5. Unified file disappears: legacy still stays retired (no re-ingestion / duplicates).
            usage_path.unlink()
            self.scan(v2=True, local=local)
            v2_events_missing = [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")]
            self.assertEqual(len(v2_events_missing), 2)
            self.assertEqual(sum(ev["in"] + ev["out"] for ev in v2_events_missing), 200)

            # 6. Unified file recovers with a third turn: updates cleanly while legacy remains retired.
            self._write_grok_host_usage(
                self.root,
                session_id,
                [
                    {
                        "turnId": "aaaaaaaa-1111-4222-8333-444444444444",
                        "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                    },
                    {
                        "turnId": "turn-bbbbbbbb-1111-4222-8333-444444444444",
                        "endedAt": "2030-01-01T12:01:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 60, "outputTokens": 20}},
                    },
                    {
                        "turnId": "turn-cccccccc-1111-4222-8333-444444444444",
                        "endedAt": "2030-01-01T12:02:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 40, "outputTokens": 10}},
                    },
                ],
            )
            v2_recovered = self.scan(v2=True, local=local)
            self.assertEqual(v2_recovered.statuses["grok"], "ok")
            v2_events_recovered = [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")]
            self.assertEqual(len(v2_events_recovered), 3)
            self.assertEqual(sum(ev["in"] + ev["out"] for ev in v2_events_recovered), 250)

    def test_grok_empty_or_incomplete_unified_file_does_not_exclude_legacy(self):
        # 1. Empty unified file (turns=[]) must not exclude legacy session.
        empty_sid = "session-empty-unified"
        empty_legacy = self.root / ".grok/sessions" / empty_sid / "updates.jsonl"
        empty_legacy.parent.mkdir(parents=True, exist_ok=True)
        empty_legacy.write_text(
            json.dumps({
                "_meta": {"totalTokens": 90, "agentTimestampMs": EPOCH * 1000},
                "params": {
                    "sessionId": empty_sid,
                    "_meta": {"agentTimestampMs": EPOCH * 1000, "eventId": "ev-empty-legacy"},
                    "update": {
                        "sessionUpdate": "turn_completed",
                        "usage": {"modelUsage": {"grok-4": {"inputTokens": 70, "outputTokens": 20}}},
                    },
                },
            }) + "\n",
            encoding="utf-8",
        )
        self._write_grok_host_usage(self.root, empty_sid, [])

        # 2. Incomplete unified file (invalid model key alongside a valid turn -> file_complete=False)
        # must not exclude legacy session.
        inc_sid = "session-incomplete-unified"
        inc_legacy = self.root / ".grok/sessions" / inc_sid / "updates.jsonl"
        inc_legacy.parent.mkdir(parents=True, exist_ok=True)
        inc_legacy.write_text(
            json.dumps({
                "_meta": {"totalTokens": 110, "agentTimestampMs": (EPOCH + 60) * 1000},
                "params": {
                    "sessionId": inc_sid,
                    "_meta": {"agentTimestampMs": (EPOCH + 60) * 1000, "eventId": "ev-inc-legacy"},
                    "update": {
                        "sessionUpdate": "turn_completed",
                        "usage": {"modelUsage": {"grok-4": {"inputTokens": 80, "outputTokens": 30}}},
                    },
                },
            }) + "\n",
            encoding="utf-8",
        )
        self._write_grok_host_usage(
            self.root,
            inc_sid,
            [
                {
                    "turnId": "turn-inc-1",
                    "endedAt": "2030-01-01T12:01:00Z",
                    "modelUsage": {
                        "private/repo": {"inputTokens": 50, "outputTokens": 10},
                        "grok-4": {"inputTokens": 80, "outputTokens": 30},
                    },
                }
            ],
        )

        with Local(self.root / "probe.sqlite3.v2") as local:
            v2_res = self.scan(v2=True, local=local)
            v2_events = [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")]
            self.assertEqual(len(v2_events), 2)
            self.assertEqual(sorted((ev["in"], ev["out"]) for ev in v2_events), [(70, 20), (80, 30)])

        v1_res = self.scan(v2=False)
        v1_grok = [fact for fact in v1_res.facts if fact.tool == "grok"]
        self.assertEqual(len(v1_grok), 2)
        self.assertEqual(sorted(fact.total_only_tokens for fact in v1_grok), [90, 110])

    def test_grok_unified_corrupt_or_truncated_does_not_emit_v1_source_reset(self):
        usage_path = self._write_grok_host_usage(
            self.root,
            "session-stable",
            [
                {
                    "turnId": "turn-1",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                }
            ],
        )
        state = ProbeState(str(self.root / "probe.sqlite3"))
        self.addCleanup(state.close)

        first = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(first.facts)
        self.assertEqual(first.statuses["grok"], "ok")
        self.assertEqual(len(first.facts), 1)

        # Truncate in place (size shrinks).
        usage_path.write_text('{"sessionId":"session-stable"', encoding="utf-8")
        truncated = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        self.assertEqual(truncated.statuses["grok"], "error")
        self.assertEqual(truncated.incomplete_sources["grok"], 1)
        ops = [json.loads(row[0]) for row in state.connection.execute("SELECT operation_json FROM operations")]
        self.assertFalse(any(op["op"] == "source_reset" for op in ops))
        self.assertEqual(len(ops), 1)
        self.assertEqual(
            state.connection.execute("SELECT generation FROM sources").fetchone()[0], 1
        )

        # Atomic replacement with bad content (new inode).
        tmp = usage_path.with_name("usage.json.tmp")
        tmp.write_text('{"sessionId":"wrong-session","turns":[]}', encoding="utf-8")
        os.replace(tmp, usage_path)
        replaced = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        self.assertEqual(replaced.statuses["grok"], "error")
        self.assertEqual(replaced.incomplete_sources["grok"], 1)
        ops_after = [json.loads(row[0]) for row in state.connection.execute("SELECT operation_json FROM operations")]
        self.assertFalse(any(op["op"] == "source_reset" for op in ops_after))
        self.assertEqual(len(ops_after), 1)
        self.assertEqual(
            state.connection.execute("SELECT generation FROM sources").fetchone()[0], 1
        )

    def test_grok_unified_rejects_path_like_and_invalid_model_keys(self):
        session_id = "session-bad-models"
        uuid_model = "550e8400-e29b-41d4-a716-446655440000"
        self._write_grok_host_usage(
            self.root,
            session_id,
            [
                {
                    "turnId": "turn-1",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {
                        "/home/example/private-repo": {"inputTokens": 100, "outputTokens": 20},
                        "home/example/private-repo": {"inputTokens": 100, "outputTokens": 20},
                        "private/repo": {"inputTokens": 100, "outputTokens": 20},
                        "../etc/passwd": {"inputTokens": 100, "outputTokens": 20},
                        "grok 4": {"inputTokens": 100, "outputTokens": 20},
                        session_id: {"inputTokens": 100, "outputTokens": 20},
                        "turn-1": {"inputTokens": 100, "outputTokens": 20},
                        uuid_model: {"inputTokens": 100, "outputTokens": 20},
                        "grok-4": {"inputTokens": 50, "outputTokens": 10},
                    },
                },
                {
                    "turnId": "turn-2",
                    "endedAt": "2030-01-01T12:01:00Z",
                    "primaryModelId": "/Users/example/secret",
                    "inputTokens": 70,
                    "outputTokens": 30,
                },
            ],
        )
        v1 = self.scan(v2=False)
        with Local(self.root / "probe.sqlite3.v2") as local:
            v2 = self.scan(v2=True, local=local)
            v2_events = [json.loads(row[0]) for row in local.db.execute("SELECT body FROM events")]

        for res in (v1, v2):
            self.assertEqual(res.statuses["grok"], "error")
            self.assertEqual(res.incomplete_sources["grok"], 1)
            self.assertEqual([fact.model for fact in res.facts if fact.tool == "grok"], ["grok-4"])
        self.assertEqual([ev["m"] for ev in v2_events], ["grok-4"])
        for serialized in (
            canonical_json([fact.operation() for fact in v1.facts]).decode(),
            canonical_json(v2_events).decode(),
        ):
            self.assertNotIn("private-repo", serialized)
            self.assertNotIn("private/repo", serialized)
            self.assertNotIn("passwd", serialized)
            self.assertNotIn("secret", serialized)
            self.assertNotIn(session_id, serialized)
            self.assertNotIn("turn-1", serialized)
            self.assertNotIn(uuid_model, serialized)

    def test_grok_corrupt_unified_file_does_not_exclude_legacy_session(self):
        session_id = "session-corrupt-new"
        legacy = self.root / ".grok/sessions" / session_id / "updates.jsonl"
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_text(
            json.dumps({
                "_meta": {"totalTokens": 90, "agentTimestampMs": EPOCH * 1000},
                "params": {
                    "sessionId": session_id,
                    "_meta": {"agentTimestampMs": EPOCH * 1000, "eventId": "ev-legacy-1"},
                    "update": {
                        "sessionUpdate": "turn_completed",
                        "usage": {"modelUsage": {"grok-4": {"inputTokens": 70, "outputTokens": 20}}},
                    },
                },
            }) + "\n",
            encoding="utf-8",
        )
        corrupt_unified = self.root / ".grok/agent-host/sessions" / session_id / "usage.json"
        corrupt_unified.parent.mkdir(parents=True, exist_ok=True)
        corrupt_unified.write_text("{corrupt-json", encoding="utf-8")

        v2 = self.scan(v2=True)
        self.assertEqual(v2.statuses["grok"], "error")
        self.assertEqual(v2.incomplete_sources["grok"], 1)
        grok_v2 = [fact for fact in v2.facts if fact.tool == "grok"]
        self.assertEqual(len(grok_v2), 1)
        self.assertEqual((grok_v2[0].input_tokens, grok_v2[0].output_tokens), (70, 20))

        v1 = self.scan(v2=False)
        self.assertEqual(v1.statuses["grok"], "error")
        self.assertEqual(v1.incomplete_sources["grok"], 1)
        grok_v1 = [fact for fact in v1.facts if fact.tool == "grok"]
        self.assertEqual(len(grok_v1), 1)
        self.assertEqual(grok_v1[0].total_only_tokens, 90)

    def test_grok_unified_rejects_symlink_root_string_numbers_and_64mib_cap(self):
        from vibebar_probe.scanner import MAX_GROK_HOST_USAGE_BYTES

        self.assertEqual(MAX_GROK_HOST_USAGE_BYTES, 64 * 1024 * 1024)

        # 1. Symlinked sessions root must be rejected.
        outside = self.root / "outside-sessions"
        (outside / "session-sym").mkdir(parents=True)
        (outside / "session-sym/usage.json").write_text(
            json.dumps({
                "sessionId": "session-sym",
                "turns": [{"turnId": "t1", "endedAt": "2030-01-01T12:00:00Z",
                           "modelUsage": {"grok-4": {"inputTokens": 10, "outputTokens": 5}}}],
            }),
            encoding="utf-8",
        )
        host_parent = self.root / ".grok/agent-host"
        host_parent.mkdir(parents=True)
        (host_parent / "sessions").symlink_to(outside)
        symlink_res = self.scan(v2=True)
        self.assertEqual(symlink_res.statuses["grok"], "absent")
        self.assertEqual([f for f in symlink_res.facts if f.tool == "grok"], [])
        (host_parent / "sessions").unlink()

        # 2. String-encoded numbers must be ignored (matching Mac anyInt).
        self._write_grok_host_usage(
            self.root,
            "session-strings",
            [
                {
                    "turnId": "turn-strings-only",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": "500", "outputTokens": "100", "modelCalls": "5"}},
                },
                {
                    "turnId": "turn-mixed",
                    "endedAt": "2030-01-01T12:01:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": "500", "outputTokens": 12, "modelCalls": "5"}},
                },
            ],
        )
        str_res = self.scan(v2=True)
        self.assertEqual(str_res.statuses["grok"], "ok")
        grok_facts = [f for f in str_res.facts if f.tool == "grok"]
        self.assertEqual(len(grok_facts), 1)
        self.assertEqual((grok_facts[0].input_tokens, grok_facts[0].output_tokens, grok_facts[0].service_tier), (0, 12, None))

        # 3. File exceeding 64 MiB cap is rejected as incomplete.
        oversized = self.root / ".grok/agent-host/sessions/session-huge/usage.json"
        oversized.parent.mkdir(parents=True, exist_ok=True)
        with oversized.open("wb") as handle:
            handle.truncate(64 * 1024 * 1024 + 1)
        huge_res = self.scan(v2=True)
        self.assertEqual(huge_res.statuses["grok"], "error")
        self.assertEqual(huge_res.incomplete_sources["grok"], 1)

    def test_grok_cross_format_ownership_and_linux_first_seen_stability(self):
        # Part A: Legacy older session owns a shared turn over a newer unified session.
        legacy = self.root / ".grok/sessions/legacy-older/updates.jsonl"
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_text(
            json.dumps({
                "params": {
                    "sessionId": "legacy-older",
                    "_meta": {"agentTimestampMs": EPOCH * 1000, "eventId": "turn-cross"},
                    "update": {
                        "sessionUpdate": "turn_completed",
                        "usage": {"modelUsage": {"grok-4": {"inputTokens": 111, "outputTokens": 11}}},
                    },
                }
            }) + "\n",
            encoding="utf-8",
        )
        unified = self._write_grok_host_usage(
            self.root,
            "unified-newer",
            [
                {
                    "turnId": "turn-cross",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 222, "outputTokens": 22}},
                }
            ],
        )
        os.utime(legacy, (EPOCH, EPOCH))
        os.utime(unified, (EPOCH + 120, EPOCH + 120))

        with patch("vibebar_probe.scanner._file_birthtime", return_value=None):
            cross = self.scan(v2=True)
        grok_cross = [f for f in cross.facts if f.tool == "grok"]
        self.assertEqual(len(grok_cross), 1)
        # Legacy-older (111/11) wins over unified-newer (222/22).
        self.assertEqual((grok_cross[0].input_tokens, grok_cross[0].output_tokens), (111, 11))

        # Part B: On Linux without st_birthtime, updating original's mtime past copy's mtime
        # must not flip ownership of a shared turn on subsequent scans.
        state_dir = self.root / "probe-state"
        state_dir.mkdir()
        original = self._write_grok_host_usage(
            self.root,
            "z-original",
            [
                {
                    "turnId": "turn-flip",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 333, "outputTokens": 33}},
                }
            ],
        )
        copy = self._write_grok_host_usage(
            self.root,
            "a-copy",
            [
                {
                    "turnId": "turn-flip",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 444, "outputTokens": 44}},
                }
            ],
        )
        os.utime(original, (EPOCH, EPOCH))
        os.utime(copy, (EPOCH + 60, EPOCH + 60))

        with patch("vibebar_probe.scanner._file_birthtime", return_value=None):
            first = UsageScanner(
                self.config, bytes(32), lambda _: 1, v2=True, state_directory=state_dir
            ).scan()
            first_flip = [f for f in first.facts if f.input_tokens in (333, 444)]
            self.assertEqual([(f.input_tokens, f.output_tokens) for f in first_flip], [(333, 33)])

            # Original continues to be used -> mtime jumps ahead of copy's mtime.
            os.utime(original, (EPOCH + 300, EPOCH + 300))

            second = UsageScanner(
                self.config, bytes(32), lambda _: 1, v2=True, state_directory=state_dir
            ).scan()
            second_flip = [f for f in second.facts if f.input_tokens in (333, 444)]
            self.assertEqual([(f.input_tokens, f.output_tokens) for f in second_flip], [(333, 33)])

    def test_v1_pins_unified_grok_session_across_corrupt_truncate_empty_and_missing(self):
        session_id = "22222222-3333-4444-8555-666666666666"
        legacy_path = self.root / ".grok/sessions" / session_id / "updates.jsonl"
        legacy_path.parent.mkdir(parents=True, exist_ok=True)
        legacy_path.write_text(
            json.dumps({
                "_meta": {"totalTokens": 120, "agentTimestampMs": EPOCH * 1000},
                "params": {
                    "sessionId": session_id,
                    "_meta": {"agentTimestampMs": EPOCH * 1000, "eventId": "ev-legacy-pin"},
                    "update": {
                        "sessionUpdate": "turn_completed",
                        "usage": {"modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}}},
                    },
                },
            }) + "\n",
            encoding="utf-8",
        )
        usage_path = self._write_grok_host_usage(
            self.root,
            session_id,
            [
                {
                    "turnId": "turn-unified-pin-1",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                }
            ],
        )

        state = ProbeState(str(self.root / "probe.sqlite3"))
        self.addCleanup(state.close)

        # 1. First v1 scan books the session under the unified source.
        first = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(first.facts)
        self.assertEqual(first.statuses["grok"], "ok")
        self.assertEqual(len(first.facts), 1)
        unified_source_key = first.sources[0].source_key

        def assert_pinned_unchanged(res):
            self.assertEqual(res.statuses["grok"], "error")
            self.assertGreaterEqual(res.incomplete_sources.get("grok", 0), 1)
            self.assertEqual([f for f in res.facts if f.tool == "grok"], [])
            ops = [json.loads(r[0]) for r in state.connection.execute("SELECT operation_json FROM operations")]
            self.assertFalse(any(op["op"] == "source_reset" for op in ops))
            self.assertEqual(len(ops), 1)
            self.assertEqual(ops[0]["source_key"], unified_source_key)
            sources = [r[0] for r in state.connection.execute("SELECT source_key FROM sources")]
            self.assertEqual(sources, [unified_source_key])

        # 2. Unified file becomes corrupt while legacy file is still on disk.
        usage_path.write_text("{corrupt", encoding="utf-8")
        res_corrupt = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(res_corrupt.facts)
        assert_pinned_unchanged(res_corrupt)

        # 3. Unified file is truncated mid-JSON while legacy file is still on disk.
        usage_path.write_text('{"sessionId":"' + session_id + '"', encoding="utf-8")
        res_truncated = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(res_truncated.facts)
        assert_pinned_unchanged(res_truncated)

        # 4. Unified file becomes empty (turns=[]) while legacy file is still on disk.
        self._write_grok_host_usage(self.root, session_id, [])
        res_empty = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(res_empty.facts)
        assert_pinned_unchanged(res_empty)

        # 5. Unified file disappears while legacy file is still on disk.
        usage_path.unlink()
        res_missing = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(res_missing.facts)
        assert_pinned_unchanged(res_missing)

        # 6. Unified file recovers with a second turn; legacy stays ignored.
        self._write_grok_host_usage(
            self.root,
            session_id,
            [
                {
                    "turnId": "turn-unified-pin-1",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                },
                {
                    "turnId": "turn-unified-pin-2",
                    "endedAt": "2030-01-01T12:01:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 40, "outputTokens": 10}},
                },
            ],
        )
        res_recovered = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(res_recovered.facts)
        self.assertEqual(res_recovered.statuses["grok"], "ok")
        ops_after = [json.loads(r[0]) for r in state.connection.execute("SELECT operation_json FROM operations")]
        usage_ops_after = [op for op in ops_after if op["op"] == "usage_upsert"]
        self.assertEqual(len(usage_ops_after), 2)
        self.assertTrue(all(op["source_key"] == unified_source_key for op in usage_ops_after))

    def test_v1_infers_and_persists_legacy_grok_session_from_0_3_0_state(self):
        session_id = "33333333-4444-4555-8666-777777777777"
        legacy_path = self.root / ".grok/sessions" / session_id / "updates.jsonl"
        legacy_path.parent.mkdir(parents=True, exist_ok=True)
        legacy_path.write_text(
            json.dumps({
                "_meta": {"totalTokens": 150, "agentTimestampMs": EPOCH * 1000},
                "params": {
                    "sessionId": session_id,
                    "_meta": {"agentTimestampMs": EPOCH * 1000, "eventId": "ev-030-legacy"},
                    "update": {
                        "sessionUpdate": "turn_completed",
                        "usage": {"modelUsage": {"grok-4": {"inputTokens": 120, "outputTokens": 30}}},
                    },
                },
            }) + "\n",
            encoding="utf-8",
        )

        db_path = self.root / "probe-030.sqlite3"
        state = ProbeState(str(db_path))
        first = UsageScanner(
            self.config, bytes(32), state.register_source, v2=False, state_directory=self.root
        ).scan()
        state.record_facts(first.facts)
        legacy_source_key = first.sources[0].source_key
        # Simulate a deployed 0.3.0 state database with no grok_v1_sessions table.
        state.connection.execute("DROP TABLE IF EXISTS grok_v1_sessions")
        state.connection.commit()
        state.close()

        # Reopen with upgraded ProbeState; unified file now exists for the same session.
        self._write_grok_host_usage(
            self.root,
            session_id,
            [
                {
                    "turnId": "turn-030-unified",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 120, "outputTokens": 30}},
                }
            ],
        )
        upgraded = ProbeState(str(db_path))
        self.addCleanup(upgraded.close)

        scan1 = UsageScanner(
            self.config, bytes(32), upgraded.register_source, v2=False, state_directory=self.root
        ).scan()
        upgraded.record_facts(scan1.facts)
        self.assertEqual(scan1.statuses["grok"], "ok")
        self.assertEqual(
            upgraded.connection.execute("SELECT COUNT(*) FROM grok_v1_sessions WHERE kind = 'legacy'").fetchone()[0],
            1,
        )

        # Even if legacy file later disappears while unified remains, v1 does not switch to unified.
        legacy_path.unlink()
        scan2 = UsageScanner(
            self.config, bytes(32), upgraded.register_source, v2=False, state_directory=self.root
        ).scan()
        upgraded.record_facts(scan2.facts)
        self.assertEqual(scan2.statuses["grok"], "error")
        self.assertGreaterEqual(scan2.incomplete_sources.get("grok", 0), 1)
        ops = [json.loads(r[0]) for r in upgraded.connection.execute("SELECT operation_json FROM operations")]
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]["source_key"], legacy_source_key)

    def test_v2_retires_legacy_grok_session_when_all_unified_turns_are_deduplicated(self):
        earlier_id = "aaaaaaaa-1111-4222-8333-000000000001"
        migrated_id = "bbbbbbbb-1111-4222-8333-000000000002"

        # Earlier sibling unified session owns turn-shared.
        earlier_path = self._write_grok_host_usage(
            self.root,
            earlier_id,
            [
                {
                    "turnId": "turn-shared",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                }
            ],
        )
        # Migrated session starts as legacy with both turn-shared and a legacy-only turn.
        legacy_path = self.root / ".grok/sessions" / migrated_id / "updates.jsonl"
        legacy_path.parent.mkdir(parents=True, exist_ok=True)
        legacy_path.write_text(
            "".join(
                json.dumps(row) + "\n"
                for row in (
                    {
                        "params": {
                            "sessionId": migrated_id,
                            "_meta": {"agentTimestampMs": EPOCH * 1000, "eventId": "turn-shared"},
                            "update": {
                                "sessionUpdate": "turn_completed",
                                "usage": {"modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}}},
                            },
                        }
                    },
                    {
                        "params": {
                            "sessionId": migrated_id,
                            "_meta": {"agentTimestampMs": (EPOCH + 60) * 1000, "eventId": "turn-legacy-only"},
                            "update": {
                                "sessionUpdate": "turn_completed",
                                "usage": {"modelUsage": {"grok-4": {"inputTokens": 50, "outputTokens": 10}}},
                            },
                        }
                    },
                )
            ),
            encoding="utf-8",
        )
        os.utime(earlier_path, (EPOCH, EPOCH))
        os.utime(legacy_path, (EPOCH + 60, EPOCH + 60))

        with Local(self.root / "probe.sqlite3.v2") as local:
            with patch("vibebar_probe.scanner._file_birthtime", return_value=None):
                before = self.scan(v2=True, local=local)
            self.assertEqual(before.statuses["grok"], "ok")
            before_events = [json.loads(r[0]) for r in local.db.execute("SELECT body FROM events")]
            self.assertEqual(len(before_events), 2)

            # Complete unified file for migrated_id has only turn-shared (claimed by earlier_id -> 0 emitted facts).
            unified_migrated = self._write_grok_host_usage(
                self.root,
                migrated_id,
                [
                    {
                        "turnId": "turn-shared",
                        "endedAt": "2030-01-01T12:00:00Z",
                        "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                    }
                ],
            )
            os.utime(unified_migrated, (EPOCH + 120, EPOCH + 120))

            with patch("vibebar_probe.scanner._file_birthtime", return_value=None):
                after = self.scan(v2=True, local=local)
            self.assertEqual(after.statuses["grok"], "ok")
            after_events = [json.loads(r[0]) for r in local.db.execute("SELECT body FROM events")]
            # Legacy-only turn must be retired and removed; only earlier_id's turn-shared remains.
            self.assertEqual(len(after_events), 1)
            self.assertEqual((after_events[0]["in"], after_events[0]["out"]), (100, 20))
            self.assertGreaterEqual(
                local.db.execute("SELECT COUNT(*) FROM retired_sources").fetchone()[0], 1
            )

    def test_grok_ownership_save_failure_marks_incomplete_without_booking(self):
        state_dir = self.root / "probe-state-save-fail"
        state_dir.mkdir()
        first_file = self._write_grok_host_usage(
            self.root,
            "session-a",
            [
                {
                    "turnId": "turn-save-fail",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 100, "outputTokens": 20}},
                }
            ],
        )
        second_file = self._write_grok_host_usage(
            self.root,
            "session-b",
            [
                {
                    "turnId": "turn-save-fail",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 200, "outputTokens": 40}},
                }
            ],
        )
        os.utime(first_file, (EPOCH, EPOCH))
        os.utime(second_file, (EPOCH + 60, EPOCH + 60))

        with Local(state_dir / "probe.sqlite3.v2") as local:
            state = ProbeState(str(state_dir / "probe.sqlite3"))
            self.addCleanup(state.close)
            with (
                patch("vibebar_probe.scanner._file_birthtime", return_value=None),
                patch("vibebar_probe.scanner.tempfile.NamedTemporaryFile", side_effect=OSError("disk full")),
            ):
                plan = local.source_plan()
                v2_res = UsageScanner(
                    self.config, bytes(32), plan.register, v2=True, state_directory=state_dir
                ).scan()
                local.ingest(v2_res.facts, "2029-01-01T00:00:00Z", plan=plan, sources=v2_res.sources)

                v1_res = UsageScanner(
                    self.config, bytes(32), state.register_source, v2=False, state_directory=state_dir
                ).scan()
                state.record_facts(v1_res.facts)

            for res in (v2_res, v1_res):
                self.assertEqual(res.statuses["grok"], "error")
                self.assertGreaterEqual(res.incomplete_sources.get("grok", 0), 1)
                self.assertEqual([f for f in res.facts if f.tool == "grok"], [])
            self.assertEqual(local.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
            self.assertEqual(state.connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)

    def test_grok_ownership_corrupt_store_does_not_restamp_and_marks_incomplete(self):
        state_dir = self.root / "probe-state-corrupt"
        state_dir.mkdir()
        store_path = state_dir / "grok-ownership.json"
        store_path.write_text("{corrupt-ownership", encoding="utf-8")

        self._write_grok_host_usage(
            self.root,
            "session-corrupt-store",
            [
                {
                    "turnId": "turn-corrupt-store",
                    "endedAt": "2030-01-01T12:00:00Z",
                    "modelUsage": {"grok-4": {"inputTokens": 80, "outputTokens": 20}},
                }
            ],
        )

        with patch("vibebar_probe.scanner._file_birthtime", return_value=None):
            res = UsageScanner(
                self.config, bytes(32), lambda _: 1, v2=True, state_directory=state_dir
            ).scan()

        self.assertEqual(res.statuses["grok"], "error")
        self.assertGreaterEqual(res.incomplete_sources.get("grok", 0), 1)
        self.assertEqual([f for f in res.facts if f.tool == "grok"], [])
        # Corrupt store must not be overwritten / re-stamped.
        self.assertEqual(store_path.read_text(encoding="utf-8"), "{corrupt-ownership")
