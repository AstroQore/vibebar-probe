"""Synthetic parity fixtures for the v2 usage projection."""

from contextlib import closing
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from test_probe import proto_field as f
from vibebar_probe.canonical import canonical_json
from vibebar_probe.scanner import UsageScanner, _decode_antigravity_turn, validate_state_directory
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
            ],
            extra={"summary": {"prompt": secret_prompt, "token": secret_token}},
        )
        # Sibling files that must never be read or serialized.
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
        self.assertEqual(len(v1_result.facts), 5)
        self.assertEqual(len(v2_result.facts), 5)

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
        self.assertEqual((t1_g4.reasoning_tokens, t1_g4.total_only_tokens, t1_g4.request_count, t1_g4.service_tier), (0, None, 3, "turn-aggregate"))
        self.assertEqual(t1_g4.portable_id, UsageScanner._native_id("grokBuild", event_id="turn-1", model="grok-4"))

        t1_fast = by_turn_model[("2030-01-01T12:05:00Z", "grok-4-fast")]
        self.assertEqual((t1_fast.input_tokens, t1_fast.output_tokens, t1_fast.cache_read_tokens, t1_fast.cache_creation_tokens), (300, 100, 100, 0))
        self.assertEqual((t1_fast.request_count, t1_fast.service_tier), (2, "turn-aggregate"))

        t2 = by_turn_model[("2030-01-01T12:10:00Z", "grok-4")]
        self.assertEqual((t2.input_tokens, t2.output_tokens, t2.cache_read_tokens, t2.cache_creation_tokens), (150, 50, 100, 50))
        self.assertEqual((t2.request_count, t2.service_tier), (1, None))

        # Turn-level modelCalls without per-model calls marks turn-aggregate without multiplying request_count.
        t3_g4 = by_turn_model[("2030-01-01T12:15:00Z", "grok-4")]
        t3_fast = by_turn_model[("2030-01-01T12:15:00Z", "grok-4-fast")]
        self.assertEqual((t3_g4.request_count, t3_g4.service_tier), (1, "turn-aggregate"))
        self.assertEqual((t3_fast.request_count, t3_fast.service_tier), (1, "turn-aggregate"))

        # Validate v2 wire schema and payload allowlist (no secrets/paths/raw sessionId).
        self.assertEqual(len(changed), 1)
        _, payload, _ = changed[0]
        validate_hour(payload)
        self.assertEqual(payload["harness"], "grokBuild")
        self.assertEqual(len(payload["events"]), 5)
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
                (by_model["MODEL_PLACEHOLDER_M1"].occurred_at, by_model["MODEL_PLACEHOLDER_M1"].input_tokens,
                 by_model["MODEL_PLACEHOLDER_M1"].output_tokens, by_model["MODEL_PLACEHOLDER_M1"].cache_read_tokens),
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
            v1_step = next(f for f in v1_res.facts if f.model == "MODEL_PLACEHOLDER_M1")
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
