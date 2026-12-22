"""Regression cases for the v2 writer review."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from vibebar_probe import cli
from vibebar_probe.models import UsageFact
from vibebar_probe.scanner import UsageScanner
from vibebar_probe.v2 import client, handshake, wire
from vibebar_probe.v2.local import Local, database_path

ROOT = Path(__file__).resolve().parents[1]


class Regressions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "probe.sqlite3"
        self.config = self.root / "config.json"

    def invite(self):
        return handshake.invite_text(workspace=str(uuid4()), pairing_id=os.urandom(16),
            secret=os.urandom(16), genesis_hash=wire.b64(bytes(32)), relay="http://127.0.0.1:1")

    def test_restart_incomplete_or_revoked_pairing(self):
        with Local(database_path(self.state)) as local, patch.object(
            client.Relay, "request", side_effect=wire.Rejected("relay_unreachable")
        ):
            for _ in range(2):
                with self.assertRaisesRegex(wire.Rejected, "relay_unreachable"):
                    client.join(local, self.invite(), None, self.config)
            with local.db:
                local.set("joined", str(uuid4()))
                local.set("status", "current")
            with patch.object(client.Writer, "sync", return_value=None):
                with self.assertRaisesRegex(wire.Rejected, "different_pairing"):
                    client.join(local, self.invite(), None, self.config)
            with local.db:
                local.set("status", "revoked")
            with self.assertRaisesRegex(wire.Rejected, "relay_unreachable"):
                client.join(local, self.invite(), None, self.config)
            self.assertIsNone(local.get("joined"))

    def test_invalid_invite_and_pending_join_keep_v1_status(self):
        common = ["--state", str(self.state), "--config", str(self.config)]
        self.config.write_text("{}")
        with patch("sys.argv", ["probe", *common, "join", "VB2-bad"]):
            with self.assertRaises(SystemExit):
                cli.main()
        self.assertFalse(database_path(self.state).exists())
        with Local(database_path(self.state)):
            pass
        output = io.StringIO()
        with patch("sys.argv", ["probe", *common, "status"]), redirect_stdout(output):
            cli.main()
        self.assertEqual(json.loads(output.getvalue())["protocol_version"], 1)

    def test_noncanonical_success_and_malformed_feed(self):
        for raw in (b'{"a":1,"a":2}', b'{ "a":1}'):
            with patch.object(client.http.client, "HTTPConnection") as connection:
                response = connection.return_value.getresponse.return_value
                response.status, response.read.return_value = 200, raw
                with self.assertRaises(wire.Rejected):
                    client.Relay("http://127.0.0.1:1").request("GET", "/")
        for change in (None, {}, {"type": "roster"}):
            with patch.object(client, "workspace_request", return_value={
                "changes": [change], "next_after": "1", "drained": True
            }):
                with self.assertRaises(wire.Rejected):
                    client.follow(None, {}, None, "0", lambda *_: None)

    def codex(self, rows):
        path = self.root / ".codex/sessions/synthetic.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return path

    def scan(self, local):
        return UsageScanner(SimpleNamespace(home_directory=str(self.root), codex_service_tier=None),
                            bytes(32), local.register_source, v2=True).scan()

    def snapshot(self, count):
        return {"type": "event_msg", "payload": {"type": "token_count",
                "info": {"total_token_usage": {"input_tokens": count}}}}

    def test_codex_prunes_inherited_deduplicates_and_allowlists_model(self):
        response = {"type": "token_usage_record", "payload": {
            "response_id": "synthetic-response", "usage": {"input_tokens": 12}}}
        self.codex([self.snapshot(24), {"type": "event_msg", "payload": {"type": "task_started"}},
            {"type": "user_message", "payload": {"model": "private@example.invalid"}}, response, response])
        with Local(database_path(self.state)) as local:
            facts = self.scan(local).facts
        self.assertEqual([fact.input_tokens for fact in facts], [12])
        self.assertEqual(facts[0].model, "gpt-5")

    def test_codex_model_ignores_unrelated_rows(self):
        self.codex([{"type": "turn_context", "payload": {"model": "synthetic-approved"}},
                    {"type": "user_message", "model": "private@example.invalid",
                     "payload": {"model": "private@example.invalid", "info": {"model": "other-private"}}},
                    self.snapshot(12)])
        with Local(database_path(self.state)) as local:
            self.assertEqual([fact.model for fact in self.scan(local).facts], ["synthetic-approved"])

    def test_codex_archive_replace_and_truncate_do_not_duplicate(self):
        path = self.codex([self.snapshot(10), self.snapshot(30)])
        with Local(database_path(self.state)) as local:
            def count():
                result = self.scan(local)
                local.ingest(result.facts, "")
                return local.db.execute("SELECT count(*) FROM events").fetchone()[0]
            self.assertEqual(count(), 2)
            archive = path.parent.parent / "archived_sessions"
            archive.mkdir()
            target = archive / path.name
            path.rename(target)
            self.assertEqual(count(), 2)
            replacement = archive / "replacement.tmp"
            replacement.write_text(target.read_text())
            replacement.replace(target)
            self.assertEqual(count(), 2)
            target.write_text(json.dumps(self.snapshot(10)) + "\n")
            self.assertEqual(count(), 1)

    def test_grok_turn_without_per_model_usage(self):
        path = self.root / ".grok/sessions/example/updates.jsonl"
        path.parent.mkdir(parents=True)
        usage = [{"modelUsage": {"synthetic-model": {"inputTokens": 10}}}, {"inputTokens": 12}]
        path.write_text("".join(json.dumps({"params": {"update": {
            "sessionUpdate": "turn_completed", "usage": row}}}) + "\n" for row in usage))
        with Local(database_path(self.state)) as local:
            facts = self.scan(local).facts
        self.assertEqual([fact.input_tokens for fact in facts], [10, 12])
        self.assertIsNone(facts[-1].portable_id)

    def test_invalid_unicode_skips_only_one_event(self):
        facts = [UsageFact("s"*32, 1, char*32, "codex", "2030-01-01T00:00:00Z",
                           "2030-01-01T00:00:00Z", model, input_tokens=1)
                 for char, model in (("a", "\ud800"), ("b", "synthetic-model"))]
        with Local(database_path(self.state)) as local:
            self.assertEqual(local.ingest(facts, ""), 1)
            self.assertEqual(local.db.execute("SELECT count(*) FROM events").fetchone()[0], 1)

    def test_migration_drain_blocks_v2_and_reports_backlog(self):
        with Local(database_path(self.state)) as local:
            local.set("identity", {"settings": {"prior": "synthetic"}})
            local.set("joined", "synthetic")
            local.db.commit()
            with patch.object(client.Writer, "cycle") as cycle:
                status = client.run_cycle(local, drain=lambda: {"outbox_pending": 1, "unbatched_operations": 0})
            cycle.assert_not_called()
            self.assertEqual(status["state"], "migration_waiting_for_v1")
            self.assertEqual(status["v1_outbox_pending"], 1)

    def test_incomplete_head_for_hour_spanning_commits(self):
        hour = "2030-01-01T00:00:00Z"
        changed = [(f"-/codex/{hour[:13]}/{n}", {"hour": hour}, 1_400_000) for n in range(2)]
        batch, complete = client.usage_batch(iter(changed))
        self.assertEqual(len(batch), 1)
        self.assertFalse(complete)

    def test_storage_pressure_prioritizes_expiring_payload(self):
        with Local(database_path(self.state)) as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local = local
            deletion = ["-/codex/2030-01-01T00/0", None]
            with patch.object(local, "changed_usage", return_value=iter([(*deletion, 0)])), \
                 patch.object(writer, "prepare") as prepare, patch.object(writer, "send", return_value=True):
                with local.db:
                    local.set("usage_rejected_507", True)
                self.assertTrue(writer.retry_usage())
                prepare.assert_called_once_with("usage", [deletion], complete=True)

    def test_replacing_a_rejected_commit_requires_new_definitive_507(self):
        from vibebar_probe.v2 import roster

        path = ROOT / "tests/vectors/v2/roster.json"
        vector = json.loads(path.read_text())
        with Local(database_path(self.state)) as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local = local
            writer.pin = roster.RosterPin(vector["genesis_hash"])
            writer.pin.observe(vector["chain"]["genesis"])
            writer.identity = {"workspace": writer.pin.latest["workspace"]}
            writer.device = str(uuid4())
            writer.signing = client.private(client.scalar())
            with local.db:
                local.set("usage_rejected_507", True)
            writer.prepare("usage", [])
            self.assertFalse(local.get("usage_rejected_507"))
            with patch.object(local, "changed_usage") as pending_deletions, patch.object(writer, "send"):
                writer.retry_usage()
                pending_deletions.assert_not_called()

    def test_long_scan_services_heartbeat_while_waiting(self):
        writer = client.Writer.__new__(client.Writer)
        with Local(database_path(self.state)) as local:
            writer.local = local
            writer.secret = bytes(32)
            with local.db:
                local.set("heartbeat", 1000)
            now = 1000
            accepted = [now]
            result = object()

            def poll(timeout):
                nonlocal now
                now += timeout
                if now < 2110:
                    raise TimeoutError()
                return result

            def heartbeat(_sources, when):
                with local.db:
                    local.set("heartbeat", when)
                accepted.append(when)
                return True

            with patch("vibebar_probe.v2.client.ThreadPoolExecutor") as pool, \
                 patch.object(client.time, "time", side_effect=lambda: now), \
                 patch.object(writer, "heartbeat", side_effect=heartbeat):
                task = pool.return_value.__enter__.return_value.submit.return_value
                task.result.side_effect = poll
                task.done.return_value = False
                self.assertIs(writer.scan(SimpleNamespace(prior=None)), result)
            self.assertEqual(len(accepted), 3)
            self.assertTrue(all(right - left <= 600 for left, right in zip(accepted, accepted[1:])))

    def test_sqlite_and_configuration_have_distinct_states(self):
        import sqlite3
        locked = sqlite3.OperationalError("database is locked")
        locked.sqlite_errorcode = sqlite3.SQLITE_BUSY
        self.assertEqual(client.sqlite_status(locked), "state_busy")
        self.config.write_text("{")
        with self.assertRaisesRegex(wire.Rejected, "configuration_error"):
            client.settings(self.config)

    def test_release_and_documentation_contract(self):
        for name in ("README.md", "README.zh-CN.md"):
            text = (ROOT / name).read_text()
            self.assertIn('--home-directory /home/example', text)
            self.assertNotIn("0.2.1", text)
        self.assertIn("core_key_refresh_seconds", (ROOT / "docs/PROTOCOL-V1.md").read_text())
        self.assertIn("sync-v2", (ROOT / "scripts/package_release.sh").read_text())
        self.assertIn("0.2.x", (ROOT / "docs/UPDATES.md").read_text())
