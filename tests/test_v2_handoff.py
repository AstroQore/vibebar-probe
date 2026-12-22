"""Focused regressions for the writer handoff and source replacement."""

import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from vibebar_probe.state import ProbeState
from vibebar_probe.scanner import UsageScanner
from vibebar_probe.v2 import client, handshake, wire
from vibebar_probe.v2.local import Local


class HandoffTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.state = self.root / "probe.sqlite3"

    def test_handoff_uses_oldest_unconfirmed_event_and_delivered_coverage(self):
        state = ProbeState(str(self.state))
        try:
            with state.connection:
                state.connection.execute("INSERT INTO outbox VALUES (1, '{}', 1, 2, 0, 1, NULL)")
                state.connection.execute("INSERT INTO outbox VALUES (2, '{}', 1, NULL, 1, 1, 'http_410')")
                for key, date, sequence in (
                    ("pending", "2030-01-01T12:59:58Z", 2),
                    ("delivered", "2030-01-01T13:00:01Z", 1),
                ):
                    state.connection.execute("INSERT INTO operations VALUES (?, ?, 1, ?)", (
                        key, json.dumps({"op": "usage_upsert", "tool": "codex", "occurred_at": date}), sequence))
                state._set_metadata("last_scan_started_at", "2030-01-01T13:01:00Z")
        finally:
            state.close()
        plan = client.legacy_handoff(self.state)
        self.assertEqual(plan["hour"], "2030-01-01T12:00:00Z")
        self.assertEqual(plan["covered"], ["codex/2030-01-01T13:00:00Z"])
        state = ProbeState(str(self.state))
        try:
            state.mark_delivered(2)
        finally:
            state.close()
        self.assertEqual(client.legacy_handoff(self.state)["hour"], "2030-01-01T13:00:00Z")

    def test_corrupt_replacement_preserves_published_hour(self):
        path = self.root / ".codex/sessions/synthetic.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"type": "event_msg", "payload": {"type": "token_count",
            "info": {"total_token_usage": {"input_tokens": 12}}}}) + "\n")
        with Local(self.root / "probe.sqlite3.v2") as local:
            config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)
            def ingest():
                plan = local.source_plan()
                result = UsageScanner(config, bytes(32), plan.register, v2=True).scan()
                local.ingest(result.facts, "", plan=plan, sources=result.sources)
                return result
            self.assertEqual(ingest().statuses["codex"], "ok")
            before = list(local.changed_usage())
            path.write_text("{bad}\n")
            self.assertEqual(ingest().statuses["codex"], "error")
            self.assertEqual(list(local.changed_usage()), before)

    def test_codex_matches_raw_counts_and_keeps_cached_only_response(self):
        path = self.root / ".codex/sessions/synthetic.jsonl"
        path.parent.mkdir(parents=True)
        rows = [{"type": "event_msg", "payload": {"type": "task_started"}},
                {"type": "token_usage_record", "payload": {"response_id": "r1",
                    "usage": {"input_tokens": 1, "cached_input_tokens": 2}}},
                {"type": "event_msg", "payload": {"type": "token_count", "info": {
                    "total_token_usage": {"input_tokens": 1, "cached_input_tokens": 1}}}},
                {"type": "token_usage_record", "payload": {"response_id": "r2",
                    "usage": {"cached_input_tokens": 5}}}]
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)
        result = UsageScanner(config, bytes(32), lambda _: 1, v2=True).scan()
        self.assertEqual(len(result.facts), 3)
        self.assertIn(5, [fact.cache_read_tokens for fact in result.facts])

    def test_codex_aggregate_overlap_matches_swift(self):
        path = self.root / ".codex/sessions/synthetic.jsonl"
        path.parent.mkdir(parents=True)
        responses = [{"type": "token_usage_record", "payload": {"response_id": key,
                      "usage": {"input_tokens": 12}}} for key in ("r1", "r2")]
        snapshot = {"type": "event_msg", "payload": {"type": "token_count",
                    "info": {"total_token_usage": {"input_tokens": 24}}}}
        path.write_text("".join(json.dumps(row) + "\n" for row in [
            {"type": "event_msg", "payload": {"type": "task_started"}}, snapshot, *responses]))
        config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)
        result = UsageScanner(config, bytes(32), lambda _: 1, v2=True).scan()
        self.assertEqual(sorted(fact.input_tokens for fact in result.facts), [12, 12, 24])

    def test_pending_accept_cannot_be_replaced(self):
        def invite():
            return handshake.invite_text(workspace=str(uuid4()), pairing_id=bytes(uuid4().bytes),
                secret=bytes(16), genesis_hash=wire.b64(bytes(32)), relay="http://127.0.0.1:1")
        with Local(self.root / "probe.sqlite3.v2") as local:
            with patch.object(client.Relay, "request", side_effect=wire.Rejected("relay_unreachable")):
                with self.assertRaisesRegex(wire.Rejected, "relay_unreachable"):
                    client.join(local, invite(), None, self.root / "config.json")
            identity = local.get("identity")
            with local.db:
                local.set("accept", {"device": str(uuid4())})
            with self.assertRaisesRegex(wire.Rejected, "approved_pairing_pending"):
                client.join(local, invite(), None, self.root / "config.json")
            self.assertEqual(local.get("identity"), identity)

    def test_scan_can_return_before_worker_finishes(self):
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        with Local(self.root / "probe.sqlite3.v2") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.secret = local, bytes(32)
            def scan(_):
                entered.set()
                release.wait(5)
                finished.set()
            try:
                with patch.object(UsageScanner, "scan", scan):
                    with self.assertRaisesRegex(wire.Rejected, "stopping"):
                        writer.scan(SimpleNamespace(home_directory=str(self.root)), stopping=entered.is_set)
                self.assertFalse(finished.is_set())
            finally:
                release.set()


    def test_blocked_migration_still_services_device_heartbeat(self):
        with Local(self.root / "probe.sqlite3.v2") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.stopping = local, lambda: False
            writer.identity = {"settings": {"prior": "synthetic"}}
            with patch.object(writer, "sync"), patch.object(writer, "service_heartbeat") as heartbeat, \
                 patch.object(writer, "scan") as scan:
                self.assertEqual(writer.cycle(), "migration_needs_hour")
                heartbeat.assert_called_once_with({})
                scan.assert_not_called()

    def test_scan_worker_does_not_use_sqlite_under_a_write_lock(self):
        import sqlite3

        with Local(self.root / "probe.sqlite3.v2") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.secret, writer.stopping = local, bytes(32), lambda: False
            config = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)
            locked = sqlite3.connect(local.path)
            self.addCleanup(locked.close)
            locked.execute("BEGIN IMMEDIATE")
            try:
                path = self.root / ".codex/sessions/synthetic.jsonl"
                path.parent.mkdir(parents=True)
                path.write_text(json.dumps({"type": "event_msg", "payload": {"type": "token_count",
                                "info": {"total_token_usage": {"input_tokens": 12}}}}) + "\n")
                result, _ = writer.scan(config, allow_heartbeat=False)
                self.assertEqual(result.statuses["codex"], "ok")
            finally:
                locked.rollback()


    def test_scan_heartbeat_conflict_can_stop_before_worker_finishes(self):
        release, finished = threading.Event(), threading.Event()
        with Local(self.root / "probe.sqlite3.v2") as local:
            writer = client.Writer.__new__(client.Writer)
            writer.local, writer.secret, writer.stopping = local, bytes(32), lambda: False
            with local.db:
                local.set("heartbeat", 1)
            def scan(_):
                release.wait(5)
                finished.set()
            try:
                with patch.object(UsageScanner, "scan", scan), patch.object(
                    writer, "service_heartbeat", side_effect=wire.Rejected("identity_in_use")
                ):
                    with self.assertRaisesRegex(wire.Rejected, "identity_in_use"):
                        writer.scan(SimpleNamespace(home_directory=str(self.root)))
                    self.assertFalse(finished.is_set())
            finally:
                release.set()
