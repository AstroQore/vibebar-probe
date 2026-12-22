"""Regression cases for the writer review."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
import sqlite3

from vibebar_probe.scanner import UsageScanner
from vibebar_probe.state import ProbeState
from vibebar_probe.v2 import client, handshake, wire
from vibebar_probe.v2.local import Local


class WriterReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.settings = SimpleNamespace(home_directory=str(self.root), codex_service_tier=None)

    def test_scan_start_is_the_safe_fully_delivered_boundary(self):
        path = self.root / "probe.sqlite3"
        state = ProbeState(str(path))
        with state.connection:
            state._set_metadata("last_scan_at", "2030-01-01T13:00:03Z")
            state._set_metadata("last_scan_started_at", "2030-01-01T12:59:58Z")
        state.close()
        self.assertEqual(client.legacy_handoff(path)["hour"], "2030-01-01T12:00:00Z")

    def test_rejoin_preserves_handoff_after_only_device_heartbeat(self):
        workspace, prior = str(uuid4()), str(uuid4())
        def invite():
            return handshake.invite_text(workspace=workspace, pairing_id=uuid4().bytes,
                secret=bytes(16), genesis_hash=wire.b64(bytes(32)), relay="http://127.0.0.1:1")
        config = self.root / "config.json"
        config.write_text(json.dumps({"schema": 1, "device_id": prior}))
        with Local(self.root / "probe.sqlite3.v2") as local, patch.object(
            client.Relay, "request", side_effect=wire.Rejected("relay_unreachable")
        ):
            with self.assertRaises(wire.Rejected):
                client.join(local, invite(), None, config)
            saved_plan = {"hour": "2030-01-01T12:00:00Z", "covered": []}
            with local.db:
                local.set("joined", str(uuid4()))
                local.set("status", "revoked")
                local.set("last_commit", "2030-01-01T12:00:00Z")
                local.set("head:device", {"head": 1})
                local.set("migration_plan", saved_plan)
            with self.assertRaises(wire.Rejected):
                client.join(local, invite(), None, config)
            self.assertEqual(local.get("identity")["settings"]["prior"], prior)
            self.assertEqual(local.get("migration_plan"), saved_plan)

    def test_antigravity_skips_bad_row_and_counts_it(self):
        root = self.root / ".gemini/antigravity/conversations"
        root.mkdir(parents=True)
        for filename, blobs in (("mixed.db", [b"bad", b"good"]), ("healthy.db", [b"good"])):
            db = sqlite3.connect(root / filename)
            try:
                db.execute("CREATE TABLE gen_metadata (idx INTEGER, data BLOB)")
                db.executemany("INSERT INTO gen_metadata VALUES (?, ?)", enumerate(blobs))
                db.commit()
            finally:
                db.close()
        good = {"input": 2, "output": 1, "cache": 0, "reasoning": 0, "tool": 0,
                "epoch": 1893499201, "request_id": None, "model": "synthetic"}
        with patch("vibebar_probe.scanner._decode_antigravity_turn", side_effect=lambda blob: good if blob == b"good" else None):
            result = UsageScanner(self.settings, bytes(32), lambda _: 1, v2=True).scan()
        self.assertEqual(len(result.facts), 2)
        self.assertEqual(result.skipped_events, 1)
        self.assertEqual(result.statuses["antigravity"], "error")

    def test_long_claude_fields_keep_both_events(self):
        path = self.root / ".claude/projects/synthetic.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text("".join(json.dumps({"type": "assistant", "message": {
            "model": model, "usage": {"input_tokens": 2, "speed": tier}}}) + "\n"
            for model, tier in (("m" * 2000, "t" * 2000), ("synthetic", "fast"))))
        result = UsageScanner(self.settings, bytes(32), lambda _: 1, v2=True).scan()
        self.assertCountEqual([(len(f.model), len(f.service_tier)) for f in result.facts], [(128, 64), (9, 4)])
        self.assertEqual(result.truncated_fields, 2)

    def test_long_grok_model_keeps_turn_and_portable_id(self):
        path = self.root / ".grok/sessions/synthetic/updates.jsonl"
        path.parent.mkdir(parents=True)
        model = "m" * 1000
        row = {"params": {"_meta": {"eventId": "synthetic", "agentTimestampMs": 1893499200000},
                          "update": {"sessionUpdate": "turn_completed",
                                     "usage": {"modelUsage": {model: {"inputTokens": 12}}}}}}
        path.write_text(json.dumps(row) + "\n")
        result = UsageScanner(self.settings, bytes(32), lambda _: 1, v2=True).scan()
        self.assertEqual(len(result.facts[0].model), 128)
        self.assertEqual(result.facts[0].portable_id,
                         UsageScanner._native_id("grokBuild", event_id="synthetic", model=model))
        self.assertEqual(result.truncated_fields, 1)

    def test_same_hour_sibling_does_not_cover_unreadable_grok_source(self):
        from vibebar_probe.models import UsageFact
        from vibebar_probe.scanner import _observation

        hour = "2030-01-01T12:00:00Z"
        paths = [self.root / f".grok/sessions/synthetic-{n}/updates.jsonl" for n in (1, 2)]
        event = {"params": {"_meta": {"agentTimestampMs": 1893499200000},
                           "update": {"sessionUpdate": "turn_completed",
                                      "usage": {"inputTokens": 12}}}}
        for path in paths:
            path.parent.mkdir(parents=True)
            path.touch()
        paths[0].write_text(json.dumps(event) + "\n")
        paths[1].write_text(json.dumps({"synthetic": "x" * 2048}) + "\n")
        observations = [_observation("grok", path, bytes(32)) for path in paths]
        legacy = ProbeState(str(self.root / "legacy.sqlite"))
        try:
            with legacy.connection:
                legacy.connection.execute("INSERT INTO outbox VALUES (1, '{}', 1, 2, 0, 1, NULL)")
                legacy._set_metadata("last_scan_started_at", hour)
            old = []
            for n, source in enumerate(observations):
                legacy.register_source(source)
                old.append(UsageFact(source.source_key, 1, str(n)*32, "grok", hour, hour,
                                     "synthetic", total_only_tokens=12))
            legacy.record_facts(old)
            with legacy.connection:
                legacy.connection.execute("UPDATE operations SET queued_sequence = 1")
        finally:
            legacy.close()
        handoff = client.legacy_handoff(self.root / "legacy.sqlite")
        with Local(self.root / "probe.sqlite3.v2") as local:
            for count in (1, 2):
                if count == 2:
                    paths[1].write_text(json.dumps(event) + "\n")
                plan = local.source_plan()
                with patch("vibebar_probe.scanner.MAX_JSONL_LINE_BYTES", 1024):
                    result = UsageScanner(self.settings, bytes(32), plan.register, v2=True).scan()
                self.assertEqual(result.statuses["grok"], "error" if count == 1 else "ok")
                local.ingest(result.facts, hour, plan=plan, sources=result.sources)
                self.assertEqual(local.missing_legacy_events(handoff), 2 - count)
