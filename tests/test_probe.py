from __future__ import annotations

import base64
import json
import os
import sqlite3
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from vibebar_probe.canonical import canonical_json
from vibebar_probe.config import ProbeConfig
from vibebar_probe.crypto import decrypt_ingest_for_test, encrypt_ingest
from vibebar_probe.identity import create_identity, load_identity
from vibebar_probe.models import SourceObservation, UsageFact
from vibebar_probe.scanner import UsageScanner
from vibebar_probe.state import MAX_ENVELOPE_BYTES, ProbeState
from vibebar_probe.transport import RelayClient


WORKSPACE = "11111111-1111-4111-8111-111111111111"
DEVICE = "22222222-2222-4222-8222-222222222222"


def proto_varint(value: int) -> bytes:
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            encoded.append(byte | 0x80)
        else:
            encoded.append(byte)
            return bytes(encoded)


def proto_field(number: int, value: int | bytes | str) -> bytes:
    if isinstance(value, int):
        return proto_varint(number << 3) + proto_varint(value)
    raw = value.encode() if isinstance(value, str) else value
    return proto_varint((number << 3) | 2) + proto_varint(len(raw)) + raw


def antigravity_blob(cache: int = 40) -> bytes:
    usage = b"".join(
        [
            proto_field(2, 10),
            proto_field(3, 3),
            proto_field(5, cache),
            proto_field(9, 2),
            proto_field(10, 1),
            proto_field(11, "synthetic-request"),
        ]
    )
    clock = proto_field(1, 1_700_000_000) + proto_field(2, 500_000_000)
    system = proto_field(4, clock)
    outer = proto_field(4, usage) + proto_field(9, system) + proto_field(21, "example-model")
    return proto_field(1, outer)


class ProbeFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.recipient_private = ec.generate_private_key(ec.SECP256R1())
        recipient_public = self.recipient_private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        self.config = ProbeConfig(
            workspace_id=WORKSPACE,
            device_id=DEVICE,
            relay_url="https://relay.example.invalid",
            bearer_token="vbr1.synthetic.secret-not-for-payload",
            core_public_key=recipient_public,
            core_epoch=1,
            key_id="ingest-epoch-1",
            alias="Synthetic machine",
            home_directory=str(self.home),
            codex_service_tier="standard",
            scan_interval_seconds=60,
            replay_days=30,
        )
        self.identity_path = self.root / "identity.json"
        self.identity = create_identity(str(self.identity_path))
        self.state_path = self.root / "probe.sqlite3"
        self.state = ProbeState(str(self.state_path))

    def tearDown(self) -> None:
        self.state.close()
        self.temp.cleanup()


class CryptoTests(ProbeFixture):
    def test_encrypts_and_signs_deterministic_payload_profile(self) -> None:
        payload = {
            "schema": 1,
            "workspace_id": WORKSPACE,
            "producer_id": DEVICE,
            "operations": [],
        }
        envelope = encrypt_ingest(
            payload,
            config=self.config,
            identity=self.identity,
            sequence=1,
            created_at=datetime(2026, 8, 3, tzinfo=timezone.utc),
            ephemeral_private_key=ec.derive_private_key(7, ec.SECP256R1()),
            nonce=b"n" * 12,
        )
        created = datetime.fromisoformat(envelope["created_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(envelope["expires_at"].replace("Z", "+00:00"))
        self.assertEqual((expires - created).days, 366)
        self.assertEqual(json.loads(decrypt_ingest_for_test(envelope, self.recipient_private)), payload)
        raw_signature = base64.b64decode(envelope["signature"], validate=True)
        unsigned = dict(envelope)
        del unsigned["signature"]
        r = int.from_bytes(raw_signature[:32], "big")
        s = int.from_bytes(raw_signature[32:], "big")
        self.identity.signing_private_key.public_key().verify(
            encode_dss_signature(r, s),
            canonical_json(unsigned),
            ec.ECDSA(hashes.SHA256()),
        )
        tampered = dict(envelope)
        tampered["key_id"] = "wrong"
        with self.assertRaises(Exception):
            decrypt_ingest_for_test(tampered, self.recipient_private)

    def test_identity_file_rejects_unsafe_mode(self) -> None:
        os.chmod(self.identity_path, 0o644)
        with self.assertRaises(PermissionError):
            load_identity(str(self.identity_path))


class ScannerTests(ProbeFixture):
    def scanner(self) -> UsageScanner:
        return UsageScanner(self.config, self.identity.identifier_secret, self.state.register_source)

    def test_scans_allowlisted_sources_without_serializing_content(self) -> None:
        secret_text = "PROMPT-NEVER-LEAVES-MACHINE"
        codex = self.home / ".codex/sessions/example/session.jsonl"
        codex.parent.mkdir(parents=True)
        codex.write_text(
            "\n".join(
                [
                    json.dumps({"type": "context", "prompt": secret_text, "model": "example-codex"}),
                    json.dumps(
                        {
                            "type": "event_msg",
                            "timestamp": "2026-08-03T06:00:00Z",
                            "payload": {
                                "type": "token_count",
                                "info": {
                                    "total_token_usage": {
                                        "input_tokens": 120,
                                        "cached_input_tokens": 80,
                                        "output_tokens": 30,
                                    }
                                },
                            },
                        }
                    ),
                ]
            )
            + "\n"
            + json.dumps({"type": "event_msg", "payload": {"type": "token_count"}}),
            encoding="utf-8",
        )

        parent = self.home / ".claude/projects/example/session.jsonl"
        child = self.home / ".claude/projects/example/subagents/session.jsonl"
        parent.parent.mkdir(parents=True)
        child.parent.mkdir(parents=True)
        claude_row = {
            "type": "assistant",
            "timestamp": "2026-08-03T06:01:00Z",
            "sessionId": "private-session-id",
            "requestId": "private-request-id",
            "message": {
                "id": "private-message-id",
                "model": "example-claude",
                "content": secret_text,
                "usage": {"input_tokens": 5, "output_tokens": 2},
            },
        }
        child.write_text(json.dumps({**claude_row, "isSidechain": True}) + "\n", encoding="utf-8")
        parent.write_text(json.dumps(claude_row) + "\n", encoding="utf-8")

        grok = self.home / ".grok/sessions/example/session/updates.jsonl"
        grok.parent.mkdir(parents=True)
        grok.write_text(
            json.dumps({"_meta": {"totalTokens": 100, "agentTimestampMs": 1_700_000_000_000}})
            + "\n"
            + json.dumps({"_meta": {"totalTokens": 140, "agentTimestampMs": 1_700_000_001_000}})
            + "\n",
            encoding="utf-8",
        )

        agy = self.home / ".gemini/antigravity-cli/conversations/example.db"
        agy.parent.mkdir(parents=True)
        connection = sqlite3.connect(agy)
        connection.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
        connection.executemany(
            "INSERT INTO gen_metadata(idx, data) VALUES(?, ?)",
            [(1, antigravity_blob(40)), (2, antigravity_blob(55))],
        )
        connection.commit()
        connection.close()

        result = self.scanner().scan(datetime(2026, 8, 3, 6, 2, tzinfo=timezone.utc))
        self.assertEqual(result.statuses, {"codex": "ok", "claude": "ok", "antigravity": "ok", "grok": "ok"})
        by_tool: dict[str, list[UsageFact]] = {}
        for fact in result.facts:
            by_tool.setdefault(fact.tool, []).append(fact)
        self.assertEqual(len(by_tool["codex"]), 1)
        self.assertEqual(by_tool["codex"][0].input_tokens, 40)
        self.assertEqual(by_tool["codex"][0].cache_read_tokens, 80)
        self.assertEqual(len(by_tool["claude"]), 1)
        self.assertEqual([fact.total_only_tokens for fact in by_tool["grok"]], [100, 40])
        self.assertEqual([fact.cache_read_tokens for fact in by_tool["antigravity"]], [40, 15])
        serialized = canonical_json([fact.operation() for fact in result.facts]).decode()
        self.assertNotIn(secret_text, serialized)
        self.assertNotIn(str(self.home), serialized)
        self.assertNotIn("private-session-id", serialized)
        self.assertNotIn(self.config.bearer_token, serialized)

    def test_marks_pb_only_antigravity_as_unsupported(self) -> None:
        path = self.home / ".gemini/antigravity-cli/conversations/example.pb"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"opaque")
        result = self.scanner().scan()
        self.assertEqual(result.statuses["antigravity"], "unsupported")


class StateTests(ProbeFixture):
    def test_rescan_is_idempotent_and_outbox_survives_restart(self) -> None:
        fact = UsageFact(
            source_key="s" * 43,
            source_generation=1,
            event_key="e" * 43,
            tool="codex",
            occurred_at="2026-08-03T06:00:00Z",
            observed_at="2026-08-03T06:01:00Z",
            model="example-model",
            input_tokens=10,
        )
        self.assertEqual(self.state.record_facts([fact]), 1)
        later = UsageFact(**{**fact.__dict__, "observed_at": "2026-08-03T06:02:00Z"})
        self.assertEqual(self.state.record_facts([later]), 0)
        sequence = self.state.enqueue(
            config=self.config,
            identity=self.identity,
            source_statuses={"codex": "ok"},
            last_scan_at="2026-08-03T06:02:00Z",
            now=1_754_200_000,
        )
        self.assertEqual(sequence, 1)
        self.state.close()
        self.state = ProbeState(str(self.state_path))
        self.assertEqual([row.sequence for row in self.state.ready_outbox(now=1_754_200_000)], [1])

    def test_source_replacement_advances_generation_and_queues_reset(self) -> None:
        initial = SourceObservation("codex", "/synthetic", "k" * 43, "1:1", 100)
        replaced = SourceObservation("codex", "/synthetic", "k" * 43, "1:2", 10)
        self.assertEqual(self.state.register_source(initial, 100), 1)
        self.assertEqual(self.state.register_source(replaced, 200), 2)
        self.assertEqual(self.state.status()["unbatched_operations"], 1)

    def test_prune_never_removes_pending_outbox(self) -> None:
        fact = UsageFact(
            source_key="s" * 43,
            source_generation=1,
            event_key="e" * 43,
            tool="codex",
            occurred_at="2020-01-01T00:00:00Z",
            observed_at="2020-01-01T00:00:00Z",
            model=None,
            input_tokens=1,
        )
        self.state.record_facts([fact])
        self.state.enqueue(
            config=self.config,
            identity=self.identity,
            source_statuses={"codex": "ok"},
            last_scan_at="2020-01-01T00:00:00Z",
            now=1_577_836_800,
        )
        self.state.prune(1, now=1_700_000_000)
        self.assertEqual(self.state.status()["outbox_pending"], 1)

    def test_outbox_backoff_blocks_later_sequences(self) -> None:
        self.state.enqueue(
            config=self.config,
            identity=self.identity,
            source_statuses={"codex": "ok"},
            last_scan_at="2026-08-03T06:00:00Z",
            force_heartbeat=True,
            now=100,
        )
        self.state.enqueue(
            config=self.config,
            identity=self.identity,
            source_statuses={"codex": "ok"},
            last_scan_at="2026-08-03T06:01:00Z",
            force_heartbeat=True,
            now=101,
        )
        self.state.mark_retry(1, "transport_error", now=101)
        self.assertEqual(self.state.ready_outbox(now=101), [])
        self.assertEqual(
            [batch.sequence for batch in self.state.ready_outbox(now=500)],
            [1, 2],
        )

    def test_state_database_is_owner_only(self) -> None:
        self.assertEqual(os.stat(self.state_path).st_mode & 0o777, 0o600)

    def test_fact_rejects_unsafe_integer_before_batching(self) -> None:
        with self.assertRaisesRegex(ValueError, "safe integers"):
            UsageFact(
                source_key="s" * 43,
                source_generation=1,
                event_key="e" * 43,
                tool="codex",
                occurred_at="2026-08-03T06:00:00Z",
                observed_at="2026-08-03T06:01:00Z",
                model="example-model",
                input_tokens=9_007_199_254_740_992,
            )

    def test_enqueue_splits_before_relay_request_limit(self) -> None:
        facts = [
            UsageFact(
                source_key="s" * 43,
                source_generation=1,
                event_key=f"{index:043d}",
                tool="codex",
                occurred_at="2026-08-03T06:00:00Z",
                observed_at="2026-08-03T06:01:00Z",
                model="m" * 128,
                input_tokens=1,
            )
            for index in range(3000)
        ]
        self.assertEqual(self.state.record_facts(facts), 3000)
        self.state.enqueue(
            config=self.config,
            identity=self.identity,
            source_statuses={"codex": "ok"},
            last_scan_at="2026-08-03T06:01:00Z",
            now=1_754_200_000,
        )
        batch = self.state.ready_outbox(now=1_754_200_000)[0]
        self.assertLessEqual(len(canonical_json(batch.envelope)), MAX_ENVELOPE_BYTES)
        self.assertGreater(self.state.status()["unbatched_operations"], 0)


class TransportTests(ProbeFixture):
    class AcceptedResponse:
        status = 201

        def __enter__(self) -> "TransportTests.AcceptedResponse":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"accepted":true}'

    def enqueue_two(self) -> None:
        for current in (100, 101):
            self.state.enqueue(
                config=self.config,
                identity=self.identity,
                source_statuses={"codex": "ok"},
                last_scan_at="2026-08-03T06:00:00Z",
                force_heartbeat=True,
                now=current,
            )

    def test_transport_failure_never_allows_sequence_overtake(self) -> None:
        self.enqueue_two()
        requests: list[int] = []

        def fail_first(request: object, **_kwargs: object) -> object:
            requests.append(json.loads(request.data)["sequence"])
            raise urllib.error.HTTPError(request.full_url, 503, "deferred", {}, None)

        client = RelayClient(self.config)
        with mock.patch.object(client.opener, "open", side_effect=fail_first):
            result = client.upload_ready(self.state)
        self.assertEqual(result.deferred, 1)
        self.assertEqual(requests, [1])
        self.assertEqual(self.state.status()["outbox_pending"], 2)

        self.state.connection.execute(
            "UPDATE outbox SET next_attempt_at = 0 WHERE delivered_at IS NULL"
        )
        self.state.connection.commit()
        requests = []

        def accept(request: object, **_kwargs: object) -> object:
            requests.append(json.loads(request.data)["sequence"])
            return self.AcceptedResponse()

        client = RelayClient(self.config)
        with mock.patch.object(client.opener, "open", side_effect=accept):
            result = client.upload_ready(self.state)
        self.assertEqual(result.delivered, 2)
        self.assertEqual(requests, [1, 2])
        self.assertEqual(self.state.status()["outbox_pending"], 0)


if __name__ == "__main__":
    unittest.main()
