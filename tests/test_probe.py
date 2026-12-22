from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from vibebar_probe.canonical import canonical_json
from vibebar_probe.cli import main, parse_arguments
from vibebar_probe.config import ProbeConfig, load_config
from vibebar_probe.core_key import (
    ControlClient,
    CoreKeyError,
    CoreKeyFollower,
    CoreMaterial,
    DeviceRevoked,
    NoActiveCore,
)
from vibebar_probe.crypto import decrypt_ingest_for_test, encrypt_ingest
from vibebar_probe.enroll import EnrollClient, EnrollError, enroll_device, secure_origin
from vibebar_probe.identity import create_identity, load_identity
from vibebar_probe.models import SourceObservation, UsageFact
from vibebar_probe.profile import (
    DEFAULT_CONFIG,
    DEFAULT_IDENTITY,
    DEFAULT_STATE,
    ProfileError,
    validate_profile,
)
from vibebar_probe.scanner import UsageScanner, _jsonl, _regular_files
from vibebar_probe.state import MAX_ENVELOPE_BYTES, ProbeState
from vibebar_probe.transport import RelayClient


WORKSPACE = "11111111-1111-4111-8111-111111111111"
DEVICE = "22222222-2222-4222-8222-222222222222"
ENROLL_CODE = "VB-23456-789AB"
ENROLL_TOKEN = "vbr1.synthetic.enrollment-token-not-a-real-secret"
CONTROL_TOKEN = "vbc1.synthetic.control-token-not-a-real-secret"


def p256_recipient() -> tuple[ec.EllipticCurvePrivateKey, str]:
    """A throwaway recipient keypair plus its base64 X9.63 public half."""
    private = ec.generate_private_key(ec.SECP256R1())
    encoded = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return private, base64.b64encode(encoded).decode("ascii")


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


def antigravity_blob(cache: int = 40, *, request_id: str = "synthetic-request") -> bytes:
    usage = b"".join(
        [
            proto_field(2, 10),
            proto_field(3, 3),
            proto_field(5, cache),
            proto_field(9, 2),
            proto_field(10, 1),
            proto_field(11, request_id),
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
            [(1, antigravity_blob(40)), (2, antigravity_blob(55, request_id="synthetic-second-request"))],
        )
        connection.commit()
        connection.close()

        result = self.scanner().scan(datetime(2026, 8, 3, 6, 2, tzinfo=timezone.utc))
        self.assertEqual(result.statuses, {"codex": "error", "claude": "ok", "antigravity": "ok", "grok": "ok"})
        self.assertEqual(result.incomplete_sources["codex"], 1)
        by_tool: dict[str, list[UsageFact]] = {}
        for fact in result.facts:
            by_tool.setdefault(fact.tool, []).append(fact)
        self.assertEqual(len(by_tool["codex"]), 1)
        self.assertEqual(by_tool["codex"][0].input_tokens, 40)
        self.assertEqual(by_tool["codex"][0].cache_read_tokens, 80)
        self.assertEqual(len(by_tool["claude"]), 1)
        self.assertEqual([fact.total_only_tokens for fact in by_tool["grok"]], [100, 40])
        self.assertEqual([fact.cache_read_tokens for fact in by_tool["antigravity"]], [40, 55])
        serialized = canonical_json([fact.operation() for fact in result.facts]).decode()
        self.assertNotIn(secret_text, serialized)
        self.assertNotIn(str(self.home), serialized)
        self.assertNotIn("private-session-id", serialized)
        self.assertNotIn(self.config.bearer_token, serialized)

    def test_antigravity_v1_upgrade_reuses_event_key_and_preserves_outbox(self) -> None:
        path = self.home / ".gemini/antigravity-cli/conversations/synthetic.db"
        path.parent.mkdir(parents=True)
        relative = proto_field(1, proto_field(4, b"".join(
            proto_field(key, value) for key, value in (
                (2, 11), (5, 8), (9, 3), (10, 4), (11, "synthetic-relative")
            )
        )) + proto_field(9, proto_field(10, proto_field(1, 2000))))
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE gen_metadata(idx INTEGER, data BLOB)")
            db.execute("CREATE TABLE trajectory_metadata_blob(id INTEGER, data BLOB)")
            db.execute("INSERT INTO trajectory_metadata_blob VALUES (1, ?)",
                       (proto_field(2, proto_field(1, 1_700_000_000)),))
            db.executemany("INSERT INTO gen_metadata VALUES (?, ?)", (
                (1, antigravity_blob(40, request_id="synthetic-first")),
                (2, antigravity_blob(55, request_id="synthetic-second")),
                (3, relative),
            ))
        db.close()
        facts = self.scanner().scan().facts
        self.assertEqual([fact.cache_read_tokens for fact in facts], [40, 55, 8])
        self.assertEqual([(f.output_tokens, f.reasoning_tokens, f.tool_tokens) for f in facts],
                         [(3, 2, 1), (3, 2, 1), (7, 0, 0)])
        self.assertEqual(facts[-1].occurred_at, "2023-11-14T22:13:22Z")
        self.assertEqual({fact.parser_version for fact in facts}, {4})

        # Reconstruct old observations for the absolute-time rows. The old
        # parser could not place the relative-time request on the clock.
        old = (replace(facts[0], parser_version=2),
               replace(facts[1], parser_version=2, cache_read_tokens=15))
        self.assertEqual(self.state.record_facts(old), 2)
        enqueue_args = dict(config=self.config, identity=self.identity,
                            source_statuses={"antigravity": "ok"}, last_scan_at=facts[0].observed_at)
        self.assertEqual(self.state.enqueue(**enqueue_args), 1)
        before = self.state.connection.execute("SELECT envelope_json FROM outbox WHERE sequence=1").fetchone()[0]

        self.assertEqual(self.state.record_facts(facts), 3)
        self.assertEqual(self.state.status()["unbatched_operations"], 3)
        self.assertEqual(self.state.enqueue(**enqueue_args), 2)
        rows = self.state.connection.execute("SELECT sequence, envelope_json FROM outbox ORDER BY sequence").fetchall()
        self.assertEqual(tuple(rows[0]), (1, before))
        self.assertEqual([row[0] for row in rows], [1, 2])
        sent = [json.loads(decrypt_ingest_for_test(json.loads(row[1]), self.recipient_private))["operations"]
                for row in rows]
        self.assertEqual({op["event_key"] for op in sent[0]}, {fact.event_key for fact in facts[:2]})
        self.assertEqual({op["event_key"] for op in sent[1]}, {fact.event_key for fact in facts})
        self.assertEqual(self.state.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 3)
        self.assertEqual(self.state.record_facts(self.scanner().scan().facts), 0)

    def test_marks_pb_only_antigravity_as_unsupported(self) -> None:
        path = self.home / ".gemini/antigravity-cli/conversations/example.pb"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"opaque")
        result = self.scanner().scan()
        self.assertEqual(result.statuses["antigravity"], "unsupported")

    def test_one_bad_session_file_is_skipped_while_siblings_scan(self) -> None:
        good = self.home / ".codex/sessions/good/session.jsonl"
        bad = self.home / ".codex/sessions/bad/session.jsonl"
        good.parent.mkdir(parents=True)
        bad.parent.mkdir(parents=True)
        good.write_text(
            json.dumps(
                {
                    "type": "event_msg",
                    "timestamp": "2026-08-03T06:00:00Z",
                    "payload": {
                        "type": "token_count",
                        "info": {"total_token_usage": {"input_tokens": 50, "output_tokens": 10}},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        bad.write_text("{ this is not valid json }\n", encoding="utf-8")
        with self.assertLogs("vibebar_probe.scanner", level="WARNING") as captured:
            result = self.scanner().scan(datetime(2026, 8, 3, 6, 2, tzinfo=timezone.utc))
        # A single malformed file is skipped, not promoted to a whole-tool error.
        self.assertEqual(result.statuses["codex"], "error")
        codex_facts = [fact for fact in result.facts if fact.tool == "codex"]
        self.assertEqual(len(codex_facts), 1)
        self.assertEqual(codex_facts[0].input_tokens, 50)
        self.assertEqual(codex_facts[0].output_tokens, 10)
        # The skip is recorded, never swallowed silently.
        self.assertTrue(any("codex" in line for line in captured.output))

    def test_read_refuses_symlink_swapped_after_validation(self) -> None:
        root = self.home / ".codex/sessions/example"
        root.mkdir(parents=True)
        victim = root / "session.jsonl"
        victim.write_text(json.dumps({"type": "context"}) + "\n", encoding="utf-8")
        # Validation accepts the regular file.
        self.assertIn(victim, _regular_files(self.home / ".codex/sessions", suffix=".jsonl"))
        # An attacker swaps the validated path for a symlink to a secret file.
        secret = self.root / "secret.jsonl"
        secret.write_text(json.dumps({"secret": "value"}) + "\n", encoding="utf-8")
        victim.unlink()
        victim.symlink_to(secret)
        self.assertEqual(list(_jsonl(victim)), [])
        # A FIFO swapped in is refused by the post-open regular-file check.
        fifo = self.root / "pipe.jsonl"
        os.mkfifo(fifo)
        self.assertEqual(list(_jsonl(fifo)), [])
        # A genuine regular file is still read.
        self.assertEqual([obj for _, obj in _jsonl(secret)], [{"secret": "value"}])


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
        with mock.patch("vibebar_probe.state.encrypt_ingest", wraps=encrypt_ingest) as seal:
            self.state.enqueue(
                config=self.config,
                identity=self.identity,
                source_statuses={"codex": "ok"},
                last_scan_at="2026-08-03T06:01:00Z",
                now=1_754_200_000,
            )
        for call in seal.call_args_list:
            operations = call.args[0]["operations"]
            size = sum(len(canonical_json(op)) for op in operations)
            self.assertLessEqual(4 * ((size + 2) // 3), MAX_ENVELOPE_BYTES)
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
            raise urllib.error.HTTPError(request.full_url, 503, "deferred", {}, io.BytesIO())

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


class EnrollTests(unittest.TestCase):
    CONTROL_URL = "https://control.example.invalid"
    RELAY_URL = "https://relay.example.invalid"

    class CreatedResponse:
        status = 201

        def __init__(self, body: bytes) -> None:
            self.body = body

        def __enter__(self) -> "EnrollTests.CreatedResponse":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return self.body

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.config_path = self.root / "etc" / "config.json"
        self.credential_path = self.config_path.parent / "credential.json"
        self.identity_path = self.root / "var" / "identity.json"
        self.core_public_key = base64.b64encode(
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        ).decode("ascii")
        self.requests: list[dict[str, object]] = []

    def tearDown(self) -> None:
        self.temp.cleanup()

    def grant(self, control_token: str | None = CONTROL_TOKEN) -> bytes:
        payload = {
            "workspace_id": WORKSPACE,
            "device_id": DEVICE,
            "role": "probe",
            "relay_url": self.RELAY_URL,
            "bearer_token": ENROLL_TOKEN,
            "core": {
                "public_key": self.core_public_key,
                "epoch": 1,
                "key_id": "ingest-epoch-1",
            },
        }
        if control_token is not None:
            payload["control_token"] = control_token
        return json.dumps(payload).encode("utf-8")

    def created(self, request: object, **_kwargs: object) -> object:
        self.requests.append(json.loads(request.data))
        return self.CreatedResponse(self.grant())

    def rejected(self, status: int, error: str) -> object:
        def reject(request: object, **_kwargs: object) -> object:
            self.requests.append(json.loads(request.data))
            raise urllib.error.HTTPError(
                request.full_url,
                status,
                "rejected",
                {},
                io.BytesIO(json.dumps({"error": error}).encode("utf-8")),
            )

        return reject

    def enroll(
        self,
        responder: object,
        *,
        alias: str | None = "Example build server",
        **kwargs: object,
    ) -> dict[str, object]:
        client = EnrollClient(self.CONTROL_URL)
        with mock.patch.object(client.opener, "open", side_effect=responder):
            return enroll_device(
                code=ENROLL_CODE,
                control_url=self.CONTROL_URL,
                config_path=str(self.config_path),
                identity_path=str(self.identity_path),
                alias=alias,
                home_directory=str(self.home),
                client=client,
                **kwargs,
            )

    def test_enrollment_writes_a_configuration_that_load_config_accepts(self) -> None:
        summary = self.enroll(self.created)
        identity = load_identity(str(self.identity_path))
        self.assertEqual(
            self.requests[0],
            {
                "code": ENROLL_CODE,
                "name": "Example build server",
                "platform": "macos" if sys.platform == "darwin" else "linux",
                "signing_public_key": identity.signing_public_key,
            },
        )
        self.assertEqual(os.stat(self.credential_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.config_path).st_mode & 0o777, 0o600)
        self.assertNotIn(ENROLL_TOKEN, json.dumps(summary))
        self.assertNotIn(ENROLL_TOKEN, self.config_path.read_text(encoding="utf-8"))
        # Neither credential is ever printed, and the control token lives only
        # in the 0600 credential file — never in config.json.
        self.assertNotIn(CONTROL_TOKEN, json.dumps(summary))
        self.assertNotIn(CONTROL_TOKEN, self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(
            summary,
            {
                "workspace_id": WORKSPACE,
                "device_id": DEVICE,
                "role": "probe",
                "relay_url": self.RELAY_URL,
                "alias": "Example build server",
                "config_file": str(self.config_path),
                "credential_file": str(self.credential_path),
                "auto_follow": True,
            },
        )
        credential = json.loads(self.credential_path.read_text(encoding="utf-8"))
        self.assertEqual(credential["control_token"], CONTROL_TOKEN)
        config = load_config(str(self.config_path))
        self.assertEqual(config.workspace_id, WORKSPACE)
        self.assertEqual(config.device_id, DEVICE)
        self.assertEqual(config.relay_url, self.RELAY_URL)
        self.assertEqual(config.bearer_token, ENROLL_TOKEN)
        self.assertEqual(config.key_id, "ingest-epoch-1")
        self.assertEqual(config.core_epoch, 1)
        self.assertEqual(base64.b64encode(config.core_public_key).decode(), self.core_public_key)
        self.assertEqual(config.alias, "Example build server")
        self.assertEqual(config.home_directory, str(self.home))
        self.assertEqual(config.control_url, self.CONTROL_URL)
        self.assertEqual(config.control_token, CONTROL_TOKEN)
        self.assertEqual(config.core_key_refresh_seconds, 300)
        self.assertTrue(config.follows_core_key)

    def test_a_control_api_without_control_tokens_still_enrolls(self) -> None:
        """A backend that predates auto-follow must not break enrollment."""
        summary = self.enroll(lambda request, **_kwargs: self.CreatedResponse(self.grant(None)))
        self.assertFalse(summary["auto_follow"])
        raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertNotIn("control_url", raw)
        credential = json.loads(self.credential_path.read_text(encoding="utf-8"))
        self.assertNotIn("control_token", credential)
        config = load_config(str(self.config_path))
        self.assertIsNone(config.control_url)
        self.assertIsNone(config.control_token)
        self.assertFalse(config.follows_core_key)

    def test_default_name_is_the_hostname_trimmed_to_96_characters(self) -> None:
        with mock.patch("vibebar_probe.enroll.socket.gethostname", return_value="e" * 200):
            summary = self.enroll(self.created, alias=None)
        self.assertEqual(summary["alias"], "e" * 96)
        self.assertEqual(self.requests[0]["name"], "e" * 96)
        self.assertEqual(load_config(str(self.config_path)).alias, "e" * 96)

    def test_platform_is_derived_from_sys_platform(self) -> None:
        with mock.patch("vibebar_probe.enroll.sys.platform", "darwin"):
            self.enroll(self.created)
        self.assertEqual(self.requests[0]["platform"], "macos")

    def test_invalid_code_is_actionable_and_writes_nothing(self) -> None:
        with self.assertRaisesRegex(EnrollError, "invalid, expired, or already used"):
            self.enroll(self.rejected(404, "invalid_code"))
        self.assertFalse(self.config_path.exists())
        self.assertFalse(self.credential_path.exists())

    def test_missing_core_points_at_the_core_enrollment(self) -> None:
        with self.assertRaisesRegex(EnrollError, "no active Core"):
            self.enroll(self.rejected(409, "no_active_core"))
        self.assertFalse(self.credential_path.exists())

    def test_network_failure_suggests_a_retry(self) -> None:
        def unreachable(_request: object, **_kwargs: object) -> object:
            raise urllib.error.URLError("name resolution failed")

        with self.assertRaisesRegex(EnrollError, "run enroll again"):
            self.enroll(unreachable)
        self.assertFalse(self.credential_path.exists())

    def test_existing_files_are_kept_until_force_is_passed(self) -> None:
        self.enroll(self.created)
        first_key = load_identity(str(self.identity_path)).signing_public_key
        with self.assertRaisesRegex(EnrollError, "--force"):
            self.enroll(self.created)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(load_config(str(self.config_path)).alias, "Example build server")

        summary = self.enroll(self.created, alias="Renamed probe", force=True)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.requests[1]["signing_public_key"], first_key)
        self.assertEqual(summary["alias"], "Renamed probe")
        self.assertEqual(load_config(str(self.config_path)).alias, "Renamed probe")
        self.assertEqual(os.stat(self.credential_path).st_mode & 0o777, 0o600)

    def test_control_url_rejects_non_loopback_http(self) -> None:
        with self.assertRaisesRegex(EnrollError, "loopback"):
            enroll_device(
                code=ENROLL_CODE,
                control_url="http://control.example.invalid",
                config_path=str(self.config_path),
                identity_path=str(self.identity_path),
            )
        self.assertFalse(self.config_path.exists())
        self.assertFalse(self.identity_path.exists())

    def test_secure_origin_accepts_only_loopback_http(self) -> None:
        for origin in (
            "http://127.0.0.1:18765",
            "http://127.5.5.5:18765/",
            "http://[::1]:18765",
            "http://localhost:18765",
            "https://relay.example.invalid",
        ):
            self.assertEqual(secure_origin(origin, "relay_url"), origin.rstrip("/"))
        for origin in (
            "http://control.example.invalid",
            "http://10.0.0.5:18765",
            "http://127.0.0.1.example.invalid",
        ):
            with self.assertRaisesRegex(EnrollError, "loopback"):
                secure_origin(origin, "relay_url")

    def test_loopback_http_enrolls_and_load_config_accepts_it(self) -> None:
        self.RELAY_URL = "http://127.0.0.1:18765"
        summary = self.enroll(self.created)
        self.assertEqual(summary["relay_url"], "http://127.0.0.1:18765")
        self.assertEqual(load_config(str(self.config_path)).relay_url, "http://127.0.0.1:18765")

    def test_load_config_rejects_non_loopback_http_relay(self) -> None:
        self.enroll(self.created)
        raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        raw["relay_url"] = "http://relay.example.invalid"
        self.config_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "loopback"):
            load_config(str(self.config_path))

    def test_malformed_code_never_reaches_the_network(self) -> None:
        client = EnrollClient(self.CONTROL_URL)
        with mock.patch.object(client.opener, "open", side_effect=AssertionError("no request")):
            with self.assertRaisesRegex(EnrollError, "VB-XXXXX-XXXXX"):
                enroll_device(
                    code="not-a-code",
                    control_url=self.CONTROL_URL,
                    config_path=str(self.config_path),
                    identity_path=str(self.identity_path),
                    client=client,
                )


class CoreKeyFollowTests(unittest.TestCase):
    """Auto-follow: a probe converges on the workspace's current Core key.

    Every poll is stubbed. Nothing here touches the network.
    """

    CONTROL_URL = "https://control.example.invalid"
    RELAY_URL = "https://relay.example.invalid"

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.old_private, self.old_public = p256_recipient()
        self.new_private, self.new_public = p256_recipient()
        self.config_path = self.root / "etc" / "config.json"
        self.credential_path = self.config_path.parent / "credential.json"
        self.config_path.parent.mkdir(parents=True)
        self.write_files(control=True)
        self.identity_path = self.root / "identity.json"
        self.identity = create_identity(str(self.identity_path))
        self.state_path = self.root / "probe.sqlite3"
        self.state = ProbeState(str(self.state_path))
        self.clock = 1000.0
        self.calls: list[tuple[str, str]] = []

    def tearDown(self) -> None:
        self.state.close()
        self.temp.cleanup()

    def write_files(self, *, control: bool) -> None:
        credential: dict[str, object] = {
            "schema": 1,
            "workspace_id": WORKSPACE,
            "device_id": DEVICE,
            "role": "probe",
            "bearer_token": ENROLL_TOKEN,
        }
        configuration: dict[str, object] = {
            "schema": 1,
            "workspace_id": WORKSPACE,
            "device_id": DEVICE,
            "relay_url": self.RELAY_URL,
            "credential_file": str(self.credential_path),
            "core_public_key": self.old_public,
            "core_epoch": 1,
            "key_id": "ingest-epoch-1",
            "alias": "Example build server",
            "home_directory": str(self.home),
        }
        if control:
            credential["control_token"] = CONTROL_TOKEN
            configuration["control_url"] = self.CONTROL_URL
        for path, payload in (
            (self.credential_path, credential),
            (self.config_path, configuration),
        ):
            path.write_text(json.dumps(payload), encoding="utf-8")
            os.chmod(path, 0o600)

    def material(self, *, epoch: int = 5, workspace: str = WORKSPACE) -> CoreMaterial:
        return CoreMaterial(
            workspace_id=workspace,
            relay_url=self.RELAY_URL,
            core_public_key=base64.b64decode(self.new_public, validate=True),
            core_epoch=epoch,
            key_id=f"ingest-epoch-{epoch}",
        )

    def follower(self, answer: object) -> CoreKeyFollower:
        """A follower whose client returns, or raises, `answer` on every poll."""
        calls = self.calls

        class StubClient:
            def __init__(self, control_url: str, control_token: str) -> None:
                calls.append((control_url, control_token))

            def fetch_workspace(self) -> CoreMaterial:
                if isinstance(answer, Exception):
                    raise answer
                return answer  # type: ignore[return-value]

        return CoreKeyFollower(
            str(self.config_path),
            client_factory=StubClient,
            clock=lambda: self.clock,
        )

    def enqueue(self, config: ProbeConfig, now: int) -> dict[str, object]:
        sequence = self.state.enqueue(
            config=config,
            identity=self.identity,
            source_statuses={"codex": "ok"},
            last_scan_at="2026-08-03T06:00:00Z",
            force_heartbeat=True,
            now=now,
        )
        assert sequence is not None
        row = self.state.connection.execute(
            "SELECT envelope_json FROM outbox WHERE sequence = ?", (sequence,)
        ).fetchone()
        return json.loads(row["envelope_json"])

    # -- adoption ----------------------------------------------------

    def test_epoch_change_rewrites_config_and_reseals_to_the_new_key(self) -> None:
        config = load_config(str(self.config_path))
        before = self.enqueue(config, now=100)
        self.assertEqual(before["core_epoch"], 1)
        # The pre-rotation batch is readable only by the outgoing Core.
        decrypt_ingest_for_test(before, self.old_private)

        with self.assertLogs("vibebar_probe.core_key", level="WARNING") as captured:
            updated = self.follower(self.material()).refresh(config, self.state)

        self.assertEqual(self.calls, [(self.CONTROL_URL, CONTROL_TOKEN)])
        self.assertEqual(updated.core_epoch, 5)
        self.assertEqual(updated.key_id, "ingest-epoch-5")
        self.assertEqual(
            base64.b64encode(updated.core_public_key).decode("ascii"), self.new_public
        )
        # One line, naming the epoch change and no key material.
        self.assertEqual(len(captured.output), 1)
        self.assertIn("epoch 1 -> 5", captured.output[0])
        self.assertNotIn(self.new_public, captured.output[0])
        self.assertNotIn(CONTROL_TOKEN, captured.output[0])

        # The rewrite is durable, still owner-only, and still parses.
        self.assertEqual(os.stat(self.config_path).st_mode & 0o777, 0o600)
        reloaded = load_config(str(self.config_path))
        self.assertEqual(reloaded.core_epoch, 5)
        self.assertEqual(reloaded.key_id, "ingest-epoch-5")
        self.assertEqual(
            base64.b64encode(reloaded.core_public_key).decode("ascii"), self.new_public
        )
        # Untouched fields survive the partial rewrite.
        self.assertEqual(reloaded.relay_url, self.RELAY_URL)
        self.assertEqual(reloaded.alias, "Example build server")
        self.assertEqual(reloaded.control_url, self.CONTROL_URL)
        self.assertEqual(reloaded.control_token, CONTROL_TOKEN)
        # No stray temp file left beside it.
        self.assertEqual(
            sorted(p.name for p in self.config_path.parent.iterdir()),
            ["config.json", "credential.json"],
        )

        after = self.enqueue(updated, now=101)
        self.assertEqual(after["core_epoch"], 5)
        self.assertEqual(after["key_id"], "ingest-epoch-5")
        decrypt_ingest_for_test(after, self.new_private)
        with self.assertRaises(Exception):
            decrypt_ingest_for_test(after, self.old_private)

    def test_rotation_requeues_operations_and_keeps_the_sequence_contiguous(self) -> None:
        """The relay only accepts `last_sequence + 1`, so nothing may be dropped."""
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
        config = load_config(str(self.config_path))
        self.state.record_facts([fact])
        stale = self.enqueue(config, now=100)
        self.assertEqual(stale["sequence"], 1)
        self.assertEqual(self.state.status()["unbatched_operations"], 0)
        self.assertEqual(self.state.status()["outbox_pending"], 1)

        updated = self.follower(self.material()).refresh(config, self.state)

        status = self.state.status()
        # The undelivered batch is still there, still numbered 1: deleting or
        # renumbering it would open a gap the relay refuses forever.
        self.assertEqual(status["outbox_pending"], 1)
        self.assertEqual(status["oldest_pending_sequence"], 1)
        self.assertEqual(status["next_sequence"], 2)
        # Its facts are queued again so they get resealed to the new Core.
        self.assertEqual(status["unbatched_operations"], 1)

        fresh = self.enqueue(updated, now=101)
        self.assertEqual(fresh["sequence"], 2)  # contiguous, never reused
        self.assertEqual(fresh["core_epoch"], 5)
        payload = json.loads(decrypt_ingest_for_test(fresh, self.new_private))
        self.assertEqual(payload["previous_sequence"], 1)
        self.assertEqual([op["event_key"] for op in payload["operations"]], ["e" * 43])

    # -- failures never disturb a working probe ----------------------

    def test_a_failed_poll_leaves_the_configuration_untouched(self) -> None:
        original = self.config_path.read_text(encoding="utf-8")
        config = load_config(str(self.config_path))
        for answer in (
            CoreKeyError("cannot reach the control API"),
            NoActiveCore("workspace has no active Core yet"),
            RuntimeError("something entirely unexpected"),
        ):
            with self.subTest(answer=type(answer).__name__):
                self.clock += 10_000
                with self.assertLogs("vibebar_probe.core_key"):
                    unchanged = self.follower(answer).refresh(config, self.state)
                self.assertEqual(unchanged, config)
                self.assertEqual(self.config_path.read_text(encoding="utf-8"), original)
                self.assertEqual(self.state.status()["unbatched_operations"], 0)

    def test_a_revoked_device_stops_asking_for_a_long_while(self) -> None:
        config = load_config(str(self.config_path))
        follower = self.follower(DeviceRevoked("device is revoked"))
        with self.assertLogs("vibebar_probe.core_key", level="ERROR") as captured:
            self.assertEqual(follower.refresh(config, self.state), config)
        self.assertIn("revoked", captured.output[0])
        # A normal refresh window later it is still not asking again.
        self.clock += 600
        self.assertEqual(follower.refresh(config, self.state), config)
        self.assertEqual(len(self.calls), 1)
        # Only after the much longer revoked backoff does it retry.
        self.clock += 3600
        with self.assertLogs("vibebar_probe.core_key", level="ERROR"):
            follower.refresh(config, self.state)
        self.assertEqual(len(self.calls), 2)

    def test_an_answer_for_another_workspace_is_ignored(self) -> None:
        original = self.config_path.read_text(encoding="utf-8")
        config = load_config(str(self.config_path))
        other = "99999999-9999-4999-8999-999999999999"
        with self.assertLogs("vibebar_probe.core_key", level="ERROR"):
            unchanged = self.follower(self.material(workspace=other)).refresh(
                config, self.state
            )
        self.assertEqual(unchanged, config)
        self.assertEqual(self.config_path.read_text(encoding="utf-8"), original)

    def test_a_stale_epoch_never_rolls_the_probe_backwards(self) -> None:
        config = load_config(str(self.config_path))
        rotated = self.follower(self.material(epoch=5)).refresh(config, self.state)
        self.assertEqual(rotated.core_epoch, 5)
        current = self.config_path.read_text(encoding="utf-8")

        # A stale read must not move the probe back onto a dead lease.
        self.clock += 10_000
        stale = CoreMaterial(
            workspace_id=WORKSPACE,
            relay_url=self.RELAY_URL,
            core_public_key=base64.b64decode(self.old_public, validate=True),
            core_epoch=2,
            key_id="ingest-epoch-2",
        )
        with self.assertLogs("vibebar_probe.core_key", level="WARNING") as captured:
            unchanged = self.follower(stale).refresh(rotated, self.state)
        self.assertEqual(unchanged, rotated)
        self.assertIn("already at 5", captured.output[0])
        self.assertEqual(self.config_path.read_text(encoding="utf-8"), current)

    def test_a_new_key_at_the_same_epoch_is_adopted(self) -> None:
        """Rotation normally bumps the epoch, but an operator can re-key in
        place with seed-workspace.mjs. The Control API is authoritative, so a
        genuinely different key at the current epoch is still followed."""
        config = load_config(str(self.config_path))
        rekeyed = CoreMaterial(
            workspace_id=WORKSPACE,
            relay_url=self.RELAY_URL,
            core_public_key=base64.b64decode(self.new_public, validate=True),
            core_epoch=1,
            key_id="ingest-epoch-1",
        )
        with self.assertLogs("vibebar_probe.core_key", level="WARNING"):
            updated = self.follower(rekeyed).refresh(config, self.state)
        self.assertEqual(updated.core_epoch, 1)
        self.assertEqual(
            base64.b64encode(load_config(str(self.config_path)).core_public_key).decode(),
            self.new_public,
        )

    def test_an_unchanged_answer_rewrites_nothing(self) -> None:
        config = load_config(str(self.config_path))
        same = CoreMaterial(
            workspace_id=WORKSPACE,
            relay_url=self.RELAY_URL,
            core_public_key=config.core_public_key,
            core_epoch=config.core_epoch,
            key_id=config.key_id,
        )
        written_at = os.stat(self.config_path).st_mtime_ns
        self.assertEqual(self.follower(same).refresh(config, self.state), config)
        self.assertEqual(os.stat(self.config_path).st_mtime_ns, written_at)
        self.assertEqual(self.state.status()["unbatched_operations"], 0)

    # -- probes that predate auto-follow ------------------------------

    def test_a_probe_without_a_control_token_never_polls(self) -> None:
        self.write_files(control=False)
        config = load_config(str(self.config_path))
        self.assertFalse(config.follows_core_key)
        original = self.config_path.read_text(encoding="utf-8")

        def explode(*_args: object) -> object:
            raise AssertionError("a probe with no control token must not poll")

        follower = CoreKeyFollower(
            str(self.config_path), client_factory=explode, clock=lambda: self.clock
        )
        self.assertEqual(follower.refresh(config, self.state), config)
        self.assertEqual(self.config_path.read_text(encoding="utf-8"), original)

    def test_a_control_url_without_a_token_stays_disarmed(self) -> None:
        raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        credential = json.loads(self.credential_path.read_text(encoding="utf-8"))
        del credential["control_token"]
        self.credential_path.write_text(json.dumps(credential), encoding="utf-8")
        self.config_path.write_text(json.dumps(raw), encoding="utf-8")
        config = load_config(str(self.config_path))
        self.assertEqual(config.control_url, self.CONTROL_URL)
        self.assertIsNone(config.control_token)
        self.assertFalse(config.follows_core_key)

    # -- the run loop actually uses it --------------------------------

    def test_run_once_follows_the_key_and_reports_the_epoch(self) -> None:
        """The cycle refreshes before it enqueues, and hands the new config back."""
        material = self.material()
        calls = self.calls

        class StubControlClient:
            def __init__(self, control_url: str, control_token: str) -> None:
                calls.append((control_url, control_token))

            def fetch_workspace(self) -> CoreMaterial:
                return material

        class StubRelayClient:
            def __init__(self, _config: ProbeConfig) -> None:
                pass

            def upload_ready(self, _state: ProbeState) -> object:
                # Nothing in this suite may touch the network.
                from vibebar_probe.transport import UploadResult

                return UploadResult(0, 0, 0)

        self.state.close()
        stdout = io.StringIO()
        argv = [
            "vibebar-probe",
            "run-once",
            "--config",
            str(self.config_path),
            "--identity",
            str(self.identity_path),
            "--state",
            str(self.state_path),
        ]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("vibebar_probe.core_key.ControlClient", StubControlClient))
            stack.enter_context(mock.patch("vibebar_probe.cli.RelayClient", StubRelayClient))
            stack.enter_context(mock.patch.dict(os.environ, {}, clear=True))
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(contextlib.redirect_stdout(stdout))
            main()
        self.state = ProbeState(str(self.state_path))

        summary = json.loads(stdout.getvalue())
        self.assertEqual(calls, [(self.CONTROL_URL, CONTROL_TOKEN)])
        self.assertEqual(summary["core_epoch"], 5)
        # The batch this cycle produced is already sealed to the new Core.
        envelope = json.loads(
            self.state.connection.execute(
                "SELECT envelope_json FROM outbox ORDER BY sequence DESC LIMIT 1"
            ).fetchone()["envelope_json"]
        )
        self.assertEqual(envelope["core_epoch"], 5)
        decrypt_ingest_for_test(envelope, self.new_private)
        self.assertEqual(load_config(str(self.config_path)).core_epoch, 5)

    # -- polling cadence ----------------------------------------------

    def test_the_poll_is_rate_limited_to_the_refresh_interval(self) -> None:
        config = load_config(str(self.config_path))
        follower = self.follower(self.material(epoch=1))
        follower.refresh(config, self.state)
        self.assertEqual(len(self.calls), 1)
        # Same cycle a minute later: the daemon scans far more often than it
        # needs to ask the Control API anything.
        self.clock += 60
        follower.refresh(config, self.state)
        self.assertEqual(len(self.calls), 1)
        self.clock += 241  # past the 300s default
        follower.refresh(config, self.state)
        self.assertEqual(len(self.calls), 2)

    def test_the_refresh_interval_is_configurable_and_bounded(self) -> None:
        raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        raw["core_key_refresh_seconds"] = 60
        self.config_path.write_text(json.dumps(raw), encoding="utf-8")
        self.assertEqual(load_config(str(self.config_path)).core_key_refresh_seconds, 60)
        for invalid in (29, 86401):
            with self.subTest(value=invalid):
                raw["core_key_refresh_seconds"] = invalid
                self.config_path.write_text(json.dumps(raw), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "core_key_refresh_seconds"):
                    load_config(str(self.config_path))


class ControlClientTests(unittest.TestCase):
    """The HTTP half of auto-follow, with the opener mocked out."""

    CONTROL_URL = "https://control.example.invalid"

    class Response:
        def __init__(self, body: bytes, status: int = 200) -> None:
            self.body = body
            self.status = status

        def __enter__(self) -> "ControlClientTests.Response":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, size: int | None = None) -> bytes:
            return self.body if size is None else self.body[:size]

    def setUp(self) -> None:
        _, self.core_public_key = p256_recipient()
        self.client = ControlClient(self.CONTROL_URL, CONTROL_TOKEN)

    def body(self, **overrides: object) -> bytes:
        payload: dict[str, object] = {
            "workspace_id": WORKSPACE,
            "relay_url": "https://relay.example.invalid",
            "core": {
                "public_key": self.core_public_key,
                "epoch": 5,
                "key_id": "ingest-epoch-5",
            },
        }
        payload.update(overrides)
        return json.dumps(payload).encode("utf-8")

    def fetch(self, responder: object) -> CoreMaterial:
        with mock.patch.object(self.client.opener, "open", side_effect=responder):
            return self.client.fetch_workspace()

    def responds(self, body: bytes) -> object:
        def respond(request: object, **_kwargs: object) -> object:
            self.request = request
            return self.Response(body)

        return respond

    def rejects(self, status: int, error: str) -> object:
        def reject(request: object, **_kwargs: object) -> object:
            raise urllib.error.HTTPError(
                request.full_url,
                status,
                "rejected",
                {},
                io.BytesIO(json.dumps({"error": error}).encode("utf-8")),
            )

        return reject

    def test_a_healthy_answer_parses_into_core_material(self) -> None:
        material = self.fetch(self.responds(self.body()))
        self.assertEqual(self.request.full_url, f"{self.CONTROL_URL}/api/v1/probe/workspace")
        self.assertEqual(self.request.get_method(), "GET")
        self.assertEqual(
            self.request.get_header("Authorization"), f"Bearer {CONTROL_TOKEN}"
        )
        self.assertEqual(material.workspace_id, WORKSPACE)
        self.assertEqual(material.core_epoch, 5)
        self.assertEqual(material.key_id, "ingest-epoch-5")
        self.assertEqual(
            base64.b64encode(material.core_public_key).decode("ascii"), self.core_public_key
        )

    def test_the_documented_refusals_map_to_their_own_exceptions(self) -> None:
        with self.assertRaises(DeviceRevoked):
            self.fetch(self.rejects(403, "device_revoked"))
        with self.assertRaises(NoActiveCore):
            self.fetch(self.rejects(409, "no_active_core"))
        for status, error in ((401, "unauthorized"), (429, "rate_limited"), (503, "unavailable")):
            with self.subTest(status=status):
                with self.assertRaises(CoreKeyError):
                    self.fetch(self.rejects(status, error))

    def test_a_malformed_body_is_refused_before_it_reaches_the_config(self) -> None:
        cases = {
            "not a P-256 point": self.body(
                core={
                    "public_key": base64.b64encode(b"\x04" + b"\x00" * 10).decode(),
                    "epoch": 5,
                    "key_id": "ingest-epoch-5",
                }
            ),
            "compressed point": self.body(
                core={
                    "public_key": base64.b64encode(b"\x02" + b"\x00" * 64).decode(),
                    "epoch": 5,
                    "key_id": "ingest-epoch-5",
                }
            ),
            "zero epoch": self.body(
                core={"public_key": self.core_public_key, "epoch": 0, "key_id": "k"}
            ),
            "empty key id": self.body(
                core={"public_key": self.core_public_key, "epoch": 5, "key_id": ""}
            ),
            "oversized key id": self.body(
                core={"public_key": self.core_public_key, "epoch": 5, "key_id": "k" * 129}
            ),
            "no core block": self.body(core=None),
            "plain http relay": self.body(relay_url="http://relay.example.invalid"),
            "workspace is not a uuid": self.body(workspace_id="not-a-uuid"),
            "not an object": b"[]",
            "not json": b"<html>gateway error</html>",
        }
        for label, body in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(CoreKeyError):
                    self.fetch(self.responds(body))

    def test_an_implausibly_large_body_is_refused(self) -> None:
        with self.assertRaisesRegex(CoreKeyError, "implausibly large"):
            self.fetch(self.responds(b"x" * (64 * 1024 + 1)))

    def test_a_network_failure_is_a_core_key_error(self) -> None:
        def unreachable(_request: object, **_kwargs: object) -> object:
            raise urllib.error.URLError("name resolution failed")

        with self.assertRaisesRegex(CoreKeyError, "cannot reach"):
            self.fetch(unreachable)

    def test_the_control_origin_rule_matches_the_relay_one(self) -> None:
        with self.assertRaisesRegex(ValueError, "loopback"):
            ControlClient("http://control.example.invalid", CONTROL_TOKEN)
        self.assertEqual(
            ControlClient("http://127.0.0.1:14000/", CONTROL_TOKEN).control_url,
            "http://127.0.0.1:14000",
        )


class ProfileTests(unittest.TestCase):
    CONTROL_URL = "https://control.example.invalid"
    RELAY_URL = "https://relay.example.invalid"
    PROFILE = "team2"

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.config_root = self.root / "etc" / "vibebar-probe"
        self.state_root = self.root / "var" / "lib" / "vibebar-probe"
        self.config_path = self.config_root / "profiles" / self.PROFILE / "config.json"
        self.credential_path = self.config_path.parent / "credential.json"
        self.identity_path = self.state_root / "profiles" / self.PROFILE / "identity.json"
        self.state_path = self.state_root / "profiles" / self.PROFILE / "probe.sqlite3"
        self.requests: list[dict[str, object]] = []

    def tearDown(self) -> None:
        self.temp.cleanup()

    def roots(self) -> object:
        """Point the profile roots at the temporary directory."""
        return mock.patch.multiple(
            "vibebar_probe.profile",
            CONFIG_ROOT=str(self.config_root),
            STATE_ROOT=str(self.state_root),
        )

    def parse(self, argv: list[str], **environment: str) -> object:
        with mock.patch.dict(os.environ, environment, clear=True):
            return parse_arguments(argv)

    def stub_client(self) -> object:
        requests = self.requests
        core_public_key = base64.b64encode(
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        ).decode("ascii")
        self.core_public_key = core_public_key

        class StubEnrollClient:
            def __init__(self, control_url: str, timeout_seconds: int = 30) -> None:
                self.control_url = control_url

            def consume(self, body: dict[str, object]) -> dict[str, object]:
                requests.append(body)
                return {
                    "workspace_id": WORKSPACE,
                    "device_id": DEVICE,
                    "role": "probe",
                    "relay_url": ProfileTests.RELAY_URL,
                    "bearer_token": ENROLL_TOKEN,
                    "control_token": CONTROL_TOKEN,
                    "core": {
                        "public_key": core_public_key,
                        "epoch": 1,
                        "key_id": "ingest-epoch-1",
                    },
                }

        return StubEnrollClient

    def run_cli(self, argv: list[str], client: object | None = None) -> str:
        stdout = io.StringIO()
        patches = [
            self.roots(),
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(sys, "argv", ["vibebar-probe", *argv]),
            contextlib.redirect_stdout(stdout),
        ]
        if client is not None:
            patches.append(mock.patch("vibebar_probe.enroll.EnrollClient", client))
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            main()
        return stdout.getvalue()

    def test_profile_derives_the_config_identity_and_state_paths(self) -> None:
        args = self.parse(["--profile", self.PROFILE, "run"])
        self.assertEqual(args.profile, self.PROFILE)
        self.assertEqual(args.config, "/etc/vibebar-probe/profiles/team2/config.json")
        self.assertEqual(args.identity, "/var/lib/vibebar-probe/profiles/team2/identity.json")
        self.assertEqual(args.state, "/var/lib/vibebar-probe/profiles/team2/probe.sqlite3")
        self.assertEqual(args.derived_paths, ("config", "identity", "state"))

    def test_profile_is_accepted_before_and_after_the_subcommand(self) -> None:
        before = self.parse(["--profile", self.PROFILE, "status"])
        after = self.parse(["status", "--profile", self.PROFILE])
        self.assertEqual(before.state, after.state)
        self.assertEqual(after.config, "/etc/vibebar-probe/profiles/team2/config.json")

    def test_without_a_profile_the_single_probe_paths_are_unchanged(self) -> None:
        args = self.parse(["run"])
        self.assertIsNone(args.profile)
        self.assertEqual(args.derived_paths, ())
        self.assertEqual(args.config, "/etc/vibebar-probe/config.json")
        self.assertEqual(args.identity, "/var/lib/vibebar-probe/identity.json")
        self.assertEqual(args.state, "/var/lib/vibebar-probe/probe.sqlite3")
        self.assertEqual(
            (DEFAULT_CONFIG, DEFAULT_IDENTITY, DEFAULT_STATE),
            (args.config, args.identity, args.state),
        )

    def test_explicit_paths_beat_the_profile_location(self) -> None:
        args = self.parse(
            [
                "--profile",
                self.PROFILE,
                "--config",
                "/example/config.json",
                "--state",
                "/example/probe.sqlite3",
                "run",
            ]
        )
        self.assertEqual(args.config, "/example/config.json")
        self.assertEqual(args.state, "/example/probe.sqlite3")
        self.assertEqual(args.identity, "/var/lib/vibebar-probe/profiles/team2/identity.json")
        self.assertEqual(args.derived_paths, ("identity",))

    def test_environment_paths_beat_the_profile_location(self) -> None:
        args = self.parse(
            ["--profile", self.PROFILE, "run"],
            VIBEBAR_PROBE_CONFIG="/example/config.json",
            VIBEBAR_PROBE_IDENTITY="/example/identity.json",
        )
        self.assertEqual(args.config, "/example/config.json")
        self.assertEqual(args.identity, "/example/identity.json")
        self.assertEqual(args.state, "/var/lib/vibebar-probe/profiles/team2/probe.sqlite3")
        self.assertEqual(args.derived_paths, ("state",))

    def test_an_explicit_path_still_beats_the_environment(self) -> None:
        args = self.parse(
            ["--profile", self.PROFILE, "--config", "/example/flag.json", "run"],
            VIBEBAR_PROBE_CONFIG="/example/environment.json",
        )
        self.assertEqual(args.config, "/example/flag.json")

    def test_invalid_profile_names_are_rejected(self) -> None:
        for name in ("", "Team2", "team 2", "team/2", "team_2", "..", "t" * 33):
            with self.subTest(name=name):
                with self.assertRaises(ProfileError):
                    validate_profile(name)
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        self.parse(["--profile", name, "run"])
        for name in ("t", "team-2", "0", "t" * 32):
            with self.subTest(name=name):
                self.assertEqual(validate_profile(name), name)

    def test_enrollment_under_a_profile_writes_into_the_profile_directories(self) -> None:
        client = self.stub_client()
        printed = self.run_cli(
            [
                "enroll",
                "--profile",
                self.PROFILE,
                "--code",
                ENROLL_CODE,
                "--control-url",
                self.CONTROL_URL,
                "--alias",
                "Example build server",
                "--home-directory",
                str(self.home),
            ],
            client=client,
        )
        summary = json.loads(printed)
        identity = load_identity(str(self.identity_path))
        self.assertEqual(
            self.requests,
            [
                {
                    "code": ENROLL_CODE,
                    "name": "Example build server",
                    "platform": "macos" if sys.platform == "darwin" else "linux",
                    "signing_public_key": identity.signing_public_key,
                }
            ],
        )
        self.assertEqual(summary["config_file"], str(self.config_path))
        self.assertEqual(summary["credential_file"], str(self.credential_path))
        self.assertNotIn(ENROLL_TOKEN, printed)
        self.assertNotIn(CONTROL_TOKEN, printed)
        self.assertEqual(os.stat(self.config_path.parent).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(self.identity_path.parent).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(self.credential_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.identity_path).st_mode & 0o777, 0o600)
        self.assertFalse((self.config_root / "config.json").exists())
        self.assertFalse((self.state_root / "identity.json").exists())

        config = load_config(str(self.config_path))
        self.assertEqual(config.workspace_id, WORKSPACE)
        self.assertEqual(config.device_id, DEVICE)
        self.assertEqual(config.relay_url, self.RELAY_URL)
        self.assertEqual(config.bearer_token, ENROLL_TOKEN)
        self.assertEqual(config.alias, "Example build server")
        self.assertEqual(config.home_directory, str(self.home))
        self.assertEqual(base64.b64encode(config.core_public_key).decode(), self.core_public_key)

    def test_enrollment_prompts_when_code_flag_is_omitted(self) -> None:
        client = self.stub_client()
        with mock.patch("vibebar_probe.cli.getpass.getpass", return_value=ENROLL_CODE) as prompt:
            printed = self.run_cli(
                [
                    "enroll",
                    "--profile",
                    self.PROFILE,
                    "--control-url",
                    self.CONTROL_URL,
                    "--alias",
                    "Example build server",
                    "--home-directory",
                    str(self.home),
                ],
                client=client,
            )
        prompt.assert_called_once()
        self.assertEqual(self.requests[0]["code"], ENROLL_CODE)
        self.assertNotIn(ENROLL_CODE, printed)

    def test_version_and_self_test_need_no_real_configuration(self) -> None:
        version = self.run_cli(["version"]).strip()
        self.assertEqual(version, "0.3.0")
        result = json.loads(self.run_cli(["self-test"]))
        self.assertTrue(result["ok"])
        self.assertTrue(result["identity_created"])
        self.assertEqual(result["version"], version)
        self.assertEqual(result["state"]["outbox_pending"], 0)

    def test_a_second_profile_gets_its_own_identity_key(self) -> None:
        client = self.stub_client()
        for name in (self.PROFILE, "team3"):
            self.run_cli(
                [
                    "enroll",
                    "--profile",
                    name,
                    "--code",
                    ENROLL_CODE,
                    "--control-url",
                    self.CONTROL_URL,
                    "--alias",
                    "Example build server",
                    "--home-directory",
                    str(self.home),
                ],
                client=client,
            )
        other_identity = self.state_root / "profiles" / "team3" / "identity.json"
        self.assertNotEqual(
            load_identity(str(self.identity_path)).signing_public_key,
            load_identity(str(other_identity)).signing_public_key,
        )
        self.assertNotEqual(
            self.requests[0]["signing_public_key"], self.requests[1]["signing_public_key"]
        )

    def test_status_uses_the_profile_state_database(self) -> None:
        printed = self.run_cli(["--profile", self.PROFILE, "status"])
        self.assertEqual(json.loads(printed)["outbox_pending"], 0)
        self.assertTrue(self.state_path.exists())
        self.assertEqual(os.stat(self.state_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.state_path.parent).st_mode & 0o777, 0o700)
        self.assertFalse((self.state_root / "probe.sqlite3").exists())

    def test_init_identity_writes_only_the_profile_identity(self) -> None:
        printed = self.run_cli(["init-identity", "--profile", self.PROFILE])
        self.assertEqual(
            json.loads(printed)["signing_public_key"],
            load_identity(str(self.identity_path)).signing_public_key,
        )
        self.assertEqual(os.stat(self.identity_path.parent).st_mode & 0o777, 0o700)
        self.assertFalse((self.state_root / "identity.json").exists())


if __name__ == "__main__":
    unittest.main()
