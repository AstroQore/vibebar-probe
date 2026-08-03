from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canonical import b64, canonical_json, timestamp
from .config import ProbeConfig
from .identity import ProbeIdentity


HKDF_SALT = b"VibeBar Sync Protocol v1\x00"


def _info(workspace_id: str, producer_id: str, stream: str, sequence: int) -> bytes:
    return (
        b"vibebar/envelope/v1\x00"
        + stream.encode("ascii")
        + b"\x00"
        + workspace_id.encode("ascii")
        + b"\x00"
        + producer_id.encode("ascii")
        + b"\x00"
        + sequence.to_bytes(8, "big", signed=False)
    )


def encrypt_ingest(
    payload: dict[str, Any],
    *,
    config: ProbeConfig,
    identity: ProbeIdentity,
    sequence: int,
    created_at: datetime | None = None,
    ephemeral_private_key: ec.EllipticCurvePrivateKey | None = None,
    nonce: bytes | None = None,
) -> dict[str, Any]:
    created = (created_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    # Relay admission expiry is deliberately long. Delivered replay retention
    # is a separate local policy; pending outbox rows are never pruned, and a
    # prolonged network outage must not make their signed envelopes unusable.
    expires = created + timedelta(days=366)
    ephemeral = ephemeral_private_key or ec.generate_private_key(ec.SECP256R1())
    recipient = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), config.core_public_key
    )
    shared = ephemeral.exchange(ec.ECDH(), recipient)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=_info(config.workspace_id, config.device_id, "ingest", sequence),
    ).derive(shared)
    iv = nonce or __import__("os").urandom(12)
    if len(iv) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    ephemeral_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    header: dict[str, Any] = {
        "protocol_version": 1,
        "minimum_consumer_version": 1,
        "workspace_id": config.workspace_id,
        "stream": "ingest",
        "producer_id": config.device_id,
        "sequence": sequence,
        "core_epoch": config.core_epoch,
        "key_id": config.key_id,
        "created_at": timestamp(created),
        "expires_at": timestamp(expires),
        "ephemeral_public_key": b64(ephemeral_public),
        "nonce": b64(iv),
        "signing_public_key": identity.signing_public_key,
    }
    ciphertext = AESGCM(key).encrypt(iv, canonical_json(payload), canonical_json(header))
    unsigned = dict(header)
    unsigned["ciphertext"] = b64(ciphertext)
    der = identity.signing_private_key.sign(
        canonical_json(unsigned), ec.ECDSA(hashes.SHA256())
    )
    r, s = decode_dss_signature(der)
    envelope = dict(unsigned)
    envelope["signature"] = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return envelope


def decrypt_ingest_for_test(
    envelope: dict[str, Any], recipient_private_key: ec.EllipticCurvePrivateKey
) -> bytes:
    header = {key: value for key, value in envelope.items() if key not in {"ciphertext", "signature"}}
    ephemeral = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), base64.b64decode(envelope["ephemeral_public_key"], validate=True)
    )
    shared = recipient_private_key.exchange(ec.ECDH(), ephemeral)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=_info(
            envelope["workspace_id"],
            envelope["producer_id"],
            envelope["stream"],
            int(envelope["sequence"]),
        ),
    ).derive(shared)
    return AESGCM(key).decrypt(
        base64.b64decode(envelope["nonce"], validate=True),
        base64.b64decode(envelope["ciphertext"], validate=True),
        canonical_json(header),
    )
