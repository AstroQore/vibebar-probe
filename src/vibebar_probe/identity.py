from __future__ import annotations

import base64
import json
import os
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


@dataclass(frozen=True)
class ProbeIdentity:
    identity_id: str
    signing_private_key: ec.EllipticCurvePrivateKey
    identifier_secret: bytes

    @property
    def signing_public_key(self) -> str:
        encoded = self.signing_private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        return base64.b64encode(encoded).decode("ascii")


def _private_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def create_identity(path: str) -> ProbeIdentity:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    identity = ProbeIdentity(
        identity_id=str(uuid.uuid4()),
        signing_private_key=ec.generate_private_key(ec.SECP256R1()),
        identifier_secret=os.urandom(32),
    )
    payload = {
        "schema": 1,
        "identity_id": identity.identity_id,
        "signing_private_key_pem": _private_pem(identity.signing_private_key),
        "identifier_secret": base64.b64encode(identity.identifier_secret).decode("ascii"),
    }
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
        handle.write("\n")
    return identity


def load_identity(path: str) -> ProbeIdentity:
    target = Path(path)
    metadata = target.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise PermissionError("probe identity must be a regular file")
    mode = metadata.st_mode & 0o777
    if mode & 0o077:
        raise PermissionError("probe identity must not be accessible to group or other users")
    raw = json.loads(target.read_text(encoding="utf-8"))
    if raw.get("schema") != 1:
        raise ValueError("unsupported probe identity schema")
    private = serialization.load_pem_private_key(
        raw["signing_private_key_pem"].encode("ascii"), password=None
    )
    if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(
        private.curve, ec.SECP256R1
    ):
        raise ValueError("probe identity signing key must be P-256")
    secret = base64.b64decode(raw["identifier_secret"], validate=True)
    if len(secret) != 32:
        raise ValueError("invalid identifier secret")
    return ProbeIdentity(str(uuid.UUID(raw["identity_id"])), private, secret)
