from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any


def canonical_json(value: Any) -> bytes:
    """Encode the protocol's integer-only deterministic JSON profile."""
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def timestamp(value: datetime | int | float | None = None) -> str:
    if value is None:
        date = datetime.now(timezone.utc)
    elif isinstance(value, datetime):
        date = value.astimezone(timezone.utc)
    else:
        date = datetime.fromtimestamp(value, tz=timezone.utc)
    if date.microsecond:
        rendered = date.isoformat(timespec="milliseconds")
    else:
        rendered = date.isoformat(timespec="seconds")
    return rendered.replace("+00:00", "Z")
