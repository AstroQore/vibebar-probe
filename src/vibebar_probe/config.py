from __future__ import annotations

import base64
import ipaddress
import json
import os
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import SplitResult, urlsplit


def is_loopback_host(hostname: str) -> bool:
    """Return True for a loopback literal: 127.0.0.0/8, ::1, or "localhost"."""
    host = hostname.strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def permits_scheme(parsed: SplitResult) -> bool:
    """Allow https everywhere; allow http only to a loopback host."""
    if parsed.scheme == "https":
        return True
    hostname = parsed.hostname
    return parsed.scheme == "http" and hostname is not None and is_loopback_host(hostname)


def probe_origin(value: str, label: str, error: type[Exception] = ValueError) -> str:
    """Normalize and validate any probe-facing origin.

    One rule for every outbound endpoint: HTTPS, or plain HTTP to a loopback
    host for local testing, and an origin only — no credentials, path, query,
    or fragment. `enroll.secure_origin` raises `EnrollError` through the same
    checks so an operator sees identical wording wherever the URL came from.
    """
    url = str(value).rstrip("/")
    parsed = urlsplit(url)
    if not permits_scheme(parsed):
        raise error(f"{label} must use HTTPS (http:// is allowed only for a loopback host)")
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise error(f"{label} must be an origin without credentials, query, or fragment")
    if parsed.path not in ("", "/"):
        raise error(f"{label} must not contain a path")
    return url


def valid_token(value: str) -> bool:
    """Shape check shared by the relay bearer token and the control token."""
    return 32 <= len(value.encode("utf-8")) <= 512 and not any(
        character.isspace() for character in value
    )


@dataclass(frozen=True)
class ProbeConfig:
    workspace_id: str
    device_id: str
    relay_url: str
    bearer_token: str
    core_public_key: bytes
    core_epoch: int
    key_id: str
    alias: str
    home_directory: str
    codex_service_tier: str | None
    scan_interval_seconds: int
    replay_days: int
    # Auto-follow. Both are optional and both must be present for the probe to
    # poll: a probe enrolled before control tokens existed keeps working
    # exactly as before, just without picking up a Core rotation on its own.
    control_url: str | None = None
    control_token: str | None = None
    core_key_refresh_seconds: int = 300

    @property
    def follows_core_key(self) -> bool:
        return bool(self.control_url and self.control_token)


def _secret_file(path: str) -> dict[str, object]:
    target = Path(path)
    metadata = target.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise PermissionError("probe credential must be a regular file")
    mode = metadata.st_mode & 0o777
    if mode & 0o077:
        raise PermissionError("probe credential must not be accessible to group or other users")
    return json.loads(target.read_text(encoding="utf-8"))


def load_config(path: str) -> ProbeConfig:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if raw.get("schema") != 1:
        raise ValueError("unsupported probe configuration schema")
    credential_path = os.path.abspath(os.path.expanduser(str(raw["credential_file"])))
    credential = _secret_file(credential_path)
    workspace_id = str(uuid.UUID(str(raw["workspace_id"])))
    device_id = str(uuid.UUID(str(raw["device_id"])))
    if credential.get("schema") != 1 or credential.get("role") != "probe":
        raise ValueError("credential is not a probe credential")
    if str(credential.get("workspace_id")) != workspace_id or str(
        credential.get("device_id")
    ) != device_id:
        raise ValueError("credential scope does not match probe configuration")
    relay_url = probe_origin(raw["relay_url"], "relay_url")
    # Optional: absent on every probe enrolled before auto-follow existed.
    control_url = raw.get("control_url")
    if control_url is not None:
        control_url = probe_origin(control_url, "control_url")
    core_public = base64.b64decode(raw["core_public_key"], validate=True)
    if len(core_public) != 65 or core_public[0] != 4:
        raise ValueError("core_public_key must be an uncompressed P-256 public key")
    core_epoch = int(raw.get("core_epoch", 1))
    scan_interval = int(raw.get("scan_interval_seconds", 60))
    replay_days = int(raw.get("replay_days", 30))
    refresh_interval = int(raw.get("core_key_refresh_seconds", 300))
    if not 1 <= core_epoch < 2**31:
        raise ValueError("invalid core_epoch")
    if not 15 <= scan_interval <= 86400:
        raise ValueError("scan_interval_seconds must be between 15 and 86400")
    if not 1 <= replay_days <= 366:
        raise ValueError("replay_days must be between 1 and 366")
    if not 30 <= refresh_interval <= 86400:
        raise ValueError("core_key_refresh_seconds must be between 30 and 86400")
    bearer_token = str(credential.get("bearer_token", ""))
    if not valid_token(bearer_token):
        raise ValueError("invalid relay bearer token")
    # Also optional, and also only in the 0600 credential file — never in
    # config.json. A present-but-malformed token is an operator mistake worth
    # failing loudly at startup rather than degrading to silence.
    control_token = credential.get("control_token")
    if control_token is not None:
        control_token = str(control_token)
        if not valid_token(control_token):
            raise ValueError("invalid control token")
    key_id = str(raw["key_id"])
    if not 1 <= len(key_id) <= 128:
        raise ValueError("key_id must contain 1 to 128 characters")
    alias = str(raw["alias"]).strip()
    if not 1 <= len(alias) <= 96:
        raise ValueError("alias must contain 1 to 96 characters")
    tier = raw.get("codex_service_tier")
    if tier not in (None, "standard", "fast"):
        raise ValueError("codex_service_tier must be standard, fast, or null")
    return ProbeConfig(
        workspace_id=workspace_id,
        device_id=device_id,
        relay_url=relay_url,
        bearer_token=bearer_token,
        core_public_key=core_public,
        core_epoch=core_epoch,
        key_id=key_id,
        alias=alias,
        home_directory=os.path.abspath(os.path.expanduser(str(raw["home_directory"]))),
        codex_service_tier=tier,
        scan_interval_seconds=scan_interval,
        replay_days=replay_days,
        control_url=control_url,
        control_token=control_token,
        core_key_refresh_seconds=refresh_interval,
    )
