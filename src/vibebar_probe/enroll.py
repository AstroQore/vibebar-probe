from __future__ import annotations

import base64
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path

from .canonical import canonical_json
from .config import probe_origin, valid_token
from .identity import ProbeIdentity, create_identity, load_identity


CONSUME_PATH = "/api/v1/enroll/consume"
CREDENTIAL_FILENAME = "credential.json"
CONFIG_MODE = 0o600
CREDENTIAL_MODE = 0o600
MAX_NAME_LENGTH = 96
FALLBACK_NAME = "vibebar-probe"
CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
CODE_PATTERN = re.compile(rf"^VB-[{CODE_ALPHABET}]{{5}}-[{CODE_ALPHABET}]{{5}}$")
RETRY_HINT = "check network access, DNS, and TLS, then run enroll again"


class EnrollError(Exception):
    """An enrollment failure with an operator-actionable message."""


@dataclass(frozen=True)
class EnrollGrant:
    workspace_id: str
    device_id: str
    role: str
    relay_url: str
    bearer_token: str
    core_public_key: str
    core_epoch: int
    key_id: str
    # Optional: a Control API that predates auto-follow returns no token, and
    # the probe must still enroll — it just will not track a Core rotation.
    control_token: str | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        return None


def secure_origin(value: str, label: str) -> str:
    """Apply the config.py relay_url rule to any probe-facing origin."""
    return probe_origin(value, label, EnrollError)


def _error_code(error: urllib.error.HTTPError) -> str:
    try:
        body = json.loads(error.read())
    except (AttributeError, OSError, ValueError):
        return ""
    return str(body.get("error", "")) if isinstance(body, dict) else ""


def _http_message(error: urllib.error.HTTPError) -> str:
    code = _error_code(error)
    if error.code == 404 or code == "invalid_code":
        return (
            "code is invalid, expired, or already used; "
            "create a new enrollment code in the Vibe Bar control center"
        )
    if code == "no_active_core":
        return "workspace has no active Core yet - enroll the Core first, then rerun this command"
    if code == "core_exists":
        return "workspace already has an active Core; revoke it before enrolling another device"
    if error.code == 429:
        return "control API rate limit reached; wait a minute and run enroll again"
    if error.code in (401, 403):
        return f"control API refused the enrollment request (HTTP {error.code})"
    if error.code >= 500:
        return f"control API is unhealthy (HTTP {error.code}); {RETRY_HINT}"
    detail = f" ({code})" if code else ""
    return f"control API returned HTTP {error.code}{detail}"


class EnrollClient:
    def __init__(self, control_url: str, timeout_seconds: int = 30) -> None:
        self.control_url = secure_origin(control_url, "--control-url")
        self.timeout_seconds = timeout_seconds
        self.ssl_context = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ssl_context),
            _NoRedirect(),
        )

    def consume(self, body: dict[str, object]) -> dict[str, object]:
        endpoint = f"{self.control_url}{CONSUME_PATH}"
        request = urllib.request.Request(
            endpoint,
            data=canonical_json(body),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "vibebar-probe/0.1",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout_seconds) as response:
                if response.status != 201:
                    raise EnrollError(
                        f"control API returned HTTP {response.status} instead of 201 Created"
                    )
                payload = json.loads(response.read())
        except urllib.error.HTTPError as error:
            raise EnrollError(_http_message(error)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise EnrollError(f"cannot reach {endpoint} ({error}); {RETRY_HINT}") from None
        except (ValueError, json.JSONDecodeError):
            raise EnrollError("control API returned a body that is not JSON") from None
        if not isinstance(payload, dict):
            raise EnrollError("control API returned a body that is not a JSON object")
        return payload


def _normalized_code(value: str) -> str:
    code = str(value).strip().upper()
    if not CODE_PATTERN.match(code):
        raise EnrollError("--code must look like VB-XXXXX-XXXXX; copy it from the control center")
    return code


def _device_name(alias: str | None) -> str:
    candidate = (alias if alias is not None else socket.gethostname()).strip()
    name = candidate[:MAX_NAME_LENGTH].strip() or FALLBACK_NAME
    return name


def _platform() -> str:
    return "macos" if sys.platform == "darwin" else "linux"


def _identity(path: str) -> ProbeIdentity:
    try:
        return load_identity(path)
    except FileNotFoundError:
        return create_identity(path)


def _refuse_existing(path: Path, force: bool, label: str) -> None:
    if force or not (path.exists() or path.is_symlink()):
        return
    raise EnrollError(f"{label} already exists at {path}; pass --force to replace it")


def _write_json(path: Path, payload: dict[str, object], mode: int, force: bool, label: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
    flags |= os.O_TRUNC if force else os.O_EXCL
    try:
        descriptor = os.open(path, flags, mode)
    except FileExistsError:
        raise EnrollError(f"{label} already exists at {path}; pass --force to replace it") from None
    except OSError as error:
        raise EnrollError(f"cannot write {label} at {path} ({error})") from None
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), mode)
        json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
        handle.write("\n")


def _grant(payload: dict[str, object]) -> EnrollGrant:
    try:
        role = str(payload.get("role", "probe"))
        if role != "probe":
            raise EnrollError(
                f"this enrollment code grants the '{role}' role; enroll it from the Core instead"
            )
        core = payload.get("core")
        if not isinstance(core, dict):
            raise EnrollError(
                "control API did not return a Core public key; "
                "enroll the Core first, then rerun this command"
            )
        core_public_key = str(core["public_key"])
        decoded = base64.b64decode(core_public_key, validate=True)
        if len(decoded) != 65 or decoded[0] != 4:
            raise EnrollError(
                "control API returned a Core key that is not an uncompressed P-256 point"
            )
        bearer_token = str(payload["bearer_token"])
        if not valid_token(bearer_token):
            raise EnrollError("control API returned an unusable relay bearer token")
        control_token = payload.get("control_token")
        if control_token is not None:
            control_token = str(control_token)
            if not valid_token(control_token):
                raise EnrollError("control API returned an unusable control token")
        core_epoch = int(core.get("epoch", 1))
        return EnrollGrant(
            workspace_id=str(uuid.UUID(str(payload["workspace_id"]))),
            device_id=str(uuid.UUID(str(payload["device_id"]))),
            role=role,
            relay_url=secure_origin(str(payload["relay_url"]), "relay_url"),
            bearer_token=bearer_token,
            core_public_key=core_public_key,
            core_epoch=core_epoch,
            key_id=str(core.get("key_id") or f"ingest-epoch-{core_epoch}"),
            control_token=control_token,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise EnrollError(
            f"control API returned an unexpected enrollment response ({error})"
        ) from None


def enroll_device(
    *,
    code: str,
    control_url: str,
    config_path: str,
    identity_path: str,
    alias: str | None = None,
    home_directory: str | None = None,
    force: bool = False,
    client: EnrollClient | None = None,
) -> dict[str, object]:
    """Consume a one-time enrollment code and provision this probe's files."""
    normalized_code = _normalized_code(code)
    # Validated here, not just inside EnrollClient, because it is persisted:
    # config.json keeps it as the origin the probe polls for key rotations.
    control_origin = secure_origin(control_url, "--control-url")
    name = _device_name(alias)
    client = client or EnrollClient(control_url)
    config_file = Path(os.path.abspath(os.path.expanduser(config_path)))
    credential_file = config_file.parent / CREDENTIAL_FILENAME
    _refuse_existing(config_file, force, "probe configuration")
    _refuse_existing(credential_file, force, "probe credential")
    home = os.path.abspath(os.path.expanduser(home_directory or "~"))
    identity = _identity(identity_path)
    grant = _grant(
        client.consume(
            {
                "code": normalized_code,
                "name": name,
                "platform": _platform(),
                "signing_public_key": identity.signing_public_key,
            }
        )
    )
    credential: dict[str, object] = {
        "schema": 1,
        "workspace_id": grant.workspace_id,
        "device_id": grant.device_id,
        "role": grant.role,
        "bearer_token": grant.bearer_token,
    }
    # The control token is a credential, so it lives beside the bearer token in
    # the 0600 file and never in config.json.
    if grant.control_token is not None:
        credential["control_token"] = grant.control_token
    _write_json(credential_file, credential, CREDENTIAL_MODE, force, "probe credential")
    configuration: dict[str, object] = {
        "schema": 1,
        "workspace_id": grant.workspace_id,
        "device_id": grant.device_id,
        "relay_url": grant.relay_url,
        "credential_file": str(credential_file),
        "core_public_key": grant.core_public_key,
        "core_epoch": grant.core_epoch,
        "key_id": grant.key_id,
        "alias": name,
        "home_directory": home,
    }
    # Only worth recording when there is a token to present with it; the pair
    # is what arms auto-follow.
    if grant.control_token is not None:
        configuration["control_url"] = control_origin
    try:
        _write_json(
            config_file,
            configuration,
            CONFIG_MODE,
            force,
            "probe configuration",
        )
    except EnrollError:
        # Never leave a bearer token behind without the config that scopes it.
        credential_file.unlink(missing_ok=True)
        raise
    # Still token-free: `auto_follow` reports only whether one was issued.
    return {
        "workspace_id": grant.workspace_id,
        "device_id": grant.device_id,
        "role": grant.role,
        "relay_url": grant.relay_url,
        "alias": name,
        "config_file": str(config_file),
        "credential_file": str(credential_file),
        "auto_follow": grant.control_token is not None,
    }
