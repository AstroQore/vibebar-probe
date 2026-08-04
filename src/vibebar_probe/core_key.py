"""Follow the workspace's active Core recipient key.

A probe freezes `core_public_key`, `core_epoch` and `key_id` at enrollment.
When the Core is revoked and replaced, all three change, and every envelope
the probe keeps producing is addressed to a device that was cut off — the new
Core reads them as superseded and the workspace goes quiet until somebody
edits config.json by hand on every machine.

The replacement key comes from the Control API over TLS with the device's own
control token, which is the same trusted source the probe already took its
original provisioning from at `POST /api/v1/enroll/consume`. It deliberately
does not come from the relay: the relay is a zero-knowledge store that never
sees plaintext, and a compromised one able to publish a "new core public key"
would silently redirect all future ciphertext to a key it controls.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import ssl
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Callable, Protocol

from .config import ProbeConfig, probe_origin
from .state import ProbeState


logger = logging.getLogger(__name__)

WORKSPACE_PATH = "/api/v1/probe/workspace"
CONFIG_MODE = 0o600
MAX_RESPONSE_BYTES = 64 * 1024
TIMEOUT_SECONDS = 15
# A revoked device is refused every time and will not un-revoke on its own.
# Back off hard instead of asking again once per refresh window forever.
REVOKED_BACKOFF_SECONDS = 3600


class CoreKeyError(Exception):
    """Any reason this poll produced no usable Core material."""


class DeviceRevoked(CoreKeyError):
    """The control plane says this device was cut off."""


class NoActiveCore(CoreKeyError):
    """The workspace has no Core right now; hold the current configuration."""


@dataclass(frozen=True)
class CoreMaterial:
    workspace_id: str
    relay_url: str
    core_public_key: bytes
    core_epoch: int
    key_id: str

    def matches(self, config: ProbeConfig) -> bool:
        return (
            self.core_public_key == config.core_public_key
            and self.core_epoch == config.core_epoch
            and self.key_id == config.key_id
        )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        return None


class WorkspaceReader(Protocol):
    """What `CoreKeyFollower` needs from a client; tests supply their own."""

    def fetch_workspace(self) -> CoreMaterial: ...


ClientFactory = Callable[[str, str], WorkspaceReader]


class ControlClient:
    """Minimal Control API reader, shaped exactly like `enroll.EnrollClient`.

    Default TLS context, no redirects (a 30x must never carry a bearer token
    to another origin), a hard timeout, and a bounded read.
    """

    def __init__(
        self,
        control_url: str,
        control_token: str,
        timeout_seconds: int = TIMEOUT_SECONDS,
    ) -> None:
        self.control_url = probe_origin(control_url, "control_url")
        self.control_token = control_token
        self.timeout_seconds = timeout_seconds
        self.ssl_context = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ssl_context),
            _NoRedirect(),
        )

    def fetch_workspace(self) -> CoreMaterial:
        endpoint = f"{self.control_url}{WORKSPACE_PATH}"
        request = urllib.request.Request(
            endpoint,
            method="GET",
            headers={
                "Authorization": f"Bearer {self.control_token}",
                "Accept": "application/json",
                "User-Agent": "vibebar-probe/0.1",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout_seconds) as response:
                if response.status != 200:
                    raise CoreKeyError(f"control API returned HTTP {response.status}")
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            raise _http_error(error) from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise CoreKeyError(f"cannot reach {endpoint} ({error})") from None
        if len(body) > MAX_RESPONSE_BYTES:
            raise CoreKeyError("control API response is implausibly large")
        try:
            payload = json.loads(body)
        except (ValueError, json.JSONDecodeError):
            raise CoreKeyError("control API returned a body that is not JSON") from None
        if not isinstance(payload, dict):
            raise CoreKeyError("control API returned a body that is not a JSON object")
        return _material(payload)


def _error_code(error: urllib.error.HTTPError) -> str:
    try:
        body = json.loads(error.read())
    except (AttributeError, OSError, ValueError):
        return ""
    return str(body.get("error", "")) if isinstance(body, dict) else ""


def _http_error(error: urllib.error.HTTPError) -> CoreKeyError:
    code = _error_code(error)
    if error.code == 403 and code == "device_revoked":
        return DeviceRevoked(
            "control plane reports this device as revoked; it will not receive "
            "further key updates - re-enroll it to resume reporting"
        )
    if error.code == 409 or code == "no_active_core":
        return NoActiveCore("workspace has no active Core yet")
    detail = f" ({code})" if code else ""
    return CoreKeyError(f"control API returned HTTP {error.code}{detail}")


def _material(payload: dict[str, object]) -> CoreMaterial:
    """Validate the wire shape before anything reaches the configuration."""
    try:
        core = payload.get("core")
        if not isinstance(core, dict):
            raise CoreKeyError("control API returned no core key material")
        decoded = base64.b64decode(str(core["public_key"]), validate=True)
        if len(decoded) != 65 or decoded[0] != 4:
            raise CoreKeyError(
                "control API returned a Core key that is not an uncompressed P-256 point"
            )
        epoch = int(core["epoch"])
        if not 1 <= epoch < 2**31:
            raise CoreKeyError("control API returned an out-of-range core epoch")
        key_id = str(core["key_id"])
        if not 1 <= len(key_id) <= 128:
            raise CoreKeyError("control API returned an unusable key id")
        return CoreMaterial(
            workspace_id=str(uuid.UUID(str(payload["workspace_id"]))),
            relay_url=probe_origin(str(payload["relay_url"]), "relay_url", CoreKeyError),
            core_public_key=decoded,
            core_epoch=epoch,
            key_id=key_id,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise CoreKeyError(f"control API returned an unexpected body ({error})") from None


def write_core_material(config_path: str, material: CoreMaterial) -> None:
    """Rewrite only the Core key fields of config.json, atomically.

    Temp file in the same directory at mode 0600, then `os.replace`, so a
    crash or a concurrent `load_config` sees either the whole old file or the
    whole new one — never a half-written configuration the probe cannot parse.
    """
    target = Path(config_path)
    raw = json.loads(target.read_text(encoding="utf-8"))
    raw["core_public_key"] = base64.b64encode(material.core_public_key).decode("ascii")
    raw["core_epoch"] = material.core_epoch
    raw["key_id"] = material.key_id
    with NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
        delete=False,
    ) as handle:
        temporary = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), CONFIG_MODE)
            json.dump(raw, handle, separators=(",", ":"), sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


class CoreKeyFollower:
    """Rate-limited poller that keeps a running probe on the current Core key.

    Never raises into the cycle. Any failure — network, TLS, revoked device, a
    workspace between Cores, a malformed answer — leaves the configuration
    exactly as it was and lets the probe carry on with the key it has.
    """

    def __init__(
        self,
        config_path: str,
        *,
        client_factory: ClientFactory | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config_path = config_path
        self._client_factory: ClientFactory = client_factory or ControlClient
        self._clock = clock or time.monotonic
        self._next_poll_at = 0.0

    def refresh(self, config: ProbeConfig, state: ProbeState) -> ProbeConfig:
        """Return the configuration this cycle should use."""
        control_url = config.control_url
        control_token = config.control_token
        if not control_url or not control_token:
            return config
        current = float(self._clock())
        if current < self._next_poll_at:
            return config
        self._next_poll_at = current + config.core_key_refresh_seconds

        try:
            material = self._client_factory(control_url, control_token).fetch_workspace()
        except DeviceRevoked as error:
            self._next_poll_at = current + REVOKED_BACKOFF_SECONDS
            logger.error("core key follow stopped: %s", error)
            return config
        except NoActiveCore:
            # Expected between a revoke and the replacement Core enrolling.
            # Keep encrypting to the key we have rather than wiping it; the
            # next poll adopts the new key once one exists.
            logger.info("workspace has no active Core; keeping the current key")
            return config
        except CoreKeyError as error:
            logger.warning("core key refresh failed, keeping current key: %s", error)
            return config
        except Exception as error:  # pragma: no cover - auto-follow never takes a probe down
            logger.warning("core key refresh raised unexpectedly: %s", error)
            return config

        if material.workspace_id != config.workspace_id:
            logger.error("control API answered for a different workspace; ignoring it")
            return config
        if material.matches(config):
            return config
        if material.core_epoch < config.core_epoch:
            # Never roll backwards onto a superseded lease, whatever the reason
            # a stale answer reached us.
            logger.warning(
                "ignoring core epoch %d because this probe is already at %d",
                material.core_epoch,
                config.core_epoch,
            )
            return config

        try:
            write_core_material(self.config_path, material)
        except OSError as error:
            logger.error("cannot rewrite %s (%s); keeping current key", self.config_path, error)
            return config

        # Everything still sitting undelivered in the outbox was encrypted to
        # the previous Core and can never be read by the new one. Re-queue the
        # normalized operations so the following batches carry the same facts
        # under the new key. The outbox rows themselves are deliberately left
        # alone: the relay requires a strictly contiguous producer sequence, so
        # deleting or renumbering them would wedge the stream permanently.
        requeued = state.requeue_operations()
        logger.warning(
            "core key rotated: epoch %d -> %d, key_id %s -> %s, %d operations re-queued",
            config.core_epoch,
            material.core_epoch,
            config.key_id,
            material.key_id,
            requeued,
        )
        return replace(
            config,
            core_public_key=material.core_public_key,
            core_epoch=material.core_epoch,
            key_id=material.key_id,
        )
