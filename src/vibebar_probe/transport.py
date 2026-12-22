from __future__ import annotations

import http.client
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from .canonical import canonical_json
from .config import ProbeConfig
from .state import ProbeState


@dataclass(frozen=True)
class UploadResult:
    delivered: int
    deferred: int
    permanent_errors: int


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        return None


class RelayClient:
    def __init__(self, config: ProbeConfig, timeout_seconds: int = 30) -> None:
        self.config = config
        self.timeout_seconds = timeout_seconds
        self.ssl_context = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ssl_context),
            _NoRedirect(),
        )

    def upload_ready(self, state: ProbeState, *, limit: int = 25, force_retry: bool = False) -> UploadResult:
        delivered = deferred = permanent = 0
        endpoint = (
            f"{self.config.relay_url}/v1/workspaces/"
            f"{self.config.workspace_id}/streams/ingest/batches"
        )
        # Hold one sealed envelope at a time even during a large recovery.
        for _ in range(limit):
            ready = state.ready_outbox(limit=1, force_retry=force_retry)
            if not ready:
                break
            batch = ready[0]
            request = urllib.request.Request(
                endpoint,
                data=canonical_json(batch.envelope),
                method="POST",
                headers={
                    "Authorization": f"Bearer {self.config.bearer_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "vibebar-probe/0.1",
                },
            )
            try:
                with self.opener.open(request, timeout=self.timeout_seconds) as response:
                    body = json.loads(response.read())
                    if response.status not in (200, 201) or body.get("accepted") is not True:
                        raise ValueError("relay returned an invalid acceptance receipt")
                state.mark_delivered(batch.sequence)
                delivered += 1
            except urllib.error.HTTPError as error:
                error.close()
                if error.code in (401, 403, 409, 410):
                    state.mark_retry(batch.sequence, f"http_{error.code}")
                    permanent += 1
                else:
                    state.mark_retry(batch.sequence, f"http_{error.code}")
                    deferred += 1
                # A producer stream is strictly ordered. Never let a later
                # sequence overtake the oldest unaccepted batch.
                break
            except (OSError, http.client.HTTPException, ValueError):
                state.mark_retry(batch.sequence, "transport_error")
                deferred += 1
                break
        return UploadResult(delivered, deferred, permanent)
