from __future__ import annotations

import argparse
import json
import os
import signal
import time

from .canonical import timestamp
from .config import ProbeConfig, load_config
from .identity import create_identity, load_identity
from .scanner import UsageScanner
from .state import ProbeState
from .transport import RelayClient


DEFAULT_CONFIG = "/etc/vibebar-probe/config.json"
DEFAULT_IDENTITY = "/var/lib/vibebar-probe/identity.json"
DEFAULT_STATE = "/var/lib/vibebar-probe/probe.sqlite3"


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Run the VibeBar usage probe")
    result.add_argument("--config", default=os.environ.get("VIBEBAR_PROBE_CONFIG", DEFAULT_CONFIG))
    result.add_argument("--identity", default=os.environ.get("VIBEBAR_PROBE_IDENTITY", DEFAULT_IDENTITY))
    result.add_argument("--state", default=os.environ.get("VIBEBAR_PROBE_STATE", DEFAULT_STATE))
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("init-identity")
    commands.add_parser("run-once")
    commands.add_parser("run")
    commands.add_parser("status")
    return result


def _cycle(config: ProbeConfig, identity_path: str, state: ProbeState) -> dict[str, object]:
    identity = load_identity(identity_path)
    scanner = UsageScanner(config, identity.identifier_secret, state.register_source)
    scanned_at = timestamp()
    result = scanner.scan()
    changed = state.record_facts(result.facts)
    sequence = state.enqueue(
        config=config,
        identity=identity,
        source_statuses=result.statuses,
        last_scan_at=scanned_at,
    )
    upload = RelayClient(config).upload_ready(state)
    pruned = state.prune(config.replay_days)
    return {
        "sources": result.statuses,
        "facts_observed": len(result.facts),
        "facts_changed": changed,
        "enqueued_sequence": sequence,
        "uploaded": upload.delivered,
        "deferred": upload.deferred,
        "permanent_errors": upload.permanent_errors,
        "pruned": pruned,
        "state": state.status(),
    }


def main() -> None:
    args = parser().parse_args()
    if args.command == "init-identity":
        identity = create_identity(args.identity)
        print(
            json.dumps(
                {
                    "identity_id": identity.identity_id,
                    "signing_public_key": identity.signing_public_key,
                },
                separators=(",", ":"),
                sort_keys=True,
            )
        )
        return
    if args.command == "status":
        state = ProbeState(args.state)
        try:
            print(json.dumps(state.status(), separators=(",", ":"), sort_keys=True))
        finally:
            state.close()
        return
    config = load_config(args.config)
    state = ProbeState(args.state)
    try:
        if args.command == "run-once":
            print(json.dumps(_cycle(config, args.identity, state), separators=(",", ":"), sort_keys=True))
            return
        running = True

        def stop(_signum: int, _frame: object) -> None:
            nonlocal running
            running = False

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        while running:
            summary = _cycle(config, args.identity, state)
            print(json.dumps(summary, separators=(",", ":"), sort_keys=True), flush=True)
            deadline = time.monotonic() + config.scan_interval_seconds
            while running and time.monotonic() < deadline:
                time.sleep(min(1, max(0, deadline - time.monotonic())))
    finally:
        state.close()


if __name__ == "__main__":
    main()
