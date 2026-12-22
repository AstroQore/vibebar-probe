from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

from .canonical import timestamp
from .config import ProbeConfig, load_config
from .core_key import CoreKeyFollower
from .enroll import EnrollError, enroll_device
from .identity import create_identity, load_identity
from .profile import (
    DEFAULT_CONFIG,
    DEFAULT_IDENTITY,
    DEFAULT_STATE,
    ProfileError,
    ensure_directory,
    profile_config,
    profile_identity,
    profile_state,
    validate_profile,
)
from .scanner import UsageScanner
from .state import ProbeState
from .transport import RelayClient
from . import __version__
from .v2 import client as v2, wire
from .v2.local import Local, database_path, identity_lock


# Path option, environment override, single-profile default, profile derivation.
PATH_OPTIONS = (
    ("config", "VIBEBAR_PROBE_CONFIG", DEFAULT_CONFIG, profile_config),
    ("identity", "VIBEBAR_PROBE_IDENTITY", DEFAULT_IDENTITY, profile_identity),
    ("state", "VIBEBAR_PROBE_STATE", DEFAULT_STATE, profile_state),
)


def _profile_name(value: str) -> str:
    try:
        return validate_profile(value)
    except ProfileError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _shared_options() -> argparse.ArgumentParser:
    """Options accepted before or after the subcommand.

    argparse.SUPPRESS keeps the unset copy of an option from overwriting the
    value the other copy already parsed into the same namespace.
    """
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--profile",
        type=_profile_name,
        default=argparse.SUPPRESS,
        help="Named enrollment, 1-32 characters of [a-z0-9-], with its own identity, "
        "configuration, credential, and state below the shared probe directories",
    )
    for name, variable, default, _derive in PATH_OPTIONS:
        shared.add_argument(
            f"--{name}",
            default=argparse.SUPPRESS,
            help=f"default: ${variable}, the --profile location, or {default}",
        )
    return shared


def parser() -> argparse.ArgumentParser:
    shared = _shared_options()
    result = argparse.ArgumentParser(description="Run the VibeBar usage probe", parents=[shared])
    commands = result.add_subparsers(
        dest="command", required=True, metavar="{join,run,run-once,status,self-test,version}"
    )
    commands.add_parser("init-identity", parents=[shared])
    enroll = commands.add_parser("enroll", parents=[shared])
    enroll.add_argument(
        "--code",
        help="One-time enrollment code; omit to enter it without shell-history exposure",
    )
    enroll.add_argument("--control-url", required=True, help="Control API origin, HTTPS only")
    enroll.add_argument("--alias", help="Device name to show in Vibe Bar (default: hostname)")
    enroll.add_argument("--home-directory", help="Home directory to observe (default: this user's)")
    enroll.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing configuration and credential file",
    )
    join = commands.add_parser("join", parents=[shared], help="Pair as a v2 usage writer")
    join.add_argument("code", nargs="?", help="VB2 pairing code (omit for a private prompt)")
    join.add_argument("--name", help="Device name to show on the approving device")
    join.add_argument("--home-directory", help="Local home to scan")
    commands.add_parser("run-once", parents=[shared])
    commands.add_parser("run", parents=[shared])
    commands.add_parser("status", parents=[shared])
    commands.add_parser("self-test", parents=[shared])
    commands.add_parser("version", parents=[shared])
    return result


def resolve_paths(args: argparse.Namespace) -> argparse.Namespace:
    """Resolve each path: explicit flag, then environment, then profile, then default."""
    profile = getattr(args, "profile", None)
    derived: list[str] = []
    for name, variable, default, derive in PATH_OPTIONS:
        explicit = getattr(args, name, None)
        override = os.environ.get(variable)
        if explicit is not None:
            value = explicit
        elif override is not None:
            value = override
        elif profile is not None:
            value = derive(profile)
            derived.append(name)
        else:
            value = default
        setattr(args, name, value)
    args.profile = profile
    args.derived_paths = tuple(derived)
    return args


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    return resolve_paths(parser().parse_args(argv))


def _prepare_directories(args: argparse.Namespace, *names: str) -> None:
    """Create the directories a profile owns; a single-profile layout is untouched."""
    for name in names:
        if name in args.derived_paths:
            ensure_directory(os.path.dirname(getattr(args, name)))


def _cycle(
    config: ProbeConfig,
    identity_path: str,
    state: ProbeState,
    follower: CoreKeyFollower | None = None,
) -> tuple[ProbeConfig, dict[str, object]]:
    """Run one scan/enqueue/upload cycle; return the configuration to reuse.

    The Core key is refreshed first so anything enqueued below is already
    sealed to the current recipient. `follower.refresh` never raises: a failed
    poll returns the configuration untouched and the cycle carries on.
    """
    if follower is not None:
        config = follower.refresh(config, state)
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
    return config, {
        "sources": result.statuses,
        "facts_observed": len(result.facts),
        "facts_changed": changed,
        "enqueued_sequence": sequence,
        "core_epoch": config.core_epoch,
        "uploaded": upload.delivered,
        "deferred": upload.deferred,
        "permanent_errors": upload.permanent_errors,
        "pruned": pruned,
        "state": state.status(),
    }


def main() -> None:
    args = parse_arguments()
    if args.command == "version":
        print(__version__)
        return
    if args.command == "self-test":
        # Offline release smoke test: exercise the bundled cryptography wheel,
        # identity persistence, SQLite/WAL state, and CLI imports without
        # reading a real home directory or contacting Control/Relay.
        with tempfile.TemporaryDirectory(prefix="vibebar-probe-self-test-") as root:
            identity_path = os.path.join(root, "identity.json")
            state_path = os.path.join(root, "probe.sqlite3")
            identity = create_identity(identity_path)
            state = ProbeState(state_path)
            try:
                status = state.status()
            finally:
                state.close()
            print(
                json.dumps(
                    {
                        "ok": True,
                        "version": __version__,
                        "identity_created": bool(identity.identity_id),
                        "state": status,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                )
            )
        return
    if args.command == "init-identity":
        _prepare_directories(args, "identity")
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
    if args.command == "enroll":
        _prepare_directories(args, "config", "identity")
        code = args.code or getpass.getpass("One-time enrollment code: ")
        try:
            summary = enroll_device(
                code=code,
                control_url=args.control_url,
                config_path=args.config,
                identity_path=args.identity,
                alias=args.alias,
                home_directory=args.home_directory,
                force=args.force,
            )
        except EnrollError as error:
            print(f"enroll failed: {error}", file=sys.stderr)
            raise SystemExit(1) from None
        print(json.dumps(summary, separators=(",", ":"), sort_keys=True))
        return
    path = database_path(args.state)
    if args.command == "join":
        invitation = args.code or getpass.getpass("VB2 pairing code: ")
        try:
            with identity_lock(args.state), Local(path) as local:
                summary = v2.join(local, invitation.strip(), args.name, args.config,
                                  announce=lambda line: print(line, flush=True),
                                  home_directory=args.home_directory)
        except (v2.RelayError, wire.Rejected) as error:
            print(f"join failed: {error.code}", file=sys.stderr)
            raise SystemExit(1) from None
        except (OSError, ValueError, sqlite3.Error):
            print("join failed: keys_unavailable", file=sys.stderr)
            raise SystemExit(1) from None
        except KeyboardInterrupt:
            raise SystemExit(130) from None
        print(json.dumps(summary, sort_keys=True))
        return
    if args.command == "status":
        if path.exists() or path.is_symlink():
            summary = v2.read_status(args.state)
        else:
            state = ProbeState(args.state)
            try:
                summary = dict(state.status(), protocol_version=None, device_id=None,
                               roster_version=None, last_commit_at=None, state="not_configured")
                if Path(args.config).exists():
                    summary["protocol_version"] = 1
                    try:
                        summary["device_id"] = load_config(args.config).device_id
                        load_identity(args.identity)
                        summary["state"] = "current"
                    except (OSError, ValueError, KeyError):
                        summary["state"] = "keys_unavailable"
            finally:
                state.close()
        print(json.dumps(summary, separators=(",", ":"), sort_keys=True))
        return
    _run(args, path)


def _run(args, path):
    running, warned = True, False
    follower = CoreKeyFollower(args.config)

    def stop(_signum, _frame):
        nonlocal running
        running = False

    if args.command == "run":
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
    while running:
        started = time.monotonic()
        interval = 60
        summary = {"state": "not_configured", "protocol_version": None}
        try:
            with identity_lock(args.state):
                allow_v1 = True
                if path.exists() or path.is_symlink():
                    with Local(path) as local:
                        summary = v2.status(local)
                        if local.get("joined"):
                            summary = v2.run_cycle(local)
                            identity = local.get("identity") or {}
                            interval = identity.get("settings", {}).get("scan_interval_seconds", 60)
                            allow_v1 = not local.get("last_commit") and not local.get("cutover_pending")
                if allow_v1 and Path(args.config).exists():
                    if not warned:
                        print("v1 已冻结，请用 join 迁移", file=sys.stderr)
                        warned = True
                    config = load_config(args.config)
                    state = ProbeState(args.state)
                    try:
                        _, legacy = _cycle(config, args.identity, state, follower)
                    finally:
                        state.close()
                    interval = min(interval, config.scan_interval_seconds) if path.exists() else config.scan_interval_seconds
                    if summary["protocol_version"] == 2:
                        summary["v1"] = legacy
                    else:
                        summary = dict(legacy, protocol_version=1)
        except wire.Rejected as error:
            summary = dict(summary, state=error.code)
        except (OSError, ValueError, KeyError, sqlite3.Error):
            summary = dict(summary, state="keys_unavailable")
        print(json.dumps(summary, separators=(",", ":"), sort_keys=True), flush=True)
        if args.command == "run-once":
            return
        deadline = started + interval
        while running and time.monotonic() < deadline:
            time.sleep(min(1, max(0, deadline - time.monotonic())))


if __name__ == "__main__":
    main()
