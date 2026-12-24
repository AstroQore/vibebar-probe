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
from contextlib import closing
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
from .scanner import AntigravityCache, ScanCache, ScanGuard, ScanStopped, UsageScanner, clean_antigravity_snapshots, validate_state_directory
from .state import ProbeState
from .transport import RelayClient, UploadResult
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
        dest="command", required=True, metavar="{join,migrate,run,run-once,status,self-test,version}"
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
    join.add_argument("--discard-revoked-approval", action="store_true",
                      help="Replace an unused approval after revoking it on the Mac")
    migrate = commands.add_parser("migrate", parents=[shared], help="Choose an explicit UTC handoff hour")
    migrate.add_argument("--from-hour", required=True, metavar="YYYY-MM-DDTHH:00:00Z")
    migrate.add_argument("--accept-gap", action="store_true", help="Proceed despite the reported backfill gaps")
    once = commands.add_parser("run-once", parents=[shared])
    once.add_argument("--accept-antigravity-partial-replacements", action="store_true",
                      help="Advance v1 source generation for replaced AntiGravity stores with readable rows")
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


def _next_scan(started, finished, interval):
    # Keep normal cadence for short scans. Near saturation, allow at
    # least as much rest as work, capped at one full interval.
    rest = min(interval, finished - started)
    return max(started + interval, finished + rest)


def _cycle(
    config: ProbeConfig,
    identity_path: str,
    state: ProbeState,
    follower: CoreKeyFollower | None = None,
    *,
    antigravity_cache: AntigravityCache | None = None,
    scan_guard: ScanGuard | None = None,
    scan_cache: ScanCache | None = None,
) -> tuple[ProbeConfig, dict[str, object]]:
    """Run one scan/enqueue/upload cycle; return the configuration to reuse.

    The Core key is refreshed first so anything enqueued below is already
    sealed to the current recipient. `follower.refresh` never raises: a failed
    poll returns the configuration untouched and the cycle carries on.
    """
    if follower is not None:
        config = follower.refresh(config, state)
    relay = RelayClient(config)
    upload = relay.upload_ready(state) if state.ready_outbox(limit=1) else UploadResult(0, 0, 0)
    identity = load_identity(identity_path)
    scanner = UsageScanner(
        config, identity.identifier_secret, state.register_source,
        state_directory=state.path.absolute().parent, antigravity_cache=antigravity_cache,
        scan_guard=scan_guard or ScanGuard(state.path), scan_cache=scan_cache,
    )
    scanned_at = timestamp()
    observed = changed = 0

    def record(facts):
        nonlocal observed, changed
        observed += len(facts)
        changed += state.record_facts(facts)

    result = scanner.scan(consume=record)
    if scan_cache is not None:
        scan_cache.acknowledge()
    sources = result.statuses
    scan_summary = {
        "sources": sources,
        "facts_observed": observed,
        "events_skipped": result.skipped_events, "fields_truncated": result.truncated_fields,
        "incomplete_sources": result.incomplete_sources,
        "oversized_non_usage": result.oversized_non_usage,
        "quarantined_rows": result.quarantined_rows,
    }
    with state.connection:
        state._set_metadata("grok_v1_withheld", json.dumps(result.grok_v1_withheld, sort_keys=True))
        if not any(status in ("error", "locked") for status in sources.values()):
            state._set_metadata("last_scan_at", timestamp())
            state._set_metadata("last_scan_started_at", scanned_at)
    # The fact list is no longer needed while rendering and sealing a batch.
    del result
    sequence = state.enqueue(
        config=config,
        identity=identity,
        source_statuses=sources,
        last_scan_at=scanned_at,
    )
    if sequence is not None and not upload.deferred and not upload.permanent_errors and upload.delivered < 25:
        extra = (relay.upload_ready(state, limit=25 - upload.delivered)
                 if upload.delivered else relay.upload_ready(state))
        upload = UploadResult(upload.delivered + extra.delivered, extra.deferred, extra.permanent_errors)
    pruned = state.prune(config.replay_days)
    oldest = state.connection.execute("""SELECT last_error FROM outbox WHERE delivered_at IS NULL
        ORDER BY sequence LIMIT 1""").fetchone()
    return config, {
        **scan_summary,
        "facts_changed": changed,
        "enqueued_sequence": sequence,
        "core_epoch": config.core_epoch,
        "uploaded": upload.delivered,
        "deferred": upload.deferred,
        "permanent_errors": upload.permanent_errors,
        "last_upload_error": oldest[0] if oldest else None,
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
            v2.handshake.parse_invite(invitation.strip())
            _checked_state_directory(args)
            with identity_lock(args.state), Local(path) as local:
                summary = v2.join(local, invitation.strip(), args.name, args.config,
                                  announce=lambda line: print(line, flush=True),
                                  home_directory=args.home_directory,
                                  discard_revoked=args.discard_revoked_approval,
                                  legacy_available=lambda: _legacy_available(args))
                if local.get("migration_plan") and not local.get("migration_published"):
                    _snapshot_legacy_backlog(args, local)
                    summary = v2.run_cycle(local, marker_only=True)
        except (v2.RelayError, wire.Rejected) as error:
            print(f"join failed: {error.code}", file=sys.stderr)
            if error.code == "approved_pairing_pending":
                print("Resume with the original pairing code, or revoke the unused approval on your Mac and retry with --discard-revoked-approval.", file=sys.stderr)
            raise SystemExit(1) from None
        except sqlite3.Error as error:
            print(f"join failed: {v2.sqlite_status(error)}", file=sys.stderr)
            raise SystemExit(1) from None
        except (OSError, ValueError):
            print("join failed: state_error", file=sys.stderr)
            raise SystemExit(1) from None
        except KeyboardInterrupt:
            raise SystemExit(130) from None
        print(json.dumps(summary, sort_keys=True))
        return
    if args.command == "migrate":
        try:
            v2.hour_start(args.from_hour)
            _checked_state_directory(args)
            wire.require(path.is_file(), "not_configured")
            with identity_lock(args.state), Local(path) as local:
                summary = v2.set_manual_hour(local, args.state, args.from_hour,
                    accept_gap=args.accept_gap, announce=lambda report: print(json.dumps(report, sort_keys=True)))
                print(json.dumps(summary, sort_keys=True))
        except wire.Rejected as error:
            print(f"migrate failed: {error.code}", file=sys.stderr)
            hints = {
                "migration_hour_immutable": "The replacement hour is locked by an accepted or potentially accepted marker.",
                "migration_future_without_v1": "Choose the current or a past UTC hour because v1 is unavailable.",
                "migration_marker_receipt_unknown": "The original marker receipt is still unknown. Retry when the Relay is reachable.",
                "migration_gap_requires_acceptance": "Restore the reported evidence or use --accept-gap to accept the listed range.",
            }
            if error.code in hints:
                print(hints[error.code], file=sys.stderr)
            raise SystemExit(1) from None
        except (ValueError, OSError) as error:
            print(f"migrate failed: {type(error).__name__}: {error}", file=sys.stderr)
            raise SystemExit(1) from None
        return
    if args.command == "status":
        summary = v2.read_status(args.state) if path.exists() or path.is_symlink() else None
        if summary is None or summary["state"] == "not_configured":
            summary = _legacy_status(args)
        summary["quarantined_rows"] = ScanGuard.status_counts(args.state)
        print(json.dumps(summary, separators=(",", ":"), sort_keys=True))
        return
    _run(args, path)


def _legacy_status(args, *, include_outbox=True):
    summary = {"protocol_version": None, "device_id": None, "roster_version": None,
               "last_commit_at": None, "state": "not_configured"}
    if include_outbox:
        try:
            state = ProbeState(args.state)
            try:
                summary.update(state.status())
            finally:
                state.close()
        except sqlite3.Error as error:
            summary["state"] = v2.sqlite_status(error)
    if Path(args.config).exists():
        summary["protocol_version"] = 1
        try:
            summary["device_id"] = load_config(args.config).device_id
        except (OSError, ValueError, KeyError):
            summary["state"] = "configuration_error"
        else:
            try:
                load_identity(args.identity)
                if summary["state"] == "not_configured":
                    summary["state"] = "current"
            except (OSError, ValueError, KeyError):
                summary["state"] = "keys_unavailable"
    return summary


LEGACY_PERMANENT_ERRORS = {"http_401", "http_403", "http_404", "http_409", "http_410"}


def _legacy_continuation(state_path, value=None):
    """The v1 ledger owns a fallback decision independent of the v2 database."""
    path = Path(state_path)
    if not path.is_file():
        return None
    uri = path.absolute().as_uri() + ("?mode=ro" if value is None else "?mode=rw")
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        if value is not None:
            db.execute("INSERT OR REPLACE INTO metadata VALUES ('v2_legacy_continuation', ?)", (value,))
            return value
        row = db.execute("SELECT value FROM metadata WHERE key='v2_legacy_continuation'").fetchone()
        return row[0] if row else None


def _legacy_active_on_v2_failure(state_path, path):
    decision = _legacy_continuation(state_path)
    if decision is not None:
        return decision == "active"
    # Provisional builds may not have written the independent decision yet.
    # A write-open or schema failure does not always prevent a read-only peek.
    try:
        with v2.sqlite_read(path) as local:
            identity = local.get("identity") or {}
            return bool(local.get("joined") and identity.get("settings", {}).get("prior")
                        and local.get("migration_plan") and not local.get("legacy_retired"))
    except (OSError, ValueError, sqlite3.Error):
        return False


def _legacy_available(args):
    """Check v1 once at join. A transient network failure leaves v1 active."""
    try:
        with v2.sqlite_read(Path(args.state)) as reader:
            reader.db.execute("SELECT operation_key FROM operations LIMIT 1").fetchone()
            reader.db.execute("SELECT key FROM metadata LIMIT 1").fetchone()
            oldest = reader.db.execute("""SELECT last_error FROM outbox
                WHERE delivered_at IS NULL ORDER BY sequence LIMIT 1""").fetchone()
        if oldest and oldest[0] in LEGACY_PERMANENT_ERRORS:
            _legacy_continuation(args.state, "retired")
            return False
        config = load_config(args.config)
        identity = load_identity(args.identity)
        state = ProbeState(args.state)
        try:
            if oldest is None:
                state.enqueue(config=config, identity=identity, source_statuses={},
                              last_scan_at=timestamp(), force_heartbeat=True)
            RelayClient(config, timeout_seconds=5).upload_ready(state, limit=1, force_retry=True)
            oldest = state.connection.execute("""SELECT last_error FROM outbox
                WHERE delivered_at IS NULL ORDER BY sequence LIMIT 1""").fetchone()
            available = not (oldest and oldest[0] in LEGACY_PERMANENT_ERRORS)
            with state.connection:
                state._set_metadata("v2_legacy_continuation", "active" if available else "retired")
            return available
        finally:
            state.close()
    except sqlite3.Error as exc:
        return v2.sqlite_status(exc) == "state_busy"
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _snapshot_legacy_backlog(args, local):
    try:
        with v2.sqlite_read(Path(args.state)) as reader, reader.db:
            reader.db.execute("BEGIN")
            pending = reader.db.execute("SELECT count(*) FROM outbox WHERE delivered_at IS NULL").fetchone()[0]
            unbatched = reader.db.execute("SELECT count(*) FROM operations WHERE queued_sequence IS NULL").fetchone()[0]
            error = reader.db.execute("SELECT last_error FROM outbox WHERE delivered_at IS NULL ORDER BY sequence LIMIT 1").fetchone()
        with local.db:
            local.set("legacy_backlog", {"v1_outbox_pending": pending,
                      "v1_unbatched_operations": unbatched, "v1_error": error[0] if error else None})
    except (OSError, sqlite3.Error):
        pass


class LegacyDrain:
    """Require sustained retirement eligibility within this daemon lifetime."""

    def __init__(self):
        self.first = None
        self.rounds = 0
        self.first_wall = None
        self.plan = None
        self.not_before = None

    def confirm(self, plan, eligible, *, deadline=None):
        current = time.monotonic() if eligible or deadline is not None else None
        if self.plan != plan or (self.not_before is None and deadline is not None):
            self.plan = plan
            self.not_before = current + max(0, deadline - v2.clock()) if deadline is not None else None
            self.first = None
            self.rounds = 0
        if not eligible or (self.not_before is not None and current < self.not_before):
            self.first = None
            self.first_wall = None
            self.rounds = 0
            return False
        if self.first is None:
            self.first = current
            self.first_wall = timestamp(v2.clock())
        self.rounds += 1
        return self.rounds >= 3 and current - self.first >= 600


def _continue_legacy(local, run_legacy, drain, mark_retired=lambda: None):
    identity = local.get("identity") or {}
    plan = local.get("migration_plan")
    if not identity.get("settings", {}).get("prior") or not plan or local.get("legacy_retired"):
        return
    grace = identity["settings"].get("migration_grace_seconds", v2.DEFAULT_GRACE_SECONDS)
    deadline = v2.hour_start(plan["hour"]) + grace
    try:
        legacy = run_legacy()
        backlog = {"v1_outbox_pending": legacy["state"]["outbox_pending"],
                   "v1_unbatched_operations": legacy["state"]["unbatched_operations"],
                   "v1_error": legacy.get("last_upload_error")}
    except wire.Rejected as exc:
        drain.confirm(plan, False, deadline=deadline)
        backlog = dict(local.get("legacy_backlog", {}), v1_error=exc.code, v1_retire_candidate_at=None)
        with local.db:
            local.set("legacy_backlog", backlog)
        return
    stuck = backlog["v1_error"] in LEGACY_PERMANENT_ERRORS
    backlog["v1_stuck"] = stuck
    elapsed = local.get("migration_published") and v2.clock() >= deadline
    complete = (not any(legacy.get("incomplete_sources", {}).values())
                and not any(value in ("error", "locked") for value in legacy["sources"].values()))
    drained = not backlog["v1_outbox_pending"] and not backlog["v1_unbatched_operations"]
    retired = drain.confirm(plan, elapsed and complete and (drained or stuck), deadline=deadline)
    if retired:
        mark_retired()
    backlog["v1_retire_candidate_at"] = drain.first_wall
    with local.db:
        local.set("legacy_backlog", backlog)
        if retired:
            local.set("legacy_retired", True)
            if local.get("status") == "migration_draining_v1":
                local.set("status", "current")


def _checked_state_directory(args):
    try:
        home = getattr(args, "home_directory", None) or v2.settings(args.config)["home_directory"]
    except wire.Rejected:
        home = "~"
    return validate_state_directory(Path(args.state).absolute().parent, Path(home).expanduser().resolve())


def _run(args, path):
    running, warned = True, False
    follower = CoreKeyFollower(args.config)
    drain = LegacyDrain()
    antigravity_cache = AntigravityCache()
    legacy_cache, writer_cache = ScanCache(), ScanCache()
    scan_guard = None

    def stop(_signum, _frame):
        nonlocal running
        running = False
        if scan_guard is not None:
            scan_guard.request_stop()

    if args.command == "run":
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
    while running:
        started = time.monotonic()
        interval = 60
        summary = {"state": "not_configured", "protocol_version": None}
        try:
            directory = _checked_state_directory(args)
            with identity_lock(args.state):
                if scan_guard is None:
                    clean_antigravity_snapshots(directory)
                    scan_guard = ScanGuard(args.state)
                    if not running:
                        scan_guard.request_stop()
                def legacy_cycle():
                    nonlocal interval, warned
                    if not warned:
                        print("v1 is frozen. Use join to migrate.", file=sys.stderr)
                        warned = True
                    try:
                        config = load_config(args.config)
                    except (OSError, ValueError, KeyError) as exc:
                        raise wire.Rejected("configuration_error") from exc
                    try:
                        load_identity(args.identity)
                    except (OSError, ValueError, KeyError) as exc:
                        raise wire.Rejected("keys_unavailable") from exc
                    state = ProbeState(args.state, accept_antigravity_partial_replacements=getattr(
                        args, "accept_antigravity_partial_replacements", False
                    ))
                    try:
                        _, legacy = _cycle(config, args.identity, state, follower, antigravity_cache=antigravity_cache,
                                           scan_guard=scan_guard, scan_cache=legacy_cache)
                    finally:
                        state.close()
                    interval = config.scan_interval_seconds
                    return dict(legacy, protocol_version=1)

                using_v2 = False
                attempted = False
                legacy_active = False
                def attempt_legacy():
                    nonlocal attempted
                    attempted = True
                    return legacy_cycle()

                try:
                    if path.exists() or path.is_symlink():
                        with Local(path) as local:
                            if local.get("legacy_retired"):
                                try:
                                    if _legacy_continuation(args.state) == "active":
                                        _legacy_continuation(args.state, "retired")
                                except (sqlite3.Error, OSError):
                                    pass
                            if local.get("joined"):
                                using_v2 = True
                                identity = local.get("identity") or {}
                                interval = identity.get("settings", {}).get("scan_interval_seconds", 60)
                                summary = v2.status(local)
                                legacy_active = bool(identity.get("settings", {}).get("prior")
                                                     and local.get("migration_plan") and not local.get("legacy_retired"))
                                durable = _legacy_continuation(args.state) if legacy_active else None
                                if durable == "retired":
                                    with local.db:
                                        local.set("legacy_retired", True)
                                    legacy_active = False
                                elif legacy_active and durable != "active":
                                    _legacy_continuation(args.state, "active")
                                try:
                                    v2.run_cycle(local, stopping=lambda: not running, antigravity_cache=antigravity_cache, scan_guard=scan_guard,
                                                 scan_cache=writer_cache)
                                finally:
                                    if running and legacy_active:
                                        _continue_legacy(local, attempt_legacy, drain,
                                                         lambda: _legacy_continuation(args.state, "retired"))
                                        summary.update(local.get("legacy_backlog", {}))
                                        interval = min(interval, identity.get("settings", {}).get("scan_interval_seconds", 60))
                                summary = v2.status(local)
                            elif local.get("legacy_retired"):
                                using_v2 = True
                                summary = v2.status(local)
                except (sqlite3.Error, OSError, ValueError, KeyError):
                    # The v1 marker can be read even if v2 cannot be opened.
                    # Unknown eligibility cannot safely resurrect a retired stream.
                    if running and not attempted and (legacy_active or _legacy_active_on_v2_failure(args.state, path)):
                        legacy = attempt_legacy()
                        summary = dict(legacy, v1_outbox_pending=legacy["state"]["outbox_pending"],
                                       v1_unbatched_operations=legacy["state"]["unbatched_operations"])
                    raise
                if not using_v2 and Path(args.config).exists():
                    summary["protocol_version"] = 1
                    summary = attempt_legacy()
        except ScanStopped:
            summary = dict(summary, state="stopping")
        except wire.Rejected as error:
            if error.code == "identity_in_use" and Path(args.config).exists():
                pairing = v2.read_status(args.state) if path.exists() else None
                if pairing is None or pairing["state"] == "not_configured":
                    summary = dict(_legacy_status(args, include_outbox=False), pairing_lock=True)
                else:
                    summary = dict(pairing, state=error.code)
            else:
                summary = dict(summary, state=error.code)
        except sqlite3.Error as error:
            summary = dict(summary, state=v2.sqlite_status(error))
        except (OSError, ValueError, KeyError):
            summary = dict(summary, state="state_error")
        print(json.dumps(summary, separators=(",", ":"), sort_keys=True), flush=True)
        if args.command == "run-once":
            return
        deadline = _next_scan(started, time.monotonic(), interval)
        while running and time.monotonic() < deadline:
            time.sleep(min(1, max(0, deadline - time.monotonic())))

    if scan_guard is not None:
        scan_guard.finish_stop()


if __name__ == "__main__":
    main()
