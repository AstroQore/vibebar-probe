"""Run with PYTHONPATH=src python scripts/bench_scan.py [--profile] [--v1]."""
import argparse
import cProfile
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
import tempfile
from time import perf_counter, process_time
from types import SimpleNamespace

from vibebar_probe import scanner
from vibebar_probe.state import ProbeState
from vibebar_probe.v2.local import Local, usage_spool


def fixture(home, count, mib):
    padding = b'{"padding":"' + b'x' * 4080 + b'"}\n'
    when = "2030-01-01T12:00:00Z"
    for i in range(count):
        sid = f"example-{i}"
        for name, row in (
            (f".codex/sessions/{sid}.jsonl", {"type": "event_msg", "timestamp": when,
             "payload": {"type": "token_count", "info": {"last_token_usage": {"input_tokens": 3}}}}),
            (f".claude/projects/{sid}.jsonl", {"type": "assistant", "timestamp": when,
             "message": {"id": sid, "model": "example", "usage": {"input_tokens": 4}}}),
            (f".grok/sessions/{sid}/updates.jsonl", {"params": {"_meta": {"agentTimestampMs": 1893499200000,
             "eventId": sid, "totalTokens": 3}, "update": {"sessionUpdate": "turn_completed",
             "usage": {"inputTokens": 3}}}}),
            (f".grok/agent-host/sessions/new-{sid}/usage.json", {"sessionId": f"new-{sid}",
             "turns": [{"turnId": f"turn-{i}", "endedAt": when, "primaryModelId": "grok-build",
                        "inputTokens": 5}]}),
        ):
            path = home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("wb") as stream:
                if path.suffix == ".jsonl":
                    stream.write(padding * (256 * mib if not i else 8))
                else:
                    row["padding"] = "x" * (mib * 1024**2 if not i else 32768)
                stream.write(json.dumps(row).encode() + b"\n")
            if path.name == "updates.jsonl":
                path.with_name("summary.json").write_text('{"modelId":"grok-build"}')
    db = home / ".gemini/antigravity-cli/conversations/example.db"
    db.parent.mkdir(parents=True)
    conn = sqlite3.connect(db)
    conn.executescript("CREATE TABLE gen_metadata(idx INTEGER, data BLOB);"
                       "CREATE TABLE steps(metadata BLOB); CREATE TABLE trajectory_metadata_blob(id INTEGER,data BLOB);")
    # Synthetic protobuf from test_probe.antigravity_blob().
    blob = bytes.fromhex("0a3f221d100a18032828480250015a1173796e7468657469632d72657175657374"
                         "4a0e220c0880e2cfaa061080cab5ee01aa010d6578616d706c652d6d6f64656c")
    with conn:
        conn.execute("INSERT INTO gen_metadata VALUES (0, ?)", (blob,))
    conn.close()


@contextmanager
def measure(label):
    wall, cpu = perf_counter(), process_time()
    yield
    print(f"{label} {perf_counter()-wall:.4f}/{process_time()-cpu:.4f}", end="  ", flush=True)


def timed(label, callback):
    def call(*args, **kwargs):
        with measure(label):
            return callback(*args, **kwargs)
    return call


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=600)
    parser.add_argument("--mib", type=int, default=24)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--v1", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        home = root / "home"
        fixture(home, args.count, args.mib)
        config = SimpleNamespace(home_directory=str(home), codex_service_tier=None)
        cache = scanner.AntigravityCache()
        # The same script also runs with PYTHONPATH pointing to either release.
        options = {}
        if hasattr(scanner, "ScanCache"):
            options["scan_cache"] = scanner.ScanCache()
            inventory = scanner._inventory

            def measured_inventory(home, tool, *args):
                with measure(tool + "-stat"):
                    return inventory(home, tool, *args)

            scanner._inventory = measured_inventory
        print("seconds wall/cpu")
        with (closing(ProbeState(root / "state.db")) if args.v1 else Local(root / "state.db")) as local:
            for phase in ("cold", "idle", "append"):
                if phase == "append":
                    with (home / ".claude/projects/example-0.jsonl").open("ab") as stream:
                        stream.write(b'{"type":"assistant","message":{"usage":{"input_tokens":1}}}\n')
                profile = cProfile.Profile()
                if args.profile and phase == "idle":
                    profile.enable()
                with measure(phase), usage_spool(root) as (store, read):
                    plan = None if args.v1 else local.source_plan()
                    scan = scanner.UsageScanner(config, bytes(32), local.register_source if args.v1 else plan.register,
                                                v2=not args.v1, state_directory=root, antigravity_cache=cache, **options)
                    for tool in ("codex", "claude", "grok", "antigravity"):
                        name = "_scan_" + tool
                        setattr(scan, name, timed(tool, getattr(scan, name)))
                    result = scan.scan(consume=timed("record" if args.v1 else "spool",
                                                     local.record_facts if args.v1 else store))
                    assert "error" not in result.statuses.values(), result.statuses
                    if not args.v1:
                        with measure("ingest"):
                            local.ingest(read(), "", plan=plan, sources=result.sources)
                if options:
                    options["scan_cache"].acknowledge()
                print()
                if args.profile and phase == "idle":
                    profile.disable()
                    import pstats
                    pstats.Stats(profile).strip_dirs().sort_stats("tottime").print_stats(12)


if __name__ == "__main__":
    main()
