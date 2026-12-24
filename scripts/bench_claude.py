"""Run each case in a fresh process, e.g. PYTHONPATH=src python scripts/bench_claude.py 1000 100 [--cold]."""
import argparse
import json
from pathlib import Path
import resource
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from vibebar_probe import scanner
from vibebar_probe.v2.local import Local, usage_spool


def row(i, per):
    return json.dumps({
        "type": "assistant", "timestamp": "2030-01-01T12:00:00Z",
        "sessionId": f"example-{i // per:012d}", "requestId": f"req_01{i:020d}",
        "message": {"id": f"msg_01{i:020d}", "model": "claude-opus-4-5",
                    "usage": {"input_tokens": i % 900 + 1, "output_tokens": 7}},
    }) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("files", type=int)
    parser.add_argument("per", type=int)
    parser.add_argument("--cold", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        home = root / "home"
        directory = home / ".claude/projects/example"
        directory.mkdir(parents=True)
        for i in range(args.files):
            path = directory / f"{i:05}.jsonl"
            path.write_text("".join(row(i * args.per + j, args.per) for j in range(args.per)))
        config = SimpleNamespace(home_directory=str(home), codex_service_tier=None)
        cache = None if args.cold else scanner.ScanCache()
        original = scanner._usage_jsonl
        starts = []

        def track(path, markers, read, *a, **kw):
            if read.start == 0:
                starts.append(path)
            yield from original(path, markers, read, *a, **kw)

        count = args.files * args.per
        with Local(root / "state.db") as db:
            for step in range(4):
                if step in (1, 2):
                    with path.open("a") as stream:
                        stream.write(row(count, args.per))
                    count += 1
                plan = db.source_plan()
                scan = scanner.UsageScanner(config, bytes(32), plan.register, v2=True,
                                             state_directory=root, scan_cache=cache)
                starts.clear()
                with usage_spool(root) as (store, read), patch.object(scanner, "_usage_jsonl", track):
                    result = scan.scan(consume=store)
                    assert result.statuses["claude"] == "ok"
                    skipped = db.ingest(read(), "", plan=plan, sources=result.sources)
                    assert not skipped and db.db.execute("SELECT count(*) FROM events").fetchone()[0] == count
                if cache:
                    cache.acknowledge()
                rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                print(args.files, args.per, "cold" if args.cold else "incremental", step,
                      "from_zero", len(starts), "peak_MB", round(rss * (1 if sys.platform == "darwin" else 1024) / 1e6, 1),
                      flush=True)


if __name__ == "__main__":
    main()
