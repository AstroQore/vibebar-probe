"""Synthetic v2 scanner benchmark. Run with PYTHONPATH=src python scripts/bench_archive.py."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace
from unittest.mock import patch

from vibebar_probe import scanner


def benchmark(count, rows):
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        home = root / "home"
        folder = home / ".claude/projects"
        folder.mkdir(parents=True)
        line = b'{"type":"assistant","timestamp":"2030-01-01T12:00:00Z","message":{"usage":{"input_tokens":3}}}\n'
        for i in range(count):
            target = folder / f"{i:06}.jsonl"
            target.write_bytes(line * rows)
        config = SimpleNamespace(home_directory=str(home), codex_service_tier=None)
        cache = scanner.ScanCache()
        original = scanner._usage_jsonl
        starts = {}

        def trace(path, markers, read, *args, **kwargs):
            starts[path] = read.start
            yield from original(path, markers, read, *args, **kwargs)

        for phase in ("cold", "append"):
            starts.clear()
            if phase == "append":
                with target.open("ab") as stream:
                    stream.write(line)
            collect = scanner.UsageScanner(config, bytes(32), lambda source: 1, v2=True,
                                           state_directory=root, scan_cache=cache)
            sizes = []
            start = perf_counter()
            with patch.object(scanner, "_usage_jsonl", trace):
                result = collect.scan(consume=lambda facts: sizes.append(len(facts)))
            assert result.statuses["claude"] == "ok"
            cache.acknowledge()
            print(count, rows, phase, "full", list(starts.values()).count(0),
                  "read", len(starts), "facts", sum(sizes), "seconds", round(perf_counter()-start, 3), flush=True)


if __name__ == "__main__":
    for size in ((400, 100), (1000, 100), (30000, 1)):
        benchmark(*size)
