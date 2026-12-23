"""Run a scaled memory workload in a fresh process; set PROBE_FULL_MEMORY=1 for release scale."""

from contextlib import closing
import base64
import json
import os
from pathlib import Path
import resource
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_probe import antigravity_blob
from vibebar_probe import cli
from vibebar_probe.config import ProbeConfig
from vibebar_probe.identity import create_identity
from vibebar_probe.scanner import AntigravityCache, ScanGuard, UsageScanner
from vibebar_probe.state import ProbeState
from vibebar_probe.transport import UploadResult
from vibebar_probe.v2.local import Local, usage_spool


def build(home, *, full):
    agy = home / ".gemini/antigravity-cli/conversations"
    agy.mkdir(parents=True)
    for n in range(1400 if full else 80):
        with closing(sqlite3.connect(agy / f"example-{n}.db")) as database, database:
            database.execute("CREATE TABLE gen_metadata (idx INTEGER, data BLOB)")
            database.executemany("INSERT INTO gen_metadata VALUES (?, ?)", [
                (i, antigravity_blob(40 + i, request_id=f"synthetic-{i}")) for i in range(30)
            ])
    codex = home / ".codex/sessions"
    codex.mkdir(parents=True)
    for n in range(40 if full else 8):
        with (codex / f"example-{n}.jsonl").open("w") as file:
            for i in range(1000):
                file.write(json.dumps({"type": "event_msg", "timestamp": "2030-01-01T12:00:00Z", "payload": {
                    "type": "token_count", "info": {"last_token_usage": {"input_tokens": 3}}}}) + "\n")
    grok = home / ".grok/sessions/example"
    grok.mkdir(parents=True)
    with (grok / "updates.jsonl").open("w", encoding="utf-8") as file:
        for i in range(27500 if full else 1500):
            file.write(grok_usage(i + 1) + "\n")
        # An ASCII line at the observed scale, one row near the hard limit,
        # and adjacent large Unicode rows, all with usage markers.
        for i, padding in enumerate((
            "x" * (11 * 1024 * 1024),
            "x" * (16 * 1024 * 1024 - 4096) + "😀",
            "x" * (10 * 1024 * 1024) + "😀",
            "x" * (10 * 1024 * 1024) + "😀",
        )):
            file.write(grok_usage(28000 + i, padding) + "\n")


def grok_usage(index, padding=""):
    return json.dumps({"padding": padding, "params": {"_meta": {
        "agentTimestampMs": 1893499200000 + index * 1000, "totalTokens": index + 1,
        "eventId": f"synthetic-{index}"},
        "update": {"sessionUpdate": "turn_completed", "usage": {"inputTokens": 1}}
    }}, ensure_ascii=False)


def measure(home, state_dir, mode):
    state_dir.mkdir()
    identity_path = state_dir / "identity.json"
    identity = create_identity(str(identity_path))
    config = ProbeConfig("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002",
        "https://example.invalid", "synthetic" * 4, base64.b64decode(identity.signing_public_key),
        1, "synthetic", "Synthetic", str(home), None, 60, 30)
    state_path = state_dir / "probe.sqlite3"
    cache = AntigravityCache()
    guard = ScanGuard(state_path)
    peaks, counts = [], []
    reads = 0
    original_read = UsageScanner._read_antigravity_snapshot

    def counted_read(path, options):
        nonlocal reads
        reads += 1
        return original_read(path, options)

    UsageScanner._read_antigravity_snapshot = staticmethod(counted_read)
    for _ in range(3):
        if mode == "v1":
            class LocalReceipt:
                def __init__(self, config):
                    pass

                def upload_ready(self, state, limit=25):
                    batches = state.ready_outbox(limit=limit)
                    for batch in batches:
                        state.mark_delivered(batch.sequence)
                    return UploadResult(len(batches), 0, 0)

            with closing(ProbeState(str(state_path))) as state, patch.object(cli, "RelayClient", LocalReceipt):
                _, report = cli._cycle(config, str(identity_path), state, antigravity_cache=cache, scan_guard=guard)
                assert not any(report["incomplete_sources"].values()), report["incomplete_sources"]
                count = report["facts_observed"]
        else:
            with Local(state_path) as state:
                plan = state.source_plan()
                scanner = UsageScanner(config, identity.identifier_secret, plan.register, v2=True,
                    state_directory=state_dir, antigravity_cache=cache, scan_guard=guard)
                count = 0
                with usage_spool(state_dir) as (store, read):
                    def count_and_store(facts):
                        nonlocal count
                        count += len(facts)
                        store(facts)
                    report = scanner.scan(consume=count_and_store)
                    assert not any(report.incomplete_sources.values()), report.incomplete_sources
                    state.ingest(read(), "", plan=plan, sources=report.sources)
            del report
        counts.append(count)
        peaks.append(_peak_mib())
    return {"facts": counts, "peak_mib": peaks, "cache_bytes": cache.bytes, "sqlite_reads": reads}


def _peak_mib():
    # On Linux ru_maxrss survives exec, so a child started by a large test
    # runner reports the runner's peak. VmHWM belongs to this process image.
    try:
        with open("/proc/self/status", encoding="ascii") as status:
            for line in status:
                if line.startswith("VmHWM:"):
                    return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        pass
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss /
                 (1024**2 if sys.platform == "darwin" else 1024), 1)


class MemoryBudgetTests(unittest.TestCase):
    def test_three_passes_with_large_rows_and_many_facts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            full = os.environ.get("PROBE_FULL_MEMORY") == "1"
            build(root / "home", full=full)
            for mode in ("v1", "v2"):
                with self.subTest(mode=mode):
                    result = subprocess.run([sys.executable, __file__, "--measure", str(root / "home"),
                                             str(root / mode), mode], capture_output=True, text=True, timeout=180)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["facts"], [109504 if full else 11904] * 3)
                    self.assertLessEqual(max(report["peak_mib"]), 160, report)
                    self.assertEqual(report["sqlite_reads"], 1400 if full else 80)
                    if full:
                        print(mode, json.dumps(report))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--measure"]:
        print(json.dumps(measure(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])))
    else:
        unittest.main()
