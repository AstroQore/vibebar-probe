"""Compare two independent SQLite ledgers after every synthetic mutation round.

Run with PYTHONPATH=src python scripts/compare_scan.py mixed --seeds 300
and repeat with spill and host. A mismatch prints the seed and round.
"""

import argparse
import json
import logging
import os
import random
import tempfile
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime, timezone
from vibebar_probe import scanner
from vibebar_probe.state import ProbeState
from vibebar_probe.v2.local import Local

NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
DIRECTORIES = {
    "codex": [".codex/sessions/a", ".codex/archived_sessions"],
    "claude": [".claude/projects/p", ".claude/projects/p/subagents"],
    "grok": [f".grok/sessions/g{i}" for i in range(3)],
    "host": [f".grok/agent-host/sessions/g{i}" for i in range(3)],
}


def line(kind, r):
    n = r.randint(1, 99)
    ts = {} if r.random() < 0.2 else {"timestamp": "2030-01-01T%02d:00:00Z" % r.randint(0, 23)}
    if kind == "codex":
        c = r.random()
        u = {"input_tokens": n, "cached_input_tokens": n // 3, "output_tokens": n // 2}
        if c < 0.15:
            o = {
                "type": "turn_context",
                "payload": {
                    "model": "gpt-%d" % r.randint(1, 4),
                    "service_tier": r.choice(["fast", "standard"]),
                },
            }
        elif c < 0.25:
            o = {"type": "session_meta", "payload": {"id": "s%d" % r.randint(1, 3)}}
        elif c < 0.35:
            o = {"type": "event_msg", "payload": {"type": "task_started"}}
        elif c < 0.6:
            o = {
                "type": "token_usage_record",
                "payload": {"usage": u, "response_id": "r%d" % r.randint(1, 30)},
            }
        else:
            o = {
                "type": "event_msg",
                "payload": {"type": "token_count", "info": {"total_token_usage": u}},
            }
    elif kind == "claude":
        o = {
            "type": "assistant",
            "isSidechain": r.random() < 0.3,
            "sessionId": "s",
            "message": {
                "model": "m%d" % r.randint(1, 3),
                "usage": {"input_tokens": n, "output_tokens": 3},
            },
        }
        if r.random() < 0.6:
            o["requestId"] = "q%d" % r.randint(1, 20)
            o["message"]["id"] = "m"
    else:
        meta = {"eventId": "t%d" % r.randint(1, 40), "totalTokens": n}
        if r.random() < 0.8:
            meta["agentTimestampMs"] = 1893456000000 + r.randint(0, 80000) * 1000
        o = {
            "params": {
                "_meta": meta,
                "update": {"sessionUpdate": "turn_completed", "usage": {"inputTokens": n}},
            }
        }
    return json.dumps(o | ts) + "\n"


def mixed_ops(seed, steps):
    r = random.Random(seed)
    out = []
    for _step in range(steps):
        for _ in range(r.randint(0, 3)):
            k = r.choice(KINDS)
            lines = lambda n: "".join(line(k, r) for _ in range(n))
            d = r.choice(DIRECTORIES[k])
            p = d + ("/updates.jsonl" if k == "grok" else f"/f{r.randint(1,3)}.jsonl")
            op = r.choice(["append"] * 4 + OPS)
            if op == "bad" and r.random() > 0.2:
                continue
            if op in ("rename", "link", "copy") and k == "grok":
                continue
            if op in ("meta", "events") and k != "grok":
                continue
            a = {
                "append": lambda: lines(r.randint(1, 3)),
                "partial": lambda: (lambda x: x[: r.randint(1, len(x) - 1)])(lines(1)),
                "bad": lambda: "{bad\n",
                "trunc": r.random,
                "regrow": lambda: lines(12),
                "same": lambda: r.choice([0, 10**12]),
                "replace": lambda: lines(r.randint(1, 3)),
                "rename": lambda: r.choice(DIRECTORIES[k]) + f"/f{r.randint(1,3)}.jsonl",
                "meta": lambda: (
                    r.choice(["summary.json", "signals.json"]),
                    json.dumps(
                        {"modelId": "g%d" % r.randint(1, 3)}
                        | (
                            {
                                "parent_session_id": "x",
                                "created_at": "2030-01-01T%02d:00:00Z" % r.randint(0, 20),
                            }
                            if r.random() < 0.5
                            else {}
                        )
                    ),
                ),
                "events": lambda: json.dumps(
                    {"ts": 1893456000 + r.randint(0, 80000), "model_id": "e%d" % r.randint(1, 4)}
                )
                + "\n",
            }
            a["link"] = a["copy"] = a["rename"]
            out.append((op, p, a[op]() if op in a else None))
        out.append(("SCAN", r.random() < ACK, None))
    return out


def play(ops, v2, spill):
    with tempfile.TemporaryDirectory() as t:
        root = Path(t).resolve()
        home = root / "home"
        for k in DIRECTORIES:
            for d in DIRECTORIES[k]:
                (home / d).mkdir(parents=True)
        cfg = SimpleNamespace(home_directory=str(home), codex_service_tier=None)
        cache = scanner.ScanCache(1, 1) if spill else scanner.ScanCache()
        dbs = []
        for k in "ab":
            (root / k).mkdir()
            dbs.append(Local(root / k / "s.db") if v2 else ProbeState(root / k / "s.db"))
        for db in dbs:
            # Disposable fixtures only. Compare committed rows, not crash durability.
            connection = db.db if v2 else db.connection
            connection.execute("PRAGMA synchronous=OFF")
            connection.execute("PRAGMA journal_mode=MEMORY")

        def scan(i, ack):
            db = dbs[i]
            plan = db.source_plan() if v2 else None
            kw = {}
            if v2:
                kw["rollout_copies"] = dict(db.db.execute("SELECT source,digest FROM rollout_copies"))
            s = scanner.UsageScanner(
                cfg,
                bytes(32),
                plan.register if v2 else db.register_source,
                v2=v2,
                state_directory=root / "ab"[i],
                scan_cache=cache if i == 0 else None,
                **kw,
            )
            f = []
            res = s.scan(NOW, consume=f.extend)
            if v2:
                db.ingest(f, "", plan=plan, sources=res.sources)
            else:
                db.record_facts(f)
            if i == 0 and ack:
                cache.acknowledge()
            return res

        def dump(db):
            if v2:
                return [
                    db.db.execute(q).fetchall()
                    for q in (
                        "SELECT key,hour,body FROM events ORDER BY 1",
                        "SELECT * FROM event_sources ORDER BY 1",
                        "SELECT * FROM sources ORDER BY 1",
                        "SELECT id,body FROM desired ORDER BY 1",
                    )
                ]
            return [
                [tuple(x) for x in db.connection.execute(q)]
                for q in (
                    "SELECT operation_key,json_remove(operation_json,'$.observed_at') FROM operations ORDER BY 1",
                    "SELECT source_key,generation,size FROM sources ORDER BY 1",
                )
            ]

        try:
            n = 0
            for op, a, b in ops:
                if op == "SCAN":
                    n += 1
                    x, y = scan(0, a), scan(1, a)
                    da, db_ = dump(dbs[0]), dump(dbs[1])

                    def diagnostics(q):
                        return (
                            q.statuses,
                            q.skipped_events,
                            q.inherited_events,
                            q.omitted_total_only,
                            q.incomplete_sources,
                            q.truncated_fields,
                            q.oversized_non_usage,
                        )

                    if da != db_ or diagnostics(x) != diagnostics(y):
                        return (
                            n,
                            [i for i in range(len(da)) if da[i] != db_[i]],
                            diagnostics(x),
                            diagnostics(y),
                        )
                    continue
                p = home / a
                ex = p.exists()
                if op in ("append", "partial", "bad"):
                    with p.open("a") as f:
                        f.write(b)
                elif op == "trunc" and ex:
                    os.truncate(p, int(b * p.stat().st_size))
                elif op == "regrow" and ex:
                    p.write_text(b)
                elif op == "same" and ex:
                    st = p.stat()
                    p.write_bytes(p.read_bytes().translate(bytes.maketrans(b"123456789", b"234567891")))
                    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns - b))
                elif op == "replace":
                    q = root / "tmp"
                    q.write_text(b)
                    q.replace(p)
                elif op in ("rename", "link", "copy") and ex:
                    q = home / b
                    if q != p and not (q.exists() and q.samefile(p)):
                        if op == "rename":
                            p.replace(q)
                        else:
                            q.unlink(missing_ok=True)
                            os.link(p, q) if op == "link" else q.write_bytes(p.read_bytes())
                elif op == "unlink" and ex:
                    p.unlink()
                elif op == "meta":
                    (p.parent / b[0]).write_text(b[1])
                elif op == "events":
                    with (p.parent / "events.jsonl").open("a") as f:
                        f.write(b)
                elif op == "touch" and ex:
                    os.utime(p)
        finally:
            for d in dbs:
                (d.db if v2 else d).close()
    return None


KINDS = ["codex", "claude", "grok"]
OPS = [
    "partial",
    "trunc",
    "regrow",
    "same",
    "replace",
    "rename",
    "link",
    "copy",
    "unlink",
    "meta",
    "bad",
    "events",
    "touch",
]
ACK = 0.9


def host_ops(seed, steps):
    r = random.Random(seed)
    out = []
    for _step in range(steps):
        for _ in range(r.randint(0, 2)):
            g = r.randint(0, 2)
            if r.random() < 0.6:
                p = f".grok/sessions/g{g}/updates.jsonl"
                op = r.choice(
                    [
                        "append",
                        "append",
                        "partial",
                        "trunc",
                        "unlink",
                        "meta",
                        "events",
                        "replace",
                        "touch",
                    ]
                )
                lines = lambda n: "".join(line("grok", r) for _ in range(n))
                b = {
                    "append": lambda: lines(2),
                    "replace": lambda: lines(2),
                    "partial": lambda: lines(1)[:40],
                    "trunc": r.random,
                    "meta": lambda: ("summary.json", json.dumps({"modelId": "g%d" % r.randint(1, 3)})),
                    "events": lambda: json.dumps(
                        {"ts": 1893456000 + r.randint(0, 80000), "model_id": "e1"}
                    )
                    + "\n",
                }
                out.append((op, p, b[op]() if op in b else None))
            else:
                p = f".grok/agent-host/sessions/g{g}/usage.json"
                turns = [
                    {
                        "turnId": "t%d" % r.randint(1, 40),
                        "endedAt": "2030-01-01T%02d:00:00Z" % r.randint(0, 20),
                        "primaryModelId": r.choice(["grok-build", "g1"]),
                        "inputTokens": r.randint(1, 99),
                    }
                    for _ in range(r.randint(0, 4))
                ]
                t = json.dumps({"sessionId": f"g{g}", "turns": turns})
                op = r.choice(["replace", "replace", "replace", "unlink", "touch"])
                out.append((op, p, (t if r.random() < 0.85 else t[:-3]) if op == "replace" else None))
        out.append(("SCAN", r.random() < 0.9, None))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", choices=["mixed", "spill", "host", "host-spill"])
    parser.add_argument("--seeds", type=int, default=300)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--version", choices=["v1", "v2", "both"], default="both")
    args = parser.parse_args()
    logging.disable(logging.WARNING)
    generate = host_ops if args.suite.startswith("host") else mixed_ops
    failures = 0
    for v2 in (True, False):
        if args.version not in ("both", "v2" if v2 else "v1"):
            continue
        bad = []
        for seed in range(args.start, args.start + args.seeds):
            result = play(generate(seed, args.rounds), v2, args.suite.endswith("spill"))
            if result:
                bad.append(seed)
                print("seed", seed, "round, differing tables, diagnostics", result, flush=True)
        print(
            args.suite,
            "v2" if v2 else "v1",
            args.start,
            args.seeds,
            args.rounds,
            "diffs",
            len(bad),
            bad,
            flush=True,
        )
        failures += len(bad)
    raise SystemExit(bool(failures))


if __name__ == "__main__":
    main()
