"""Private and transactional storage for one writer identity."""

import fcntl
import os
import sqlite3
import stat
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from . import wire
from .payloads import HARNESSES, event, hour_records, utc_hour
from ..profile import ensure_directory


def database_path(state):
    return Path(str(state) + ".v2")


@contextmanager
def identity_lock(state):
    path = Path(str(state) + ".lock")
    ensure_directory(str(path.parent))
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise wire.Rejected("identity_in_use") from None
        yield
    finally:
        os.close(descriptor)


class Local:
    def __init__(self, path):
        # Precreate the database with owner-only mode before SQLite opens it.
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            mode = os.fstat(descriptor).st_mode
            wire.require(stat.S_ISREG(mode) and mode & 0o077 == 0, "keys_unavailable")
        finally:
            os.close(descriptor)
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS sources (
                key TEXT PRIMARY KEY, identity TEXT NOT NULL, size INTEGER NOT NULL,
                generation INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS source_identity ON sources(identity);
            CREATE TABLE IF NOT EXISTS locations (path_key TEXT PRIMARY KEY, source TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS event_sources (
                event_key TEXT PRIMARY KEY, source TEXT NOT NULL, generation INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS event_source_idx ON event_sources(source, generation);
            CREATE TABLE IF NOT EXISTS events (
                key TEXT PRIMARY KEY, harness TEXT NOT NULL, hour TEXT NOT NULL,
                parser INTEGER NOT NULL, body BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS event_hours ON events(harness, hour);
            CREATE INDEX IF NOT EXISTS event_expiry ON events(hour);
            CREATE TABLE IF NOT EXISTS dirty (
                harness TEXT NOT NULL, hour TEXT NOT NULL, PRIMARY KEY(harness, hour)
            );
            CREATE TABLE IF NOT EXISTS desired (
                id TEXT PRIMARY KEY, harness TEXT NOT NULL, hour TEXT NOT NULL, body BLOB, payload_hash BLOB
            );
            CREATE INDEX IF NOT EXISTS desired_hours ON desired(harness, hour);
            CREATE TABLE IF NOT EXISTS published (
                collection TEXT NOT NULL, key BLOB NOT NULL, part BLOB NOT NULL,
                id TEXT NOT NULL, payload_hash BLOB, PRIMARY KEY(collection, key)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS published_ids ON published(collection, id);
            CREATE TABLE IF NOT EXISTS pending (
                collection TEXT PRIMARY KEY, raw BLOB NOT NULL, plaintext BLOB NOT NULL
            );
        """)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return wire.parse(row[0]) if row else default

    def set(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, wire.canonical(value)))

    def source_plan(self):
        return SourcePlan(
            {key: (identity, size, generation) for key, identity, size, generation
             in self.db.execute("SELECT key, identity, size, generation FROM sources")},
            dict(self.db.execute("SELECT path_key, source FROM locations")),
        )

    def apply_sources(self, plan, sources):
        rejected = set()
        for source in sources:
            key = source.source_key
            path_key, generation, retired = plan.changes[(key, source.path)]
            if retired and not source.complete:
                rejected.add(key)
                continue
            for old in retired:
                self.drop_source(old, None)
            self.db.execute("INSERT OR REPLACE INTO sources VALUES (?, ?, ?, ?)",
                            (key, source.file_identity, source.size, generation))
            self.db.execute("DELETE FROM locations WHERE source = ? AND path_key != ?", (key, path_key))
            self.db.execute("INSERT OR REPLACE INTO locations VALUES (?, ?)", (path_key, key))
        return rejected

    def drop_source(self, source, keep):
        for event_key, harness, hour in self.db.execute(
            """SELECT events.key, harness, hour FROM events JOIN event_sources
               ON events.key = event_sources.event_key WHERE source = ?""", (source,)
        ).fetchall():
            if keep is not None and event_key in keep:
                continue
            self.db.execute("INSERT OR IGNORE INTO dirty VALUES (?, ?)", (harness, hour))
            self.db.execute("DELETE FROM events WHERE key = ?", (event_key,))
            self.db.execute("DELETE FROM event_sources WHERE event_key = ?", (event_key,))

    def ingest(self, facts, cutoff, *, plan=None, sources=()):
        skipped, codex_keys = 0, {}
        with self.db:
            rejected = self.apply_sources(plan, sources) if plan is not None else set()
            self.db.execute("INSERT OR IGNORE INTO dirty SELECT DISTINCT harness, hour FROM events WHERE hour < ?",
                            (cutoff,))
            self.db.execute("DELETE FROM events WHERE hour < ?", (cutoff,))
            self.db.execute("DELETE FROM event_sources WHERE event_key NOT IN (SELECT key FROM events)")
            for fact in facts:
                if fact.source_key in rejected:
                    continue
                # v2 has no total-only counter. Do not invent input/output attribution.
                if fact.total_only_tokens is not None:
                    continue
                try:
                    value = event(fact)
                    body = wire.canonical(value)
                    hour = utc_hour(value["t"])
                except (ValueError, OverflowError, OSError):
                    skipped += 1
                    continue
                if fact.tool == "codex":
                    codex_keys.setdefault(fact.source_key, set()).add(fact.event_key)
                if hour < cutoff:
                    continue
                harness = HARNESSES[fact.tool]
                row = (harness, hour, fact.parser_version, body)
                self.db.execute("INSERT OR REPLACE INTO event_sources VALUES (?, ?, ?)",
                                (fact.event_key, fact.source_key, fact.source_generation))
                previous = self.db.execute(
                    "SELECT harness, hour, parser, body FROM events WHERE key = ?", (fact.event_key,)
                ).fetchone()
                if row == previous:
                    continue
                if previous:
                    self.db.execute("INSERT OR IGNORE INTO dirty VALUES (?, ?)", previous[:2])
                self.db.execute("INSERT OR IGNORE INTO dirty VALUES (?, ?)", row[:2])
                self.db.execute("INSERT OR REPLACE INTO events VALUES (?, ?, ?, ?, ?)", (fact.event_key, *row))
            for source, keep in codex_keys.items():
                self.drop_source(source, keep)
        for harness, hour in self.db.execute("SELECT harness, hour FROM dirty").fetchall():
            with self.db:
                existing = {row[0] for row in self.db.execute(
                    "SELECT id FROM desired WHERE harness = ? AND hour = ?", (harness, hour)
                )}
                rows = self.db.execute(
                    "SELECT key, parser, body FROM events WHERE harness = ? AND hour = ? ORDER BY key",
                    (harness, hour),
                )
                for identifier, payload in hour_records(harness, hour, rows):
                    existing.discard(identifier)
                    body = wire.canonical(payload)
                    self.db.execute("INSERT OR REPLACE INTO desired VALUES (?, ?, ?, ?, ?)",
                                    (identifier, harness, hour, body, wire.sha(body)))
                self.db.executemany("UPDATE desired SET body = NULL, payload_hash = NULL WHERE id = ?", [(key,) for key in existing])
                self.db.execute("DELETE FROM dirty WHERE harness = ? AND hour = ?", (harness, hour))

        return skipped

    def missing_legacy_events(self, plan):
        """Match retained, receipted facts to the events in the actual outgoing records."""
        groups = set(plan["covered"])
        owners = defaultdict(set)
        for harness, hour, body, identity in self.db.execute("""
            SELECT events.harness, events.hour, events.body, sources.identity FROM events
            JOIN event_sources ON events.key = event_sources.event_key
            JOIN sources ON sources.key = event_sources.source AND sources.generation = event_sources.generation
        """):
            group = f"{harness}/{hour}"
            if group in groups:
                owners[group, body].add(identity)

        counts, totals = Counter(), Counter()
        for harness, hour, body in self.db.execute(
            "SELECT harness, hour, body FROM desired WHERE body IS NOT NULL"
        ):
            group = f"{harness}/{hour}"
            if group not in groups:
                continue
            for value in wire.parse(body)["events"]:
                identities = owners[group, wire.canonical(value)]
                if len(identities) != 1:
                    continue
                prefix = (group, next(iter(identities)), value["t"])
                components = tuple(value[key] for key in ("in", "out", "cr", "cw"))
                counts[prefix + components] += 1
                totals[prefix] += sum(components)

        missing = 0
        total_requirements = defaultdict(list)
        for group, identity, at, components, total in plan["required"].values():
            prefix = (group, identity, at)
            if total is not None:
                total_requirements[prefix].append(total)
            else:
                key = prefix + tuple(components)
                if counts[key]:
                    counts[key] -= 1
                else:
                    missing += 1
        for prefix, required in total_requirements.items():
            # Grok v1 snapshots have only a total. A v2 turn can report
            # separate model rows; require the same total at that source/time.
            if totals[prefix] != sum(required):
                missing += len(required)
        return missing

    def changed_usage(self, *, deletions_only=False, through=None):
        rows = self.db.execute("""
            SELECT desired.id, desired.body FROM desired
            LEFT JOIN published ON published.collection = 'usage' AND desired.id = published.id
            WHERE desired.payload_hash IS NOT published.payload_hash
              AND (NOT ? OR desired.body IS NULL)
              AND (? IS NULL OR desired.hour <= ?)
            ORDER BY desired.hour, desired.harness, desired.id
        """, (deletions_only, through, through))
        for identifier, body in rows:
            yield identifier, wire.parse(body) if body is not None else None, len(body or b"")


class SourcePlan:
    """Resolve file identity from a snapshot. Only successful parses are applied."""

    def __init__(self, sources, locations):
        self.sources = sources
        self.locations = locations
        self.path_by_source = {key: path for path, key in locations.items()}
        self.by_identity = {data[0]: key for key, data in sorted(sources.items(), reverse=True)}
        self.changes = {}

    def register(self, source):
        path_key = source.source_key
        located = self.locations.get(path_key)
        existing = self.by_identity.get(source.file_identity)
        key = existing or located or path_key
        if not existing and not located and key in self.sources:
            key = wire.b64(wire.sha(wire.fields(path_key, source.file_identity)))
        generation = 1
        retired = set()
        if located and located != key:
            retired.add(located)
        if key in self.sources:
            identity, size, previous = self.sources[key]
            changed = identity != source.file_identity or source.size < size
            generation = previous + changed
            if changed:
                retired.add(key)
        previous_identity = self.sources.get(key, (None,))[0]
        if previous_identity != source.file_identity:
            self.by_identity.pop(previous_identity, None)
        self.by_identity[source.file_identity] = key
        self.sources[key] = source.file_identity, source.size, generation
        old_path = self.path_by_source.get(key)
        if old_path is not None and self.locations.get(old_path) == key:
            del self.locations[old_path]
        self.locations[path_key] = key
        self.path_by_source[key] = path_key
        self.changes[key, source.path] = path_key, generation, retired
        return replace(source, source_key=key), generation
