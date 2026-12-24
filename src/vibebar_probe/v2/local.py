"""Private and transactional storage for one writer identity."""

from collections import Counter
import fcntl
import json
import logging
import tempfile
import os
import sqlite3
import stat
from contextlib import contextmanager
from dataclasses import fields, replace
from pathlib import Path

from . import wire
from .payloads import HARNESSES, event, hour_records, utc_hour
from ..profile import ensure_directory
from ..models import UsageFact


logger = logging.getLogger(__name__)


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


@contextmanager
def usage_spool(directory):
    """Stage normalized facts while a worker scans and the writer owns SQLite."""
    with tempfile.TemporaryFile(dir=directory) as handle:
        keys = tuple(field.name for field in fields(UsageFact))

        def store(facts):
            for fact in facts:
                handle.write(wire.canonical([getattr(fact, key) for key in keys]) + b"\n")

        def read():
            handle.seek(0)
            for row in handle:
                yield UsageFact(*json.loads(row))

        yield store, read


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
            CREATE TABLE IF NOT EXISTS rollout_copies (source TEXT PRIMARY KEY, digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS locations (path_key TEXT PRIMARY KEY, source TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS locations_source ON locations(source);
            CREATE TABLE IF NOT EXISTS grok_source_sessions (
                path_key TEXT PRIMARY KEY, session_key TEXT NOT NULL, legacy INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS grok_source_sessions_owner
                ON grok_source_sessions(session_key, legacy);
            CREATE TABLE IF NOT EXISTS retired_sources (
                path_key TEXT PRIMARY KEY, replaced_by TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS retired_grok_sessions (session_key TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS event_sources (
                event_key TEXT PRIMARY KEY, source TEXT NOT NULL, generation INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS event_source_idx ON event_sources(source, generation);
            CREATE TABLE IF NOT EXISTS events (
                key TEXT PRIMARY KEY, harness TEXT NOT NULL, hour TEXT NOT NULL,
                parser INTEGER NOT NULL, body BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS event_hours_key ON events(harness, hour, key);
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
            CREATE TABLE IF NOT EXISTS accepted_usage (
                id TEXT PRIMARY KEY, body BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS previous_owner_events (
                harness TEXT NOT NULL, hour TEXT NOT NULL, hash BLOB NOT NULL,
                count INTEGER NOT NULL, PRIMARY KEY(harness, hour, hash)
            );
            CREATE TABLE IF NOT EXISTS pending (
                collection TEXT PRIMARY KEY, raw BLOB NOT NULL, plaintext BLOB NOT NULL
            );
            INSERT OR IGNORE INTO retired_grok_sessions
            SELECT DISTINCT grok_source_sessions.session_key FROM retired_sources
            JOIN locations ON locations.source = retired_sources.replaced_by
            JOIN grok_source_sessions ON grok_source_sessions.path_key = locations.path_key
            WHERE grok_source_sessions.legacy = 0;
        """)

        with self.db:
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('ledger_id', ?)",
                            (wire.canonical(os.urandom(16).hex()),))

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
            {row[0] for row in self.db.execute("SELECT path_key FROM retired_sources")},
            {row[0] for row in self.db.execute("SELECT session_key FROM retired_grok_sessions")},
            ledger_id=self.get("ledger_id"), revision=self.get("scan_revision"),
        )

    def remember_usage_receipt(self, identifier, payload):
        if payload is None:
            self.db.execute("DELETE FROM accepted_usage WHERE id = ?", (identifier,))
            return
        compact = {key: payload[key] for key in ("harness", "hour")}
        compact["anonymous"] = dict(Counter(wire.b64(wire.sha(wire.canonical(value)))
                                           for value in payload["events"] if value["id"] is None))
        self.db.execute("INSERT OR REPLACE INTO accepted_usage VALUES (?, ?)", (identifier, wire.canonical(compact)))

    def keep_previous_owner_events(self, floor):
        rows = self.db.execute("""
            SELECT accepted_usage.body, desired.body FROM published
            LEFT JOIN desired ON desired.id = published.id AND desired.payload_hash = published.payload_hash
            LEFT JOIN accepted_usage ON accepted_usage.id = published.id
            WHERE published.collection = 'usage' AND published.payload_hash IS NOT NULL
        """)
        for receipt, desired in rows:
            if receipt is None and desired is None:
                continue
            payload = wire.parse(receipt if receipt is not None else desired)
            if payload["hour"] < floor:
                continue
            if receipt is not None:
                counts = {wire.unb64(key, 32): count for key, count in payload["anonymous"].items()}
            else:
                counts = Counter(wire.sha(wire.canonical(value)) for value in payload["events"] if value["id"] is None)
            self.db.executemany("""
                INSERT INTO previous_owner_events VALUES (?, ?, ?, ?)
                ON CONFLICT(harness, hour, hash) DO UPDATE SET count = count + excluded.count
            """, [(payload["harness"], payload["hour"], digest, count) for digest, count in counts.items()])

    def without_previous_owner_events(self, harness, hour, rows):
        previous = dict(self.db.execute(
            "SELECT hash, count FROM previous_owner_events WHERE harness = ? AND hour = ?", (harness, hour)
        ))
        for row in rows:
            if previous:
                digest = wire.sha(row[2])
                if previous.get(digest, 0):
                    previous[digest] -= 1
                    continue
            yield row

    def apply_sources(self, plan, sources):
        rejected = set()
        for source in sources:
            key = source.source_key
            path_key, generation, retired = plan.changes[(key, source.path)]
            if plan.rejects(source):
                rejected.add(key)
                continue
            for old in retired:
                self.drop_source(old, None)
            self.db.execute("INSERT OR REPLACE INTO sources VALUES (?, ?, ?, ?)",
                            (key, source.file_identity, source.size, generation))
            if source.grok_legacy_session or source.grok_unified_session:
                self.db.execute(
                    """DELETE FROM grok_source_sessions WHERE path_key IN (
                       SELECT path_key FROM locations WHERE source = ? AND path_key != ?)""",
                    (key, path_key),
                )
                self.db.execute(
                    "INSERT OR REPLACE INTO grok_source_sessions VALUES (?, ?, ?)",
                    (path_key, source.grok_legacy_session or source.grok_unified_session,
                     source.grok_legacy_session is not None),
                )
            self.db.execute("DELETE FROM locations WHERE source = ? AND path_key != ?", (key, path_key))
            self.db.execute("INSERT OR REPLACE INTO locations VALUES (?, ?)", (path_key, key))
            if source.duplicate_digest:
                self.db.execute("INSERT OR REPLACE INTO rollout_copies VALUES (?, ?)", (key, source.duplicate_digest))
            elif source.complete:
                self.db.execute("DELETE FROM rollout_copies WHERE source = ?", (key,))
        return rejected

    def _unindexed_grok_paths(self, file_session):
        # Pre-index ledgers still carry the session pseudonym in normalized
        # events. A source with absent or conflicting session evidence cannot
        # be inferred. Explicit associations take precedence over event data.
        paths = {}
        fallback_by_identity = {}
        for path_key, source, identity, body in self.db.execute(
            """SELECT locations.path_key, event_sources.source, sources.identity, events.body
               FROM events JOIN event_sources ON event_sources.event_key = events.key
               JOIN locations ON locations.source = event_sources.source
               JOIN sources ON sources.key = event_sources.source
               LEFT JOIN grok_source_sessions ON grok_source_sessions.path_key = locations.path_key
               WHERE events.harness = ? AND grok_source_sessions.path_key IS NULL""",
            (HARNESSES["grok"],),
        ):
            if path_key in paths and paths[path_key] is None:
                continue
            session = wire.parse(body)["s"]
            previous = paths.setdefault(path_key, session)
            if file_session is not None and identity not in fallback_by_identity:
                fallback_by_identity[identity] = file_session(identity)
            if session == source or session == fallback_by_identity.get(identity) or session != previous:
                paths[path_key] = None
        by_session = {}
        for path_key, session in paths.items():
            if session is not None:
                by_session.setdefault(session, set()).add(path_key)
        return by_session, {path_key for path_key, session in paths.items() if session is None}

    def _retire_sources(self, plan, owner_key, retires):
        for retired_path_key in retires:
            old_key = plan.locations.get(retired_path_key, retired_path_key)
            for target_key in ({old_key, retired_path_key} - {owner_key}):
                self.drop_source(target_key, None)
                self.db.execute("DELETE FROM sources WHERE key = ?", (target_key,))
                self.db.execute(
                    """DELETE FROM grok_source_sessions WHERE path_key IN (
                       SELECT path_key FROM locations WHERE source = ? OR path_key = ?)""",
                    (target_key, retired_path_key),
                )
                self.db.execute(
                    "DELETE FROM locations WHERE source = ? OR path_key = ?",
                    (target_key, retired_path_key),
                )
            self.db.execute(
                "INSERT OR REPLACE INTO retired_sources VALUES (?, ?)",
                (retired_path_key, owner_key),
            )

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
        skipped = 0
        reconcile = {source.source_key: set() for source in sources
                     if source.complete and source.tool in ("codex", "grok", "claude")}
        invalid_sources = set()
        with self.db:
            start_changes = self.db.total_changes
            rejected = self.apply_sources(plan, sources) if plan is not None else set()
            self.db.execute("INSERT OR IGNORE INTO dirty SELECT DISTINCT harness, hour FROM events WHERE hour < ?",
                            (cutoff,))
            self.db.execute("DELETE FROM events WHERE hour < ?", (cutoff,))
            self.db.execute("DELETE FROM previous_owner_events WHERE hour < ?", (cutoff,))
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
                    invalid_sources.add(fact.source_key)
                    continue
                if hour < cutoff:
                    continue
                if fact.source_key in reconcile:
                    reconcile[fact.source_key].add(fact.event_key)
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
            if plan is not None:
                replacements = [
                    source for source in sources
                    if source.complete and source.retires
                    and source.source_key not in rejected and source.source_key not in invalid_sources
                ]
                unindexed, unresolved = self._unindexed_grok_paths(plan.grok_file_session) if any(
                    source.grok_unified_session is not None for source in replacements
                ) else ({}, set())
                for source in replacements:
                    retires = set(source.retires)
                    session = source.grok_unified_session
                    if session is not None:
                        self.db.execute("INSERT OR IGNORE INTO retired_grok_sessions VALUES (?)", (session,))
                        retires.update(row[0] for row in self.db.execute(
                            "SELECT path_key FROM grok_source_sessions WHERE session_key = ? AND legacy = 1",
                            (session,),
                        ))
                        retires.update(unindexed.get(session, ()))
                    unresolved.difference_update(retires)
                    self._retire_sources(plan, source.source_key, sorted(retires))
                if unresolved:
                    logger.warning("retaining %d unresolved Grok v2 legacy source(s)", len(unresolved))
            for source, keep in reconcile.items():
                if source not in rejected and source not in invalid_sources:
                    self.drop_source(source, keep)
            if self.db.total_changes != start_changes:
                self.set("scan_revision", os.urandom(16).hex())
        reconcile.clear()  # Release event keys before materializing dirty hours.
        for harness, hour in self.db.execute("SELECT harness, hour FROM dirty").fetchall():
            with self.db:
                existing = {row[0] for row in self.db.execute(
                    "SELECT id FROM desired WHERE harness = ? AND hour = ?", (harness, hour)
                )}
                rows = self.db.execute(
                    "SELECT key, parser, body FROM events WHERE harness = ? AND hour = ? ORDER BY key",
                    (harness, hour),
                )
                for identifier, payload in hour_records(harness, hour, self.without_previous_owner_events(harness, hour, rows)):
                    existing.discard(identifier)
                    body = wire.canonical(payload)
                    self.db.execute("INSERT OR REPLACE INTO desired VALUES (?, ?, ?, ?, ?)",
                                    (identifier, harness, hour, body, wire.sha(body)))
                self.db.executemany("UPDATE desired SET body = NULL, payload_hash = NULL WHERE id = ?", [(key,) for key in existing])
                self.db.execute("DELETE FROM dirty WHERE harness = ? AND hour = ?", (harness, hour))

        if plan is not None:
            plan.scan_revision = self.get("scan_revision")
            plan.accepted = not rejected and not invalid_sources
        return skipped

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

    def __init__(self, sources, locations, retired=(), retired_grok_sessions=(), *,
                 ledger_id=None, revision=None):
        self.ledger_id = ledger_id
        self.scan_revision = revision
        self.accepted = False
        self.sources = sources
        self.locations = locations
        self.retired = set(retired)
        self.retired_grok_sessions = set(retired_grok_sessions)
        self.grok_file_session = None
        self.path_by_source = {key: path for path, key in locations.items()}
        self.by_identity = {data[0]: key for key, data in sorted(sources.items(), reverse=True)}
        self.changes = {}

    @contextmanager
    def scan_attempt(self):
        # Values are immutable or replaced, never mutated in place.
        before = vars(self).copy()
        for name, value in before.items():
            if isinstance(value, dict):
                setattr(self, name, value.copy())
        try:
            yield
        except BaseException:
            vars(self).update(before)
            raise

    def rejects(self, source):
        path_key, _, retired = self.changes[source.source_key, source.path]
        return self.is_retired(path_key) or bool(retired and not source.complete)

    def is_retired(self, path_key):
        return path_key in self.retired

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
