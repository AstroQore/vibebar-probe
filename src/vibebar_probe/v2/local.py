"""Private and transactional storage for one writer identity."""

import fcntl
import os
import sqlite3
import stat
from contextlib import contextmanager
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
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS sources (
                key TEXT PRIMARY KEY, identity TEXT NOT NULL, size INTEGER NOT NULL,
                generation INTEGER NOT NULL
            );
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

    def register_source(self, source):
        row = self.db.execute(
            "SELECT identity, size, generation FROM sources WHERE key = ?", (source.source_key,)
        ).fetchone()
        generation = 1
        if row:
            identity, size, previous = row
            generation = previous + (identity != source.file_identity or source.size < size)
        self.db.execute("INSERT OR REPLACE INTO sources VALUES (?, ?, ?, ?)",
                        (source.source_key, source.file_identity, source.size, generation))
        return generation

    def ingest(self, facts, cutoff):
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO dirty SELECT DISTINCT harness, hour FROM events WHERE hour < ?",
                            (cutoff,))
            self.db.execute("DELETE FROM events WHERE hour < ?", (cutoff,))
            for fact in facts:
                # v2 has no total-only counter. Do not invent input/output attribution.
                if fact.total_only_tokens is not None:
                    continue
                value = event(fact)
                hour = utc_hour(value["t"])
                if hour < cutoff:
                    continue
                harness = HARNESSES[fact.tool]
                row = (harness, hour, fact.parser_version, wire.canonical(value))
                previous = self.db.execute(
                    "SELECT harness, hour, parser, body FROM events WHERE key = ?", (fact.event_key,)
                ).fetchone()
                if row == previous:
                    continue
                if previous:
                    self.db.execute("INSERT OR IGNORE INTO dirty VALUES (?, ?)", previous[:2])
                self.db.execute("INSERT OR IGNORE INTO dirty VALUES (?, ?)", row[:2])
                self.db.execute("INSERT OR REPLACE INTO events VALUES (?, ?, ?, ?, ?)", (fact.event_key, *row))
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

    def changed_usage(self):
        rows = self.db.execute("""
            SELECT desired.id, desired.body FROM desired
            LEFT JOIN published ON published.collection = 'usage' AND desired.id = published.id
            WHERE desired.payload_hash IS NOT published.payload_hash
            ORDER BY desired.hour, desired.harness, desired.id
        """)
        for identifier, body in rows:
            yield identifier, wire.parse(body) if body is not None else None, len(body or b"")
