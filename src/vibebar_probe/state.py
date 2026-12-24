from __future__ import annotations

from contextlib import contextmanager, nullcontext
import json
import os
import random
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import canonical_json, timestamp
from .config import ProbeConfig
from .crypto import encrypt_ingest
from .identity import ProbeIdentity
from .models import SourceObservation, UsageFact


MAX_ENVELOPE_BYTES = 1_000_000


@dataclass(frozen=True)
class OutboxBatch:
    sequence: int
    envelope: dict[str, Any]
    attempts: int


class ProbeState:
    def __init__(self, path: str, *, accept_antigravity_partial_replacements: bool = False) -> None:
        target = self.path = Path(path)
        self._scanning = False
        self.accept_antigravity_partial_replacements = accept_antigravity_partial_replacements
        old_umask = os.umask(0o077)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            self.connection = sqlite3.connect(str(target), timeout=30)
            os.chmod(target, 0o600)
            self.connection.row_factory = sqlite3.Row
            self.connection.execute("PRAGMA journal_mode=WAL")
            self.connection.execute("PRAGMA synchronous=FULL")
            self.connection.execute("PRAGMA foreign_keys=ON")
            self._migrate()
        finally:
            os.umask(old_umask)

    def close(self) -> None:
        self.connection.close()

    def _migrate(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sources (
                source_key TEXT PRIMARY KEY,
                tool TEXT NOT NULL,
                generation INTEGER NOT NULL,
                file_identity TEXT NOT NULL,
                size INTEGER NOT NULL,
                observed_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operations (
                operation_key TEXT PRIMARY KEY,
                operation_json TEXT NOT NULL,
                observed_at INTEGER NOT NULL,
                queued_sequence INTEGER
            );
            CREATE INDEX IF NOT EXISTS operations_queue_idx
                ON operations(queued_sequence, observed_at);
            CREATE TABLE IF NOT EXISTS outbox (
                sequence INTEGER PRIMARY KEY,
                envelope_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                delivered_at INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL,
                last_error TEXT
            );
            CREATE TABLE IF NOT EXISTS outbox_source_snapshots (
                sequence INTEGER NOT NULL REFERENCES outbox(sequence) ON DELETE CASCADE,
                source_key TEXT NOT NULL,
                generation INTEGER NOT NULL,
                file_identity TEXT NOT NULL,
                size INTEGER NOT NULL,
                PRIMARY KEY(sequence, source_key, generation)
            );
            CREATE INDEX IF NOT EXISTS outbox_delivery_idx
                ON outbox(delivered_at, next_attempt_at, sequence);
            CREATE TABLE IF NOT EXISTS grok_v1_pruned_usage_sources (
                source_key TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS grok_v1_source_sessions (
                source_key TEXT PRIMARY KEY,
                session_key TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('legacy', 'unified')),
                historical INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS grok_v1_source_sessions_session_idx
                ON grok_v1_source_sessions(session_key);
            CREATE TABLE IF NOT EXISTS grok_v1_sessions (
                session_key TEXT PRIMARY KEY,
                kind TEXT NOT NULL CHECK (kind IN ('legacy', 'unified')),
                fact_backed INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        with self.connection:
            self.connection.execute(
                "INSERT OR IGNORE INTO metadata(key, value) VALUES('next_sequence', '1')"
            )
            self.connection.execute(
                "INSERT OR IGNORE INTO metadata(key, value) VALUES('ledger_id', lower(hex(randomblob(16))))"
            )
            self.ledger_id = self._metadata("ledger_id", "")
            # Earlier builds could pin a session before recording its usage.
            columns = self.connection.execute("PRAGMA table_info(grok_v1_sessions)")
            if not any(column["name"] == "fact_backed" for column in columns):
                self.connection.execute(
                    "ALTER TABLE grok_v1_sessions ADD COLUMN fact_backed INTEGER NOT NULL DEFAULT 0"
                )

    @property
    def scan_revision(self):
        return self._metadata("scan_revision", "")

    def _advance_scan(self):
        self.connection.execute(
            "INSERT OR REPLACE INTO metadata VALUES ('scan_revision', lower(hex(randomblob(16))))"
        )

    @contextmanager
    def scan_attempt(self):
        """Stage registrations, resets and ownership decisions until the tool finishes."""
        self.connection.execute("SAVEPOINT scan_attempt")
        self._scanning = True
        try:
            yield
        except BaseException:
            self.connection.execute("ROLLBACK TO scan_attempt")
            raise
        finally:
            self._scanning = False
            self.connection.execute("RELEASE scan_attempt")

    def has_source(self, source_key: str) -> bool:
        return (
            self.connection.execute(
                "SELECT 1 FROM sources WHERE source_key = ? LIMIT 1",
                (source_key,),
            ).fetchone()
            is not None
        )

    def _has_source_usage(self, source_key: str) -> bool:
        if self.connection.execute(
            "SELECT 1 FROM grok_v1_pruned_usage_sources WHERE source_key = ?",
            (source_key,),
        ).fetchone() is not None:
            return True
        return (
            self.connection.execute(
                """SELECT 1 FROM operations
                   WHERE instr(operation_json, '"op":"usage_upsert"') > 0
                     AND instr(operation_json, ?) > 0 LIMIT 1""",
                ('"source_key":"' + source_key + '"',),
            ).fetchone()
            is not None
        )

    def index_grok_v1_sources(
        self, discovered: dict[str, tuple[str, str]], possible: dict[str, tuple[str, str]]
    ) -> tuple[set[str], set[str], int | float | None]:
        """Return registered keys, missing known legacy sessions, and the latest unmatched usage cutoff."""
        with nullcontext() if self._scanning else self.connection:
            last_observed = dict(self.connection.execute(
                "SELECT source_key, observed_at FROM sources WHERE tool = 'grok'"
            ))
            registered = set(last_observed)
            registered.update(row[0] for row in self.connection.execute(
                "SELECT source_key FROM grok_v1_pruned_usage_sources"
            ))
            candidates = {key: possible[key] for key in registered if key in possible}
            candidates.update(discovered)
            self.connection.executemany(
                """INSERT OR IGNORE INTO grok_v1_source_sessions
                   (source_key, session_key, kind, historical) VALUES (?, ?, ?, ?)""",
                ((key, session, kind, key in registered) for key, (session, kind) in candidates.items()),
            )
            indexed = self.connection.execute(
                "SELECT source_key, session_key, kind, historical FROM grok_v1_source_sessions"
            ).fetchall()
        missing_legacy = {
            row["session_key"] for row in indexed
            if row["kind"] == "legacy" and row["historical"] and row["source_key"] not in discovered
        }
        unattached = registered - {row["source_key"] for row in indexed}
        # Without an observation clock for a surviving prune marker, no date
        # rules it out. Bare registrations and source resets are not evidence.
        cutoff = max(
            (last_observed.get(key, float("inf")) for key in unattached if self._has_source_usage(key)),
            default=None,
        )
        return registered, missing_legacy, cutoff

    def grok_v1_session_kind(
        self,
        session_key: str,
        *,
        legacy_source_keys: tuple[str, ...] = (),
        unified_source_keys: tuple[str, ...] = (),
        persist: bool = True,
    ) -> str | None:
        row = self.connection.execute(
            "SELECT kind, fact_backed FROM grok_v1_sessions WHERE session_key = ?",
            (session_key,),
        ).fetchone()
        backed = str(row["kind"]) if row is not None and row["fact_backed"] else None
        keys = {"legacy": list(legacy_source_keys), "unified": list(unified_source_keys)}
        for indexed in self.connection.execute(
            "SELECT source_key, kind FROM grok_v1_source_sessions WHERE session_key = ?",
            (session_key,),
        ):
            keys[indexed["kind"]].append(indexed["source_key"])
        proved = {
            kind for kind, sources in keys.items()
            if kind == backed or any(self._has_source_usage(key) for key in sources)
        }
        if len(proved) > 1:
            return "conflict"
        if backed:
            return backed
        if proved:
            kind = proved.pop()
            if persist:
                with nullcontext() if self._scanning else self.connection:
                    return self._record_grok_v1_owner(session_key, kind)
            return kind
        return None

    def _record_grok_v1_owner(self, session_key: str, kind: str) -> str:
        self.connection.execute(
            """INSERT INTO grok_v1_sessions(session_key, kind, fact_backed) VALUES(?, ?, 1)
               ON CONFLICT(session_key) DO UPDATE SET kind = excluded.kind, fact_backed = 1
               WHERE grok_v1_sessions.fact_backed = 0""",
            (session_key, kind),
        )
        return str(self.connection.execute(
            "SELECT kind FROM grok_v1_sessions WHERE session_key = ?",
            (session_key,),
        ).fetchone()["kind"])

    def register_source(self, source: SourceObservation, observed_at: int | None = None) -> int | None:
        now = int(time.time()) if observed_at is None else observed_at
        row = self.connection.execute(
            "SELECT generation, file_identity, size FROM sources WHERE source_key = ?",
            (source.source_key,),
        ).fetchone()
        if row is None:
            generation = 1
            self.connection.execute(
                """INSERT INTO sources(
                       source_key, tool, generation, file_identity, size, observed_at
                   ) VALUES(?, ?, ?, ?, ?, ?)""",
                (
                    source.source_key,
                    source.tool,
                    generation,
                    source.file_identity,
                    source.size,
                    now,
                ),
            )
        else:
            # Only Grok uses last observation time for ownership decisions.
            # Avoid a synchronous WAL commit per unchanged sibling.
            if (source.tool != "grok" and row["file_identity"] == source.file_identity
                    and source.size == row["size"]):
                return int(row["generation"])
            replaced = row["file_identity"] != source.file_identity or source.size < row["size"]
            accepted_partial = (not source.complete and replaced and source.tool == "antigravity"
                                and self.accept_antigravity_partial_replacements
                                and self.connection.execute(
                                    "SELECT 1 FROM operations WHERE queued_sequence IS NULL AND instr(operation_json, ?) > 0 LIMIT 1",
                                    ('"source_key":"' + source.source_key + '"',),
                                ).fetchone() is None)
            if not source.complete and not accepted_partial:
                # Keep the last verified generation and size until a full
                # read proves a replacement. Never enqueue a speculative reset.
                return None if replaced else int(row["generation"])
            generation = int(row["generation"]) + (1 if replaced else 0)
            self.connection.execute(
                """UPDATE sources
                   SET tool = ?, generation = ?, file_identity = ?, size = ?, observed_at = ?
                   WHERE source_key = ?""",
                (
                    source.tool,
                    generation,
                    source.file_identity,
                    source.size,
                    now,
                    source.source_key,
                ),
            )
            if replaced:
                operation = {
                    "op": "source_reset",
                    "source_key": source.source_key,
                    "source_generation": generation,
                    "tool": source.tool,
                    "observed_at": timestamp(now),
                    "parser_version": 1,
                }
                self._upsert_operation(
                    f"{'partial-source-reset' if accepted_partial else 'source-reset'}:{source.source_key}:{generation}", operation, now
                )
        self._advance_scan()
        if not self._scanning:
            self.connection.commit()
        return generation

    def record_facts(self, facts: tuple[UsageFact, ...] | list[UsageFact]) -> int:
        changed = 0
        owners: dict[str, str] = {}
        with self.connection:
            for fact in facts:
                if fact.grok_v1_owner is not None:
                    session_key, kind = fact.grok_v1_owner
                    if session_key not in owners:
                        # Commit the pin only if its accompanying fact is recorded.
                        owners[session_key] = self._record_grok_v1_owner(session_key, kind)
                    if owners[session_key] != kind:
                        continue
                operation = fact.operation()
                rendered = canonical_json(operation).decode("utf-8")
                row = self.connection.execute(
                    "SELECT operation_json FROM operations WHERE operation_key = ?",
                    (fact.event_key,),
                ).fetchone()
                if row is not None:
                    previous = json.loads(row["operation_json"])
                    # observed_at records when this semantic fact was first
                    # seen. A routine rescan must not manufacture an update.
                    operation["observed_at"] = previous.get(
                        "observed_at", operation["observed_at"]
                    )
                    rendered = canonical_json(operation).decode("utf-8")
                    if row["operation_json"] == rendered:
                        continue
                self.connection.execute(
                    """INSERT INTO operations(
                           operation_key, operation_json, observed_at, queued_sequence
                       ) VALUES(?, ?, ?, NULL)
                       ON CONFLICT(operation_key) DO UPDATE SET
                           operation_json = excluded.operation_json,
                           observed_at = excluded.observed_at,
                           queued_sequence = NULL""",
                    (fact.event_key, rendered, _parse_timestamp(fact.observed_at)),
                )
                changed += 1
            if changed:
                self._advance_scan()
        return changed

    def _upsert_operation(self, key: str, operation: dict[str, Any], observed_at: int) -> None:
        self.connection.execute(
            """INSERT INTO operations(
                   operation_key, operation_json, observed_at, queued_sequence
               ) VALUES(?, ?, ?, NULL)
               ON CONFLICT(operation_key) DO UPDATE SET
                   operation_json = excluded.operation_json,
                   observed_at = excluded.observed_at,
                   queued_sequence = NULL""",
            (key, canonical_json(operation).decode("utf-8"), observed_at),
        )

    def enqueue(
        self,
        *,
        config: ProbeConfig,
        identity: ProbeIdentity,
        source_statuses: dict[str, str],
        last_scan_at: str,
        force_heartbeat: bool = False,
        now: int | None = None,
    ) -> int | None:
        current = int(time.time()) if now is None else now
        with self.connection:
            resets = self.connection.execute(
                """SELECT operation_key, operation_json, length(CAST(operation_json AS BLOB)) AS byte_count
                   FROM operations WHERE queued_sequence IS NULL AND operation_key GLOB 'partial-source-reset:*'
                   ORDER BY observed_at, operation_key LIMIT 5000"""
            ).fetchall()
            rows = resets + self.connection.execute(
                """SELECT operation_key, operation_json, length(CAST(operation_json AS BLOB)) AS byte_count
                   FROM operations WHERE queued_sequence IS NULL AND operation_key NOT GLOB 'partial-source-reset:*'
                   ORDER BY observed_at, operation_key LIMIT ?""", (5000 - len(resets),)
            ).fetchall()
            last_status = int(self._metadata("last_status_batch_at", "0"))
            if not rows and not force_heartbeat and current - last_status < 300:
                return None
            sequence = int(self._metadata("next_sequence", "1"))
            pending_count = int(
                self.connection.execute(
                    "SELECT COUNT(*) FROM outbox WHERE delivered_at IS NULL"
                ).fetchone()[0]
            )
            selected_rows = rows
            # AES-GCM preserves the plaintext length before its tag, and the
            # ciphertext is base64. Skip candidates whose facts alone cannot
            # fit. Keep the final envelope check and the same prefix-halving
            # rule for payload metadata and wire overhead.
            while len(selected_rows) > 1:
                operation_bytes = sum(row["byte_count"] for row in selected_rows)
                if 4 * ((operation_bytes + 2) // 3) <= MAX_ENVELOPE_BYTES:
                    break
                selected_rows = selected_rows[: len(selected_rows) // 2]
            while True:
                payload = {
                    "schema": 1,
                    "workspace_id": config.workspace_id,
                    "producer_id": config.device_id,
                    "probe": {
                        "alias": config.alias,
                        "version": __import__("vibebar_probe").__version__,
                        "platform": _platform_name(),
                        "timezone": _timezone_name(),
                    },
                    "previous_sequence": sequence - 1 if sequence > 1 else None,
                    "operations": [
                        json.loads(row["operation_json"]) for row in selected_rows
                    ],
                    "status": {
                        "last_scan_at": last_scan_at,
                        "backlog_batches": pending_count + 1,
                        "applied_control_sequence": int(
                            self._metadata("applied_control_sequence", "0")
                        ),
                        "sources": source_statuses,
                    },
                }
                envelope = encrypt_ingest(
                    payload,
                    config=config,
                    identity=identity,
                    sequence=sequence,
                    created_at=datetime.fromtimestamp(current, tz=timezone.utc),
                )
                rendered_envelope = canonical_json(envelope)
                if len(rendered_envelope) <= MAX_ENVELOPE_BYTES:
                    break
                if len(selected_rows) <= 1:
                    raise ValueError("one normalized operation exceeds the Relay envelope limit")
                selected_rows = selected_rows[: len(selected_rows) // 2]
            self.connection.execute(
                """INSERT INTO outbox(
                       sequence, envelope_json, created_at, next_attempt_at
                   ) VALUES(?, ?, ?, ?)""",
                (
                    sequence,
                    rendered_envelope.decode("utf-8"),
                    current,
                    current,
                ),
            )
            if selected_rows:
                self.connection.executemany(
                    "UPDATE operations SET queued_sequence = ? WHERE operation_key = ?",
                    [(sequence, row["operation_key"]) for row in selected_rows],
                )
            used_sources = {(op["source_key"], op["source_generation"]) for op in payload["operations"]}
            self.connection.executemany("""
                INSERT OR IGNORE INTO outbox_source_snapshots
                SELECT ?, source_key, generation, file_identity, size FROM sources
                WHERE source_key = ? AND generation = ?
            """, ((sequence, key, generation) for key, generation in used_sources))
            self._set_metadata("next_sequence", str(sequence + 1))
            self._set_metadata("last_status_batch_at", str(current))
            return sequence

    def requeue_operations(self) -> int:
        """Send every retained operation back to the queue, unsent.

        Used when the workspace's Core recipient key rotates. The facts
        themselves are still valid — only the key they were sealed under is
        stale — so clearing `queued_sequence` makes the next `enqueue` re-emit
        them under the new key. Same idiom `record_facts` uses when a fact
        changes.

        Outbox rows are deliberately untouched. The relay accepts a producer
        sequence only at exactly `last_sequence + 1`, and refuses a sequence it
        already holds unless the ciphertext is byte-identical, so deleting or
        renumbering pending batches would either open a gap or collide — either
        one wedges the stream permanently. The stale ciphertext still uploads
        and the new Core skips it as superseded, which costs one round trip per
        pending batch and cannot break the contract.

        A replacement Core also starts with no history it can decrypt, so
        re-queueing the whole retained ledger is what restores the workspace's
        replay window rather than only its future.
        """
        with self.connection:
            return self.connection.execute(
                "UPDATE operations SET queued_sequence = NULL WHERE queued_sequence IS NOT NULL"
            ).rowcount

    def ready_outbox(self, now: int | None = None, limit: int = 25, *, force_retry: bool = False) -> list[OutboxBatch]:
        current = int(time.time()) if now is None else now
        rows = self.connection.execute(
            """SELECT sequence, envelope_json, attempts, next_attempt_at FROM outbox
               WHERE delivered_at IS NULL
               ORDER BY sequence LIMIT ?""",
            (limit,),
        ).fetchall()
        ready: list[OutboxBatch] = []
        for row in rows:
            if not force_retry and int(row["next_attempt_at"]) > current:
                break
            ready.append(
                OutboxBatch(
                    int(row["sequence"]),
                    json.loads(row["envelope_json"]),
                    int(row["attempts"]),
                )
            )
        return ready

    def mark_delivered(self, sequence: int, now: int | None = None) -> None:
        current = int(time.time()) if now is None else now
        with self.connection:
            self.connection.execute(
                """UPDATE outbox SET delivered_at = ?, last_error = NULL
                   WHERE sequence = ? AND delivered_at IS NULL""",
                (current, sequence),
            )

    def mark_retry(self, sequence: int, error_code: str, now: int | None = None) -> int:
        current = int(time.time()) if now is None else now
        row = self.connection.execute(
            "SELECT attempts FROM outbox WHERE sequence = ?", (sequence,)
        ).fetchone()
        attempts = (int(row["attempts"]) if row else 0) + 1
        ceiling = min(3600, 2 ** min(attempts, 12))
        delay = max(1, int(random.uniform(ceiling / 2, ceiling)))
        with self.connection:
            self.connection.execute(
                """UPDATE outbox SET attempts = ?, next_attempt_at = ?, last_error = ?
                   WHERE sequence = ? AND delivered_at IS NULL""",
                (attempts, current + delay, error_code[:64], sequence),
            )
        return delay

    def prune(self, replay_days: int, now: int | None = None) -> dict[str, int]:
        current = int(time.time()) if now is None else now
        cutoff = current - replay_days * 86400
        expired_operations = """observed_at < ? AND queued_sequence IN (
            SELECT sequence FROM outbox WHERE delivered_at IS NOT NULL AND delivered_at < ?
        )"""
        with self.connection:
            # Old facts carry only a source key, so keep it until discovery can
            # associate it with the session. Preserve the evidence before deletion.
            grok_usage = self.connection.execute(
                f"""SELECT operation_json FROM operations WHERE {expired_operations}
                    AND instr(operation_json, '"op":"usage_upsert"') > 0
                    AND instr(operation_json, '"tool":"grok"') > 0""",
                (cutoff, cutoff),
            )
            self.connection.executemany(
                "INSERT OR IGNORE INTO grok_v1_pruned_usage_sources(source_key) VALUES(?)",
                ((json.loads(row["operation_json"])["source_key"],) for row in grok_usage),
            )
            operations = self.connection.execute(
                f"DELETE FROM operations WHERE {expired_operations}", (cutoff, cutoff),
            ).rowcount
            outbox = self.connection.execute(
                "DELETE FROM outbox WHERE delivered_at IS NOT NULL AND delivered_at < ?",
                (cutoff,),
            ).rowcount
        return {"outbox": outbox, "operations": operations}

    def status(self) -> dict[str, int | str | dict[str, int] | None]:
        row = self.connection.execute(
            """SELECT
                 COUNT(*) AS total,
                 SUM(CASE WHEN delivered_at IS NULL THEN 1 ELSE 0 END) AS pending,
                 MIN(CASE WHEN delivered_at IS NULL THEN sequence END) AS oldest_pending
               FROM outbox"""
        ).fetchone()
        return {
            "next_sequence": int(self._metadata("next_sequence", "1")),
            "grok_v1_withheld": json.loads(self._metadata("grok_v1_withheld", "{}")),
            "outbox_total": int(row["total"] or 0),
            "outbox_pending": int(row["pending"] or 0),
            "oldest_pending_sequence": row["oldest_pending"],
            "unbatched_operations": int(
                self.connection.execute(
                    "SELECT COUNT(*) FROM operations WHERE queued_sequence IS NULL"
                ).fetchone()[0]
            ),
        }

    def _metadata(self, key: str, default: str) -> str:
        row = self.connection.execute(
            "SELECT value FROM metadata WHERE key = ?", (key,)
        ).fetchone()
        return str(row["value"]) if row else default

    def _set_metadata(self, key: str, value: str) -> None:
        self.connection.execute(
            """INSERT INTO metadata(key, value) VALUES(?, ?)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
            (key, value),
        )


def _parse_timestamp(value: str) -> int:
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def _platform_name() -> str:
    import platform

    return f"{platform.system().lower()}-{platform.machine().lower()}"[:64]


def _timezone_name() -> str:
    return time.tzname[0] or "UTC"
