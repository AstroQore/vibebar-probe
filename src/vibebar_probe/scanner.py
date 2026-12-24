from __future__ import annotations

from bisect import bisect_right
import codecs
import errno
import hashlib
import heapq
import hmac
import json
import logging
import math
import os
import re
import sqlite3
import shutil
import sys
import tempfile
import time
import zlib
from collections import Counter, OrderedDict, defaultdict, deque
from contextlib import closing, contextmanager, nullcontext
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from pathlib import Path
from stat import S_ISDIR, S_ISREG
from threading import Lock
from typing import Any, Callable, Iterable
from urllib.parse import quote

from .canonical import b64url, timestamp
from .config import ProbeConfig
from .models import MAX_SAFE_INTEGER, ScanResult, SourceObservation, UsageFact
from .v2.payloads import IDENTITIES, event as v2_event, utc_hour
from .v2.usage import usage_id


logger = logging.getLogger(__name__)

GenerationResolver = Callable[[SourceObservation], int | tuple[SourceObservation, int] | None]
MAX_JSONL_LINE_BYTES = 8 * 1024 * 1024
MAX_USAGE_LINE_BYTES = 16 * 1024 * 1024
PROJECT_USAGE_AT_BYTES = 1024 * 1024
MAX_PROJECTED_USAGE_BYTES = 2 * 1024 * 1024
JSON_STRING_SPECIAL = re.compile(rb'["\\\x00-\x1f]')
JSON_HEX = re.compile(rb"[0-9a-fA-F]{4}")
JSON_SPACE = re.compile(rb"[ \t\r\n]*")
JSON_ATOM = re.compile(rb'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null|NaN|Infinity|-Infinity')
GROK_METADATA_BYTES = 1024 * 1024
MAX_GROK_HOST_USAGE_BYTES = 64 * 1024 * 1024
MAX_GROK_MODEL_LEN = 128
GROK_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
GROK_MODEL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
GROK_OWNERSHIP_MAX_BYTES = 2 * 1024 * 1024
GROK_OWNERSHIP_MAX_ENTRIES = 16384


def _fields_used(names, **nested):
    return dict.fromkeys(names.split()) | nested


_CODEX_COUNTS = _fields_used("input_tokens output_tokens cached_input_tokens cache_read_input_tokens service_tier")
_GROK_COUNTS = _fields_used("inputTokens outputTokens cachedReadTokens cacheCreationTokens")
_GROK_META = _fields_used("agentTimestampMs eventId totalTokens modelId model_id")
_USAGE_SHAPES = {
    "codex": _fields_used("type timestamp ordinal model service_tier", payload=_fields_used(
        "type model id response_id service_tier subagent_history_start_ordinal thread_source",
        info=_fields_used("model model_name service_tier", total_token_usage=_CODEX_COUNTS, last_token_usage=_CODEX_COUNTS),
        usage=_CODEX_COUNTS, rate_limits=_fields_used("limit_id"),
        source=_fields_used("", subagent=_fields_used("other")), thread_settings=_fields_used("service_tier"))),
    "claude": _fields_used("type timestamp requestId sessionId session_id isSidechain",
        metadata=_fields_used("sessionId"), message=_fields_used("id model", metadata=_fields_used("sessionId"),
        usage=_fields_used("input_tokens output_tokens cache_read_input_tokens cache_creation_input_tokens speed service_tier",
                           cache_creation=_fields_used("ephemeral_1h_input_tokens")))),
    "grok": _fields_used("timestamp model_id modelId", _meta=_GROK_META, params=_fields_used("sessionId",
        _meta=_GROK_META, update=_fields_used("sessionUpdate stop_reason",
        usage=_GROK_COUNTS | {"modelUsage": {None: _GROK_COUNTS}}))),
}
USAGE_MARKERS = {
    "codex": (b'"token_count"', b'"token_usage_record"', b'"session_meta"',
              b'"turn_context"', b'"task_started"', b'"thread_settings_applied"'),
    "claude": (b'"assistant"', b'"usage"'),
    "grok": (b'"turn_completed"',),
}


class ScanStopped(Exception):
    pass


class _ResumeChanged(Exception):
    """Discard the unconsumed tool result and retry without checkpoints."""


class ParserError(ValueError):
    pass


def _skip_source(tool: str, source: SourceObservation, error: Exception) -> None:
    """Record that one file was skipped without leaking its raw path."""
    logger.warning(
        "skipping unreadable %s session file (%s): %s", tool, source.source_key, error
    )


def opaque_key(secret: bytes, kind: str, *parts: object) -> str:
    message = kind.encode("ascii") + b"\x00" + b"\x00".join(
        str(part).encode("utf-8") for part in parts
    )
    return b64url(hmac.new(secret, message, hashlib.sha256).digest())


def _int(value: object) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, (int, float)):
        return max(0, int(value))
    if isinstance(value, str):
        try:
            return max(0, int(float(value)))
        except ValueError:
            return 0
    return 0


def _numeric_int(value: object) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        return max(0, int(value)) if math.isfinite(value) else 0
    return 0


def _valid_grok_model(
    value: object, *, session_id: str | None = None, turn_id: str | None = None
) -> bool:
    if (
        not isinstance(value, str)
        or not (1 <= len(value) <= MAX_GROK_MODEL_LEN)
        or not value.isascii()
        or ".." in value
        or GROK_MODEL_ID_RE.fullmatch(value) is None
        or GROK_MODEL_UUID_RE.fullmatch(value) is not None
    ):
        return False
    if session_id is not None and value == session_id:
        return False
    if turn_id is not None and value == turn_id:
        return False
    return True


def _file_birthtime(info: os.stat_result) -> float | None:
    created = getattr(info, "st_birthtime", None)
    if isinstance(created, (int, float)) and math.isfinite(created) and created > 0:
        return float(created)
    return None


def _iso_datetime(value: str) -> datetime:
    # Python 3.10 only accepts three or six fractional digits. Normalize to
    # microseconds before parsing, keeping the original timezone suffix.
    normalized = re.sub(r"([.,])(\d+)(?=Z|[+-]\d|$)",
                        lambda match: "." + match[2][:6].ljust(6, "0"), value)
    return datetime.fromisoformat(normalized.replace("Z", "+00:00"))


def _date(value: object) -> str:
    if isinstance(value, str):
        try:
            normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
            parsed = _iso_datetime(normalized)
            if parsed.tzinfo is not None:
                return timestamp(parsed)
        except ValueError:
            pass
    # Keep missing clocks distinct from explicit times equal to the old
    # mtime. Append can move the fallback for every cached candidate.
    return ""


def _with_clock(fact: UsageFact, mtime: float) -> UsageFact:
    return fact if fact.occurred_at else replace(fact, occurred_at=timestamp(mtime))


def _open_regular(path: Path) -> int | None:
    """Open a file for reading, refusing symlinks and non-regular files.

    A path validated earlier by ``_regular_files`` may be swapped for a symlink
    or FIFO before this read. ``O_NOFOLLOW`` refuses a symlinked final component
    and the post-open ``fstat`` refuses anything that is not a regular file, so
    the swapped path is declined instead of followed.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        if not S_ISREG(os.fstat(descriptor).st_mode):
            os.close(descriptor)
            return None
    except OSError:
        try:
            os.close(descriptor)
        except OSError:
            pass
        return None
    return descriptor


def _jsonl(path: Path) -> Iterable[tuple[int, dict[str, Any]]]:
    """Read bounded, complete JSONL lines from optional model metadata."""
    descriptor = _open_regular(path)
    if descriptor is None:
        return
    try:
        with os.fdopen(descriptor, "rb") as handle:
            while True:
                offset = handle.tell()
                line = handle.readline(GROK_METADATA_BYTES + 1)
                if not line:
                    return
                if not line.endswith(b"\n"):
                    if len(line) <= GROK_METADATA_BYTES:
                        return  # a partial last line: still being written
                    # An over-long line is skipped, not the rest of the file:
                    # later model changes still apply, as they did in 0.2.1.
                    while True:
                        rest = handle.readline(GROK_METADATA_BYTES + 1)
                        if not rest:
                            return
                        if rest.endswith(b"\n"):
                            break
                    continue
                try:
                    value = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(value, dict):
                    yield offset, value

    except OSError as error:
        raise ParserError("model timeline unreadable") from error


@dataclass
class UsageRead:
    start: int = 0
    digest: Any = field(default_factory=hashlib.sha256)
    partial: int | None = None
    unchanged: bool = False
    previous: _Checkpoint | None = None
    checkpoint: tuple = ()
    skipped: int = 0
    oversized_non_usage: int = 0
    incomplete: bool = False
    quarantined: int = 0
    gaps: list[int] = field(default_factory=list)


class UsageProjectionError(ValueError):
    pass


def _project_large_usage_row(line, tool=None, *, stopping=lambda: False):
    """Parse the structure without materializing unused keys or subtrees."""
    shape = _USAGE_SHAPES[tool] if tool else {
        key: value for fields in _USAGE_SHAPES.values() for key, value in fields.items()
    }
    # json.loads(bytes) accepts UTF-8 encoded lone surrogates. Validate in
    # bounded chunks with the same policy, including discarded content.
    decoder = codecs.getincrementaldecoder("utf-8")("surrogatepass")
    for offset in range(0, len(line), 65536):
        if stopping():
            raise ScanStopped()
        decoder.decode(line[offset:offset + 65536])
    decoder.decode(b"", final=True)
    out = bytearray()
    discard = object()

    def emit(value):
        if len(out) + len(value) > MAX_PROJECTED_USAGE_BYTES:
            raise UsageProjectionError("large retained usage structure")
        out.extend(value)

    def string(start):
        cursor = start + 1
        while True:
            if stopping():
                raise ScanStopped()
            match = JSON_STRING_SPECIAL.search(line, cursor)
            if match is None:
                raise ValueError("unterminated JSON string")
            cursor = match.end()
            character = match[0]
            if character == b'"':
                return cursor
            if character[0] != 92 or cursor >= len(line):
                raise ValueError("invalid JSON string")
            escape = line[cursor]
            cursor += 1
            if escape == ord("u"):
                if not JSON_HEX.match(line, cursor):
                    raise ValueError("invalid JSON unicode escape")
                cursor += 4
            elif escape not in (34, 92, 47, 98, 102, 110, 114, 116):
                raise ValueError("invalid JSON escape")

    def space(cursor):
        return JSON_SPACE.match(line, cursor).end()

    def value(cursor, fields):
        if stopping():
            raise ScanStopped()
        cursor = space(cursor)
        head = line[cursor:cursor + 1]
        if head == b"{":
            # An object in a scalar field is still represented as an object,
            # but none of its members are used by the scanner.
            keep = fields is not discard
            members = fields if isinstance(fields, dict) else {}
            if keep:
                emit(b"{")
            cursor = space(cursor + 1)
            first = True
            if line[cursor:cursor + 1] != b"}":
                while True:
                    if line[cursor:cursor + 1] != b'"':
                        raise ValueError("JSON object key required")
                    end = string(cursor)
                    selected = discard
                    if members:
                        if end - cursor <= 4096:
                            key = json.loads(bytes(line[cursor:end]))
                            selected = members.get(key, members.get(None, discard))
                        elif None in members:
                            raise UsageProjectionError("large retained model key")
                    if selected is not discard:
                        if not first:
                            emit(b",")
                        emit(line[cursor:end])
                        emit(b":")
                        first = False
                    cursor = space(end)
                    if line[cursor:cursor + 1] != b":":
                        raise ValueError("JSON colon required")
                    cursor = space(value(cursor + 1, selected))
                    if line[cursor:cursor + 1] != b",":
                        break
                    cursor = space(cursor + 1)
                if line[cursor:cursor + 1] != b"}":
                    raise ValueError("JSON object did not close")
            if keep:
                emit(b"}")
            return cursor + 1
        if head == b"[":
            # None of the usage projections iterate arrays. Validate and
            # discard elements without inheriting the previous object's key.
            if fields is not discard:
                emit(b"[]")
            cursor = space(cursor + 1)
            if line[cursor:cursor + 1] != b"]":
                while True:
                    cursor = space(value(cursor, discard))
                    if line[cursor:cursor + 1] != b",":
                        break
                    cursor += 1
                if line[cursor:cursor + 1] != b"]":
                    raise ValueError("JSON array did not close")
            return cursor + 1
        if head == b'"':
            end = string(cursor)
        else:
            atom = JSON_ATOM.match(line, cursor)
            if atom is None:
                raise ValueError("invalid JSON value")
            end = atom.end()
        if fields is not discard:
            emit(line[cursor:end])
        return end

    start = 3 if bytes(line[:3]) == bytes((239, 187, 191)) else 0
    if space(value(start, shape)) != len(line):
        raise ValueError("extra JSON data")
    return out


def _usage_jsonl(path, markers, read, guard=None, *, tool=None, v2=True):
    """Bounded framing, with a second read only for large candidate records."""
    descriptor = _open_regular(path)
    if descriptor is None:
        raise ParserError("source unreadable")
    soft_limit = min(MAX_JSONL_LINE_BYTES, MAX_USAGE_LINE_BYTES, PROJECT_USAGE_AT_BYTES)
    overlap = max(map(len, markers)) - 1
    try:
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            identity = f"{info.st_dev}:{info.st_ino}"
            expected = read.checkpoint[0] if read.checkpoint else _signature(info)
            actual = _signature(info)
            if read.start and actual != expected:
                raise _ResumeChanged()
            # Only a verified resume is bounded by the inventory. A fresh
            # parse must cover the entire version opened after invalidation.
            limit = expected[2] if read.start else info.st_size
            if not read.start and read.checkpoint:
                read.checkpoint = (actual, *read.checkpoint[1:])
            handle.seek(read.start)
            scratch = None
            while True:
                if guard and guard.stopping:
                    raise ScanStopped()
                offset = handle.tell()
                line = handle.readline(min(soft_limit + 1, limit - offset))
                if not line:
                    return
                large = len(line) > soft_limit
                if large:
                    before_line = read.digest.copy()
                    read.digest.update(line)
                    candidate = any(marker in line for marker in markers)
                    suffix = line[-overlap:]
                    while not line.endswith(b"\n"):
                        if guard and guard.stopping:
                            raise ScanStopped()
                        line = handle.readline(min(64 * 1024, limit - handle.tell()))
                        if not line:
                            read.incomplete = True
                            read.partial = offset
                            read.digest = before_line
                            return
                        read.digest.update(line)
                        joined = suffix + line
                        candidate = candidate or any(marker in joined for marker in markers)
                        suffix = joined[-overlap:]
                    end = handle.tell()
                    if not candidate and (v2 or end - offset > MAX_JSONL_LINE_BYTES):
                        read.oversized_non_usage += 1
                        continue
                    if end - offset > MAX_USAGE_LINE_BYTES:
                        read.skipped += 1
                        read.incomplete = True
                        read.gaps.append(offset)
                        continue
                if not line.endswith(b"\n"):
                    read.incomplete = True
                    read.partial = offset
                    return
                if not large:
                    read.digest.update(line)
                size = end - offset if large else len(line)
                key = f"{identity}:{offset}:{size}"
                if guard and guard.blocked(key):
                    read.quarantined += 1
                    read.incomplete = True
                    read.gaps.append(offset)
                    continue
                project = size >= PROJECT_USAGE_AT_BYTES and (v2 or size > MAX_JSONL_LINE_BYTES)
                try:
                    with guard.processing(key, tool) if guard and (large or project) else nullcontext():
                        if large:
                            if guard:
                                scratch = guard.buffer()
                            elif scratch is None:
                                scratch = bytearray(MAX_USAGE_LINE_BYTES)
                            handle.seek(offset)
                            with memoryview(scratch)[:end - offset] as raw:
                                if handle.readinto(raw) != len(raw) or raw[-1] != 10:
                                    raise UsageProjectionError("source changed while reading a long usage row")
                                line = _project_large_usage_row(raw, tool, stopping=lambda: bool(guard and guard.stopping)) if project else bytes(raw)
                        elif project:
                            line = _project_large_usage_row(line, tool, stopping=lambda: bool(guard and guard.stopping))
                        value = json.loads(line)
                except (UsageProjectionError, RecursionError, UnicodeDecodeError):
                    read.skipped += 1
                    read.incomplete = True
                    read.gaps.append(offset)
                    continue
                except ValueError:
                    read.skipped += 1
                    continue
                finally:
                    del line
                if isinstance(value, dict):
                    yield offset, value
                else:
                    read.skipped += 1
                del value
    except OSError as error:
        raise ParserError("source unreadable") from error


def _regular_files(root: Path, name: str | None = None, suffix: str | None = None,
                   on_error: Callable[[], None] | None = None,
                   on_directory: Callable[[Path], None] | None = None) -> list[Path]:
    def failed(_error):
        if on_error is not None:
            on_error()

    try:
        if not root.is_dir():
            return []
        resolved_root = root.resolve()
    except OSError as exc:
        failed(exc)
        return []
    found = []
    for directory, children, filenames in os.walk(root, onerror=failed, followlinks=False):
        directory = Path(directory)
        if len(directory.relative_to(root).parts) >= 31:
            children.clear()
        if on_directory is not None:
            on_directory(directory)
        for filename in filenames:
            if name is not None and filename != name or suffix and not filename.endswith(suffix):
                continue
            path = directory / filename
            try:
                if path.is_symlink() or not S_ISREG(path.stat().st_mode):
                    continue
                if path.resolve().is_relative_to(resolved_root):
                    found.append(path)
            except OSError as exc:
                failed(exc)
    return sorted(set(found))


def _observation(tool: str, path: Path, secret: bytes, *, stat=None, resolved=None) -> SourceObservation:
    stat = path.stat() if stat is None else stat
    return SourceObservation(
        tool=tool,
        path=str(path),
        source_key=opaque_key(secret, "source", tool, str(resolved or path.resolve())),
        file_identity=f"{stat.st_dev}:{stat.st_ino}",
        size=stat.st_size,
    )


@dataclass(frozen=True)
class _GrokLegacyRead:
    signature: tuple[int, int, int, int, int]
    deltas: list[tuple[str, int, int, str]]
    incomplete: int
    counts: tuple


def _signature(stat: os.stat_result) -> tuple[int, int, int, int, int]:
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


@dataclass(frozen=True)
class _ClaudeCandidate:
    fact: UsageFact
    sidechain: bool
    subagent: bool
    source_key: str
    shared: bool


SOURCE_ROOTS = (
    ".codex/sessions", ".codex/archived_sessions", ".claude/projects", ".config/claude/projects",
    ".grok/sessions", ".grok/agent-host/sessions",
    ".gemini/antigravity/conversations", ".gemini/antigravity-cli/conversations",
    ".gemini/antigravity-ide/conversations",
)


def validate_state_directory(directory, home):
    directory = directory.resolve()
    if any(directory.is_relative_to((home / root).resolve()) for root in SOURCE_ROOTS):
        raise ValueError("probe state directory must be outside all usage source roots")
    return directory


class ScanGuard:
    """Count interrupted parses by file identity, byte offset, and row length."""

    MAX_STATE = 65536
    TOOLS = {"codex", "claude", "grok", "antigravity"}
    KEY = re.compile(r"[0-9]{1,20}(?::[0-9]{1,20}){3}")

    def __init__(self, state_path):
        self.path = Path(str(state_path) + ".scan-guard")
        self.state = {"version": 2, "active": None, "attempts": {}}
        self.lock = Lock()
        self.io_lock = Lock()
        self.scratch = None
        self.stopping = False
        self._clean_temporary()
        descriptor = _open_regular(self.path)
        if descriptor is not None:
            try:
                with os.fdopen(descriptor, "rb") as handle:
                    raw = handle.read(self.MAX_STATE + 1)
                if len(raw) > self.MAX_STATE:
                    raise ValueError("oversized scan guard")
                previous = json.loads(raw)
                if not self._valid(previous):
                    raise ValueError("invalid scan guard")
                self.state = previous
            except (OSError, ValueError, RecursionError):
                logger.warning("ignoring invalid scan-guard state")
                try:
                    self.path.replace(self.path.with_name(self.path.name + f".invalid-{time.time_ns()}"))
                except OSError:
                    logger.warning("could not preserve invalid scan-guard state")
        if self.state["active"] is not None:
            key, tool = self.state["active"]
            attempts = self.state["attempts"]
            count = attempts.pop(key, [0, tool])[0]
            attempts[key] = [min(3, count + 1), tool]
            while len(attempts) > 128:
                del attempts[next(iter(attempts))]
            self.state["active"] = None
            self._save()

    @classmethod
    def _valid(cls, state):
        def valid_key(key, tool):
            return isinstance(key, str) and cls.KEY.fullmatch(key) and isinstance(tool, str) and tool in cls.TOOLS

        if not isinstance(state, dict) or state.keys() != {"version", "active", "attempts"} or state["version"] != 2:
            return False
        active, attempts = state["active"], state["attempts"]
        if active is not None and (not isinstance(active, list) or len(active) != 2 or not valid_key(*active)):
            return False
        return isinstance(attempts, dict) and len(attempts) <= 128 and all(
            isinstance(value, list) and len(value) == 2 and type(value[0]) is int and 1 <= value[0] <= 3
            and valid_key(key, value[1]) for key, value in attempts.items()
        )

    def _clean_temporary(self):
        prefix = self.path.name + ".tmp-"
        try:
            for path in self.path.parent.iterdir():
                if path.name.startswith(prefix) or re.fullmatch(r"\.scan-guard-[a-z0-9_]{8}", path.name):
                    info = path.lstat()
                    if S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not (info.st_mode & 0o077):
                        path.unlink()
        except OSError:
            logger.warning("could not clear scan-guard temporary files")

    def _save(self):
        stage = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix=self.path.name + ".tmp-", delete=False) as handle:
                stage = Path(handle.name)
                handle.write(json.dumps(self.state).encode("ascii"))
            stage.replace(self.path)
        except OSError:
            logger.warning("could not write scan guard; dropping the old on-disk marker")
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                logger.warning("could not remove the old on-disk scan marker")
        finally:
            if stage is not None:
                try:
                    stage.unlink(missing_ok=True)
                except OSError:
                    pass

    def blocked(self, key):
        return self.state["attempts"].get(key, [0])[0] >= 3

    def counts(self):
        return dict(Counter(tool for count, tool in self.state["attempts"].values() if count >= 3))

    @classmethod
    def status_counts(cls, state_path):
        descriptor = _open_regular(Path(str(state_path) + ".scan-guard"))
        if descriptor is None:
            return {}
        try:
            with os.fdopen(descriptor, "rb") as handle:
                raw = handle.read(cls.MAX_STATE + 1)
            if len(raw) <= cls.MAX_STATE:
                state = json.loads(raw)
                if cls._valid(state):
                    return dict(Counter(tool for count, tool in state["attempts"].values() if count >= 3))
        except (OSError, ValueError, RecursionError):
            pass
        return {}

    def request_stop(self):
        # Signal handlers only set this flag. The worker or the CLI clears
        # the marker outside the handler and never starts another parse.
        self.stopping = True

    def finish_stop(self):
        self.request_stop()
        with self.lock:
            if self.state["active"] is not None:
                self.state["active"] = None
                self._save()

    def buffer(self):
        if self.scratch is None:
            self.scratch = bytearray(MAX_USAGE_LINE_BYTES)
        return self.scratch

    @contextmanager
    def processing(self, key, tool):
        with self.io_lock:
            with self.lock:
                if self.stopping:
                    raise ScanStopped()
                self.state["active"] = [key, tool]
                self._save()
            success = False
            try:
                yield
                success = True
            finally:
                with self.lock:
                    self.state["active"] = None
                    if success:
                        self.state["attempts"].pop(key, None)
                    self._save()


class AntigravityCache:
    """Compact decoded snapshots, bounded by compressed bytes and entries."""

    MAX_BYTES = 8 * 1024 * 1024
    MAX_ENTRY_BYTES = 2 * 1024 * 1024
    MAX_ENTRIES = 4096

    def __init__(self):
        self.entries = {}
        self.bytes = 0
        self.lock = Lock()

    def get(self, path, fingerprint):
        with self.lock:
            entry = self.entries.get(path)
        if entry and entry[0] == fingerprint:
            return json.loads(zlib.decompress(entry[1]))
        return None

    def put(self, path, fingerprint, rows):
        encoded = json.dumps(rows, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        if len(encoded) > self.MAX_ENTRY_BYTES:
            return
        packed = zlib.compress(encoded, level=1)
        with self.lock:
            previous = self.entries.pop(path, None)
            if previous:
                self.bytes -= len(previous[1])
            # Avoid evicting an entire warm cache on each sequential scan.
            if len(self.entries) < self.MAX_ENTRIES and self.bytes + len(packed) <= self.MAX_BYTES:
                self.entries[path] = fingerprint, packed
                self.bytes += len(packed)

    def prune(self, discovered):
        with self.lock:
            for path in self.entries.keys() - discovered:
                self.bytes -= len(self.entries.pop(path)[1])


def clean_antigravity_snapshots(directory):
    """Remove private snapshots of dead processes, never follow a symlink."""
    directory = directory.resolve()
    if not directory.is_dir():
        return
    for path in directory.iterdir():
        match = re.fullmatch(r"anti-gravity-(?:(\d+)-)?[a-z0-9_]{8}", path.name)
        if not match:
            continue
        try:
            info = path.lstat()
            if not S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                continue
            if match[1] is None:
                # Older builds did not tag snapshots with their PID.
                if time.time() - info.st_mtime < 86400:
                    continue
            else:
                try:
                    os.kill(int(match[1]), 0)
                except OSError as error:
                    if error.errno != errno.ESRCH:
                        continue
                else:
                    continue
            shutil.rmtree(path)
        except (OSError, OverflowError):
            logger.warning("could not remove an old AntiGravity snapshot")


def _file_fingerprint(path, *, optional=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return None
        raise
    if not S_ISREG(info.st_mode):
        raise OSError("AntiGravity snapshot input is not a regular file")
    return _signature(info)


def _database_fingerprint(path):
    return _file_fingerprint(path), _file_fingerprint(path.with_name(path.name + "-wal"), optional=True)


def _copy_snapshot_file(source, destination):
    descriptor = _open_regular(source)
    if descriptor is None:
        raise OSError("AntiGravity snapshot input is unreadable")
    with os.fdopen(descriptor, "rb") as reader, destination.open("xb") as writer:
        shutil.copyfileobj(reader, writer, length=1024 * 1024)


@contextmanager
def _antigravity_snapshot(path, state_directory, fingerprint):
    wal = fingerprint[1]
    if not wal or not wal[2]:
        # SQLite must never open the original directory in locking/WAL mode.
        yield path, "mode=ro&immutable=1"
        return
    if state_directory is None or state_directory.resolve().is_relative_to(path.parent.resolve()):
        raise OSError("AntiGravity WAL snapshot requires a separate probe state directory")
    with tempfile.TemporaryDirectory(prefix=f"anti-gravity-{os.getpid()}-", dir=state_directory) as directory:
        snapshot = Path(directory) / "snapshot.db"
        _copy_snapshot_file(path, snapshot)
        _copy_snapshot_file(path.with_name(path.name + "-wal"), snapshot.with_name(snapshot.name + "-wal"))
        if _database_fingerprint(path) != fingerprint:
            raise OSError("AntiGravity database changed during snapshot")
        # SHM is an ephemeral WAL index with connection state. SQLite rebuilds
        # it in the private directory, rather than copying it from the writer.
        yield snapshot, "mode=ro"


@dataclass
class _Checkpoint:
    signature: tuple
    context: tuple
    prefix_digest: bytes
    data: object
    counters: tuple
    partial: int | None = None
    size: int = 0


def _retained_bytes(value, seen):
    """Charge shared objects once per checkpoint, including variable-length strings."""
    if id(value) in seen:
        return 0
    seen.add(id(value))
    size = sys.getsizeof(value)
    if isinstance(value, dict):
        children = (*value.keys(), *value.values())
    elif isinstance(value, (list, tuple, set, deque)):
        children = value
    elif isinstance(value, (UsageFact, _ClaudeCandidate, _Checkpoint)):
        size += sys.getsizeof(vars(value)) if hasattr(value, "__dict__") else 0
        children = (getattr(value, f.name) for f in fields(value))
    else:
        return size
    return size + sum(_retained_bytes(item, seen) for item in children)


_FACT_FIELDS = tuple(f.name for f in fields(UsageFact))
_EVENT_KEY_INDEX = _FACT_FIELDS.index("event_key")


def _fact_values(fact):
    return [getattr(fact, key) for key in _FACT_FIELDS]


class _Receipts:
    """One acknowledged inventory. Large indexes spill to an anonymous private file.

    Only the fingerprint is needed on idle cycles. On changes, reconstruct
    the per-file index for this scan only. Never deserialize executable objects.
    """
    def __init__(self, directory, limit):
        self.stream = tempfile.SpooledTemporaryFile(max_size=limit, dir=directory)
        self.memory_limit = limit if directory is None else None

    def write(self, value):
        offset = self.stream.tell()
        row = json.dumps(value, separators=(",", ":")).encode() + b"\n"
        if self.memory_limit is not None and offset + len(row) > self.memory_limit:
            raise OSError("no private directory for scan index")
        self.stream.write(row)
        return offset

    def finish(self, records):
        self.start = self.stream.seek(0, os.SEEK_END)
        for item in records.items():
            self.write(item)
        self.stream.flush()

    def load(self):
        self.stream.seek(self.start)
        return dict(json.loads(row) for row in self.stream)

    def candidates(self, span):
        start, count, won = span
        self.stream.seek(start)
        winners = set(won)
        for i in range(count):
            values, sidechain, subagent, _ = json.loads(self.stream.readline())
            yield (values, sidechain, subagent), i in winners

    def fact(self, offset):
        self.stream.seek(offset)
        values, _, _, mtime = json.loads(self.stream.readline())
        return _with_clock(UsageFact(*values), mtime)

    def __del__(self):
        if hasattr(self, "stream"):
            try:
                self.stream.close()
            except OSError:
                pass  # Best-effort cleanup after a failed flush (e.g. ENOSPC).


def _inventory_id(stamps):
    digest = hashlib.sha256()
    for path in sorted(stamps, key=str):
        value = stamps[path]
        if isinstance(value, frozenset):
            value = sorted(value)
        digest.update(repr((str(path), value)).encode("utf-8", "surrogatepass"))
    return digest.digest()


class ScanCache:
    """Checkpoints accelerate appends. Only acknowledged receipts imply a commit."""

    def __init__(self, max_bytes=32 * 1024 * 1024, index_bytes=1024 * 1024):
        self.max_bytes = max_bytes
        self.index_bytes = max(1, index_bytes)
        self.scope = self.cutoff = self.ledger = None
        self.committed = {}
        self.pending = {}
        self.entries = {}
        self.bytes = 0
        self.ages = []

    def set_cutoff(self, cutoff):
        if self.cutoff is not None and cutoff < self.cutoff:
            self.committed.clear()
        self.cutoff = cutoff

    def begin(self, scope, ledger):
        # The writer updates the plan only after ingestion. Match that revision
        # on the next scan, even if a backup has the same stable ledger ID.
        self.ledger = ledger
        scope += (getattr(ledger, "ledger_id", None), getattr(ledger, "scan_revision", None))
        if scope != self.scope:
            self.committed.clear()
            self.entries.clear()
            self.ages.clear()
            self.bytes = 0
            self.scope = scope
        self.pending = {}

    def acknowledge(self):
        if not self.pending:
            return
        if not getattr(self.ledger, "accepted", True):
            self.pending.clear()
            return
        self.scope = (*self.scope[:-1], getattr(self.ledger, "scan_revision", None))
        self.ledger = None
        self.committed = self.pending
        self.pending = {}

    def pop(self, path):
        entry = self.entries.pop(path, None)
        if entry:
            self.bytes -= entry.size
        return entry

    def put(self, path, entry):
        if not entry.size:
            entry.size = _retained_bytes(entry, set()) + sys.getsizeof(str(path)) + 256
        if entry.size > self.max_bytes:
            return
        self.entries[path] = entry
        self.bytes += entry.size
        heapq.heappush(self.ages, (entry.signature[3], path))
        while self.bytes > self.max_bytes:
            age, victim = heapq.heappop(self.ages)
            if victim in self.entries and self.entries[victim].signature[3] == age:
                self.pop(victim)
        if len(self.ages) > 2 * len(self.entries) + 64:
            self.compact()

    def compact(self):
        self.ages = [(item.signature[3], key) for key, item in self.entries.items()]
        heapq.heapify(self.ages)


def _grew(previous, current):
    return previous[:2] == current[:2] and current[2] > previous[2]


def _prefix_hash(path, size, guard):
    """Growth alone cannot distinguish append from truncate and regrow."""
    descriptor = _open_regular(path)
    if descriptor is None:
        raise ParserError("source unreadable")
    digest = hashlib.sha256()
    with os.fdopen(descriptor, "rb") as stream:
        while size:
            if guard and guard.stopping:
                raise ScanStopped()
            block = stream.read(min(size, 256 * 1024))
            if not block:
                return None  # A readable rewrite invalidates the checkpoint.
            digest.update(block)
            size -= len(block)
    return digest


def _inventory(home, tool, state_directory, guard, stats, directories):
    """Enumerate only parser inputs. Never follow child symlinks or open files."""
    roots, names = {
        "codex": (SOURCE_ROOTS[:2], (".jsonl",)),
        "claude": (SOURCE_ROOTS[2:4], (".jsonl",)),
        "grok": (SOURCE_ROOTS[4:6], ("updates.jsonl", "events.jsonl", "summary.json", "signals.json")),
        "antigravity": (SOURCE_ROOTS[6:], (".db", ".db-wal", ".pb")),
    }[tool]
    stamps = {}

    def walk(directory, depth, host):
        if guard and guard.stopping:
            raise ScanStopped()
        if tool == "grok" and not host:
            # Empty legacy directories still identify paths to retire.
            directories.append(Path(directory))
        with os.scandir(directory) as entries:
            for item in entries:
                if item.is_dir(follow_symlinks=False):
                    if depth < (1 if host else 31) and not (host and item.name.startswith(".")):
                        walk(item.path, depth + 1, host)
                    continue
                if host:
                    if depth != 1 or item.name not in ("usage.json", "meta.json"):
                        continue
                elif not (item.name in names if tool == "grok" else item.name.endswith(names)):
                    continue
                info = item.stat(follow_symlinks=False)
                if S_ISREG(info.st_mode):
                    path = Path(item.path)
                    stamps[path] = _signature(info)
                    stats[path] = info

    for root in roots:
        directory = home / root
        try:
            info = directory.lstat()
        except FileNotFoundError:
            continue
        host = root == ".grok/agent-host/sessions"
        if host and not S_ISDIR(info.st_mode):
            continue
        stamps[directory] = (directory.resolve(), info.st_dev, info.st_ino)
        walk(directory, 0, host)
    if directories:
        stamps["legacy_directories"] = frozenset(directories)
    if tool == "grok" and state_directory:
        path = state_directory / "grok-ownership.json"
        stamps[path] = _file_fingerprint(path, optional=True)
    return stamps


class UsageScanner:
    def __init__(
        self,
        config: ProbeConfig,
        identifier_secret: bytes,
        generation: GenerationResolver,
        *,
        v2: bool = False,
        rollout_copies=None,
        state_directory: Path | None = None,
        antigravity_cache: AntigravityCache | None = None,
        scan_guard: ScanGuard | None = None,
        scan_cache: ScanCache | None = None,
        writer_id: str | None = None,
    ) -> None:
        self.config = config
        self.v2 = v2
        self.rollout_copies = rollout_copies or {}
        self.home = Path(config.home_directory).resolve()
        self.state_directory = validate_state_directory(Path(state_directory), self.home) if state_directory is not None else None
        self.scan_guard = scan_guard
        self.antigravity_cache = antigravity_cache or AntigravityCache()
        self.secret = identifier_secret
        self.generation = generation
        self.cache = scan_cache or ScanCache()
        self.incremental = scan_cache is not None
        self.writer_id = writer_id
        self.stats = {}
        self.resolved = {}
        self.inventory = None

    def scan(self, observed_at: datetime | None = None, *, consume=None) -> ScanResult:
        observed = timestamp(observed_at)
        ledger = getattr(self.generation, "__self__", None)
        attempt = getattr(ledger, "scan_attempt", nullcontext)
        self.cache.begin((self.home, self.secret, self.v2, self.writer_id,
                          self.config.codex_service_tier, self.state_directory), ledger)
        self.stats.clear()
        self.resolved.clear()
        self.skipped_events = 0
        self.truncated_fields = 0
        self.inherited_events = 0
        self.incomplete_sources = {}
        self.grok_v1_withheld: Counter[str] = Counter()
        self.omitted_total_only = 0
        self.oversized_non_usage = 0
        facts: list[UsageFact] = []
        sources: list[SourceObservation] = []
        statuses: dict[str, str] = {}
        for tool, callback in (
            ("codex", self._scan_codex),
            ("claude", self._scan_claude),
            ("antigravity", self._scan_antigravity),
            ("grok", self._scan_grok),
        ):
            if self.scan_guard and self.scan_guard.stopping:
                raise ScanStopped()
            stamps = self.inventory = None
            self.directories = []
            self.prior, self.records = {}, {}
            self.index_keys = {}
            self.previous_index = self.index = None
            self.reused = set()
            self.retry = self.recheck = False
            if self.incremental:
                try:
                    stamps = _inventory(self.home, tool, self.state_directory, self.scan_guard,
                                        self.stats, self.directories)
                except OSError:
                    pass  # Never trust partial sibling signatures.
                previous = self.cache.committed.get(tool)
                if consume is not None and previous and stamps is not None:
                    fingerprint, status, counts, incomplete, withheld, receipts = previous
                    if _inventory_id(stamps) == fingerprint:
                        self.cache.pending[tool] = previous
                        statuses[tool] = status
                        self.incomplete_sources[tool] = incomplete
                        self.grok_v1_withheld.update(withheld)
                        self._add_counts(counts)
                        continue
                    try:
                        self.prior = receipts.load()
                        self.previous_index = receipts
                    except (OSError, ValueError):
                        pass  # The optional index is never authoritative.
                self.inventory = stamps
                if consume is not None and stamps is not None:
                    self.index = _Receipts(self.state_directory, self.cache.index_bytes)
            before = self._counts()
            registrations_only = (not self.v2 and self.incremental and
                                  self.cache.scope[-1] == getattr(ledger, "scan_revision", None))
            try:
                try:
                    with attempt():
                        tool_facts, tool_sources, status = callback(observed)
                except _ResumeChanged:
                    # No facts have reached the consumer. Discard the mixed
                    # version and read current files from zero exactly once.
                    self._add_counts(tuple(-n for n in self._delta(before)))
                    self.grok_v1_withheld.clear()
                    self.incomplete_sources.pop(tool, None)
                    self.retry = True
                    self.index_keys.clear()
                    self.prior, self.records = {}, {}
                    self.reused.clear()
                    self.inventory = self.index = None
                    self.stats.clear()
                    self.resolved.clear()
                    with attempt():
                        tool_facts, tool_sources, status = callback(observed)
            except sqlite3.OperationalError as error:
                code = getattr(error, "sqlite_errorcode", 0) or 0
                # 5 and 6 are SQLITE_BUSY and SQLITE_LOCKED; sqlite3 names them only from Python 3.11.
                busy = (code & 255) in (5, 6) or str(error) in (
                    "database is locked", "database table is locked")
                statuses[tool] = "locked" if self.v2 and busy else "error"
            except (OSError, sqlite3.Error, ValueError, TypeError):
                statuses[tool] = "error"
            else:
                if registrations_only:
                    # v1 commits registrations before handing off facts. These
                    # writes are ours, so a retry can still use sibling receipts.
                    # A later fact commit requires an explicit acknowledgement.
                    self.cache.scope = (*self.cache.scope[:-1], getattr(ledger, "scan_revision", None))
                if self.reused:
                    # A complete observation with no facts would delete the
                    # source in v2. Only send newly promoted duplicate winners.
                    if tool != "claude":
                        prior_winners = self.prior.get("winners", {})
                        tool_facts = [f for f in tool_facts if f.source_key not in self.reused
                                      or prior_winners.get(f.event_key) != f.source_key]
                    tool_sources = [s for s in tool_sources if s.source_key not in self.reused]
                if consume is None:
                    facts.extend(tool_facts)
                elif tool == "claude" and self.index is not None:
                    batch = []
                    for fact in tool_facts:
                        batch.append(fact)
                        if len(batch) == 512:
                            consume(batch)
                            batch = []
                    if batch:
                        consume(batch)
                else:
                    consume(tool_facts)
                del tool_facts
                sources.extend(tool_sources)
                statuses[tool] = "error" if self.incomplete_sources.get(tool) else status
                if (consume is not None and stamps is not None and not self.retry
                        and (self.recheck or status not in ("error", "locked"))):
                    if tool == "grok" and self.state_directory:
                        store = self.state_directory / "grok-ownership.json"
                        try:
                            stamps[store] = _file_fingerprint(store, optional=True)
                        except OSError:
                            continue
                    try:
                        receipts = self.index
                        receipts.finish(self.records)
                    except OSError:
                        continue  # Never block ledger ingestion on cache pressure.
                    self.cache.pending[tool] = (
                        None if self.recheck else _inventory_id(stamps), statuses[tool], self._delta(before),
                        self.incomplete_sources.get(tool, 0), dict(self.grok_v1_withheld), receipts,
                    )
            self.prior = self.records = {}
        if self.incremental:
            for path in self.cache.entries.keys() - self.stats.keys():
                self.cache.pop(path)
            if len(self.cache.ages) > 2 * len(self.cache.entries) + 64:
                self.cache.compact()
        return ScanResult(tuple(facts), tuple(sources), statuses, self.skipped_events, self.truncated_fields, self.inherited_events, self.incomplete_sources, self.omitted_total_only, self.oversized_non_usage,
                          self.scan_guard.counts() if self.scan_guard else {},
                          dict(self.grok_v1_withheld))

    def _counts(self):
        return (self.skipped_events, self.oversized_non_usage, self.truncated_fields,
                self.inherited_events, self.omitted_total_only)

    def _delta(self, before):
        return tuple(a - b for a, b in zip(self._counts(), before))

    def _add_counts(self, delta):
        (self.skipped_events, self.oversized_non_usage, self.truncated_fields,
         self.inherited_events, self.omitted_total_only) = (a + b for a, b in zip(self._counts(), delta))

    def _stat(self, path):
        return self.stats.get(path) or path.stat()

    def _resume(self, path, read, *context):
        signature = _signature(self._stat(path))
        read.checkpoint = signature, context, self._counts()
        old = self.cache.pop(path)
        if not self.retry and old and old.context == context:
            start = old.signature[2] if old.partial is None else old.partial
            if signature != old.signature:
                if not _grew(old.signature, signature):
                    return None
                digest = _prefix_hash(path, start, self.scan_guard)
                if digest is None or digest.digest() != old.prefix_digest or _file_fingerprint(path) != signature:
                    return None
                read.digest = digest
            read.previous = old
            read.start = start
            read.unchanged = signature == old.signature
            if read.unchanged and old.partial is not None:
                read.incomplete = True
                read.partial = old.partial
            self._add_counts(old.counters)
            return old.data
        return None

    def _remember(self, path, read, data):
        if read.quarantined:
            self.retry = True
        if not self.incremental:
            return
        signature, context, before = read.checkpoint
        if read.gaps or read.skipped or self.skipped_events != before[0]:
            return
        if read.incomplete and read.partial is None:
            return
        if read.unchanged:
            self.cache.put(path, read.previous)
            return
        current = _file_fingerprint(path)
        if current == signature or _grew(signature, current):
            entry = _Checkpoint(signature, context, read.digest.digest(), data,
                                self._delta(before), read.partial)
            self.cache.put(path, entry)

    def _usage_rows(self, path, tool, read):
        if read.unchanged:
            return
        markers = USAGE_MARKERS[tool]
        if tool == "grok" and not self.v2:
            markers += (b'"totalTokens"',)
        try:
            yield from _usage_jsonl(path, markers, read, self.scan_guard, tool=tool, v2=self.v2)
            if read.start and _file_fingerprint(path) != read.checkpoint[0]:
                raise _ResumeChanged()
        finally:
            self.skipped_events += read.skipped
            self.oversized_non_usage += read.oversized_non_usage

    def _files(self, tool, root, **options):
        def incomplete():
            self.recheck = True
            self.incomplete_sources[tool] = self.incomplete_sources.get(tool, 0) + 1

        if self.inventory is None:
            return _regular_files(root, on_error=incomplete, **options)
        if root not in self.inventory:
            return []
        if options.get("on_directory"):
            for directory in self.directories:
                options["on_directory"](directory)
        # Reuse the idle check's directory walk. Only a previously validated,
        # unchanged path under the same resolved root can skip resolution.
        name, suffix = options.get("name"), options.get("suffix")
        resolved_root = self.inventory[root][0]
        files = []
        root_prefix = str(root) + os.sep
        for path, signature in self.inventory.items():
            if path not in self.stats or not str(path).startswith(root_prefix):
                continue
            if name and path.name != name or suffix and not path.name.endswith(suffix):
                continue
            try:
                resolved = path if root == resolved_root else resolved_root / path.relative_to(root)
                key = self._index_key(resolved)
                prior = self.prior.get(key)
                if not prior or prior[0][0] != list(signature):
                    resolved = path.resolve()
                    if not resolved.is_relative_to(resolved_root):
                        continue
                    if resolved != path:
                        key = self._index_key(resolved)
                self.index_keys[path] = key
                self.resolved[path] = resolved
                files.append(path)
            except OSError:
                incomplete()
        return files if tool == "claude" else sorted(files)

    @staticmethod
    def _index_key(path):
        return hashlib.sha256(os.fsencode(path)).hexdigest()

    def _receipt(self, path, *context):
        if self.inventory is None:
            return None
        key = self.index_keys[path]
        stamp = [list(_signature(self._stat(path))), *context]
        record = self.prior.get(key)
        if record and record[2] is not None and record[0] == stamp:
            self.records[key] = record
            metadata = "metadata:" + key
            if metadata in self.prior:
                self.records[metadata] = self.prior[metadata]
            self._add_counts(record[1])
            return record[2]
        self.records[key] = [stamp, (), None]
        return None

    def _record(self, path, before, data):
        if self.inventory is not None:
            self.records[self.index_keys[path]][1:] = [self._delta(before), data]

    def _resolved(self, path):
        return self.resolved.get(path) or path.resolve()

    def _rejected(self, source):
        rejects = getattr(getattr(self.generation, "__self__", None), "rejects", None)
        return rejects is not None and rejects(source)

    def _registered(self, tool, path, *, complete=True, retires=()):
        observation = _observation(tool, path, self.secret, stat=self._stat(path), resolved=self._resolved(path))
        source = replace(observation, complete=complete, retires=tuple(retires))
        generation = self.generation(source)
        return generation if self.v2 and isinstance(generation, tuple) else (source, generation)

    def _bounded_text(self, value, limit):
        if isinstance(value, str) and len(value) > limit:
            self.truncated_fields += 1
            return value[:limit]
        return value

    def _valid_event_text(self, *values):
        try:
            for value in values:
                if isinstance(value, str):
                    value.encode("utf-8")
        except UnicodeError:
            self.skipped_events += 1
            return False
        return True

    def _session(self, tool: str, native: object, source: SourceObservation) -> str:
        if isinstance(native, str) and native:
            try:
                return opaque_key(self.secret, "session", tool, native)
            except UnicodeError:
                pass
        return opaque_key(self.secret, "session-file", tool, source.file_identity)

    @staticmethod
    def _native_id(harness: str, **native: object) -> str | None:
        return usage_id(IDENTITIES, harness, {
            key: value for key, value in native.items() if isinstance(value, str) and value
        })

    def _rollout_digest(self, path):
        signature = _signature(self._stat(path))
        key = "digest:" + self._index_key(path)
        cached = self.prior.get(key)
        if cached and cached[0] == list(signature):
            self.records[key] = cached
            return bytes.fromhex(cached[1])
        descriptor = _open_regular(path)
        if descriptor is None:
            return None
        try:
            with os.fdopen(descriptor, "rb") as handle:
                digest = hashlib.sha256()
                for block in iter(lambda: handle.read(65536), b""):
                    digest.update(block)
                result = digest.digest()
                if _file_fingerprint(path) == signature:
                    self.records[key] = signature, result.hex()
                return result
        except OSError:
            return None

    def _scan_codex(self, observed: str) -> tuple[list[UsageFact], list[SourceObservation], str]:
        roots = [self.home / ".codex/sessions", self.home / ".codex/archived_sessions"]
        files = sorted({path for root in roots for path in self._files("codex", root, suffix=".jsonl")})
        facts: list[UsageFact] = []
        sources: list[SourceObservation] = []
        fingerprints = defaultdict(set)
        seen_files = set()
        aliases = 0
        incomplete = 0
        if self.v2:
            # Active before archive when both hold a copy.
            files.sort(key=lambda path: (not path.is_relative_to(roots[0]), str(path)))
            names = Counter(path.name for path in files)
        for path in files:
            source, generation = self._registered("codex", path)
            if not self.v2:
                sources.append(source)
            else:
                if source.file_identity in seen_files:
                    aliases += 1
                    continue
                known = self.rollout_copies.get(source.source_key)
                digest = self._rollout_digest(path) if known or names[path.name] > 1 else None
                if digest is not None and (digest.hex() == known or digest in fingerprints[path.name]):
                    sources.append(replace(source, duplicate_digest=digest.hex()))
                    continue
            before_file = self._counts()
            saved_file = self._receipt(path, source.source_key, generation)
            if saved_file is not None:
                incomplete += saved_file
                self.reused.add(source.source_key)
                if self.v2:
                    sources.append(source)
                seen_files.add(source.file_identity)
                if self.v2 and digest is not None:
                    fingerprints[path.name].add(digest)
                continue
            model = "gpt-5"
            running = (0, 0, 0)
            previous: tuple[int, int, int] | None = None
            mtime = self._stat(path).st_mtime
            file_facts: list[UsageFact] = []
            responses: list[UsageFact] = []
            session = self._session("codex", None, source)
            saw_turn, inherited_cut, seen_responses = False, None, set()
            inherited_snapshots, explicit_tiers, signatures = set(), {}, {}
            previous_signature = None
            raw_counts = {}
            current_tier = self.config.codex_service_tier
            read = UsageRead()
            try:
                saved = self._resume(path, read, source.source_key, generation)
                if saved:
                    (model, running, previous, file_facts, responses, session, saw_turn, inherited_cut,
                     seen_responses, inherited_snapshots, explicit_tiers, signatures, previous_signature,
                     raw_counts, current_tier) = saved
                for offset, obj in self._usage_rows(path, "codex", read):
                    payload = obj.get("payload")
                    kind = obj.get("type")
                    is_count = kind == "event_msg" and isinstance(payload, dict) and payload.get("type") == "token_count"
                    if self.v2:
                        updates = (payload.get("model"),) if isinstance(payload, dict) and (
                            kind in ("turn_context", "token_usage_record") or is_count) else ()
                        info = payload.get("info") if is_count else None
                        if isinstance(info, dict):
                            updates += (info.get("model") or info.get("model_name"),)
                        if kind == "token_usage_record":
                            updates += (obj.get("model"),)
                        model_valid = self._valid_event_text(*updates)
                        if not model_valid:
                            # Keep the last valid model for subsequent lines,
                            # but still advance the token counter baseline.
                            updates = ()
                        for candidate in updates:
                            if isinstance(candidate, str) and 0 < len(candidate) <= 128:
                                model = candidate
                    else:
                        model_valid = True
                    if not self.v2 and isinstance(payload, dict):
                        if isinstance(payload.get("model"), str):
                            model = payload["model"]
                        info_model = payload.get("info")
                        if isinstance(info_model, dict):
                            candidate = info_model.get("model") or info_model.get("model_name")
                            if isinstance(candidate, str):
                                model = candidate
                    if not self.v2 and isinstance(obj.get("model"), str):
                        model = obj["model"]
                    if self.v2 and isinstance(payload, dict):
                        if kind == "session_meta":
                            session = self._session("codex", payload.get("id"), source)
                            metadata = payload.get("source")
                            subagent = metadata.get("subagent") if isinstance(metadata, dict) else None
                            guardian = (isinstance(subagent, dict) and str(subagent.get("other", "")).lower() == "guardian"
                                        or str(payload.get("thread_source", "")).lower() == "guardian_review")
                            inherited_cut = self._ordinal(payload.get("subagent_history_start_ordinal")) if not guardian else None
                        if kind == "event_msg" and payload.get("type") == "task_started":
                            saw_turn = True
                        if kind == "turn_context":
                            current_tier = self._tier(payload.get("service_tier")) or current_tier
                        if kind == "event_msg" and payload.get("type") == "thread_settings_applied":
                            settings = payload.get("thread_settings")
                            if isinstance(settings, dict):
                                current_tier = self._tier(settings.get("service_tier")) or current_tier
                        if obj.get("type") == "token_usage_record" and isinstance(payload.get("usage"), dict):
                            ordinal = self._ordinal(obj.get("ordinal"))
                            if inherited_cut is not None and ordinal is not None and ordinal < inherited_cut:
                                self.inherited_events += 1
                                continue
                            native = payload.get("response_id")
                            native = native.strip() if isinstance(native, str) else None
                            if not model_valid or not self._valid_event_text(native):
                                continue
                            portable = self._native_id("codex", response_id=native)
                            if portable is not None and portable in seen_responses:
                                continue
                            if portable is not None:
                                seen_responses.add(portable)
                            counts = payload["usage"]
                            tier = self._tier(counts.get("service_tier"), payload.get("service_tier"), obj.get("service_tier"))
                            event_key = opaque_key(self.secret, "event", source.source_key, generation, offset)
                            explicit_tiers[event_key] = tier
                            prompt = _int(counts.get("input_tokens"))
                            cached = _int(counts.get("cached_input_tokens", counts.get("cache_read_input_tokens")))
                            output = _int(counts.get("output_tokens"))
                            raw_counts[event_key] = (prompt, cached, output)
                            if prompt or cached or output:
                                responses.append(UsageFact(
                                    source.source_key, generation,
                                    event_key,
                                    "codex", _date(obj.get("timestamp")), observed, model,
                                    input_tokens=max(0, prompt - cached), output_tokens=output,
                                    cache_read_tokens=cached, session_pseudonym=session,
                                    portable_id=portable, service_tier=tier or current_tier,
                                ))
                            continue
                    if obj.get("type") != "event_msg" or not isinstance(payload, dict):
                        continue
                    if payload.get("type") != "token_count" or not isinstance(payload.get("info"), dict):
                        continue
                    info = payload["info"]
                    total = info.get("total_token_usage")
                    if self.v2:
                        total = self._codex_tokens(total)
                        last = self._codex_tokens(info.get("last_token_usage"))
                        ordinal = self._ordinal(obj.get("ordinal"))
                        inherited = inherited_cut is not None and ordinal is not None and ordinal < inherited_cut
                        limit = payload.get("rate_limits")
                        lane = limit.get("limit_id") if isinstance(limit, dict) else None
                        lane = lane if isinstance(lane, str) and lane else None
                        if total is not None:
                            signature = (total, last)
                            duplicate = total == previous or signature == previous_signature or (
                                lane is not None and signatures.get(lane) == signature)
                            baseline, previous, previous_signature = previous, total, signature
                            if lane is not None:
                                signatures[lane] = signature
                            if inherited or duplicate:
                                self.inherited_events += int(inherited)
                                continue
                            if last is not None and (any(last) or baseline is None):
                                delta = last
                            elif baseline is None or total[0] < baseline[0] or total[2] < baseline[2]:
                                delta = total
                            else:
                                delta = tuple(max(0, x - y) for x, y in zip(total, baseline))
                        elif last is not None and not inherited:
                            delta = last
                            previous = tuple(x + y for x, y in zip(previous or (0, 0, 0), last))
                        else:
                            continue
                    else:
                        if isinstance(total, dict):
                            running = (
                                _int(total.get("input_tokens")),
                                _int(total.get("cached_input_tokens", total.get("cache_read_input_tokens"))),
                                _int(total.get("output_tokens")),
                            )
                        else:
                            last = info.get("last_token_usage")
                            if not isinstance(last, dict):
                                continue
                            running = (
                                running[0] + _int(last.get("input_tokens")),
                                running[1] + _int(last.get("cached_input_tokens", last.get("cache_read_input_tokens"))),
                                running[2] + _int(last.get("output_tokens")),
                            )
                        if previous is None:
                            delta = running
                        elif any(running[index] < previous[index] for index in range(3)):
                            delta = running
                        else:
                            delta = tuple(max(0, running[index] - previous[index]) for index in range(3))
                        previous = running
                    if not model_valid or not any(delta):
                        continue
                    event_key = opaque_key(self.secret, "event", source.source_key, generation, offset)
                    raw_counts[event_key] = delta
                    if self.v2 and not saw_turn:
                        inherited_snapshots.add(event_key)
                    tier = self._tier(info.get("service_tier"), payload.get("service_tier"), obj.get("service_tier")) if self.v2 else None
                    explicit_tiers[event_key] = tier
                    file_facts.append(
                        UsageFact(
                            source.source_key,
                            generation,
                            event_key,
                            "codex",
                            _date(obj.get("timestamp")),
                            observed,
                            model,
                            input_tokens=max(0, delta[0] - delta[1]),
                            output_tokens=delta[2],
                            cache_read_tokens=delta[1],
                            service_tier=tier or current_tier,
                            accounting="cumulative_delta",
                            session_pseudonym=session if self.v2 else None,
                        )
                    )
                self._remember(path, read, (
                    model, running, previous, file_facts, responses, session, saw_turn, inherited_cut,
                    seen_responses, inherited_snapshots, explicit_tiers, signatures, previous_signature,
                    raw_counts, current_tier,
                ))
            except ParserError as error:
                self.recheck = True
                _skip_source("codex", source, error)
                incomplete += 1
                continue
            incomplete += read.incomplete or (self.v2 and read.skipped > 0)
            if self.v2:
                sources.append(replace(source, complete=not read.incomplete and not read.skipped))
                seen_files.add(source.file_identity)
                if digest is not None:
                    fingerprints[path.name].add(digest)
            if responses:
                # Matching can change across an append. Keep the two original streams separate.
                responses = responses.copy()
                by_counts = defaultdict(deque)
                for index, fact in enumerate(responses):
                    by_counts[raw_counts[fact.event_key]].append(index)
                for fact in file_facts:
                    if fact.event_key in inherited_snapshots:
                        self.inherited_events += 1
                        continue
                    matching = by_counts[raw_counts[fact.event_key]]
                    if matching:
                        index = matching.popleft()
                        tier = explicit_tiers[fact.event_key]
                        if tier and not explicit_tiers[responses[index].event_key]:
                            responses[index] = replace(responses[index], service_tier=tier)
                    else:
                        responses.append(fact)
                file_facts = responses
            facts.extend(_with_clock(fact, mtime) for fact in file_facts)
            self._record(path, before_file, int(read.incomplete or (self.v2 and read.skipped > 0)))
        self.incomplete_sources["codex"] = self.incomplete_sources.get("codex", 0) + incomplete
        return facts, sources, "error" if self.v2 and len(sources) + aliases != len(files) else "ok" if files else "absent"

    @staticmethod
    def _ordinal(value):
        return int(value) if isinstance(value, int) or isinstance(value, str) and value.isdecimal() else None

    @staticmethod
    def _tier(*values):
        return next((value for value in values if value in ("fast", "standard")), None)

    @staticmethod
    def _codex_tokens(counts):
        if isinstance(counts, dict):
            return (_int(counts.get("input_tokens")),
                    _int(counts.get("cached_input_tokens", counts.get("cache_read_input_tokens"))),
                    _int(counts.get("output_tokens")))
        return None

    def _scan_claude(self, observed: str) -> tuple[Iterable[UsageFact], list[SourceObservation], str]:
        roots = [self.home / ".claude/projects", self.home / ".config/claude/projects"]
        files = []
        unchanged = incomplete = 0
        for root in roots:
            for path in self._files("claude", root, suffix=".jsonl"):
                # A single-link file with only offset-based events cannot
                # contend for another source's winner. Skip registration too.
                key = self.index_keys.get(path)
                prior = self.prior.get(key)
                if (prior and prior[2] is not None and not prior[2][1]
                        and self.stats[path].st_nlink == 1 and prior[0][0] == list(self.inventory[path])):
                    self.records[key] = prior
                    self._add_counts(prior[1])
                    incomplete += prior[2][0]
                    unchanged += 1
                else:
                    files.append(path)
        files.sort()
        sources: list[SourceObservation] = []
        winners: dict[str, _ClaudeCandidate] = {}
        # Keep only rank and a byte offset per shared event. The anonymous
        # stream holds normalized candidates, including losers that may be
        # promoted later without reopening an unchanged source.
        indexed = {}

        def save(rows, source_key, mtime):
            try:
                span = [self.index.stream.tell(), 0, []]
                ranks = {}
                for (values, sidechain, subagent), won in rows:
                    key = values[_EVENT_KEY_INDEX]
                    rank = ranks.setdefault((sidechain, subagent), (sidechain, subagent, source_key))
                    offset = self.index.write((values, sidechain, subagent, mtime))
                    if key not in indexed or rank < indexed[key][0]:
                        indexed[key] = (rank, offset, span[2], span[1], won)
                    span[1] += 1
                return span if span[1] else None
            except (OSError, ValueError):
                # Retry without any optional index, before publishing facts.
                raise _ResumeChanged() from None

        for path in files:
            source, generation = self._registered("claude", path)
            if not self.v2:
                sources.append(source)
            mtime = self._stat(path).st_mtime
            before_file = self._counts()
            saved_file = self._receipt(path, source.source_key, generation)
            if saved_file is not None:
                missing, shared = saved_file
                incomplete += missing
                self.reused.add(source.source_key)
                if self.v2:
                    sources.append(source)
                if shared:
                    self.records[self.index_keys[path]][2] = (
                        missing, save(self.previous_index.candidates(shared), source.source_key, mtime)
                    )
                continue
            file_candidates: list[tuple[str, _ClaudeCandidate]] = []
            read = UsageRead()
            try:
                # Shared-only checkpoints refer to the last committed span.
                # An unacknowledged cursor must never borrow a different prefix.
                old = self.cache.entries.get(path)
                prior = self.prior.get(self.index_keys.get(path))
                if old and old.data is None and (
                    not prior or prior[0] != [list(old.signature), *old.context]
                    or not prior[2] or not prior[2][1]
                ):
                    self.cache.pop(path)
                file_candidates = self._resume(path, read, source.source_key, generation) or []
                if read.previous and read.previous.data is None:
                    try:
                        for (values, side, sub), _won in self.previous_index.candidates(prior[2][1]):
                            fact = UsageFact(*values)
                            candidate = _ClaudeCandidate(fact, side, sub, fact.source_key, True)
                            file_candidates.append((fact.event_key, candidate))
                    except (OSError, ValueError):
                        raise _ResumeChanged() from None
                for offset, obj in self._usage_rows(path, "claude", read):
                    message = obj.get("message")
                    if obj.get("type") != "assistant" or not isinstance(message, dict):
                        continue
                    usage = message.get("usage")
                    if not isinstance(usage, dict):
                        continue
                    input_tokens = _int(usage.get("input_tokens"))
                    cache_read = _int(usage.get("cache_read_input_tokens"))
                    cache_create = _int(usage.get("cache_creation_input_tokens"))
                    output_tokens = _int(usage.get("output_tokens"))
                    if not any((input_tokens, cache_read, cache_create, output_tokens)):
                        continue
                    message_id = message.get("id")
                    request_id = obj.get("requestId")
                    session_id = (
                        obj.get("sessionId")
                        or obj.get("session_id")
                        or (obj.get("metadata") or {}).get("sessionId")
                        or (message.get("metadata") or {}).get("sessionId")
                    )
                    if self.v2 and not self._valid_event_text(session_id, message_id, request_id, message.get("model")):
                        continue
                    if self.v2 and all(isinstance(value, str) and value for value in (message_id, request_id)):
                        event_key = opaque_key(self.secret, "claude-response", message_id, request_id)
                    elif all(isinstance(value, str) and value for value in (session_id, message_id, request_id)):
                        event_key = opaque_key(
                            self.secret, "claude-event", session_id, message_id, request_id
                        )
                    else:
                        event_key = opaque_key(
                            self.secret, "event", source.source_key, generation, offset
                        )
                    tier = usage.get("speed") or usage.get("service_tier")
                    fact = UsageFact(
                        source.source_key,
                        generation,
                        event_key,
                        "claude",
                        _date(obj.get("timestamp")),
                        observed,
                        self._bounded_text(message["model"], 128) if isinstance(message.get("model"), str) else "claude-sonnet-4-5",
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        cache_read_tokens=cache_read,
                        cache_creation_tokens=cache_create,
                        service_tier=self._bounded_text(tier, 64) if isinstance(tier, str) else None,
                        accounting="exact",
                        portable_id=self._native_id("claudeCode", message_id=message_id, request_id=request_id) if self.v2 else None,
                        session_pseudonym=self._session("claude", session_id, source) if self.v2 else None,
                        cache_creation_1h_tokens=min(cache_create, _int(
                            (usage.get("cache_creation") or {}).get("ephemeral_1h_input_tokens")
                        )) if self.v2 and isinstance(usage.get("cache_creation"), dict) else 0,
                    )
                    candidate = _ClaudeCandidate(
                        fact=fact,
                        sidechain=bool(obj.get("isSidechain")),
                        subagent="/subagents/" in str(path),
                        source_key=source.source_key,
                        shared=bool(message_id and request_id and (self.v2 or session_id)),
                    )
                    file_candidates.append((event_key, candidate))
                indexed_only = self.index is not None and file_candidates and all(
                    c.shared for _, c in file_candidates
                )
                self._remember(path, read, None if indexed_only else file_candidates)
            except ParserError as error:
                self.recheck = True
                _skip_source("claude", source, error)
                incomplete += 1
                continue
            incomplete += read.incomplete or (self.v2 and read.skipped > 0)
            if self.v2:
                sources.append(replace(source, complete=not read.incomplete and not read.skipped))
            if self.v2 and self._rejected(sources[-1]):
                continue
            candidates = dict(file_candidates).items() if self.v2 else file_candidates
            shared = None
            if self.index is not None:
                rows = (((_fact_values(c.fact), c.sidechain, c.subagent), False)
                        for _, c in candidates if c.shared)
                shared = save(rows, source.source_key, mtime)
            for event_key, candidate in candidates:
                if self.index is None or not candidate.shared:
                    self._choose_claude(winners, candidate, mtime)
            self._record(path, before_file, (int(read.incomplete or (self.v2 and read.skipped > 0)), shared))
        self.incomplete_sources["claude"] = self.incomplete_sources.get("claude", 0) + incomplete
        status = "error" if self.v2 and len(sources) != len(files) else "ok" if files or unchanged else "absent"
        if self.index is None:
            return [winners[key].fact for key in sorted(winners)], sources, status

        try:
            self.index.stream.flush()
        except OSError:
            raise _ResumeChanged() from None

        def selected():
            for key in sorted((*winners, *indexed)):
                if key in winners:
                    yield winners[key].fact
                else:
                    _, offset, won, position, already_sent = indexed[key]
                    won.append(position)
                    if not already_sent:
                        yield self.index.fact(offset)

        return selected(), sources, status

    def _choose_claude(self, winners, candidate, mtime):
        key = candidate.fact.event_key
        existing = winners.get(key)
        if existing is None or self._claude_wins(candidate, existing):
            winners[key] = (candidate if candidate.fact.occurred_at else
                            replace(candidate, fact=_with_clock(candidate.fact, mtime)))

    @staticmethod
    def _claude_wins(candidate: _ClaudeCandidate, existing: _ClaudeCandidate) -> bool:
        if candidate.sidechain != existing.sidechain:
            return not candidate.sidechain
        if candidate.subagent != existing.subagent:
            return not candidate.subagent
        return candidate.source_key < existing.source_key

    def _grok_host_usage_files(self) -> list[Path]:
        root = self.home / ".grok/agent-host/sessions"
        if self.inventory is not None:
            return self._files("grok", root, name="usage.json")
        try:
            root_info = root.lstat()
        except FileNotFoundError:
            return []
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ENOTDIR):
                self.incomplete_sources["grok"] = self.incomplete_sources.get("grok", 0) + 1
            return []
        if not S_ISDIR(root_info.st_mode):
            return []
        try:
            resolved_root = root.resolve()
        except OSError:
            self.incomplete_sources["grok"] = self.incomplete_sources.get("grok", 0) + 1
            return []
        found: list[Path] = []
        try:
            with os.scandir(root) as entries:
                for entry in entries:
                    if entry.name.startswith("."):
                        continue
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        usage_path = Path(entry.path) / "usage.json"
                        info = usage_path.lstat()
                        if not S_ISREG(info.st_mode):
                            continue
                        if usage_path.resolve().is_relative_to(resolved_root):
                            found.append(usage_path)
                    except FileNotFoundError:
                        continue
                    except OSError as error:
                        if error.errno not in (errno.ENOENT, errno.ENOTDIR):
                            self.incomplete_sources["grok"] = self.incomplete_sources.get("grok", 0) + 1
        except OSError:
            self.incomplete_sources["grok"] = self.incomplete_sources.get("grok", 0) + 1
            return []
        return sorted(set(found))

    def _load_grok_first_seen(self) -> tuple[dict[str, float], bool]:
        if self.state_directory is None:
            return {}, True
        store_path = self.state_directory / "grok-ownership.json"
        try:
            info = store_path.lstat()
        except FileNotFoundError:
            return {}, True
        except OSError:
            logger.warning("could not stat Grok ownership timestamps")
            return {}, False
        if not S_ISREG(info.st_mode):
            logger.warning("Grok ownership store is not a regular file")
            return {}, False
        descriptor = _open_regular(store_path)
        if descriptor is None:
            logger.warning("could not open Grok ownership timestamps")
            return {}, False
        try:
            with os.fdopen(descriptor, "rb") as handle:
                raw = handle.read(GROK_OWNERSHIP_MAX_BYTES + 1)
            if len(raw) > GROK_OWNERSHIP_MAX_BYTES:
                logger.warning("Grok ownership store exceeds size limit")
                return {}, False
            data = json.loads(raw)
        except (OSError, ValueError, RecursionError):
            logger.warning("Grok ownership store is corrupt or unreadable")
            return {}, False
        if not isinstance(data, dict) or data.get("version") != 1:
            logger.warning("Grok ownership store has invalid header")
            return {}, False
        entries = data.get("first_seen")
        if not isinstance(entries, dict):
            logger.warning("Grok ownership store has invalid entries")
            return {}, False
        loaded: dict[str, float] = {}
        for key, value in entries.items():
            if not (
                isinstance(key, str)
                and 32 <= len(key) <= 96
                and isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(value)
            ):
                logger.warning("Grok ownership store contains malformed entry")
                return {}, False
            loaded[key] = float(value)
        return loaded, True

    def _save_grok_first_seen(self, first_seen: dict[str, float]) -> bool:
        if self.state_directory is None:
            return True
        if len(first_seen) > GROK_OWNERSHIP_MAX_ENTRIES:
            ordered = sorted(first_seen.items(), key=lambda item: item[1])
            first_seen = dict(ordered[-GROK_OWNERSHIP_MAX_ENTRIES:])
        store_path = self.state_directory / "grok-ownership.json"
        stage: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=self.state_directory, prefix="grok-ownership.tmp-", delete=False
            ) as handle:
                stage = Path(handle.name)
                os.chmod(stage, 0o600)
                handle.write(
                    json.dumps({"version": 1, "first_seen": first_seen}, separators=(",", ":")).encode("ascii")
                )
            stage.replace(store_path)
            return True
        except OSError:
            logger.warning("could not persist Grok ownership timestamps")
            return False
        finally:
            if stage is not None:
                try:
                    stage.unlink(missing_ok=True)
                except OSError:
                    pass

    def _grok_ownership_key(
        self, path: Path, first_seen: dict[str, float], dirty: list[bool]
    ) -> tuple[float, str]:
        try:
            info = self._stat(path)
            created = _file_birthtime(info)
            if created is not None:
                stamp = created
            else:
                key = opaque_key(self.secret, "grok-first-seen", str(self._resolved(path)))
                existing = first_seen.get(key)
                if existing is not None:
                    stamp = existing
                else:
                    stamp = float(info.st_mtime)
                    first_seen[key] = stamp
                    dirty[0] = True
        except OSError:
            stamp = float("inf")
        return stamp, str(path)

    @staticmethod
    def _read_grok_host_json(path: Path, byte_limit: int) -> dict[str, Any]:
        descriptor = _open_regular(path)
        if descriptor is None:
            raise ParserError("source unreadable")
        try:
            if os.fstat(descriptor).st_size > byte_limit:
                os.close(descriptor)
                raise ParserError("oversized Grok host usage")
            with os.fdopen(descriptor, "rb") as handle:
                raw = handle.read(byte_limit + 1)
        except ParserError:
            raise
        except OSError as error:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise ParserError("source unreadable") from error
        if len(raw) > byte_limit:
            raise ParserError("oversized Grok host usage")
        try:
            root = json.loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError) as error:
            raise ParserError("invalid Grok host usage") from error
        if not isinstance(root, dict):
            raise ParserError("invalid Grok host usage root")
        return root

    def _grok_host_creation_time(self, path: Path) -> datetime | None:
        # Only these clock fields are used; sibling metadata is bounded and
        # never consulted by v2 or when there is no unmatched usage evidence.
        def times(record: dict[str, Any], fields: tuple[str, ...]):
            for field in fields:
                value = record.get(field)
                if isinstance(value, str):
                    try:
                        parsed = _iso_datetime(value)
                    except ValueError:
                        continue
                    if parsed.tzinfo is not None:
                        yield parsed

        session_fields = ("createdAt", "created_at", "startedAt", "started_at")
        earliest = None
        for document, limit in ((path.with_name("meta.json"), 1024 * 1024), (path, MAX_GROK_HOST_USAGE_BYTES)):
            try:
                root = self._read_grok_host_json(document, limit)
            except ParserError:
                continue
            if root.get("sessionId", path.parent.name) != path.parent.name:
                continue
            for when in times(root, session_fields):
                if earliest is None or when < earliest:
                    earliest = when
            turns = root.get("turns")
            if document == path and isinstance(turns, list):
                for turn in turns:
                    if isinstance(turn, dict):
                        for when in times(turn, (*session_fields, "endedAt")):
                            if earliest is None or when < earliest:
                                earliest = when
        return earliest

    def _parse_grok_host_usage_raw(self, path: Path) -> tuple[str, list[dict[str, Any]], bool]:
        signature = _signature(self._stat(path))
        old = self.cache.pop(path)
        if old and old.signature == signature:
            self.cache.put(path, old)
            return old.data
        root = self._read_grok_host_json(path, MAX_GROK_HOST_USAGE_BYTES)
        session = root.get("sessionId")
        if not isinstance(session, str) or session != path.parent.name or not self._valid_event_text(session):
            raise ParserError("Grok host usage sessionId mismatch")
        turns = root.get("turns")
        if not isinstance(turns, list):
            raise ParserError("invalid Grok host usage turns")
        parsed_rows: list[dict[str, Any]] = []
        complete = True
        for turn in turns:
            if not isinstance(turn, dict):
                raise ParserError("invalid Grok host usage turn")
            raw_turn_id = turn.get("turnId")
            turn_id = raw_turn_id.strip() if isinstance(raw_turn_id, str) else ""
            raw_ended = turn.get("endedAt")
            if not turn_id or not isinstance(raw_ended, str):
                raise ParserError("missing Grok host usage turn metadata")
            try:
                parsed_ended = _iso_datetime(raw_ended)
            except ValueError as error:
                raise ParserError("invalid Grok host usage timestamp") from error
            if parsed_ended.tzinfo is None:
                raise ParserError("naive Grok host usage timestamp")
            occurred = timestamp(parsed_ended)
            raw_model_usage = turn.get("modelUsage")
            turn_calls = _numeric_int(turn.get("modelCalls"))
            if isinstance(raw_model_usage, dict) and raw_model_usage:
                items = sorted(raw_model_usage.items(), key=lambda pair: str(pair[0]))
            elif raw_model_usage is not None and not isinstance(raw_model_usage, dict):
                self.skipped_events += 1
                complete = False
                continue
            else:
                primary = turn.get("primaryModelId")
                if primary is None:
                    items = []
                else:
                    items = [(primary, turn)]
            for model, counts in items:
                if (
                    not _valid_grok_model(model, session_id=session, turn_id=turn_id)
                    or not isinstance(counts, dict)
                    or not self._valid_event_text(turn_id, model)
                ):
                    self.skipped_events += 1
                    complete = False
                    continue
                prompt = _numeric_int(counts.get("inputTokens"))
                cache_read = min(prompt, _numeric_int(counts.get("cachedReadTokens")))
                cache_write = min(prompt - cache_read, _numeric_int(counts.get("cacheCreationTokens")))
                output = _numeric_int(counts.get("outputTokens"))
                if not (prompt or output):
                    continue
                input_tokens = prompt - cache_read - cache_write
                if (
                    input_tokens > MAX_SAFE_INTEGER
                    or output > MAX_SAFE_INTEGER
                    or cache_read > MAX_SAFE_INTEGER
                    or cache_write > MAX_SAFE_INTEGER
                    or input_tokens + output + cache_read + cache_write > MAX_SAFE_INTEGER
                ):
                    raise ParserError("Grok host usage token count out of range")
                raw_calls = counts.get("modelCalls")
                calls = _numeric_int(raw_calls) if raw_calls is not None else turn_calls
                parsed_rows.append(
                    {
                        "turn_id": turn_id,
                        "occurred": occurred,
                        "model": model,
                        "input_tokens": input_tokens,
                        "output_tokens": output,
                        "cache_read_tokens": cache_read,
                        "cache_creation_tokens": cache_write,
                        "service_tier": "turn-aggregate" if calls > 1 else None,
                    }
                )
        result = session, parsed_rows, complete
        if (self.incremental and complete and signature == _file_fingerprint(path) and len(session) <= 256
                and all(len(row["turn_id"]) <= 256 for row in parsed_rows)):
            self.cache.put(path, _Checkpoint(signature, (), b"", result, ()))
        return result

    def _siblings(self, path):
        return [list(self.inventory[sibling]) if self.inventory and sibling in self.inventory else None
                for sibling in (path.with_name(name) for name in ("summary.json", "signals.json", "events.jsonl"))]

    def _grok_metadata(self, path):
        # A sibling update can change attribution or the fork boundary for
        # every turn. Keep only the parsed clocks, model and timeline.
        directory = path.parent
        key = "metadata:" + self._index_key(self._resolved(path))
        signature = self._siblings(path)
        cached = self.prior.get(key) if self.inventory is not None else None
        if cached and cached[0] == signature:
            self.records[key] = cached
            earliest, fallback, timeline = cached[1]
            return earliest, fallback, [tuple(row) for row in timeline]
        created, fork = self._grok_summary_date(directory) if self.v2 else (None, False)
        fallback = self._grok_session_model(directory)
        timeline = []
        if not self.v2 or fallback is None:
            try:
                timeline = self._grok_timeline(directory)
            except (ParserError, OSError, ValueError, OverflowError):
                pass
        if self.v2 and not fallback and timeline:
            fallback = timeline[-1][1]
        result = (int(created) if fork and created is not None else None,
                  fallback or "grok-build", [] if self.v2 else timeline)
        if (self.inventory is not None and len(result[1]) <= 128 and len(result[2]) <= 32
                and all(len(model) <= 128 for _, model in result[2])):
            self.records[key] = signature, result
        return result

    def _scan_one_grok_legacy_v2(
        self, path: Path, observed: str, seen: set[str]
    ) -> tuple[list[UsageFact], SourceObservation | None, int]:
        try:
            source, generation = self._registered("grok", path)
            before_file = self._counts()
            saved_file = self._receipt(path, source.source_key, generation, self._siblings(path))
            if saved_file is not None:
                missing, rows = saved_file
                self.reused.add(source.source_key)
                emitted = []
                for row in rows:
                    fact = UsageFact(*row)
                    if fact.event_key not in seen:
                        seen.add(fact.event_key)
                        emitted.append(fact)
                return emitted, source, missing
            earliest, fallback, _ = self._grok_metadata(path)
            before = self.skipped_events
            read = UsageRead()
            candidates = self._resume(path, read, source.source_key, generation, fallback, earliest) or []
            for offset, obj in self._usage_rows(path, "grok", read):
                params = obj.get("params")
                params = params if isinstance(params, dict) else {}
                meta = params.get("_meta") or obj.get("_meta")
                update = params.get("update")
                if isinstance(meta, dict) and "totalTokens" in meta and (
                    not isinstance(update, dict) or not isinstance(update.get("usage"), dict)
                ):
                    self.omitted_total_only += 1
                if not params:
                    continue
                try:
                    candidates.extend(self._grok_native(
                        obj, params, source, generation, offset, observed, fallback, earliest
                    ))
                except (ValueError, OverflowError, OSError):
                    self.skipped_events += 1
            self._remember(path, read, candidates)
            if self.inventory is not None:
                self._record(path, before_file, (int(read.incomplete), [_fact_values(f) for f in candidates]))
        except (ParserError, OSError) as exc:
            self.recheck = True
            logger.warning("skipping unreadable Grok usage file (%s)", type(exc).__name__)
            return [], None, 1
        complete = before == self.skipped_events and not read.incomplete
        source = replace(source, complete=complete)
        if self._rejected(source):
            return [], source, int(read.incomplete)
        emitted: list[UsageFact] = []
        for fact in candidates:
            if fact.event_key not in seen:
                seen.add(fact.event_key)
                emitted.append(fact)
        session_key = self._session("grok", path.parent.name, source)
        return emitted, replace(source, grok_legacy_session=session_key), int(read.incomplete)

    def _read_grok_legacy_v1(
        self, path: Path, source: SourceObservation
    ) -> tuple[list[tuple[str, int, int, str]], int]:
        snapshots: list[tuple[float | None, int, int, str | None]] = []
        mtime = self._stat(path).st_mtime
        read = UsageRead()
        try:
            _, fallback_model, timeline = self._grok_metadata(path)
            snapshots = self._resume(path, read, fallback_model, timeline) or []
            for offset, obj in self._usage_rows(path, "grok", read):
                params = obj.get("params") if isinstance(obj.get("params"), dict) else {}
                meta = obj.get("_meta") if isinstance(obj.get("_meta"), dict) else params.get("_meta")
                if not isinstance(meta, dict) or "totalTokens" not in meta:
                    continue
                total = _int(meta.get("totalTokens"))
                raw_ms = meta.get("agentTimestampMs")
                try:
                    epoch = float(raw_ms) / 1000 if raw_ms is not None else None
                except (TypeError, ValueError):
                    epoch = None
                direct_model = meta.get("model_id") or meta.get("modelId") or obj.get("model_id") or obj.get("modelId")
                model = direct_model if isinstance(direct_model, str) and direct_model else None
                snapshots.append((epoch, offset, total, model))
            self._remember(path, read, snapshots)
        except ParserError as error:
            self.recheck = True
            self.failed_legacy.add(path)
            _skip_source("grok", source, error)
            return [], 1
        deltas: list[tuple[str, int, int, str]] = []
        previous: int | None = None
        previous_offset = -1
        # Resolve the current clock before ordering snapshots and differencing.
        dated = ((mtime if epoch is None else epoch, offset, total, model)
                 for epoch, offset, total, model in snapshots)
        for epoch, offset, total, model in sorted(dated):
            model = model or self._grok_model_at(epoch, timeline, fallback_model)
            gap = bisect_right(read.gaps, previous_offset)
            if gap < len(read.gaps) and read.gaps[gap] < offset:
                previous, previous_offset = total, offset
                continue
            previous_offset = offset
            delta = total if previous is None or total < previous else total - previous
            previous = total
            if delta > 0:
                occurred = timestamp(epoch)
                model = self._bounded_text(model, 128)
                if delta > MAX_SAFE_INTEGER:
                    raise ValueError("Grok legacy usage token count out of range")
                deltas.append((occurred, offset, delta, model))
        return deltas, int(read.incomplete)

    def _grok_legacy_snapshot(
        self, path: Path, cached: _GrokLegacyRead | None
    ) -> tuple[SourceObservation, _GrokLegacyRead]:
        for _ in range(2):
            stat = path.stat()
            # Ownership preflight and emission can see different versions.
            self.stats[path] = stat
            source = _observation("grok", path, self.secret, stat=stat)
            signature = _signature(stat)
            if cached is None or cached.signature != signature:
                before = self._counts()
                deltas, incomplete = self._read_grok_legacy_v1(path, source)
                cached = _GrokLegacyRead(signature, deltas, incomplete, self._delta(before))
            if _signature(path.stat()) == signature:
                return source, cached
        raise OSError("Grok legacy source changed during read")

    def _scan_one_grok_legacy_v1(
        self, path: Path, observed: str, read_result: _GrokLegacyRead | None
    ) -> tuple[list[UsageFact], SourceObservation | None, int]:
        before_file = self._counts()
        siblings = self._siblings(path)
        saved_file = self._receipt(path, siblings)
        if saved_file is not None:
            if read_result is not None:
                self._add_counts(tuple(-n for n in self._delta(before_file)))
            return [], None, saved_file
        source, snapshot = self._grok_legacy_snapshot(path, read_result)
        # Ownership preflight can have parsed this file before emission.
        # A later pinned legacy cycle no longer performs that preflight.
        if path not in self.failed_legacy:
            self._record(path, before_file, snapshot.incomplete)
            if self.inventory is not None and read_result is snapshot:
                self.records[self.index_keys[path]][1] = snapshot.counts
        generation = self.generation(source)
        owner = (opaque_key(self.secret, "grok-v1-session", path.parent.name), "legacy")
        facts = [
            UsageFact(
                source.source_key,
                generation,
                opaque_key(self.secret, "event", source.source_key, generation, offset),
                "grok",
                occurred,
                observed,
                model,
                total_only_tokens=delta,
                accounting="total_only_estimate",
                grok_v1_owner=owner,
            )
            for occurred, offset, delta, model in snapshot.deltas
        ]
        return facts, source, snapshot.incomplete

    # Frozen v1 Grok ownership table. Apply rows top to bottom.
    # "Backed" = committed owner, retained upsert, or evidence saved by prune.
    # A legacy source may be direct or nested, present or deleted. Its opaque
    # source-to-session mapping survives deletion. Before that mapping existed,
    # a detached opaque registration cannot be attributed to a session.
    #
    # Existing pin / legacy evidence           Unified input (after deduplication)
    #                                         absent    empty/partial   usage    all duplicate
    # backed unified AND legacy evidence       Hold      Hold            Hold     Hold
    # backed legacy, or mapped legacy upsert   L         L               L        L
    # backed unified, ambiguous linked legacy  Hold      Hold            Hold     Hold
    # backed unified, clear legacy history     U-        U-              U        U-
    # no backed pin; registered legacy usage   L+        L+              L+       L+
    # no backed pin; ambiguous linked legacy   ?L        ?L              ?L       ?L
    # no backed pin; possible unmatched usage  L+        ?L              ?L       ?L
    # no backed pin; unregistered or no usage   L+        L+/P            U+       L+
    #
    # L: select legacy, read it if present, pin using durable evidence.
    # L+: read legacy if present; pin only with the first committed legacy fact.
    # U: read unified and retain/restore its backed pin. U-: retain/restore it
    # without emitting facts. U+: read unified and pin with its first committed fact.
    # Hold: conflicting evidence; read neither, retain the existing pin, diagnose.
    # ?L: withhold unified, diagnose ambiguity, read legacy if present and pin
    # only with a committed fact. P: when no legacy file exists and ownership
    # is clear, emit valid rows from a partial unified file and pin with a fact.
    # Empty inputs never create a pin.
    # Unbacked legacy/unified pins and no pin follow the same evidence rows.
    # A historical missing/unreadable linked registration is ambiguous. For
    # unmatched keys, require retained/pruned usage. Only unowned unified sessions
    # with no creation clock or one at/before the last source observation can
    # match; newer sessions follow the clear row. Backed pins ignore unmatched
    # keys. Bare unmatched registrations never withhold another session.
    # With neither file present, retain all ledger evidence and defer resolution
    # until a file appears. The matrix test expands registration, direct/nested,
    # present/deleted, retained/pruned, pin, and unified input variants.
    def _grok_v1_ownership(
        self, legacy: list[Path], unified: list[Path], root: Path, host_root: Path
    ) -> tuple[dict[str, str | None], dict[Path, _GrokLegacyRead]]:
        state = getattr(self.generation, "__self__", None)
        index = getattr(state, "index_grok_v1_sources", None)
        if not callable(index):
            return {}, {}

        def source_key(path: Path) -> str:
            return opaque_key(self.secret, "source", "grok", str(self._resolved(path)))

        sessions = {
            path.parent.name: opaque_key(self.secret, "grok-v1-session", path.parent.name)
            for path in (*legacy, *unified)
        }
        paths_by_session: dict[str, list[Path]] = defaultdict(list)
        discovered = {}
        for kind, paths in (("legacy", legacy), ("unified", unified)):
            for path in paths:
                sid = path.parent.name
                discovered[source_key(path)] = (sessions[sid], kind)
                if kind == "legacy":
                    paths_by_session[sid].append(path)
        possible = {}
        for sid, session_key in sessions.items():
            for filename in ("updates.jsonl", "events.jsonl"):
                possible[source_key(root / sid / filename)] = (session_key, "legacy")
            possible[source_key(host_root / sid / "usage.json")] = (session_key, "unified")
        registered, missing_legacy, unmatched_cutoff = index(discovered, possible)

        # Only preflight legacy files when unified could otherwise compete.
        unified_by_session = {path.parent.name: path for path in unified}
        decisions: dict[str, str | None] = {}
        snapshots: dict[Path, _GrokLegacyRead] = {}
        for sid, session_key in sessions.items():
            backed = state.grok_v1_session_kind(session_key, persist=False)
            if backed == "conflict":
                decisions[sid] = backed
                continue
            if backed == "legacy":
                decisions[sid] = state.grok_v1_session_kind(session_key)
                continue
            ambiguous = session_key in missing_legacy
            legacy_usage = False
            if sid in unified_by_session:
                for path in paths_by_session[sid]:
                    if source_key(path) not in registered:
                        continue
                    try:
                        _, snapshot = self._grok_legacy_snapshot(path, None)
                    except (OSError, OverflowError, ValueError):
                        ambiguous = True
                        continue
                    snapshots[path] = snapshot
                    legacy_usage |= bool(snapshot.deltas)
                    ambiguous |= bool(snapshot.incomplete)
            if backed == "unified" and (legacy_usage or ambiguous):
                decisions[sid] = "conflict" if legacy_usage else "hold"
            elif backed == "unified":
                decisions[sid] = state.grok_v1_session_kind(session_key)
            elif legacy_usage:
                decisions[sid] = "legacy_candidate"
            elif ambiguous:
                decisions[sid] = "ambiguous"
            elif unmatched_cutoff is not None and sid in unified_by_session:
                created = self._grok_host_creation_time(unified_by_session[sid])
                if created is None:
                    decisions[sid] = "unattached_legacy_unknown_creation"
                elif created.timestamp() <= unmatched_cutoff:
                    decisions[sid] = "unattached_legacy_possible_match"
        return decisions, snapshots

    def _is_retired_v2_source(self, source_key: str) -> bool:
        is_retired = getattr(getattr(self.generation, "__self__", None), "is_retired", None)
        return bool(is_retired(source_key)) if callable(is_retired) else False

    def _validate_grok_host_rows(self, session: str, rows: list[dict[str, Any]], observed: str) -> None:
        dummy_key = "0" * 32
        for row in rows:
            turn_id = row["turn_id"]
            model = row["model"]
            fact = UsageFact(
                dummy_key,
                1,
                opaque_key(self.secret, "grok-turn", turn_id, model),
                "grok",
                row["occurred"],
                observed,
                model,
                input_tokens=row["input_tokens"],
                output_tokens=row["output_tokens"],
                cache_read_tokens=row["cache_read_tokens"],
                cache_creation_tokens=row["cache_creation_tokens"],
                request_count=1,
                service_tier=row["service_tier"],
                accounting="exact",
                portable_id=self._native_id("grokBuild", event_id=turn_id, model=model),
                session_pseudonym=opaque_key(self.secret, "session", "grok", session),
                request_status="succeeded",
            )
            if self.v2:
                ev = v2_event(fact)
                utc_hour(ev["t"])

    def _scan_grok(self, observed: str) -> tuple[list[UsageFact], list[SourceObservation], str]:
        self.failed_legacy = set()
        unified = self._grok_host_usage_files()
        root = self.home / ".grok/sessions"
        host_root = self.home / ".grok/agent-host/sessions"
        unified_sessions_on_disk = {path.parent.name for path in unified}
        plan = getattr(self.generation, "__self__", None) if self.v2 else None
        retired_sessions = getattr(plan, "retired_grok_sessions", set())
        candidate_dirs: list[Path] = []

        def remember_directory(directory: Path) -> None:
            if directory.name in unified_sessions_on_disk:
                candidate_dirs.append(directory)

        legacy_updates = self._files(
            "grok", root, name="updates.jsonl",
            on_directory=remember_directory if plan is not None and unified else None,
        )
        if self.v2:
            all_legacy = list(legacy_updates)
        else:
            legacy_events = self._files("grok", root, name="events.jsonl")
            updates_parents = {path.parent for path in legacy_updates}
            all_legacy = sorted(
                set(
                    legacy_updates
                    + [
                        path
                        for path in legacy_events
                        if path.parent not in updates_parents
                    ]
                )
            )

        legacy_sessions_on_disk: set[str] = set()
        for path in all_legacy:
            legacy_key = opaque_key(self.secret, "source", "grok", str(self._resolved(path)))
            if self.v2 and (
                self._is_retired_v2_source(legacy_key)
                or opaque_key(self.secret, "session", "grok", path.parent.name) in retired_sessions
            ):
                continue
            legacy_sessions_on_disk.add(path.parent.name)

        v1_session_kinds, legacy_reads = ({}, {}) if self.v2 else self._grok_v1_ownership(
            [*legacy_updates, *legacy_events], unified, root, host_root
        )
        reasons = {
            "conflict": "conflicting_usage_evidence",
            "ambiguous": "linked_legacy_registration_unavailable",
            "hold": "linked_legacy_registration_unavailable",
            "unattached_legacy_possible_match": "unattached_legacy_possible_match",
            "unattached_legacy_unknown_creation": "unattached_legacy_unknown_creation",
        }
        incomplete = 0
        for decision in v1_session_kinds.values():
            if decision in reasons:
                incomplete += 1
                reason = reasons[decision]
                self.grok_v1_withheld[reason] += 1
                logger.warning("withholding unified Grok v1 usage: %s", reason)
        parsed_unified: dict[Path, tuple[str, list[dict[str, Any]], bool]] = {}
        migrated: set[str] = set()
        failed_retired: set[str] = set()
        available_sessions: set[str] = set()
        reused_hosts = set()
        for path in unified:
            sid_hint = path.parent.name
            session_key = opaque_key(self.secret, "session", "grok", sid_hint) if self.v2 else None
            decision = v1_session_kinds.get(sid_hint)
            if decision in reasons:
                continue
            if decision in ("legacy", "legacy_candidate"):
                if sid_hint not in legacy_sessions_on_disk:
                    incomplete += 1
                continue
            try:
                before_file = self._counts()
                saved_file = self._receipt(path)
                if saved_file is None:
                    session, rows, file_complete = self._parse_grok_host_usage_raw(path)
                    self._record(path, before_file, (rows, file_complete))
                else:
                    session = path.parent.name
                    rows, file_complete = saved_file
                    reused_hosts.add(path)
                self._validate_grok_host_rows(session, rows, observed)
            except (ParserError, OSError, OverflowError, ValueError) as exc:
                incomplete += 1
                if session_key in retired_sessions:
                    failed_retired.add(session_key)
                self.recheck = True
                logger.warning("skipping unreadable Grok host usage file (%s)", type(exc).__name__)
                continue
            if not self.v2 and v1_session_kinds.get(session) == "unified":
                if file_complete and rows:
                    parsed_unified[path] = (session, rows, file_complete)
                else:
                    # Pinned unified source became empty or incomplete; mark incomplete and do not switch.
                    incomplete += 1
                continue
            if file_complete and rows:
                migrated.add(session)
                parsed_unified[path] = (session, rows, file_complete)
                if session_key is not None:
                    available_sessions.add(session_key)
            elif session_key in retired_sessions:
                continue
            elif session in legacy_sessions_on_disk:
                # Empty or incomplete unified file must not exclude an active legacy session.
                if not file_complete:
                    incomplete += 1
            else:
                parsed_unified[path] = (session, rows, file_complete)

        unavailable_retired = retired_sessions - available_sessions
        if unavailable_retired:
            logger.warning(
                "unified Grok usage unavailable for %d retired session(s); legacy usage stays retired",
                len(unavailable_retired),
            )
            incomplete += len(unavailable_retired - failed_retired)

        retired_by_session: dict[str, set[str]] = defaultdict(set)
        active_legacy: list[Path] = []
        for path in all_legacy:
            sid = path.parent.name
            legacy_key = opaque_key(self.secret, "source", "grok", str(self._resolved(path)))
            if self.v2 and (
                self._is_retired_v2_source(legacy_key)
                or opaque_key(self.secret, "session", "grok", sid) in retired_sessions
            ):
                continue
            if v1_session_kinds.get(sid) in ("conflict", "hold"):
                continue
            if v1_session_kinds.get(sid) == "unified":
                # Frozen v1 keeps unified-pinned sessions off legacy forever.
                if sid not in unified_sessions_on_disk:
                    incomplete += 1
                continue
            if self.v2 and sid in migrated:
                retired_by_session[sid].add(legacy_key)
            else:
                active_legacy.append(path)
        if self.v2:
            for sid in migrated:
                for filename in ("updates.jsonl", "events.jsonl"):
                    candidate = root / sid / filename
                    retired_by_session[sid].add(opaque_key(self.secret, "source", "grok", str(candidate.resolve())))

        if migrated and hasattr(plan, "grok_file_session"):
            plan.grok_file_session = lambda identity, secret=self.secret: opaque_key(
                secret, "session-file", "grok", identity
            )
            for directory in candidate_dirs:
                if directory.name not in migrated:
                    continue
                # The directory can outlive updates.jsonl. Match the exact
                # registered path key, including its nested parent components.
                key = opaque_key(self.secret, "source", "grok", str(directory.resolve() / "updates.jsonl"))
                if key in plan.locations:
                    retired_by_session[directory.name].add(key)

        candidate_files = list(parsed_unified.keys()) + active_legacy
        ordered_files: list[Path] = []
        if candidate_files:
            first_seen, ownership_ok = self._load_grok_first_seen()
            if not ownership_ok:
                incomplete += 1
                self.incomplete_sources["grok"] = self.incomplete_sources.get("grok", 0) + incomplete
                return [], [], "error"
            dirty = [False]
            ordered_files = sorted(
                candidate_files,
                # In v1, decide legacy fallback after unified turn deduplication.
                key=lambda path: (
                    not self.v2 and path not in parsed_unified,
                    self._grok_ownership_key(path, first_seen, dirty),
                ),
            )
            if dirty[0] and not self._save_grok_first_seen(first_seen):
                incomplete += 1
                self.incomplete_sources["grok"] = self.incomplete_sources.get("grok", 0) + incomplete
                return [], [], "error"

        facts: list[UsageFact] = []
        sources: list[SourceObservation] = []
        seen: set[str] = set()
        v1_unified_with_facts: set[str] = set()
        for path in ordered_files:
            if path in parsed_unified:
                session, rows, file_complete = parsed_unified[path]
                retires = tuple(sorted(retired_by_session.get(session, ()))) if (self.v2 and file_complete and rows) else ()
                try:
                    source, generation = self._registered("grok", path, complete=file_complete, retires=retires)
                except OSError:
                    self.recheck = True
                    incomplete += 1
                    continue
                if generation is None:
                    incomplete += 1
                    continue
                if self.v2 and self._rejected(source):
                    sources.append(source)
                    incomplete += int(not file_complete)
                    continue
                # New legacy siblings may require a fresh retirement even
                # when the unified file itself has not changed.
                if path in reused_hosts and list(retires) == self.prior.get("retire:" + source.source_key):
                    self.reused.add(source.source_key)
                self.records["retire:" + source.source_key] = retires
                session_pseudonym = self._session("grok", session, source)
                owner = None if self.v2 else (
                    opaque_key(self.secret, "grok-v1-session", session), "unified"
                )
                session_facts: list[UsageFact] = []
                for row in rows:
                    turn_id = row["turn_id"]
                    model = row["model"]
                    fact = UsageFact(
                        source.source_key,
                        generation,
                        opaque_key(self.secret, "grok-turn", turn_id, model),
                        "grok",
                        row["occurred"],
                        observed,
                        model,
                        input_tokens=row["input_tokens"],
                        output_tokens=row["output_tokens"],
                        cache_read_tokens=row["cache_read_tokens"],
                        cache_creation_tokens=row["cache_creation_tokens"],
                        request_count=1,
                        service_tier=row["service_tier"],
                        accounting="exact",
                        portable_id=self._native_id("grokBuild", event_id=turn_id, model=model),
                        session_pseudonym=session_pseudonym,
                        request_status="succeeded",
                        grok_v1_owner=owner,
                    )
                    if fact.event_key not in seen:
                        seen.add(fact.event_key)
                        session_facts.append(fact)
                facts.extend(session_facts)
                if not self.v2 and session_facts:
                    v1_unified_with_facts.add(session)
                sources.append(replace(
                    source, complete=file_complete,
                    grok_unified_session=session_pseudonym if self.v2 else None,
                ))
                if not file_complete:
                    incomplete += 1
            elif self.v2:
                legacy_facts, legacy_source, legacy_inc = self._scan_one_grok_legacy_v2(path, observed, seen)
                facts.extend(legacy_facts)
                if legacy_source is not None:
                    sources.append(legacy_source)
                incomplete += legacy_inc
            elif path.parent.name not in v1_unified_with_facts:
                try:
                    legacy_facts, legacy_source, legacy_inc = self._scan_one_grok_legacy_v1(
                        path, observed, legacy_reads.get(path)
                    )
                except OSError:
                    incomplete += 1
                    self.recheck = True
                    logger.warning("skipping unreadable or changing Grok v1 legacy source")
                    continue
                facts.extend(legacy_facts)
                if legacy_source is not None:
                    # This registration (or the first committed legacy fact)
                    # can change ownership preflight without changing a file.
                    if (path.parent.name in unified_sessions_on_disk
                            and v1_session_kinds.get(path.parent.name) != "legacy"):
                        self.recheck = True
                    sources.append(legacy_source)
                incomplete += legacy_inc

        self.incomplete_sources["grok"] = self.incomplete_sources.get("grok", 0) + incomplete
        if self.inventory is not None:
            self.records["winners"] = {f.event_key: f.source_key for f in facts if f.total_only_tokens is None}
        total_files = len(unified) + len(active_legacy)
        if self.v2:
            if not facts and self.omitted_total_only:
                status = "unsupported"
            elif sources:
                status = "ok"
            elif total_files:
                status = "error"
            else:
                status = "absent"
        else:
            status = "ok" if total_files else "absent"
        return facts, sources, status

    @staticmethod
    def _grok_summary_date(directory):
        descriptor = _open_regular(directory / "summary.json")
        if descriptor is None:
            return None, False
        try:
            with os.fdopen(descriptor, "rb") as handle:
                data = handle.read(GROK_METADATA_BYTES + 1)
                value = json.loads(data) if len(data) <= GROK_METADATA_BYTES else None
            if not isinstance(value, dict):
                return None, False
            created = value.get("created_at")
            date = _iso_datetime(created).timestamp() if isinstance(created, str) else None
            parent = value.get("parent_session_id")
            return date, isinstance(parent, str) and bool(parent.strip())
        except (OSError, ValueError, OverflowError, RecursionError):
            return None, False

    def _grok_native(self, obj, params, source, generation, offset, observed, fallback, earliest=None):
        update = params.get("update")
        if not isinstance(update, dict) or update.get("sessionUpdate") != "turn_completed":
            return
        counts = update.get("usage")
        rows = counts.get("modelUsage") if isinstance(counts, dict) else None
        failed = not isinstance(counts, dict) and update.get("stop_reason") == "error"
        if not isinstance(counts, dict) and not failed:
            return
        native_models = isinstance(rows, dict) and bool(rows)
        meta = params.get("_meta")
        meta = meta if isinstance(meta, dict) else {}
        raw_ms, raw_date = meta.get("agentTimestampMs"), obj.get("timestamp")
        if raw_ms is not None:
            try:
                epoch = float(raw_ms) / 1000
            except (TypeError, ValueError):
                epoch = None
        else:
            epoch = None
        if epoch is None:
            if isinstance(raw_date, str):
                epoch = _iso_datetime(raw_date).timestamp()
            elif isinstance(raw_date, (int, float)):
                epoch = float(raw_date) / (1000 if raw_date > 100_000_000_000 else 1)
            else:
                self.skipped_events += 1
                return
        occurred = timestamp(epoch)
        if earliest is not None and epoch < earliest:
            self.inherited_events += 1
            return
        native = meta.get("eventId")
        native = native.strip() if isinstance(native, str) else None
        if not native_models:
            rows = {fallback: counts or {}}
        for model, row in rows.items():
            if not model or not isinstance(row, dict) or not self._valid_event_text(model, meta.get("eventId")):
                continue
            prompt = _int(row.get("inputTokens"))
            read = min(prompt, _int(row.get("cachedReadTokens")))
            write = min(prompt - read, _int(row.get("cacheCreationTokens")))
            output = _int(row.get("outputTokens"))
            if prompt or output or failed:
                yield UsageFact(
                    source.source_key, generation,
                    opaque_key(self.secret, "grok-turn", native, model) if native else
                    opaque_key(self.secret, "event", source.source_key, generation, offset, model),
                    "grok", occurred, observed, self._bounded_text(model, 128),
                    input_tokens=prompt - read - write, output_tokens=output,
                    cache_read_tokens=read, cache_creation_tokens=write,
                    portable_id=self._native_id("grokBuild", event_id=native, model=model) if native_models else None,
                    session_pseudonym=self._session("grok", params.get("sessionId"), source),
                    request_status="failed" if failed else "succeeded",
                )

    def _grok_timeline(self, directory: Path) -> list[tuple[float, str]]:
        path = directory / "events.jsonl"
        if not path.is_file() or path.is_symlink():
            return []
        changes: list[tuple[float, str]] = []
        for _, obj in _jsonl(path):
            model = obj.get("model_id") or obj.get("modelId") or obj.get("current_model_id") or obj.get("currentModelId")
            if not isinstance(model, str) or not model:
                continue
            raw_date = obj.get("ts") or obj.get("timestamp") or obj.get("createdAt")
            try:
                if isinstance(raw_date, (int, float)):
                    epoch = float(raw_date) / (1000 if float(raw_date) > 10_000_000_000 else 1)
                elif isinstance(raw_date, str):
                    epoch = _iso_datetime(raw_date).timestamp()
                else:
                    continue
                changes.append((epoch, model))
            except ValueError:
                continue
        return sorted(changes)

    @staticmethod
    def _grok_model_at(epoch: float, timeline: list[tuple[float, str]], fallback: str) -> str:
        if not timeline:
            return fallback
        index = bisect_right(timeline, epoch, key=lambda row: row[0])
        return timeline[max(0, index - 1)][1]

    @staticmethod
    def _grok_session_model(directory: Path) -> str | None:
        for filename, keys in (
            ("summary.json", ("current_model_id", "currentModelId", "model_id", "modelId")),
            ("signals.json", ("primaryModelId", "primary_model_id", "current_model_id", "currentModelId")),
        ):
            path = directory / filename
            if not path.is_file() or path.is_symlink():
                continue
            try:
                descriptor = _open_regular(path)
                if descriptor is None:
                    continue
                with os.fdopen(descriptor, "rb") as handle:
                    data = handle.read(GROK_METADATA_BYTES + 1)
                value = json.loads(data) if len(data) <= GROK_METADATA_BYTES else None
            except (OSError, ValueError, UnicodeDecodeError, RecursionError):
                continue
            if not isinstance(value, dict):
                continue
            for key in keys:
                if isinstance(value.get(key), str) and value[key]:
                    return value[key]
            models = value.get("modelsUsed")
            if isinstance(models, list):
                for model in models:
                    if isinstance(model, str) and model:
                        return model
        return None

    def _scan_antigravity(self, observed: str) -> tuple[list[UsageFact], list[SourceObservation], str]:
        roots = [
            self.home / ".gemini/antigravity/conversations",
            self.home / ".gemini/antigravity-cli/conversations",
            self.home / ".gemini/antigravity-ide/conversations",
        ]
        files = sorted({path for root in roots for path in self._files("antigravity", root, suffix=".db")})
        pb_exists = any(self._files("antigravity", root, suffix=".pb") for root in roots)
        if not self.incomplete_sources.get("antigravity"):
            self.antigravity_cache.prune(set(files))
        facts: list[UsageFact] = []
        sources: list[SourceObservation] = []
        incomplete = 0
        for path in files:
            before_file = self._counts()
            wal = path.with_name(path.name + "-wal")
            saved_file = self._receipt(path, list(self.inventory[wal]) if self.inventory and wal in self.inventory else None)
            if saved_file is not None:
                incomplete += saved_file
                continue
            try:
                rows = self._antigravity_rows(path)
            except (OSError, sqlite3.Error) as error:
                incomplete += 1
                self.recheck = True
                logger.warning("skipping unreadable AntiGravity database (%s)", type(error).__name__)
                continue
            complete = True
            decoded_rows = []
            for row_index, decoded in rows:
                if decoded is None:
                    self.skipped_events += 1
                    complete = False
                    continue
                if not any((decoded["input"], decoded["output"], decoded["cache"])):
                    continue
                decoded_rows.append((row_index, decoded))
            if not complete and not decoded_rows:
                incomplete += 1
                continue
            try:
                source, generation = self._registered("antigravity", path, complete=complete)
            except OSError:
                self.recheck = True
                incomplete += 1
                continue
            if generation is None:
                incomplete += 1
                continue
            turns = {}
            for row_index, decoded in decoded_rows:
                native = decoded["request_id"] or row_index
                try:
                    fact = UsageFact(
                        source.source_key, generation,
                        opaque_key(self.secret, "antigravity-event", source.source_key, generation, native),
                        "antigravity", timestamp(decoded["epoch"]), observed,
                        self._bounded_text(decoded["model"] or "antigravity-default", 128),
                        input_tokens=decoded["input"], output_tokens=decoded["output"],
                        cache_read_tokens=decoded["cache"],
                        reasoning_tokens=0 if self.v2 else decoded["reasoning"],
                        tool_tokens=0 if self.v2 else decoded["tool"],
                        accounting="exact", parser_version=4,
                        session_pseudonym=self._session("antigravity", None, source) if self.v2 else None,
                    )
                except (ValueError, OSError, OverflowError):
                    self.skipped_events += 1
                    complete = False
                    continue
                turns[native] = fact
            facts.extend(turns.values())
            sources.append(replace(source, complete=complete))
            incomplete += not complete
            self._record(path, before_file, int(not complete))
        self.incomplete_sources["antigravity"] = self.incomplete_sources.get("antigravity", 0) + incomplete
        status = "ok" if sources or len(files) > incomplete else "error" if files else "unsupported" if pb_exists else "absent"
        return facts, sources, status

    def _antigravity_rows(self, path):
        fingerprint = _database_fingerprint(path)
        cached = self.antigravity_cache.get(path, fingerprint)
        if cached is not None:
            return cached
        with _antigravity_snapshot(path, self.state_directory, fingerprint) as (snapshot, options):
            rows = self._read_antigravity_snapshot(snapshot, options)
        if not (fingerprint[1] and fingerprint[1][2]) and _database_fingerprint(path) != fingerprint:
            raise OSError("AntiGravity database changed during immutable read")
        self.antigravity_cache.put(path, fingerprint, rows)
        return rows

    @staticmethod
    def _read_antigravity_snapshot(path, options):
        uri = f"file:{quote(str(path), safe='/')}?{options}"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            base = None
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('trajectory_metadata_blob','steps')"
            )}
            if "trajectory_metadata_blob" in tables:
                row = connection.execute("SELECT data FROM trajectory_metadata_blob ORDER BY id LIMIT 1").fetchone()
                if row and isinstance(row[0], bytes):
                    base = _protobuf_timestamp(_message(row[0], 2), positive=True)
            dates, ambiguous = {}, set()
            if "steps" in tables:
                for (blob,) in connection.execute("SELECT metadata FROM steps"):
                    if not isinstance(blob, bytes):
                        continue
                    key = _message(blob, 12), _message(_message(blob, 9), 7)
                    date = _protobuf_timestamp(_message(blob, 1), positive=True)
                    if not all(key) or date is None:
                        continue
                    if key in dates and dates[key] != date:
                        ambiguous.add(key)
                    dates[key] = date
            step_dates = {key: value for key, value in dates.items() if key not in ambiguous}
            return [(idx, _decode_antigravity_turn(blob, base=base, step_dates=step_dates)
                     if isinstance(blob, bytes) else None)
                    for idx, blob in connection.execute("SELECT idx, data FROM gen_metadata ORDER BY idx")]


def _read_varint(data: bytes, index: int) -> tuple[int, int] | None:
    value = 0
    shift = 0
    while index < len(data) and shift < 64:
        byte = data[index]
        index += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, index
        shift += 7
    return None


def _fields(data: bytes, field_number: int, wire_type: int) -> list[bytes | int]:
    values: list[bytes | int] = []
    index = 0
    while index < len(data):
        tag = _read_varint(data, index)
        if tag is None or tag[0] == 0:
            break
        key, index = tag
        number, wire = key >> 3, key & 7
        if wire == 0:
            decoded = _read_varint(data, index)
            if decoded is None:
                break
            value, index = decoded
            if number == field_number and wire == wire_type:
                values.append(value)
        elif wire == 1:
            if index + 8 > len(data):
                break
            index += 8
        elif wire == 2:
            decoded = _read_varint(data, index)
            if decoded is None:
                break
            length, index = decoded
            end = index + length
            if end > len(data):
                break
            if number == field_number and wire == wire_type:
                values.append(data[index:end])
            index = end
        elif wire == 5:
            if index + 4 > len(data):
                break
            index += 4
        else:
            break
    return values


def _message(data: bytes, number: int) -> bytes:
    values = _fields(data, number, 2)
    return values[0] if values and isinstance(values[0], bytes) else b""


def _varint(data: bytes, number: int) -> int:
    values = _fields(data, number, 0)
    return int(values[0]) if values and isinstance(values[0], int) else 0


def _string(data: bytes, number: int) -> str | None:
    payload = _message(data, number)
    try:
        value = payload.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    return value or None


def _metadata(data: bytes, number: int, wanted: str) -> str | None:
    for raw in _fields(data, number, 2):
        if isinstance(raw, bytes) and _string(raw, 1) == wanted:
            return _string(raw, 2)
    return None


def _protobuf_timestamp(block, *, positive=False):
    seconds = _fields(block, 1, 0)
    nanos = _varint(block, 2)
    if not seconds or (positive and seconds[0] == 0) or nanos >= 1_000_000_000:
        return None
    return seconds[0] + nanos / 1_000_000_000


def _decode_antigravity_turn(blob: bytes, *, base=None, step_dates=None) -> dict[str, Any] | None:
    outer = _message(blob, 1)
    if not outer:
        return None
    usage = _message(outer, 4)
    system = _message(outer, 9)
    time_block = _message(system, 4)
    prompt, output, cache = (_varint(usage, number) for number in (2, 3, 5))
    reasoning, tool = _varint(usage, 9), _varint(usage, 10)
    if not output:
        # In v1 an explicit output retains the provider's detail fields.
        # When those details supply output, store them only in output.
        output = reasoning + tool
        reasoning = tool = 0
    epoch = _protobuf_timestamp(time_block)
    if epoch is None and step_dates:
        epoch = step_dates.get((_message(blob, 4), _message(usage, 7)))
    relative = _fields(system, 10, 2)
    if epoch is None and base is not None and relative:
        epoch = base + _varint(relative[0], 1) / 1000
    if epoch is None and any((prompt, output, cache)):
        return None
    return {
        "input": prompt, "output": output, "cache": cache, "reasoning": reasoning, "tool": tool,
        "request_id": _string(usage, 11), "epoch": epoch,
        "model": _string(outer, 21) or _string(outer, 19) or _metadata(outer, 20, "model_enum"),
    }
