from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


MAX_SAFE_INTEGER = 9_007_199_254_740_991
TOOLS = {"codex", "claude", "antigravity", "grok"}
ACCOUNTING = {"exact", "cumulative_delta", "inferred", "total_only_estimate"}


@dataclass(frozen=True, slots=True)
class UsageFact:
    source_key: str
    source_generation: int
    event_key: str
    tool: str
    occurred_at: str
    observed_at: str
    model: str | None
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_creation_tokens: int = 0
    reasoning_tokens: int = 0
    tool_tokens: int = 0
    total_only_tokens: int | None = None
    request_count: int = 1
    service_tier: str | None = None
    accounting: str = "exact"
    parser_version: int = 1
    portable_id: str | None = None
    session_pseudonym: str | None = None
    cache_creation_1h_tokens: int = 0
    request_status: str | None = None
    # Local ledger metadata, omitted by operation().
    grok_v1_owner: tuple[str, str] | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        token_counts = (
            self.input_tokens,
            self.output_tokens,
            self.cache_read_tokens,
            self.cache_creation_tokens,
            self.reasoning_tokens,
            self.tool_tokens,
        )
        counts = token_counts + (self.request_count,)
        if self.tool not in TOOLS or self.accounting not in ACCOUNTING:
            raise ValueError("unsupported usage fact kind")
        if not all(isinstance(value, int) and 0 <= value <= MAX_SAFE_INTEGER for value in counts):
            raise ValueError("usage counters must be non-negative safe integers")
        if sum(token_counts) > MAX_SAFE_INTEGER:
            raise ValueError("component token total must be a safe integer")
        if self.total_only_tokens is not None:
            if not isinstance(self.total_only_tokens, int) or not (
                0 <= self.total_only_tokens <= MAX_SAFE_INTEGER
            ):
                raise ValueError("total-only counter must be a non-negative safe integer")
            if any(token_counts):
                raise ValueError("total-only usage cannot include component token counters")
        if self.model is not None and len(self.model) > 128:
            raise ValueError("model name is too long")
        if self.service_tier is not None and len(self.service_tier) > 64:
            raise ValueError("service tier is too long")
        if not 1 <= self.source_generation < 2**31 or not 1 <= self.parser_version < 2**31:
            raise ValueError("invalid usage fact version")
        for value in (self.source_key, self.event_key):
            if not 32 <= len(value) <= 96 or not all(
                character.isalnum() or character in "_-" for character in value
            ):
                raise ValueError("invalid opaque usage key")

    def operation(self) -> dict[str, Any]:
        return {
            "op": "usage_upsert",
            "source_key": self.source_key,
            "source_generation": self.source_generation,
            "event_key": self.event_key,
            "tool": self.tool,
            "occurred_at": self.occurred_at,
            "observed_at": self.observed_at,
            "model": self.model,
            "tokens": {
                "input": self.input_tokens,
                "output": self.output_tokens,
                "cache_read": self.cache_read_tokens,
                "cache_creation": self.cache_creation_tokens,
                "reasoning": self.reasoning_tokens,
                "tool": self.tool_tokens,
                "total_only": self.total_only_tokens,
            },
            "request_count": self.request_count,
            "service_tier": self.service_tier,
            "accounting": self.accounting,
            "parser_version": self.parser_version,
        }


@dataclass(frozen=True, slots=True)
class SourceObservation:
    tool: str
    path: str
    source_key: str
    file_identity: str
    size: int
    complete: bool = True
    duplicate_digest: str | None = None
    retires: tuple[str, ...] = ()
    grok_legacy_session: str | None = None
    grok_unified_session: str | None = None


@dataclass(frozen=True)
class ScanResult:
    facts: tuple[UsageFact, ...]
    sources: tuple[SourceObservation, ...]
    statuses: dict[str, str]
    skipped_events: int = 0
    truncated_fields: int = 0
    inherited_events: int = 0
    incomplete_sources: dict[str, int] = field(default_factory=dict)
    omitted_total_only: int = 0
    oversized_non_usage: int = 0
    quarantined_rows: dict[str, int] = field(default_factory=dict)
    grok_v1_withheld: dict[str, int] = field(default_factory=dict)
