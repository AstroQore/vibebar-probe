# VibeBar Probe protocol v1 draft

This document defines the semantic contract. Cryptographic framing must use a
reviewed HPKE/signature implementation and cross-language test vectors; do not
invent a bespoke cipher construction from this prose.

## 1. Compatibility

Every envelope carries:

- `protocol_version`;
- `minimum_consumer_version`;
- random `probe_id`;
- monotonic `sequence`;
- creation and expiry timestamps;
- encrypted body;
- probe signature over the canonical envelope bytes.

Consumers reject unknown required fields, unsupported minimum versions,
invalid signatures, expired enrollment material, sequence rollback, oversized
batches, and timestamps outside configured skew limits.

## 2. Enrollment

The Vibe Bar host creates a single-use, short-lived enrollment token containing
or resolving to:

- collector-group identifier;
- host encryption recipient/public key;
- relay endpoint and pinned logical service identity;
- scoped enrollment authorization;
- protocol compatibility range.

The probe returns its random identity, signing public key, supported parser
versions, platform, and encrypted human-readable alias. No hostname is needed
in relay-visible metadata.

## 3. Encrypted body

The decrypted batch is a deterministic structure equivalent to:

```json
{
  "schema": 1,
  "probe": {
    "alias": "build server",
    "version": "0.1.0",
    "platform": "linux-x86_64",
    "timezone": "Etc/UTC"
  },
  "previous_sequence": 40,
  "operations": [
    {
      "op": "usage_upsert",
      "source_key": "keyed-opaque-id",
      "source_generation": 3,
      "event_key": "keyed-opaque-id",
      "tool": "codex",
      "occurred_at": "2026-08-03T06:00:00Z",
      "observed_at": "2026-08-03T06:01:00Z",
      "model": "example-model",
      "tokens": {
        "input": 120,
        "output": 30,
        "cache_read": 80,
        "cache_creation": 0,
        "reasoning": 0,
        "tool": 0,
        "total_only": null
      },
      "request_count": 1,
      "service_tier": "standard",
      "accounting": "cumulative_delta",
      "parser_version": 1
    }
  ],
  "status": {
    "last_scan_at": "2026-08-03T06:01:00Z",
    "backlog_batches": 0,
    "clock_offset_ms": 12,
    "applied_control_sequence": 7
  }
}
```

The example values are synthetic.

## 4. Operations

### `usage_upsert`

Insert or replace one normalized fact by `(probe_id, event_key)`. Replaying the
same operation cannot increase totals.

### `source_reset`

Declare that a source advanced to a new generation after truncation,
replacement, or parser migration. Facts from earlier generations remain
auditable but are excluded from current aggregation once the reset commits.

### `source_removed`

Mark a previously visible source absent after a reconciliation grace period.
Rotation does not immediately erase historical facts.

### `probe_status`

Report health without usage: parser errors by non-sensitive code, last scan,
backlog, disk pressure, clock drift, and supported source versions. Error text
must pass an allowlist and must never include file paths or source lines.

## 5. Accounting semantics

- `exact`: provider record exposes per-request counters.
- `cumulative_delta`: tokens are a non-negative delta between consecutive
  cumulative records in one source.
- `inferred`: some classification such as model or tier is a documented
  fallback.
- `total_only_estimate`: source exposes only a total token counter; input/output
  split and resulting price are approximate.

Negative deltas are never uploaded as facts. They cause a source-generation
review/reset. Integer fields are non-negative and bounded.

## 6. Privacy schema

The serializer is an allowlist. There is deliberately no generic metadata map,
free-form diagnostic string, path, cwd, git branch, email, account ID, session
ID, message text, provider response, or credential field.

Identifiers are keyed hashes. The relay must not be able to dictionary-attack
plain session IDs or correlate the same source across unrelated collector
groups.

## 7. Relay operations

Conceptual endpoints:

- upload an authenticated opaque batch;
- list/download batches after a host cursor;
- acknowledge host import without changing probe upload idempotency;
- upload/download opaque signed control messages;
- revoke a probe and delete expired ciphertext.

Exact HTTP routes are deployment-specific; conformance is defined by behavior
and test vectors, not a particular cloud vendor.

## 8. Control messages

Host-to-probe commands are signed, monotonic, expiring, and idempotent:

- `pause`, `resume`;
- `set_retention`;
- `purge_before`, `purge_all`;
- `rotate_recipient`;
- `revoke`.

A destructive command is not considered complete until Vibe Bar receives a
later probe status containing the applied control sequence. Relay acceptance
alone is not proof of remote deletion.
