# VibeBar Sync protocol v1 draft

> Frozen. Limited compatibility for existing enrollments.


This document defines the cross-platform semantic contract for Probe, Core,
relay, iOS, and Web implementations. Cryptographic framing must use reviewed
libraries and shared golden vectors.

## 1. Identifiers and scopes

- `workspace_id`: random UUID and the hard tenant boundary.
- `device_id`: random UUID, unique within a workspace.
- `stream`: one of `ingest`, `control`, or `view`.
- `sequence`: positive monotonic 63-bit integer per
  `(workspace_id, producer_id, stream)`.
- `core_epoch`: positive monotonic integer identifying the active Core lease.
- `key_id`: opaque identifier for the expected recipient key.

No identifier is reused across workspaces. Human aliases remain encrypted.

## 2. Relay authentication and authorization

Each device has an independent random 256-bit bearer credential. The relay
stores only its hash and resolves an immutable authorization record:

```json
{
  "workspace_id": "11111111-1111-4111-8111-111111111111",
  "device_id": "22222222-2222-4222-8222-222222222222",
  "role": "probe",
  "status": "active"
}
```

Roles grant only these data-plane capabilities:

| Role | Publish | Consume |
| --- | --- | --- |
| `probe` | own `ingest`; own control ACK status through ingest | own `control` |
| `core` | `control`, `view` | workspace `ingest` |
| `view` | own cursor/ACK only | recipient-addressed `view` |

The workspace in the URL, credential record, producer record, and database row
must match. A mismatch returns an authorization error without revealing whether
the other workspace exists.

## 3. Opaque envelope

Relay-visible envelope fields are allowlisted:

```json
{
  "protocol_version": 1,
  "minimum_consumer_version": 1,
  "workspace_id": "11111111-1111-4111-8111-111111111111",
  "stream": "ingest",
  "producer_id": "22222222-2222-4222-8222-222222222222",
  "sequence": 41,
  "core_epoch": 1,
  "key_id": "ingest-epoch-1",
  "created_at": "2026-08-03T06:01:00Z",
  "expires_at": "2027-08-04T06:01:00Z",
  "ephemeral_public_key": "base64-uncompressed-p256-public-key",
  "nonce": "base64-12-bytes",
  "ciphertext": "base64-ciphertext-and-tag",
  "signing_public_key": "base64-uncompressed-p256-public-key",
  "signature": "base64-64-bytes",
  "recipients": []
}
```

`recipients` is empty for `ingest` and `control`, which have one expected key.
For `view`, it contains only random recipient device/key IDs and wrapped content
keys. Provider, tool, model, hostname, alias, account, and usage values never
appear in this envelope.

The signature covers canonical JSON of every envelope field except `signature`.
Consumers reject unsupported required versions, unexpected fields, invalid
signatures, wrong workspace/producer/stream/epoch/key, rollback, admission expiry,
oversize, and clock skew.

The encryption key is derived from an ephemeral P-256 ECDH exchange with the
Core recipient key using HKDF-SHA256. The salt is the UTF-8 bytes
`VibeBar Sync Protocol v1` followed by NUL. The HKDF info is:

```text
vibebar/envelope/v1 NUL
stream NUL workspace_id NUL producer_id NUL sequence_u64_be
```

AES-256-GCM uses a random 12-byte nonce. Its associated data is deterministic
JSON of the protected header (all envelope fields through
`signing_public_key`, excluding `ciphertext` and `signature`). Ciphertext
contains the 16-byte GCM tag. The producer then signs deterministic JSON of
the complete envelope excluding only `signature` using P-256 ECDSA/SHA-256;
the signature is fixed-width `r || s`, 32 bytes each.

Deterministic JSON v1 accepts objects, arrays, strings, integers, booleans, and
null only; floats are forbidden. Object keys are sorted lexicographically,
UTF-8 is emitted without ASCII escaping, and no insignificant whitespace is
present. All protocol-generated strings use their documented normalized form.

## 4. Ingest payload

The decrypted body is an allowlisted deterministic object:

```json
{
  "schema": 1,
  "workspace_id": "11111111-1111-4111-8111-111111111111",
  "producer_id": "22222222-2222-4222-8222-222222222222",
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
      "source_key": "sssssssssssssssssssssssssssssssssssssssssss",
      "source_generation": 3,
      "event_key": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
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
    "backlog_batches": 1,
    "applied_control_sequence": 0,
    "sources": {
      "antigravity": "absent",
      "claude": "absent",
      "codex": "ok",
      "grok": "absent"
    }
  }
}
```

All example values are synthetic. There is no generic metadata map or free-form
diagnostic field.

## 5. Operations

- `usage_upsert`: insert or replace by `(workspace_id, producer_id, event_key)`.
- `source_reset`: advance a source generation after truncation, replacement,
  or parser migration.

`source_removed` and standalone `probe_status` operations are reserved for a
future schema version; v1 carries allowlisted source health in the batch status.

Negative token deltas are never facts. They trigger generation review/reset.
Token integers are non-negative and bounded. The probe does not send final USD;
Core applies its current shared pricing table.

## 6. Planned control payload

The first thin slice does not yet apply control messages. The planned messages
are Core-signed, targeted to one probe, monotonic, expiring,
and idempotent. Initial commands are `pause`, `resume`, `set_retention`,
`purge_before`, `purge_all`, `rotate_ingest_recipient`, and `revoke`.

A destructive command remains pending until a later signed probe status reports
its sequence. Relay delivery or ACK alone is not completion evidence.

## 7. View snapshot payload

Core publishes a versioned checkpoint plus optional deltas:

- workspace and Core epoch;
- generated-at and data-through timestamps;
- per-machine freshness/status;
- source-aware aggregate usage and cost inputs;
- no raw provider responses, paths, transcripts, credentials, or account IDs.

The body is encrypted once with a random content key. That content key is
wrapped separately for each approved view recipient. A view client accepts only
snapshots signed by the active Core key and containing its recipient slot.

## 8. Relay routes

The shared HTTP contract is rooted at:

```text
/v1/workspaces/{workspace_id}/streams/{stream}/batches
/v1/workspaces/{workspace_id}/streams/{stream}/acks
/v1/workspaces/{workspace_id}/status
```

List responses use an opaque workspace/consumer-scoped cursor. ACK updates only
that consumer's progress and never deletes shared data. Cursor completion plus
the post-ACK grace period drives garbage collection; `expires_at` is only an
upload-admission deadline.

## 9. Enrollment

Enrollment grants are single-use, short-lived, workspace-scoped, role-scoped,
and bound to the expected Core epoch. They resolve to relay service identity,
protocol range, workspace ID, a scoped device credential, and the appropriate
recipient/signing keys.

Probe enrollment never grants view access. View enrollment never grants ingest
access. Relay login alone never supplies an E2E private key.

## 10. Accounting semantics

- `exact`: source exposes per-request counters.
- `cumulative_delta`: non-negative delta between cumulative records.
- `inferred`: classification is a documented fallback.
- `total_only_estimate`: only total tokens are available.

Detailed token fields and `total_only` are mutually exclusive for one fact, so
aggregation cannot double-count a provider total.

## 11. Conformance requirements

Implementations share golden fixtures for deterministic JSON, P-256 recipient
agreement, HKDF-SHA256 context binding, AES-256-GCM, P-256 ECDSA signature,
wrong-workspace rejection, wrong-role rejection, per-consumer cursors, replay,
expiry, key rotation, and payload privacy allowlists.


## Following Core key rotation

Enrolled probes with both a control token and a Control API origin poll that
API over TLS. The default `core_key_refresh_seconds` is 300. The credential
file stores the control token with mode 0600. A successful rotation
atomically rewrites the probe configuration and requeues retained facts for
the new Core while preserving existing outbox sequence numbers and bytes.
Without both settings, an existing probe continues using its configured key.

The systemd units keep `/etc/vibebar-probe` writable so this atomic rewrite
works with `ProtectSystem=strict`. This exception also covers named profiles.
