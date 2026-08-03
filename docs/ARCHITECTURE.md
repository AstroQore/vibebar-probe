# VibeBar distributed architecture

## 1. Product boundary

Remote usage is organized by a **workspace**. A workspace is the tenant,
authorization, encryption, retention, and deduplication boundary. Relay rows,
device credentials, cursors, keys, and encrypted streams from two workspaces
must never be interchangeable.

Each workspace has four kinds of principals:

- an account owner, represented by a future hosted account or a self-hosted
  administrator;
- one active **Core Vibe Bar** controller, which pairs probes, decrypts usage,
  owns the canonical usage ledger, and publishes derived state;
- zero or more **probes**, which observe one machine and publish usage batches;
- zero or more **view clients**, including macOS companions, iOS apps, and Web
  sessions, which consume Core-published snapshots and never race the Core for
  probe-ingest cursors.

`workspace_id` is a random identifier. Human email, hostname, provider account,
and machine alias are not relay-visible routing keys.

## 2. System shape

```mermaid
flowchart LR
    subgraph W1["Workspace A"]
        P1["Probe A"] -->|"encrypted ingest"| R["Opaque relay"]
        P2["Probe B"] -->|"encrypted ingest"| R
        R -->|"ingest stream"| C1["Core Vibe Bar A"]
        C1 -->|"encrypted control"| R
        R --> P1
        R --> P2
        C1 -->|"encrypted view snapshots"| R
        R --> I1["iOS A"]
        R --> B1["Web A"]
    end
    subgraph W2["Workspace B"]
        P3["Probe C"] -->|"separate credentials and rows"| R
        R --> C2["Core Vibe Bar B"]
    end
```

All device traffic is outbound HTTPS. Neither probes nor Core Vibe Bar require
an inbound public port. The relay authenticates and routes opaque envelopes but
cannot decrypt usage or view snapshots.

## 3. Three independent streams

### 3.1 Probe ingest

A probe signs and encrypts normalized usage facts to the current Core ingest
recipient key. Core imports them into a workspace-scoped event ledger. Replay is
idempotent by `(workspace_id, producer_id, stream, sequence)` and then again by
the encrypted event key.

### 3.2 Core control

Core sends signed, encrypted commands to one probe. The probe applies commands
monotonically and reports the applied control sequence in its next ingest
status. Relay acceptance alone never proves a purge or revocation completed.

### 3.3 Core view state

Core publishes compacted, derived snapshots for registered view clients. A
snapshot contains no raw transcript or credential data and is distinct from
probe ingest. Each view device has its own cursor and recipient key slot. iOS
stores its private key in Keychain; Web uses WebCrypto and an approved browser
key store. Revoking a view device stops future key slots without rotating probe
identities.

This stream allows a sleeping Core Mac to leave the latest encrypted dashboard
state available to iOS and Web while retaining Core as the single aggregation
authority.

## 4. Relay trust boundary

The relay stores only random workspace/device identifiers, stream type,
sequence, receive/expiry timestamps, recipient key identifiers, and opaque
ciphertext envelopes. It enforces:

- a device credential bound to one workspace and role;
- path workspace equality with the authenticated credential;
- role-specific publish/consume permissions;
- idempotency scoped by workspace, producer, stream, and sequence;
- independent consumer cursors and acknowledgements;
- size, rate, retention, and clock-skew limits;
- administrative audit events without Authorization headers or payload bodies.

Acknowledging a batch records progress for that consumer. It never globally
deletes a row that another Core or view client might still need. Expiry and
workspace retention perform garbage collection.

## 5. Core ownership and failover

Version 1 permits one active Core lease per workspace. A replacement Core must
be explicitly promoted by the workspace owner, increments `core_epoch`, and
creates a new ingest recipient key. Probes accept a signed rotation command and
then encrypt new batches to that epoch. Old ciphertext remains readable only by
the retired Core key until it is consumed and cursor-aware garbage collection
completes, or it is deliberately migrated. Envelope expiry is an upload-
admission bound, not a deletion timer.

Two Core installations can be registered, but only the active epoch may publish
control or authoritative view snapshots. This prevents split-brain totals.

## 6. Probe data plane

The probe parses only configured roots using an allowlist. Initial sources are:

| Tool | Local source | Accounting strategy |
| --- | --- | --- |
| Codex CLI | `.codex/sessions/**/*.jsonl` | Delta cumulative token counters |
| Claude Code | `.claude/projects/**/*.jsonl` | Deduplicated assistant-message usage |
| AntiGravity CLI | `.gemini/antigravity-cli/conversations/*.db` | Read-only SQLite metadata decode |
| Grok CLI | `.grok/sessions/**/updates.jsonl` | Delta cumulative total-token counters |

The probe never reads provider credential files and never calls provider APIs.
It emits normalized facts without transcript text, paths, cwd, branch, email,
provider account IDs, session IDs, cookies, or tokens.

## 7. Core usage ledger

Local and remote parsers converge on one source-aware fact model. The canonical
key includes workspace, producer, source generation, and event ID. Daily totals
are materialized views, not the source of truth. This is required because the
existing `(tool, day)` max-merge cache cannot represent multiple machines
without under-counting or replay double-counting.

Provider quota remains account-wide. Machine filters affect usage, token, cost,
model, heatmap, and activity surfaces only. An offline probe retains its last
known data and is marked stale; it is never rendered as a fresh zero.

## 8. Enrollment and keys

1. Core creates or joins a workspace and holds the owner/controller identity.
2. Core requests a short-lived, single-use probe enrollment grant scoped to
   that workspace.
3. The probe creates a random device ID and P-256 signing key.
4. Enrollment binds the probe credential, signing key, and Core ingest
   recipient key to one workspace and `core_epoch`.
5. Machine alias and parser inventory travel only inside encrypted payloads.

Relay bearer credentials are independent from E2E encryption keys. Credentials
are random 256-bit values stored as hashes by the relay and may be revoked
without exposing or replacing payload keys.

For view clients, Core approves a client P-256 public key and includes a
wrapped content key only for approved recipients. A newly approved client sees
the next Core checkpoint; it does not inherit old keys merely by authenticating
to the relay.

## 9. Privacy and deduplication

Identifiers inside encrypted payloads are keyed hashes scoped to one Probe
identity. Relay-visible device IDs are random and convey no hostname.

Transport retries are idempotent at the relay. Parser retries are idempotent in
the Core ledger. Version 1 does not claim cross-machine deduplication: copied
sessions on two Probes can count twice. A future workspace-scoped dedup key and
explicit sighting model are required before enabling that behavior.

## 10. Deployment topology

The hosted and self-hosted protocols are identical. The official relay uses a
dedicated endpoint, separate from the marketing/Web application domain, so a
future browser UI has no path or cookie coupling to the data plane.

The official relay binds to loopback on its data-plane host. A reverse proxy
and CDN provide TLS and public reachability. Probes, Core, iOS, and Web never
need the origin address.

## 11. Delivery phases

1. Freeze the workspace-scoped relay schema, permissions, and conformance
   fixtures.
2. Implement probe parsers, durable outbox, enrollment, encryption, and status.
3. Implement Core ingest, source-aware ledger, machine filters, and management.
4. Add encrypted view checkpoints and independent iOS/Web clients.
5. Add hosted account/auth control plane without changing data-plane envelope
   semantics.

## 12. Deliberate non-goals for v1

- Relay-side analytics or plaintext provider/tool metadata.
- Multiple simultaneously authoritative Core writers in one workspace.
- A Web session obtaining workspace keys from relay authentication alone.
- Uploading raw CLI JSONL, SQLite databases, or final USD totals.
- Using a single global reader token, global cursor, or global acknowledgement.
