# VibeBar Probe architecture

## 1. Outcome

Vibe Bar should be able to answer both of these questions without copying raw
CLI logs off a machine:

1. How much token activity and estimated cost came from all paired machines?
2. Which machine produced that activity?

The existing account-wide quota cards remain account-wide. A machine filter
applies to cost, token, request, model, heatmap, and activity history only.

## 2. Data sources

The first Linux inspection established a viable local data surface for all
four initial CLIs. The public contract is format-based, not tied to that host.

| Tool | Local source | Accounting strategy | Vibe Bar tool |
| --- | --- | --- | --- |
| Codex CLI | `.codex/sessions/**/*.jsonl`, archived sessions | Delta consecutive cumulative `total_token_usage` values per file | `codex` |
| Claude Code | `.claude/projects/**/*.jsonl` | Sum per-assistant-message `message.usage`; deduplicate parent/subagent mirrors | `claude` |
| AntiGravity CLI (`agy`) | `.gemini/antigravity-cli/conversations/*.db` | Read-only SQLite `gen_metadata` protobuf decode; resolve cumulative cache reads per turn | `antigravity` |
| Grok CLI | `.grok/sessions/**/updates.jsonl` | Delta cumulative `_meta.totalTokens`; retain `total-only` quality marker | `grok` |

The probe does not read provider authentication files. It also does not call a
provider API to fill gaps.

## 3. System shape

```mermaid
flowchart LR
    A["CLI-owned logs and databases"] --> B["Allowlisted local parsers"]
    B --> C["Normalized usage facts"]
    C --> D["SQLite ledger and outbox"]
    D --> E["Signed and E2E-encrypted batches"]
    E --> F["Opaque relay"]
    F --> G["Vibe Bar sync client"]
    G --> H["Remote usage ledger"]
    H --> I["Shared pricing and aggregation"]
    I --> J["All machines or one machine UI"]
```

There is no inbound listener on the observed machine. Both probe upload and
Vibe Bar download are outbound HTTPS.

## 4. Probe components

### 4.1 Source registry

Each enabled tool has explicit roots, accepted file names/extensions, maximum
line or record sizes, and parser version. The registry rejects symlinks and
paths that escape the configured root.

The initial deployment can run as the same OS user that owns the CLI logs. On
a root-owned server, systemd must hide the rest of the home directory and bind
only the exact source roots read-only into the service namespace.

### 4.2 Incremental parser

The parser streams files and keeps per-source state in SQLite:

- stable, keyed source identifier (never the plaintext path);
- inode/file identity, size, modification time, parser version;
- last complete record boundary;
- previous cumulative counter for Codex/Grok;
- current source generation;
- normalized facts already emitted.

Append-only changes emit only new facts. Truncation, replacement, parser schema
changes, or a changed prefix advance the source generation and cause the
receiver to replace the prior generation rather than double-count it. A
trailing partial JSONL line is buffered until complete.

SQLite conversation databases are opened read-only with a bounded busy retry.
A temporary lock never turns into an empty authoritative result.

### 4.3 Normalized usage fact

A fact preserves pricing-relevant metadata but contains no transcript content:

- probe/source/generation and keyed event identifiers;
- tool, event timestamp, observed timestamp, parser version;
- normalized model plus an optional non-secret routed-model fallback;
- input, output, cache-read, cache-creation, reasoning, and tool token counts
  when the source exposes them;
- request count and service-tier hint;
- accounting quality: `exact`, `cumulative_delta`, `inferred`, or
  `total_only_estimate`.

The probe does not send `costUSD`. Vibe Bar prices facts using its current
pricing table, which keeps local and remote history consistent and permits
later repricing.

### 4.4 Local ledger and outbox

`/var/lib/vibebar-probe/probe.db` is the default system state store. It uses
WAL mode, restrictive permissions, bounded retention, and four logical tables:

- `sources`: parser cursor and generation;
- `facts`: current normalized facts;
- `outbox`: encrypted batches waiting for relay acknowledgement;
- `control_state`: last applied signed host command and sequence.

The daemon scans periodically and may use filesystem notifications as a latency
optimization. Periodic reconciliation remains authoritative because inotify
events can be lost.

### 4.5 Transport

The probe batches changes for approximately 60 seconds, compresses the
allowlisted payload, encrypts it for the paired Vibe Bar host, signs the outer
envelope, and uploads it with an idempotent monotonic sequence number.

On failure it persists the batch and retries with exponential backoff and
jitter. It deletes an outbox row only after a relay acknowledgement for the
same probe and sequence.

## 5. Pairing and identity

1. Vibe Bar creates a collector group key and a one-time enrollment code.
2. The operator runs `vibebar-probe enroll <code>` on the observed machine.
3. The probe creates a hardware-independent random identity and signing key.
4. Enrollment returns the Vibe Bar encryption recipient and a scoped relay
   credential. The relay never receives the collector group plaintext key.
5. The probe's human alias is inside the encrypted payload; the relay sees only
   a random probe identifier.

The one-time code expires quickly and is single-use. Revocation prevents new
uploads and marks the source revoked in Vibe Bar without deleting already
imported local history unless the user chooses purge.

## 6. Relay contract

The relay is a mailbox, not an analytics server. It stores:

- random probe identifier;
- batch sequence, receive time, expiry, and ciphertext envelope;
- opaque signed control messages in the reverse direction.

It must enforce size/rate limits and idempotency on `(probe_id, sequence)`. It
must not receive plaintext facts, source paths, host aliases, or provider names.
A first-party hosted relay and a self-hosted relay implement the same protocol.

## 7. Vibe Bar integration

The app should not bolt a remote `CostSnapshot` onto the side of the current
pipeline. Local and remote parsers should converge on one internal usage-fact
model, then use the existing pricing logic and a source-aware aggregator.

Planned Core concepts:

- `UsageSourceID`: stable local or paired remote source;
- `NormalizedUsageFact`: shared pricing input;
- `UsageLedger`: SQLite fact/upsert/reset store under `~/.vibebar/`;
- `SourceAwareCostAggregator`: produces a per-tool snapshot for one source or
  a deduplicated union of sources.

Current `CostHistoryStore` keys only by `(tool, day)` and max-merges values. It
cannot represent two machines correctly: max would under-count and addition
could double-count replayed batches. Remote support therefore requires a
source/event ledger before daily aggregation. Existing cached snapshots can be
migrated as facts or preserved as a legacy local-only source during transition.

UI changes:

- Settings > Remote Probes: pair, rename, revoke, status, version, last report,
  detected tools, backlog, and clock drift.
- Cost surfaces: `All machines`, `This Mac`, or one paired probe.
- Provider quota bars remain clearly labelled account-wide and ignore the
  machine filter.
- Staleness is explicit; an offline probe's last-known usage is retained and
  never rendered as fresh zero usage.

## 8. Cross-machine deduplication

Transport retries are exactly idempotent by probe and batch sequence. Within a
probe, source generation plus keyed event ID prevents scan repeats.

When provider-native session/message/request identifiers are available, an
additional keyed group event ID allows Vibe Bar to recognize the same copied
session on two probes without exposing the identifiers to the relay. The
ledger retains both sightings for attribution but counts the fact once in the
all-machines total. Sources without stable native identifiers are deduplicated
only within one probe; the UI should not pretend stronger certainty.

## 9. Privacy controls

Vibe Bar sends signed control commands through the relay:

- pause/resume collection;
- set retention;
- purge facts before a timestamp or purge all;
- rotate transport keys;
- revoke the probe.

The probe applies commands monotonically and reports the applied command
sequence in its next encrypted status. If it is offline, Vibe Bar displays
`purge pending` rather than claiming remote deletion succeeded.

## 10. Delivery plan

### Phase 0 — contract and fixtures

- Freeze normalized fact and batch schemas.
- Build synthetic fixtures matching the four source shapes.
- Share protocol vectors with Vibe Bar.
- Implement payload allowlist/redaction tests before networking.

### Phase 1 — local probe proof

- Rust parser core and SQLite source ledger.
- `scan --once --format json` for local inspection, with no network.
- Codex, Claude, AntiGravity CLI, and Grok parser parity tests.
- systemd unit and sandbox audit on a generic Debian 13 host.

### Phase 2 — encrypted transport

- Enrollment, signing, E2E batch encryption, durable outbox, fake relay tests.
- Reference relay contract and one private deployment.
- Offline/replay/truncation/revocation verification.

### Phase 3 — Vibe Bar consumer

- Pairing UI, Keychain keys, remote SQLite ledger, source-aware aggregation.
- Machine filter and stale/offline semantics.
- End-to-end fixture and live readback on one explicitly authorized host.

### Phase 4 — release hardening

- Signed Linux packages and automatic update policy.
- Multi-user installs, macOS probe mode, self-hosted relay documentation.
- Security review and public release only after the license is chosen.

## 11. Alternatives rejected for the default path

| Option | Reason not selected |
| --- | --- |
| Vibe Bar pulls over SSH | Requires inbound reachability and private-key/process management inside the GUI; poor offline behavior. |
| Probe pushes directly to the Mac | Home Macs sleep, roam, and sit behind NAT; upload reliability becomes fragile. |
| Upload raw JSONL/SQLite files | Exposes transcripts, paths, IDs, and credentials-adjacent data; unnecessary for aggregation. |
| Upload only daily totals | Too coarse for heatmaps/model ranking and difficult to correct or deduplicate. |
| Calculate final USD on the probe | Pricing tables drift across releases and historical correction becomes inconsistent. |

## 12. Decisions still requiring AQ approval

- Project license (the companion could follow Vibe Bar's AGPL-3.0-only stance,
  but that is not assumed).
- Hosted relay domain/operator and retention policy.
- Whether all-machines or this-Mac is the default cost scope.
- Whether probe updates are manual packages or a signed auto-update channel.
