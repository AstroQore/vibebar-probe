# VibeBar Probe architecture

## Workspace and trust boundary

The probe is an outbound-only collector. It uses allowlisted local sources and
publishes to one workspace per profile. A v2 probe is a roster `source` with
`device: w` and `usage: w`. A full Vibe Bar device approves its pairing and
reads its records. The Relay authenticates requests, enforces grants and
limits, and stores ciphertext with signed heads. Workspace and owner IDs are
random. Credentials, collection keys, cursors and stream state are scoped to
their workspace. The Relay can see routing metadata and ciphertext sizes.

```mermaid
flowchart LR
    Logs["Allowlisted CLI metadata"] --> Probe["Probe writer"]
    Probe -->|"Sealed device and usage commits"| Relay["Relay"]
    Relay -->|"Roster feed"| Probe
    Relay -->|"Roster, key packets, heads and records"| Full["Full Vibe Bar device"]
```

## Joining and publishing

The pairing code anchors the roster to its genesis hash. The probe saves its
identity before posting its join slot and saves the opened acceptance before
the first authenticated feed read. It checks its keys and grants against the
approved entry and current tip. Each roster page and its cursor are persisted
together. The writer uses the newest signed collection public keys and holds
no collection private keys.

One profile lock serializes pairing, publication and legacy upload. The
private v2 SQLite database stores the cursor, roster, account of published
record digests, normalized events, pending plaintext and exact commit bytes.
An accepted receipt advances the local head and digest index in the same
transaction that clears the pending commit. A generation mismatch rebuilds
from the retained plaintext and the new verified roster. Unknown conflicting
heads, revocation and signed roster forks stop publication. Storage pressure
keeps pending commits for later retry.

## Local sources and privacy

| Tool | Local source | v2 accounting |
| --- | --- | --- |
| Codex | `.codex/sessions` and `.codex/archived_sessions` | Native response records and unmatched token-counter deltas |
| Claude Code | `.claude/projects` and `.config/claude/projects` | Assistant-message usage with native message/request identity |
| AntiGravity | Allowlisted `.gemini` conversation databases | Read-only metadata, with anonymous event IDs |
| Grok Build | `.grok/sessions` and `.grok/agent-host/sessions` | Native per-model turn usage where available |

For Grok Build, matching Vibe Bar on macOS, a unified
`.grok/agent-host/sessions/<session-id>/usage.json` file that parses completely
with at least one valid turn is treated as a whole-session replacement for the
same session ID under `.grok/sessions/`. Because the unified file's `turns`
list is assumed to be complete, once a session migrates and its legacy source
is retired in v2, any turns later appended to that same session by the legacy
Grok CLI will not be collected (and if the unified file later disappears or is
corrupted, the legacy source remains retired rather than being re-ingested). In
frozen v1, sessions already registered under a legacy source stay on that
legacy source without switching to the unified file.

The transport contains counted token components and model metadata. The
probe sets `project` to null, uses keyed session pseudonyms, and hashes
protocol-defined native identity fields into portable event IDs where
available. It reads no provider credentials or account-wide quota. Vibe Bar
prices normalized events and applies the protocol's deduplication rules.
Account-wide quota and per-machine token activity are separate. Readers keep
the last verified totals for offline devices and mark them stale as they age.

The Linux systemd sandbox mounts only the allowlisted source roots read-only
under the observed home and grants writes to the profile state directory.
The configuration directory also stays writable for legacy Core key
rotation. Relay state and credential directories are inaccessible to the
probe.

## Frozen v1 compatibility

Existing enrollments continue uploading their original encrypted ingest stream
to their Core. An already-sequenced outbox row stays byte-identical through
rotation and migration. Upgraded v2 writers publish a replacement marker;
the Mac uses its UTC hour to stop counting the old probe's bridged usage in
the covered hours. The v1 database is kept in place at cutover.

See [Device sync v2](PROTOCOL-V2.md) for operations and
[Protocol v1](PROTOCOL-V1.md) for the old ingest wire format.
