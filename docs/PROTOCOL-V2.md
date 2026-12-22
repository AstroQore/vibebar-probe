# Device sync v2 for Linux probes

## Join a workspace

1. Open device pairing on a full Vibe Bar device in the target workspace and
   copy its `VB2-…` code.
2. Run `vibebar-probe join --name "Build server"` as the service user and paste
   the code at the private prompt. The CLI also accepts the code as a positional
   argument. Use `--home-directory /home/example` to choose a different
   observed home and `--profile NAME` to target a named service.
3. Compare the six digits shown on both devices. Approve the device as a writer
   on the full device. Before approval, repeat `join` with the same code to
   resume an interrupted pairing. An expired, unapproved code requires a new
   invitation. If approval was already saved, resume it with the original code.
   To abandon it, revoke that unused device on the Mac and pass
   `--discard-revoked-approval` with the new code.
4. Start the matching systemd unit and run `vibebar-probe status`. For a
   one-shot scan and upload, use `vibebar-probe run-once`.

A self-hosted Relay uses the same steps. The pairing code includes its HTTPS
origin and workspace identity. Keep the Relay reachable from the probe.
Grant the writer `device: w` and `usage: w`. Approval installs the writer's
own bearer credential; the writer receives only the signed roster feed and
seals records to its latest collection public keys.

## Migrate an existing v1 probe

Upgrade and join with the same service profile. When v1 is available, join
schedules the **second upcoming UTC hour** as the handoff hour. A join at
12:10 UTC schedules 14:00 UTC. The writer publishes a device marker
`replaces: {via, hour}` before it sends any v2 usage. Readers retain legacy
usage before the hour and use v2 usage from that hour onward.

During the grace period the legacy probe still scans and uploads, including
late arrivals from before the boundary. Readers suppress legacy copies of
events at or after the boundary. The default grace period is six hours. Set
`migration_grace_seconds` in the existing configuration before pairing to
change it. The probe retires v1 only after grace has elapsed and both the
v1 outbox and unbatched operations have drained. Retirement requires three
qualifying cycles spanning at least ten minutes of monotonic time. Restarting
the daemon restarts that confirmation. If Relay permanently rejects the
legacy stream (including a sequence conflict), status shows `v1_stuck`
with the HTTP reason and the probe can retire after the same grace and
confirmation. Unsent legacy records then remain in its local outbox.
After checking both sides
of the boundary in Vibe Bar, retire the legacy credential.

### Select an hour when v1 is unavailable

If the legacy ledger or credentials cannot be read, or the v1 endpoint
permanently rejects the writer at join, choose the handoff hour explicitly:

```sh
sudo vibebar-probe migrate --from-hour 2030-01-01T12:00:00Z
```

When v1 has already stopped, select the current hour or an earlier one.
An absent v1 ledger has no delivery evidence to cover. An existing
unreadable ledger requires explicit gap acceptance. A past hour triggers a read-only source scan. The command checks that the
legacy files with delivered usage in the requested range are present in the
complete scan snapshot and at least as large as at enqueue. Old batches
without per-file snapshots use the last locally recorded file size. It
reports missing or short files, unreadable evidence, and counts of intended
omissions such as total-only Grok events and inherited history. Restore the
reported sources or use `--accept-gap` to acknowledge possible undercounting
in the printed range. The manual path for an unavailable v1 endpoint leaves
legacy upload stopped.

The hour can be changed before the first marker is accepted. When a prior
request may have been accepted, the probe resolves that receipt by retrying
the identical bytes before allowing a change. An accepted hour stays fixed
through restart, heartbeat, and rejoin. After revocation, a replacement
identity starts at the handoff hour if the old identity never sent usage.
An ambiguous usage commit sets the replay start to that batch's earliest
hour. Otherwise it starts at the earlier of the last accepted usage hour
and the earliest unacknowledged changed hour. Joining a different workspace
discards the old plan and schedules a fresh handoff if v1 is available.
A scheduled hour that expires before the marker could be accepted is
rescheduled. An ambiguous marker receipt preserves the original hour.

| Migration phase | Status and action |
| --- | --- |
| `needs_hour` | `migration_needs_hour`. Run `migrate --from-hour`. |
| `marker_pending` | `migration_pending`. The device marker is waiting for a receipt. Keep the probe running. A storage rejection also sets `migration_device_storage_pressure`. |
| `waiting_for_hour` | `migration_waiting_for_hour`. The marker is accepted and the writer waits for the handoff hour. |
| `draining_v1` | `migration_draining_v1` during normal runs. The hour has passed; inspect `v1_outbox_pending`, `v1_unbatched_operations` and `v1_error` while v1 finishes. |
| `complete` | `current` during normal runs. The v2 writer publishes usage and v1 is retired. |

`migration_hour` is the fixed reader boundary. `migration_usage_floor`
shows the separate replay start after a rejoin. `migration_marker_accepted`
is the receipt for the current v2 identity. Transport errors and retries
remain visible in `state` alongside the migration phase.

A single event at the boundary can be missed or counted twice if v1 and
v2 parse its timestamp a second apart. Deliberately excluded v2 data
(total-only Grok records, inherited subagent history, invalid model
values) can cause a step in the series at the handoff hour. A reader that
has seen v2 usage but has yet to see the marker may briefly count both
copies after the handoff hour; applying the marker recomputes those hours.
Upon rejoin, events without a portable ID can overlap within the old
identity's final published hour.

Excessively long model and service-tier labels are truncated to 128 and 64
characters respectively and counted in `fields_truncated`. Undecodable
AntiGravity rows increment `events_skipped` while valid rows remain
available. A partial replacement preserves the prior file generation.

## State and retries

The writer saves one mode-0600 SQLite file beside the existing probe state
file (`probe.sqlite3.v2` in the default layout). Keep that file with the
profile across upgrades and allow only one running copy of an identity.
The existing systemd state-directory permissions cover the database and
identity lock. The service continues to use `run`.

`status` reports the protocol, device ID, roster version, last accepted
commit time and local state. An unfinished join preserves the legacy status when a v1 enrollment exists.
`keys_unavailable` indicates unreadable or unavailable local key state.
`relay_unreachable` retries on a later cycle. `commit_deferred` covers a
pending generation rebuild or Relay storage pressure. `revoked`,
`identity_in_use` and `roster_fork` stop v2 writes.

## Usage and privacy

The probe publishes individual events in UTC-hour records and sends a device
heartbeat every ten minutes during normal operation. It retains observed
events for the rolling 400-day sync window and removes expired published
payloads with protocol tombstones. A portable event ID enables cross-device
deduplication where the source supplies protocol-defined identifiers.
Copied logs can count twice for events with a null ID.

Project paths are null and session IDs are represented by probe-local keyed
pseudonyms. Provider credentials, transcripts and raw session identifiers
stay local.

The v2 Grok reader counts completed turns. It skips inherited fork history
and deduplicates turns by event ID and model. Model metadata errors fall back
without discarding turn usage.
`grok_total_only_omitted` counts context-size snapshots intentionally
excluded from v2. v1 historically used their deltas as token totals.

The AntiGravity reader uses an immutable, read-only SQLite connection when
the WAL is absent or empty. With a nonempty WAL, it copies the database and
WAL into a mode-0700 temporary directory beside the configured probe state
database, normally under `/var/lib/vibebar-probe`. SQLite builds its WAL index
in that private directory, and the probe removes the copy after reading.
The reader never opens the original database in a mode that creates WAL
sidecars. If source fingerprints change during the copy or an immutable read,
the scan keeps prior usage and retries the database on a later cycle. The
daemon caches successful decodes in memory, keyed by database and WAL file
identity, size, mtime and ctime. The cache stores compressed, decoded results for up to 4,096 databases and
8 MiB of compressed data, with a 2 MiB decoded limit per entry. It is
discarded at restart. Stable entries are not displaced by a sequential
scan beyond the cache budget. Startup clears private snapshots whose probe
PID is gone, and old untagged snapshots after 24 hours. The state directory
must be outside every allowlisted source tree.

AntiGravity uses an absolute request time, a matching model step, or the
trajectory start plus relative milliseconds, in that order. Cache reads are
per request. Output uses the recorded output count, with reasoning plus tool
tokens as a fallback when output is zero. A damaged database does not prevent
reading its siblings. A partial replacement keeps the previous generation.

In both protocols, the Grok, Codex and Claude readers check long JSONL
lines for usage-related markers. Large lines without them increment
`oversized_non_usage` and do not affect source completeness. Candidate
lines are capped at 16 MiB. v1 keeps the legacy full decode through
8 MiB. Larger v1 rows and v2 rows from 1 MiB use a path-aware projection
that discards unrelated values and caps retained JSON at 2 MiB. Grok
timeline rows and auxiliary model/fork metadata are limited to 1 MiB. Oversized retained fields, a candidate above the input cap,
or an unreadable
file counts as incomplete. A malformed framed row increments
`events_skipped` and leaves later rows readable. An unfinished tail is
retried on the next scan. A damaged or incomplete replacement does not
reconcile away its prior v2 records.

`incomplete_sources` counts affected files or databases per harness. A
partially read source reports the wire-compatible `error` status, retains
valid sibling facts and does not qualify as complete for legacy retirement.
Manual handoff checks required files individually against complete
observations. Codex deduplicates copied plain rollouts across live and
archived directories. Compressed `.jsonl.zst` rollouts and guardian copies
are outside this reader. Claude keeps the final update for a response within
a transcript. These counting and deduplication rules apply only to v2.

The v1 daemon sends ready outbox batches before scanning and streams facts
to its ledger by harness. Only one queued envelope is read for upload at a
time. v2 stages normalized facts in a private temporary file under its
state directory before applying the scan to the ledger. It sorts encoded
hour rows and materializes only the current output part. A v2 Codex or
Claude file with malformed rows reports incomplete while retaining the
readable facts. A scan guard quarantines a row after three consecutive
unexpected interruptions at the same file identity, byte offset, and length.
A successful parse clears its count. On normal shutdown the worker stops
or the stop path clears the active marker without incrementing the count.
Other rows, including later appends, remain readable. After a skipped
v1 Grok cumulative sample, the next sample establishes a baseline instead
of absorbing an unknown delta into a new event. Status reports
`quarantined_rows` by source. Investigate the row before stopping the probe
and removing the profile's `probe.sqlite3.scan-guard` to retry it.
The full v1 decode can use more memory on unusually dense legacy rows.
A crash leaves the already-sealed outbox eligible for upload before the
next scan.

An incomplete replacement AntiGravity database preserves its previous
generation by default. For an inspected replacement with some readable
rows, `run-once --accept-antigravity-partial-replacements` can advance
the v1 generation explicitly. This can omit unresolved rows; the source
continues to report incomplete. Any older unbatched facts for the same
source must queue first. The new source reset precedes its new facts and
existing sealed outbox sequences stay intact.

The AntiGravity v1 producer keeps the existing event key for each request.
It reports parser version 4, queues recovered facts and corrections at new
sequences, and leaves existing encrypted outbox rows untouched. The v1
payload retains separate reasoning and tool details when the provider supplies
a nonzero output count. When their sum supplies the output, only output
carries those tokens. The Mac ledger upserts each event key within its
workspace and producer, replacing the previously imported values. The
daemon creates at most one new v1 batch per scan cycle. Each batch is capped
at 1,000,000 JSON bytes, and the transport sends ready batches in sequence.
Backoff on the oldest pending batch can delay the backfill.

After the marker is accepted, the writer keeps ingesting during Relay
outages and retains the later of the handoff floor and the rolling 400-day
floor. A same-workspace native rejoin preserves its replay floor and excludes
unchanged anonymous events whose receipt was verified. Unconfirmed receipts
remain ambiguous. A durable active-v1 marker in the legacy ledger lets v1
continue during v2 database failures without restarting a known retired
producer.

The device time zone uses the service's
`TZ` setting, defaulting to UTC.
