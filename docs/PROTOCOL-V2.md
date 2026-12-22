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

Upgrade the binary and join using the same service profile and state path.
The probe reads delivery progress from the local v1 database. It fixes a UTC
handoff hour before scanning v2 usage. The earliest event without a v1
delivery receipt determines the hour. When every event has a receipt, the last
completed v1 scan determines it. Older builds recorded a batch timestamp in
place of a scan checkpoint; the probe uses that checkpoint when available.

The probe rescans the observed logs from the handoff hour. Keep those logs
available until the migration finishes. It first publishes the hours already
bridged in v1, then announces `replaces` with the fixed hour, then publishes
the remaining backlog. The v1 Relay may be disabled throughout. The handoff reads the local delivery
ledger. While first v2 usage is pending, the service can retry one existing
v1 batch on a waiting cycle. It stops legacy uploads after v2 usage is
accepted and suspends them while that first receipt is ambiguous. Existing v1
sequence numbers and encrypted contents are preserved.
After verifying the writer and earlier bridged hours in Vibe Bar, retire the
legacy credential.

If the delivery history is unreadable, choose a UTC hour explicitly with
`sudo vibebar-probe migrate --from-hour 2030-01-01T12:00:00Z` on the same
profile. The chosen hour controls which older legacy totals readers retain.
Choosing the current hour leaves earlier unavailable events unrecovered.

| Migration state | Meaning and action |
| --- | --- |
| `migration_pending` | An explicit handoff hour has been saved. Run the service or use `run-once`. |
| `migration_needs_hour` | Delivery history is missing or unreadable. Restore the v1 state or choose an explicit hour with `migrate --from-hour`. |
| `migration_waiting_for_logs` | Logs for previously delivered usage are missing or unreadable. Restore the relevant source logs and check `sources`. |
| `migration_waiting_for_usage` | The probe has scanned the eligible window and awaits publishable usage. Check the observed home and source statuses. |
| `migration_heartbeat_storage_pressure` | The Relay refused space for the initial unmarked device record. Free workspace or source capacity, or increase its limit. |
| `migration_marker_storage_pressure` | The Relay rejected the marker. The probe withdraws overlapping provisional usage, retains its local facts and retries the handoff. Free storage or increase the applicable Relay limit. |
| `commit_deferred` | A commit needs retry or more handoff batches remain. Keep the service running. |
| `state_busy` | The local SQLite database is temporarily locked. The next cycle retries. |

Device heartbeats continue during migration waits when the device can reach the
Relay and the Relay can accept them. The first device record reserves space
for the smaller replacement marker. Usage and the replacement marker occupy
separate collections, so a connected reader can briefly observe both the new
usage and the old bridge before the marker is accepted. If the Relay explicitly
rejects the marker with 507, the probe publishes deletions for the overlapping
usage to restore the bridge-only view before trying the handoff again.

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
stay local. Grok logs exposing only cumulative total tokens appear as
unsupported in v2 because its usage schema has no total-only counter. Separate
AntiGravity reasoning and tool counters have no v2 payload fields. The device
time zone uses the service's `TZ` zone when configured, with UTC as the default.
