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
   resume an interrupted pairing. An expired code requires a new invitation.
4. Start the matching systemd unit and run `vibebar-probe status`. For a
   one-shot scan and upload, use `vibebar-probe run-once`.

A self-hosted Relay uses the same steps. The pairing code includes its HTTPS
origin and workspace identity. Keep the Relay reachable from the probe.
Grant the writer `device: w` and `usage: w`. Approval installs the writer's
own bearer credential; the writer receives only the signed roster feed and
seals records to its latest collection public keys.

## Migrate an existing v1 probe

Upgrade the binary and join using the same service profile and state path.
The last v1 scan and outbox drain must succeed before the first v2
commit. The new writer first publishes v2 usage, then announces the
replacement marker with the first published UTC hour and the old v1 device
ID. If the first reply is lost, the probe pauses v1 uploads while resolving
the exact retry. It keeps the old v1 outbox and sequence numbers after
cutover. After verifying the new writer and the earlier bridged hours in
Vibe Bar, revoke the retired v1 credential in the control plane.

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
