# Probe update model

Probe updates must preserve the same trust and availability boundaries as
usage ingest. Relay is an opaque mailbox, not a software distribution or
remote-execution service, and Control Plane never receives shell access to a
Probe host.

## Release identity

Every release has four independent compatibility values:

- semantic Probe version;
- immutable source revision;
- supported protocol range;
- local state-schema version and minimum rollback-compatible schema.

Official release artifacts will contain the Python runtime/application bundle,
a manifest, an SBOM, and no environment-specific configuration or credential.
The manifest names every file and SHA-256 digest and is signed with a dedicated
offline Ed25519 update key. The corresponding public key is pinned in the
installed updater. GitHub, a CDN, a Relay, and Control Plane are therefore not
trusted to substitute an artifact.

Stable and Dev are separate signed channels. Self-hosted operators may pin an
exact version or their own update key. Automatic updates are opt-in; the safe
default is notify-only.

## On-host layout

Mutable state is never stored in a release directory:

```text
/opt/vibebar-probe/
  current -> releases/<version>-<revision>/
  releases/<version>-<revision>/
/etc/vibebar-probe/          # configuration and Relay credential
/var/lib/vibebar-probe/      # identity, fact ledger, durable outbox
```

Changing `current` cannot remove the identity, credential, unacknowledged
outbox, source cursors, or scan ledger.

## Planned updater transaction

The eventual `vibebar-probe update` command will perform one bounded
transaction:

1. Fetch the signed channel manifest over outbound HTTPS without sending a
   Relay bearer token or machine usage metadata.
2. Verify the manifest signature, requested channel, protocol range, state
   compatibility, artifact digest, archive paths, available disk, and minimum
   free-space reserve before extraction.
3. Extract to a new immutable staging directory and run the bundled self-test
   against a synthetic config and state database.
4. Stop the service, checkpoint SQLite, create a permission-restricted backup,
   and atomically switch the `current` symlink.
5. Start the new release and require systemd readiness, a readable existing
   state database, and one successful scan/upload-or-durable-defer cycle.
6. If readiness fails, restore the previous symlink and restart it. A release
   that performed a non-rollback-compatible state migration is rejected before
   the switch; state restoration is never guessed after the fact.
7. Retain the previous release and backup until a later healthy cycle. Garbage
   collection removes only releases outside the configured rollback window.

Power loss at every boundary is recoverable: staging is not current, symlink
replacement is atomic, and the durable outbox remains outside both releases.

## Control Plane contract

Control Plane may store and expose only update metadata such as channel,
desired version, rollout cohort, observed version, last check, and result. It
may request a signed known release by digest. It cannot provide a shell
command, arbitrary URL, installer arguments, or an unsigned manifest.

Probe reports coarse update status in its encrypted normal payload. A
self-hosted deployment may disable Control Plane update policy entirely and
use offline signed artifacts with the same verifier.

Rollouts are cohort based, pause automatically on health regression, and never
couple Probe availability to Relay or Control Plane availability. A failed
update leaves collection running on the previous version and keeps all pending
usage locally.

## Current thin-slice procedure

Until the signed updater exists, updates are manual and use the same immutable
layout:

1. transfer an operator-verified Git archive;
2. compare SHA-256 before extraction;
3. extract it to `/opt/vibebar-probe/releases/<full-revision>`;
4. run the full test suite and one `run-once` with production configuration;
5. switch `/opt/vibebar-probe/current` atomically and restart systemd;
6. verify systemd, the Probe status ledger, all source statuses, Relay receipt,
   and absence of new seccomp audit failures;
7. switch the symlink back if verification fails.

Do not update source files in place, rebuild from an unpinned branch on the
server, delete the previous release during rollout, or put provider/Relay
credentials into an artifact.
