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

## Implemented 0.2 transaction

Release `0.2.x` ships a single-file Linux executable in a versioned bundle.
`install.sh` installs the systemd units and observed-home bind mounts;
`update.sh` (also installed as `/usr/local/sbin/vibebar-probe-update`) performs
the following bounded transaction:

1. Verify the bundle's executable SHA-256 and require its reported version to
   match `VERSION`.
2. Extract nothing as root: the operator verifies the outer archive before
   extraction, and the updater copies only the named regular executable into a
   new immutable release directory.
3. Run `vibebar-probe self-test` without a production config, home directory,
   state database, or network request.
4. Stop every active `vibebar-probe*.service` unit and create a mode-0600
   backup of `/var/lib/vibebar-probe`, the previous unit files, and any
   recognized legacy source-runtime drop-in.
5. Remove only the recognized legacy Python `ExecStart` and `PYTHONPATH`
   directives while preserving unrelated drop-in settings. Refuse an
   incomplete or unfamiliar source-runtime override instead of guessing.
6. Replace `/opt/vibebar-probe/current` with an atomic symlink rename, restart
   the units, and require them to remain active after the readiness window.
7. If readiness fails, atomically restore the previous symlink, unit files,
   legacy drop-in, and restart the previous units. The new release remains
   available for inspection.

Configuration, identities, credentials, facts, and the durable outbox are
outside every release directory. Updating the executable therefore never
renumbers or deletes a producer sequence.

## Signed channel transaction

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

## Downloading a public release

Until the offline Ed25519 channel manifest is enabled, the public GitHub
Release and its separately downloaded archive checksum are the distribution
boundary:

1. Download both `vibebar-probe-<version>-linux-x86_64.tar.gz` and its
   `.sha256` asset from the matching GitHub Release.
2. Run `sha256sum -c` before extracting.
3. Run the bundled `install.sh` for a first install, or the bundled `update.sh`
   for an existing machine (once installed, `/usr/local/sbin/vibebar-probe-update --bundle DIR`
   also delegates to the verified `update.sh` inside `DIR`).
4. Verify systemd, `vibebar-probe status`, the encrypted Relay receipt, and the
   Core's imported sequence.

The checksum prevents accidental corruption but is not a substitute for the
planned pinned Ed25519 release identity if GitHub itself is compromised. Do
not enable unattended downloads until that signed manifest and pinned public
key ship. Do not update source files in place, rebuild from an unpinned branch
on the server, delete the previous release during rollout, or put
provider/Relay credentials into an artifact.


## Rollback after a v2 cutover

Keep a v2-capable release after a profile has published its replacement
marker. Version 0.2.x and earlier ignore v2 state and resume legacy uploads.
Readers ignore that legacy producer from the replacement hour onward, so
these uploads do not restore visible usage. The updater warns when
installing or automatically restoring a legacy release. Treat manually
switching the binary to a legacy version as the same downgrade.
