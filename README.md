# VibeBar Probe

`vibebar-probe` is a non-AI companion daemon for
[Vibe Bar](https://github.com/AstroQore/vibe-bar). It observes local usage
metadata produced by supported coding CLIs, normalizes token events on the
machine where they were created, and reports encrypted, content-free usage
facts to a Vibe Bar host.

> Starting with `0.3.0`, new probes join device sync v2 as writers.
> Existing v1 enrollments keep running until migrated.

## Product boundary

The probe is deliberately separate from the macOS app:

- Vibe Bar remains a native Swift/macOS menu-bar application.
- VibeBar Probe will be a small cross-platform daemon, initially targeting
  Linux servers managed by systemd.
- A relay is an optional transport component. It stores opaque encrypted
  batches so the probe and the Mac do not need to be online at the same time.
- Provider credentials, prompts, responses, working directories, emails, and
  raw session logs never leave the observed machine.

The first target data sources are Codex CLI, Claude Code, AntiGravity CLI
(`agy`), and Grok CLI.

## Install the Linux binary

The official bundle currently targets 64-bit systemd Linux. Download both
assets from the public GitHub Release, verify the archive before extracting,
then run the bundled installer:

```sh
gh release download v0.3.2 --repo AstroQore/vibebar-probe \
  --pattern 'vibebar-probe-0.3.2-linux-x86_64.tar.gz*'
sha256sum -c vibebar-probe-0.3.2-linux-x86_64.tar.gz.sha256
tar -xzf vibebar-probe-0.3.2-linux-x86_64.tar.gz
cd vibebar-probe-0.3.2-linux-x86_64
sudo ./install.sh                  # observes /root by default
# Or: sudo ./install.sh --observe-user example
```

The installer opens no port. It installs an immutable release below
`/opt/vibebar-probe/releases/`, atomically points `/opt/vibebar-probe/current`
at it, installs hardened systemd units, and leaves configuration and state in
`/etc/vibebar-probe` and `/var/lib/vibebar-probe`.

Create a pairing code on a Mac already in the v2 workspace. Paste it at
the private prompt, compare the six-digit checks, and approve the writer on the Mac.

```sh
sudo /opt/vibebar-probe/current/vibebar-probe join --name "Build server"
# For --observe-user example with home /home/example:
# sudo /opt/vibebar-probe/current/vibebar-probe join --name "Build server" --home-directory /home/example
sudo systemctl enable --now vibebar-probe.service
sudo systemctl status --no-pager vibebar-probe.service
sudo /opt/vibebar-probe/current/vibebar-probe status
```

### Update and rollback

In 0.3.2, the first scan after startup is still a full scan, then scanning
becomes incremental: unchanged files get metadata checks only, and appended
files are parsed only for new data. The daemon still sleeps after a scan
exceeds its polling interval, keeps resident memory bounded, and preserves
the wire payloads and v1 sequence rules.

Download and verify the newer bundle in the same way, extract it, then run the
bundled updater:

```sh
sudo ./vibebar-probe-<version>-linux-x86_64/update.sh
```

Running the bundled `update.sh` ensures any new unit or drop-in migrations
shipped with that release execute on the first upgrade. Once this updater is
installed, `/usr/local/sbin/vibebar-probe-update --bundle DIR` also delegates
to the verified `update.sh` inside `DIR`.

The updater verifies the bundled executable, runs its offline self-test,
stops active Probe units, backs up `/var/lib/vibebar-probe`, switches the
`current` symlink atomically, and requires the restarted units to stay active.
On failure it restores the previous symlink and restarts the previous release.
It never modifies enrollment credentials or the durable outbox.

An older `0.1.x` source/virtualenv installation has no bundled updater. Run the
`0.3.0` installer once to migrate it to the immutable binary layout; enrollment
configuration, identity, state, and pending outbox rows remain in place. The
migration removes only the recognized legacy Python `ExecStart`/`PYTHONPATH`
override and preserves unrelated systemd settings; an unfamiliar partial
override is rejected and rolled back for manual review.

### v1 in-place upgrade behavior

An existing v1 installation can report additional readable usage after
upgrading. Long model names and service tiers are truncated to 128 and 64
characters. AntiGravity skips non-binary rows and keeps usage from readable
databases. An incomplete replacement database cannot advance its source
generation. Partial scans send the compatible `error` status and expose
the affected file counts in `incomplete_sources`. New or corrected facts
use new batch sequences; already sealed outbox entries retain their bytes.

## Local test

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

The daemon exposes no inbound port. `run-once` performs one scan and
upload cycle. `run` also retries pending commits and publishes heartbeats.

`deploy/systemd/vibebar-probe.service` is the hardened first-deployment unit.
Its read-only bind paths intentionally name only the supported session roots;
adjust the owning home directory during deployment and verify the result with
`systemd-analyze security` plus a live access audit.

## Joining and migration

See [Device sync v2](docs/PROTOCOL-V2.md) for self-hosted Relay, migration,
status and usage limitations. Frozen v1 enrollments retain their existing
configuration and outbox. The writer schedules a future UTC hour, then overlaps legacy uploads
through a grace period to catch late arrivals. If v1 is unavailable,
`migrate --from-hour` selects a boundary and checks local files before a
past-hour backfill.

Both modes read AntiGravity relative clocks and per-request cache counts.
On v1, recovered events and corrections enter new batches with the same
event keys for existing facts. v2 counts completed Grok turns and omits
context-size totals, which v1 historically counted. The v1 Grok, Claude,
and Codex parsers retain their existing rules.

### Upgrading the service memory limit

The bundled default and named-profile units now set `MemoryMax=512M`.
The updater overwrites both installed main units, reloads systemd and
restarts the active units. Edits to the main units are backed up under
`/opt/vibebar-probe/backups/units-*`; the updater restores the previous
units on rollback. Put local settings in `*.service.d/` drop-ins. These
survive upgrades except for the recognized legacy runtime settings that
the updater migrates. A drop-in with `MemoryMax=256M` still overrides
512M, and parent slice limits also apply.

### Source troubleshooting

AntiGravity reads closed WAL databases from read-only mounts without
creating SQLite sidecars. When a nonempty WAL exists, the probe reads a
private copy under its state directory and cleans it up afterward. An
unreadable or changing database remains in `incomplete_sources`.

Grok, Codex and Claude skip oversized lines without usage-related markers.
`oversized_non_usage` tracks those skips without setting source error.
Possible usage lines are read up to 16 MiB. An oversized candidate, an
unreadable file or an unfinished line boundary keeps the scan incomplete; malformed framed rows increment
`events_skipped` and scanning continues. v1 keeps the full JSON parse
for rows up to 8 MiB to preserve the legacy accounting result. Larger v1
rows and large v2 rows use a bounded usage-field projection. Auxiliary
Grok timeline and model metadata inputs have a 1 MiB limit.

`quarantined_rows` reports counts by source. Three interrupted attempts
at the same file identity, byte offset and row length quarantine only that
row. A clean stop does not count. Stop the probe before removing the
profile's `probe.sqlite3.scan-guard` to retry the quarantined rows.

## Multiple workspaces

One machine can join several workspaces at once. Each `--profile` is an
independent enrollment with its own identity key, configuration, credential,
fact ledger, outbox, and systemd instance, so two workspaces never see the same
probe identity.

```sh
sudo /opt/vibebar-probe/current/vibebar-probe join --profile team2 --name "Build server"
sudo systemctl enable --now vibebar-probe@team2
```

A profile name is 1 to 32 characters of `[a-z0-9-]` and resolves to
`/etc/vibebar-probe/profiles/<name>/config.json`,
`/var/lib/vibebar-probe/profiles/<name>/identity.json`, and
`/var/lib/vibebar-probe/profiles/<name>/probe.sqlite3`. `--config`,
`--identity`, and `--state` still win when they are passed explicitly or come
from `VIBEBAR_PROBE_CONFIG`, `VIBEBAR_PROBE_IDENTITY`, or
`VIBEBAR_PROBE_STATE`.

The default profile is the bare `vibebar-probe` service with the original
`/etc/vibebar-probe/config.json` layout, unchanged.
`deploy/systemd/vibebar-probe@.service` is the matching template unit for named
profiles; it repeats the same hardening and keeps the shared
`vibebar-probe` state and configuration directories.

## Design documents

- [Architecture](docs/ARCHITECTURE.md)
- [Device sync v2](docs/PROTOCOL-V2.md)
- [Frozen protocol v1](docs/PROTOCOL-V1.md)
- [Security and privacy](docs/SECURITY.md)
- [Version updates and rollback](docs/UPDATES.md)
- [Repository boundary decision](docs/ADR-0001-SEPARATE-REPOSITORY.md)

## Non-goals

- The probe is not an AI agent and must never invoke a model.
- It does not upload or reuse provider credentials.
- It does not claim that per-machine token activity equals account-wide
  subscription quota usage.
- It does not expose SSH or an inbound HTTP port on observed machines.

## License

VibeBar Probe is licensed under [AGPL-3.0-only](LICENSE), matching Vibe Bar.
