# VibeBar Probe

`vibebar-probe` is a non-AI companion daemon for
[Vibe Bar](https://github.com/AstroQore/vibe-bar). It observes local usage
metadata produced by supported coding CLIs, normalizes token events on the
machine where they were created, and reports encrypted, content-free usage
facts to a Vibe Bar host.

> Status: the Linux x86-64 service is running end to end with the hosted Relay
> and macOS Core. Release `0.2.x` adds a self-contained executable plus verified
> install/update/rollback tooling; source installs remain for development only.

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
gh release download v0.2.1 --repo AstroQore/vibebar-probe \
  --pattern 'vibebar-probe-0.2.1-linux-x86_64.tar.gz*'
sha256sum -c vibebar-probe-0.2.1-linux-x86_64.tar.gz.sha256
tar -xzf vibebar-probe-0.2.1-linux-x86_64.tar.gz
cd vibebar-probe-0.2.1-linux-x86_64
sudo ./install.sh                  # observes /root by default
# Or: sudo ./install.sh --observe-user example
```

The installer opens no port. It installs an immutable release below
`/opt/vibebar-probe/releases/`, atomically points `/opt/vibebar-probe/current`
at it, installs hardened systemd units, and leaves configuration and state in
`/etc/vibebar-probe` and `/var/lib/vibebar-probe`.

Create a one-time Probe code in the Vibe Bar control center, then enroll. The
CLI prompts for the code so it does not enter shell history:

```sh
sudo /opt/vibebar-probe/current/vibebar-probe enroll \
  --control-url https://vibebar.aqor.io \
  --home-directory /root \
  --alias "My server"
sudo systemctl enable --now vibebar-probe.service
sudo systemctl status --no-pager vibebar-probe.service
sudo /opt/vibebar-probe/current/vibebar-probe status
```

### Update and rollback

Download and verify the newer bundle in the same way, extract it, then run:

```sh
sudo /usr/local/sbin/vibebar-probe-update \
  --bundle "$PWD/vibebar-probe-<version>-linux-x86_64"
```

The updater verifies the bundled executable, runs its offline self-test,
stops active Probe units, backs up `/var/lib/vibebar-probe`, switches the
`current` symlink atomically, and requires the restarted units to stay active.
On failure it restores the previous symlink and restarts the previous release.
It never modifies enrollment credentials or the durable outbox.

An older `0.1.x` source/virtualenv installation has no bundled updater. Run the
`0.2.1` installer once to migrate it to the immutable binary layout; enrollment
configuration, identity, state, and pending outbox rows remain in place. The
migration removes only the recognized legacy Python `ExecStart`/`PYTHONPATH`
override and preserves unrelated systemd settings; an unfamiliar partial
override is rejected and rolled back for manual review.

## Local test

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

The daemon exposes no inbound port. `vibebar-probe init-identity` creates a
mode-0600 P-256 identity; `run-once` performs one scan/upload cycle and `run`
keeps retrying the durable outbox.

`deploy/systemd/vibebar-probe.service` is the hardened first-deployment unit.
Its read-only bind paths intentionally name only the supported session roots;
adjust the owning home directory during deployment and verify the result with
`systemd-analyze security` plus a live access audit.

## Enrollment

A workspace owner issues a one-time code in the Vibe Bar control center. On the
machine that should be observed:

```sh
vibebar-probe enroll \
  --control-url https://control.example.invalid \
  --alias "Example build server"
```

`enroll` securely prompts for the code when `--code` is omitted, creates the
identity file when it is missing, exchanges the code for a
device credential, then writes `credential.json` and the configuration itself
(both mode 0600, beside the path named by `--config`). It refuses to replace
existing files unless `--force` is passed, and prints a JSON summary that never
contains the relay bearer token or the control token. `--control-url` must be
HTTPS; a plain `http://` origin is accepted only when it points at a loopback
host (`127.0.0.0/8`, `::1`, or `localhost`) for local testing, and the workspace
needs an active Core before a probe can enroll.

## Following a Core rotation

A probe encrypts to exactly one recipient: the workspace's active Core.
Revoking that Core and enrolling a replacement changes the recipient key, the
epoch and the key id, so a probe still holding the old values keeps producing
batches the new Core reads as superseded — the workspace goes quiet until every
`config.json` is rewritten by hand.

Enrollment therefore also stores a **control token** in `credential.json` and a
`control_url` in `config.json`. With both present the probe asks the Control API
for the current Core key at most once every `core_key_refresh_seconds` (default
300), so a rotation is picked up within about five minutes. When the answer
differs it rewrites `config.json` atomically, keeps it mode 0600, and seals
everything from that cycle onwards to the new key. `enroll` reports whether the
pair was issued as `"auto_follow"` in its summary.

That answer only ever comes from the Control API over TLS with the device's own
token — never from the relay. The relay is deliberately a zero-knowledge store;
one able to publish a "new core public key" could redirect all future ciphertext
to a key it controls.

Auto-follow can never take a probe down. A failed poll, an unreachable Control
API, a workspace between Cores (`409 no_active_core`), or a revoked device
(`403 device_revoked`, which then backs off for an hour) each leave the current
configuration in place and let the cycle carry on.

Batches already queued in the outbox were sealed to the previous Core and stay
where they are: the relay accepts a producer sequence only at exactly
`last_sequence + 1`, so dropping or renumbering pending batches would wedge the
stream. They upload and the new Core skips them, while the normalized facts
behind them are re-queued and re-sent under the new key — which also hands the
replacement Core the retained history it otherwise could not decrypt.

Both fields are optional. A probe enrolled before this existed keeps working
exactly as before; it simply does not follow rotations until an operator adds a
token minted by the control plane and restarts the unit.

The shipped systemd units grant `ReadWritePaths=/etc/vibebar-probe` for this.
`ProtectSystem=strict` mounts `/etc` read-only and `ConfigurationDirectory=`
does not lift that, so without the exception the rewrite fails and the probe
keeps using the revoked key — logged, but still quiet. If you run a modified
unit, keep that path writable.

## Multiple workspaces

One machine can join several workspaces at once. Each `--profile` is an
independent enrollment with its own identity key, configuration, credential,
fact ledger, outbox, and systemd instance, so two workspaces never see the same
probe identity.

```sh
vibebar-probe enroll --profile team2 \
  --code VB-XXXXX-XXXXX \
  --control-url https://control.example.invalid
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
- [Protocol v1 draft](docs/PROTOCOL-V1.md)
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
