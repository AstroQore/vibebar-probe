# VibeBar Probe

`vibebar-probe` is a non-AI companion daemon for
[Vibe Bar](https://github.com/AstroQore/vibe-bar). It observes local usage
metadata produced by supported coding CLIs, normalizes token events on the
machine where they were created, and reports encrypted, content-free usage
facts to a Vibe Bar host.

> Status: the first Linux thin slice implements local parsing, a SQLite fact
> ledger, durable encrypted outbox, and outbound Relay upload. It has not been
> deployed to production yet.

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
vibebar-probe enroll --code VB-XXXXX-XXXXX \
  --control-url https://control.example.invalid \
  --alias "Example build server"
```

`enroll` creates the identity file when it is missing, exchanges the code for a
device credential, then writes `credential.json` and the configuration itself
(both mode 0600, beside the path named by `--config`). It refuses to replace
existing files unless `--force` is passed, and prints a JSON summary that never
contains the relay bearer token. `--control-url` must be HTTPS; a plain
`http://` origin is accepted only when it points at a loopback host
(`127.0.0.0/8`, `::1`, or `localhost`) for local testing, and the workspace
needs an active Core before a probe can enroll.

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

The project license and publication plan remain intentionally undecided until
the initial design is approved.
