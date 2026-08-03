# VibeBar Probe

`vibebar-probe` is a proposed non-AI companion daemon for
[Vibe Bar](https://github.com/AstroQore/vibe-bar). It observes local usage
metadata produced by supported coding CLIs, normalizes token events on the
machine where they were created, and reports encrypted, content-free usage
facts to a Vibe Bar host.

> Status: design only. No collector, relay, installer, or deployment exists
> in this repository yet.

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

## Design documents

- [Architecture](docs/ARCHITECTURE.md)
- [Protocol v1 draft](docs/PROTOCOL-V1.md)
- [Security and privacy](docs/SECURITY.md)
- [Repository boundary decision](docs/ADR-0001-SEPARATE-REPOSITORY.md)

## Non-goals

- The probe is not an AI agent and must never invoke a model.
- It does not upload or reuse provider credentials.
- It does not claim that per-machine token activity equals account-wide
  subscription quota usage.
- It does not expose SSH or an inbound HTTP port on observed machines.

The project license and publication plan remain intentionally undecided until
the initial design is approved.
