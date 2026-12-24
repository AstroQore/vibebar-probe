# AGENTS.md — VibeBar Probe

This repository contains the cross-platform, non-AI usage collector for Vibe
Bar. This file is the source of truth for future coding agents.

## Invariants

1. The probe never calls an AI model or provider chat/completions endpoint.
2. Raw prompts, responses, thinking blocks, tool payloads, working directory
   names, account emails, provider credentials, cookies, OAuth tokens, and raw
   session identifiers never leave the observed machine. In v2, usage
   `project` is always null, `s` is a local keyed pseudonym, and a portable
   usage event `id` is the protocol hash of allowlisted native identifiers.
3. Parsers use an explicit path and field allowlist. They do not recursively
   inspect a home directory looking for useful data.
4. Session logs and provider-owned files are read-only inputs. Probe state is
   written only below the configured state directory.
5. The relay is not trusted with plaintext usage. It receives opaque,
   authenticated, end-to-end encrypted batches.
6. The relay is likewise never a source of key material. The Core recipient
   key comes only from the Control API over TLS with the device's own
   credential, because a relay able to name a recipient key could redirect all
   future ciphertext to a key it controls.
7. Costs are calculated by Vibe Bar from normalized token facts and its current
   pricing table. The probe does not make historical USD values authoritative.
8. Account-wide quota and per-machine token activity remain separate concepts.

## Repository boundary

- This repository owns the Python probe service, parser fixtures, enrollment
  client, local ledger/outbox, packaging, and protocol conformance tests.
- `AstroQore/vibe-bar` owns the macOS pairing UI, remote ledger import,
  aggregation, source filtering, and presentation.
- A hosted relay should live in its own deployment repository. This repository
  may contain a protocol-conformance fake relay for tests, not production
  infrastructure.

## Implementation shape

- Python 3.10+ with only `cryptography` as a third-party runtime dependency.
- `scanner.py`: normalized facts, allowlisted parsers, and source generations.
- `v2/`: protocol framing, pairing, pinned roster feed, usage and device
  payloads, and a private SQLite ledger for exact retries and bucket digest
  entries. Obtain the per-profile identity lock before pairing or publishing.
- `state.py`: legacy v1 SQLite fact ledger and durable encrypted outbox.
- `crypto.py` / `transport.py`: protocol framing and outbound HTTPS upload.
- `core_key.py`: polls the Control API for the workspace's current Core
  recipient key and rewrites `config.json` atomically when it rotates. Never
  raises into the run loop — a failed poll keeps the current key.
- `cli.py`: v2 join and status, one-shot collection, daemon, and v1 compatibility.
- No shelling out to the provider CLIs during normal collection.

## v1 outbox and producer sequence

Cutover to v2 also preserves every existing v1 sequence and outbox row.

The relay accepts an ingest batch only at exactly `last_sequence + 1` for a
`(workspace, producer, stream)`, and refuses a sequence it already holds unless
the ciphertext is byte-identical. So nothing may ever delete, renumber, or
re-encrypt an outbox row that already has a sequence: a gap and a collision
both wedge the stream permanently, and only a manual reset would clear it.

When the Core key rotates, `state.requeue_operations()` therefore clears
`queued_sequence` on the retained `operations` rows — the same idiom
`record_facts` uses — and leaves the outbox untouched. Stale batches upload and
the new Core skips them as superseded; their facts are resent under the new key
in fresh, contiguous sequences.

## Source allowlist

Initial parsers may read only the configured equivalents of:

- Codex: `.codex/sessions/**/*.jsonl` and
  `.codex/archived_sessions/**/*.jsonl`.
- Claude Code: `.claude/projects/**/*.jsonl` and
  `.config/claude/projects/**/*.jsonl`.
- AntiGravity CLI: `.gemini/antigravity-cli/conversations/*.db` (plus the
  already documented IDE/legacy conversation roots when enabled). The probe reads
  only `gen_metadata(idx, data)`, `trajectory_metadata_blob(id, data)`, and
  `steps(metadata)` to place token records on the clock.
- Grok CLI: `.grok/sessions/**/updates.jsonl`, with documented sibling metadata
  used for model attribution and the fork boundary in `summary.json`, plus
  unified Grok Build CLI `.grok/agent-host/sessions/<id>/usage.json`
  (self-contained; never reads `session.sqlite` or transcripts). For frozen v1
  ownership checks, the optional sibling `meta.json` supplies creation timestamps
  only. Matching Vibe
  Bar on macOS, a unified `usage.json` that parses completely with at least one
  valid turn is treated as a whole-session replacement for the legacy
  `.grok/sessions/<id>/` session (assuming the unified file's `turns` list is
  complete). Consequently, once a session migrates and its legacy source is
  retired in v2, any turns later appended to the same session by the legacy
  Grok CLI will not be collected (and if the unified file later disappears or
  is corrupted, the legacy source stays retired rather than being re-ingested).
  In frozen v1, sessions already registered under a legacy source stay on that
  legacy source without switching to the unified file.

Never add auth files or broad config directories to this list. Codex service
tier should be an explicit probe setting instead of reading an entire config
file that may contain unrelated secrets.

## Public-repository rules

- Use synthetic fixtures only. No real hostnames, IPs, usernames, home paths,
  emails, organization IDs, session IDs, tokens, or transcript fragments.
- Fixture paths use `/home/example` or `/Users/example`.
- Do not commit captures copied from a real machine, even after casual manual
  redaction. Reconstruct the minimum synthetic structure instead.
- The repository is licensed under `AGPL-3.0-only`, matching Vibe Bar. Do not
  relicense it without AQ's explicit decision.

## Git workflow

- Branch names use conventional prefixes such as `feat/`, `fix/`, `docs/`,
  `test/`, or `refactor/`.
- All changes happen in a dedicated worktree below
  `.codex/worktrees/<prefix>+<topic>`.
- Do not push or create a remote repository unless AQ explicitly asks.
- Commits created by Codex include
  `Co-Authored-By: Codex <noreply@openai.com>`.

## Required proof before the first deploy

- Parser parity tests against synthetic fixtures shared with Vibe Bar.
- Payload allowlist test proving transcript strings and credential-shaped
  values cannot be serialized.
- Replay, duplicate upload, file truncation, rotation, and 24-hour offline
  recovery tests.
- Cross-language protocol vectors consumed by both Python and Swift.
- systemd sandbox verification showing only the explicit source mounts and
  the probe state directory are accessible.
- A readback proving the relay holds ciphertext only and Vibe Bar totals are
  the sum of deduplicated local and selected remote sources.
