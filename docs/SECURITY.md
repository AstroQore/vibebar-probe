# Security and privacy design

## Threat model

The design assumes:

- the observed machine can read its own CLI logs;
- the relay may be curious or compromised;
- batches can be duplicated, reordered, delayed, or dropped;
- a session tree may contain symlinks, malformed JSON, huge lines, live SQLite
  writers, or paths/content chosen by an untrusted project;
- the Vibe Bar host is the trusted plaintext aggregation endpoint.

A fully compromised observed machine can forge its own future reports because
it owns the probe key and the source logs. It must not gain access to other
probes or the Vibe Bar host through that key.

## Data minimization

Allowed to leave the machine after encryption:

- random/keyed identifiers;
- provider tool name and model name;
- rounded usage timestamps and observation time;
- token category counts, request count, tier hint, accounting quality;
- parser/probe versions and bounded health codes.

Never serialized:

- prompt, response, thinking, tool call/result, file contents;
- cwd, repository name, git branch, absolute path, hostname, username;
- raw session/message/request/account/organization identifiers;
- email, cookie, OAuth/API token, authorization header;
- unbounded error strings or provider JSON.

The relay sees only routing metadata, timing, size, expiry, random probe ID, and
ciphertext. Batch padding can be added later if traffic-analysis resistance is
required.

## Filesystem boundary

The collector uses configured source roots and no home-directory discovery.
Path access must:

- reject symlinks and non-regular files;
- resolve beneath the configured root;
- stream records with bounded memory;
- cap nesting, record size, batch size, and parser work;
- open provider files read-only;
- keep state in a separate directory with mode `0700` and files `0600`.

Do not grant access to whole `.codex`, `.claude`, `.gemini`, or `.grok`
directories when narrower session roots work. In particular, authentication
files are outside the source namespace.

## systemd hardening target

The production unit should be validated with `systemd-analyze security` and a
real access audit. Expected controls include:

- no new privileges and empty capability bounding/ambient sets;
- private temporary directory and devices;
- read-only or invisible system/home trees, with exact session roots bind
  mounted read-only;
- writable access only to the state/runtime directories;
- kernel, control-group, module, clock, hostname, and realtime protections;
- restricted address families and system-call groups;
- memory, file-descriptor, process, and output-size limits;
- restart backoff and a watchdog.

The unit may need to start as the log-owning user. On a root-owned CLI install,
UID 0 must not imply an unsandboxed root process: drop all capabilities and use
the mount namespace to hide everything except explicit source mounts and probe
state.

## Cryptography and identity

- Use the protocol repository's P-256 ECDH + HKDF-SHA256 + AES-256-GCM
  construction and P-256 ECDSA signatures through `cryptography` and
  CryptoKit; do not substitute algorithms locally.
- Keep private keys in the probe state directory and the macOS Keychain.
- Do not change the protected header, HKDF context, deterministic JSON profile,
  or signature input without new Python/Swift interop vectors.
- Enrollment tokens are one-time, scoped, short-lived, and never logged.
- Rotate and revoke without changing human aliases or losing already imported
  facts.

## Parser safety

Each parser needs fuzzing and synthetic regression fixtures. Provider format
changes fail closed with a bounded health code; they do not upload guessed zero
usage and do not advance an authoritative cursor past an unparsed record.

Special cases:

- Codex and Grok cumulative counters require per-source ordering and reset
  detection.
- Claude parent/subagent mirrors require native-ID deduplication before keyed
  identifiers replace raw IDs.
- AntiGravity SQLite is live data: lock/read failures preserve last-known state
  and retry; an empty successful decode is distinct from a failed read.
- Grok total-only accounting must remain visibly approximate.

## Deletion semantics

Local purge, relay ciphertext purge, and Vibe Bar ledger purge are separate
state transitions. The UI must report each independently and never claim a
remote purge until a post-command probe status proves it was applied.

Revocation stops future access but does not silently delete historical facts.
Deletion is explicit and auditable.
