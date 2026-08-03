# ADR-0001: Keep VibeBar Probe in a separate repository

- Status: accepted for design
- Date: 2026-08-03

## Context

Vibe Bar is a macOS 26 Swift package and menu-bar application. A remote probe
needs a different toolchain and release surface: Linux systemd packaging,
cross-compilation, a durable local outbox, remote enrollment, and a versioned
wire protocol.

Putting those concerns inside the Vibe Bar repository would couple unrelated
builds, enlarge the macOS release attack surface, and make it harder to reason
about which component is allowed to read local CLI logs.

## Decision

Create `vibebar-probe` as an independent repository.

The probe repository owns collection and transport up to an encrypted batch.
Vibe Bar owns decryption, persistence, aggregation, and UI after a batch reaches
the Mac. A hosted relay is a third deployment boundary and should not be hidden
inside either client repository.

## Consequences

- Parser behavior needs cross-repository contract fixtures and versioned test
  vectors.
- Probe and Vibe Bar releases can advance independently within a declared
  protocol compatibility window.
- Each artifact has a smaller permission surface and clearer SBOM.
- Changes that span the probe and the app require two branches/PRs and an
  integration test against the same protocol vectors.
