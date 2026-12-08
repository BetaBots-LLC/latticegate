---
title: "ADR 0006: The token exchange accepts classical signatures, in one place"
status: proposed
date: 2026-12-05
---

# ADR 0006: The token exchange accepts classical signatures, in one place

## Context

Until this decision the npm package verified ML-DSA tokens only: classical
algorithms (RS256, ES256, EdDSA) lived in the Rust crate `latticegate-jose`,
behind an off-by-default `classical` feature, for migrations
([ADR 0005](0005-http-middleware-and-its-dependencies.md) keeps the
middleware post-quantum only).

Hosted identity providers (Clerk, Auth0, Supabase Auth, Okta, Microsoft
Entra) sign their tokens with RS256 or ES256, and their customers cannot
change that ([research/06](../research/06-auth-token-migration.md),
Section 7.3). Asking teams to leave their provider before any service can
use post-quantum tokens means most never start. The roadmap's next step
("make existing identity providers post-quantum") is to verify the
provider's token once, at the edge, and exchange it (RFC 8693) for a
short-lived ML-DSA token for one internal service.

That requires verifying a classical signature in the npm package, which
AGENTS.md treats as an architectural change: an algorithm family enters a
package that did not have it.

## Decision

- **One module verifies classical signatures:** `latticegate/exchange`
  (with its internal `classical` module). It verifies a provider's RS256,
  ES256 or EdDSA token and mints an ML-DSA token; it never signs with a
  classical algorithm.
- **WebCrypto only.** Signatures are checked with `crypto.subtle`
  (RSASSA-PKCS1-v1_5/SHA-256, ECDSA P-256/SHA-256, Ed25519). No
  cryptographic dependency is added; the JOSE envelope parser is the
  project's own (strict, linear time, no regular expressions). Key material
  that WebCrypto handles differently across runtimes is checked before
  import: P-256 points must be on the curve; Ed25519 keys of small order or
  with a non-canonical encoding are refused (on Bun and Deno a signature
  with R = identity and S = 0 verifies under them for any message).
- **Classical keys never reach the post-quantum verifiers.** The provider's
  key set is a separate cache, never registered as a key source of
  `jwt.verify`, and `jwt.verify` and `latticegate/auth` refuse it by name.
  `requireAuth` and its adapters stay post-quantum only.
- **Presets, not options, describe providers** (`clerk`, `auth0`,
  `supabase`, `oidc`): issuer, key URL, algorithms, audience rule and token
  kind come from the preset; a description written by hand is refused.
- **Restrictions are refused, not dropped.** A provider token that is
  sender-constrained (`cnf`), carries `authorization_details` or is an ID
  token (`nonce`, `at_hash`, `c_hash`, `s_hash`) is not exchanged: turning
  it into a plain bearer token would remove what its issuer required. An
  actor (`act`) is carried into the minted token (`act.sub`), or refused.
- **The minted token says where it came from**: a `latticegate_upstream`
  claim with the provider's issuer and the classical algorithm.

## Consequences

- The npm package is no longer "post-quantum only" as a whole. The
  documentation says so where it used to say the opposite, and says that the
  exchange does not make the provider's login post-quantum: a forged
  provider token (forged with a quantum computer or a stolen provider key)
  is still exchanged. The threat model has a section on this trust root.
- The exchange existed in TypeScript only at first; `latticegate-tower`
  now has it too, behind its off-by-default `exchange` feature (issue 33),
  within the same limits: its `exchange` module is the crate's one place
  that accepts a classical signature, verification only (the `classical`
  feature of `latticegate-jose`), with the same presets read from one data
  file, and the provider's keys never reach an `AuthLayer` or a `Verifier`.
  CONTRIBUTING.md, rule 5, applies: shared cases and a differential test
  hold the two to the same behaviour (`docs/parity.md`).
- Classical verification has its own tests: algorithm confusion, token
  kinds per provider, a differential test against panva's `jose`, a
  randomized test and mutants. It is the one place a classical signature is
  trusted, so it is the one place to remove when providers sign with
  ML-DSA.

## Alternatives considered

- **A JOSE library (panva's `jose`) as a runtime dependency.** Rejected: the
  package has no runtime dependencies besides its WebAssembly module, and
  the envelope rules here are stricter than a general library's defaults
  (duplicate members, canonical base64url, required `exp` and `sub`,
  provider-specific token kinds). `jose` is used as a test oracle instead.
- **Verify the provider's token in every service.** Rejected: every service
  would then trust a classical signature, which is what the exchange
  removes.
- **Wait for providers to sign with ML-DSA.** Rejected as the only path: none
  has announced it (research/06, Section 7.3); the exchange is the one
  place to change when one does.
- **The gateway (roadmap 0.3) instead of a library.** The library comes
  first because it is usable today in the frameworks the kit supports; the
  gateway will build on it.
