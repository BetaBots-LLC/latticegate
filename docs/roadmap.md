---
title: Roadmap
status: living document
date: 2026-12-06
---

# Roadmap

Ordered by what makes the next step trustworthy, not by what is most
exciting. The reasoning behind the order is in the research reports linked
from each section.

## 0.1 — Foundation (this release, experimental)

- First-party ML-KEM and ML-DSA in safe Rust, tested against NIST ACVP,
  Wycheproof and C2SP CCTV vectors.
- Differential tests against independent implementations.
- Constant-time checks on compiled binaries, with controls.
- Policy profiles as versioned data, with a decision engine and token
  size budgets.
- ML-DSA tokens: JWS, JWT and JWK per RFC 9964, with a verifier built for
  migration.
- A command-line tool and an npm package built on WebAssembly.
- The auth kit, so that adopting it is a few lines: an issuer with key
  rotation (`createIssuer`, `AccessTokenIssuer`), a cached remote JWK Set,
  an opaque session cookie, middleware for Hono, Express, Fastify and
  TanStack Start (npm) and for Tower and axum (`latticegate-tower`), typed
  claims, test helpers, and the token exchange for hosted identity
  providers with a Better Auth plugin.
- Built to be used correctly by AI coding assistants: `llms.txt`, recipes
  whose code runs in CI, an error reference, an MCP server and an agent
  skill ([ai-assistants.md](ai-assistants.md)).
- The first release to crates.io and npm, and the command-line tool as
  prebuilt binaries with build attestations on GitHub Releases
  ([releasing.md](releasing.md)).

Everything in 0.1 is labelled experimental and unaudited.

## 0.2 — Make it usable in production stacks

- **Human review of every line of the primitives**
  ([status](ai-assistance.md#human-review-status)). Nothing below changes the
  maturity label until this is done.
- **A second backend.** AWS-LC through `aws-lc-rs` behind the backend
  interface, for deployments that want an independently developed
  implementation or are working toward a validated module
  ([ADR 0002](decisions/0002-first-party-primitives-with-a-backend-seam.md)).
- **Native-first in JavaScript.** Use the runtime's own ML-KEM and ML-DSA
  where it exists (Node.js, Deno, Bun, Chromium, Cloudflare Workers) and fall
  back to WebAssembly elsewhere, behind the same API
  ([research/12](research/12-frontend-mobile.md)).
- **More frameworks and languages.** The first middleware shipped in 0.1;
  next are the adapters people ask for, Python bindings and a signer
  interface for key-management services (AWS KMS already signs with ML-DSA).
- **Discovery.** `latticegate scan` to report what a TLS endpoint negotiates,
  and a cryptographic bill of materials (CycloneDX) for configurations and
  token settings. Inventory is the first action in the NSA advisory of
  December 2026 ([research/G1](research/G1-nsa-primary-and-revised-deprecation-timeline.md)).
- **A native Go SDK** on Go's standard library, sharing the profiles and
  vectors ([ADR 0001](decisions/0001-rust-as-the-implementation-language.md)).
- **SLH-DSA (FIPS 205)**, a signature scheme that does not rest on lattices.
  Algorithm agility is only real if there is something to move to.
- **Continuous fuzzing and bounded proofs** of the arithmetic kernels (value
  ranges, absence of overflow and panics).

## Make existing identity providers post-quantum (begun in 0.1)

Hosted identity providers (Google, Microsoft Entra, Okta, Auth0, Clerk) issue
RS256 or ES256 tokens only. Rather than replace them, the first gateway
feature verifies their tokens at the edge and exchanges them (RFC 8693 token
exchange) for ML-DSA tokens used between internal services. Teams get
post-quantum service-to-service authentication without leaving their
provider. Alongside it: plugins for open-source auth frameworks that lack
ML-DSA today (Better Auth, Keycloak, Ory).

This does not make the provider's own login post-quantum: a forged
provider token would still be exchanged. It moves everything behind the
exchange to post-quantum signatures today, and leaves one well-marked
place to change when the provider catches up.

In 0.1.0: the exchange as a library, `latticegate/exchange`, with presets
for Clerk, Auth0, Supabase Auth and any OpenID Connect provider, an
RFC 8693 token endpoint for Hono, Express, Fastify and TanStack Start, and a
Better Auth plugin, `latticegate/better-auth`. Still to come: Keycloak and Ory, the same
exchange in Rust (`latticegate-tower`), and the gateway that runs it without
application code.

## 0.3 — The gateway

A reverse proxy in the spirit of nginx and Caddy whose default configuration
is the post-quantum one ([research/10](research/10-gateway-landscape.md),
[research/G6](research/G6-gateway-base-and-prior-art.md)):

- hybrid TLS without configuration, and a "post-quantum required" switch;
- verification of ML-DSA tokens at the edge and exchange for compact internal
  credentials, so services behind header-size limits keep working;
- every connection and token recorded with the algorithms it actually used —
  the "live detection" the NSA advisory asks for;
- driven by the same policy profiles as the library.

Built on rustls with its own HTTP core: testing showed the obvious framework
choice does not negotiate post-quantum key exchange in its rustls
configuration. Adapters for existing proxies (a Caddy module, Envoy external
authorization, nginx `auth_request`) come first where they deliver the same
value sooner.

## Later — a post-quantum-first identity provider

A self-hostable OpenID Connect provider in Rust that issues post-quantum
tokens by default and reuses the policy engine: users, sessions, social
login, MFA, passkeys, organizations and sign-in components. This is a
product of its own (an estimated 12–18 months for a small team), and an
identity provider holds the keys to everything its users protect, so it waits
until the cryptography underneath has had human review and an independent
audit.

## Assurance track (runs alongside, gates the version numbers)

| Step | What it unlocks |
| --- | --- |
| Human line-by-line review of the primitives | "reviewed" in the maturity table |
| Independent audit of a tagged commit, arithmetic in scope, report published unedited ([research/11](research/11-oss-governance-audit.md)) | A 1.0 release of the primitives |
| CAVP algorithm certificates through an accredited laboratory | "CAVP-tested" |
| Formal verification of arithmetic kernels, with a published boundary of what is and is not proved | "verified (scope …)" |
| FIPS 140-3 module validation, if a sponsor exists | "validated", with a certificate number |

## Side-channel research track

The founder's field, and where this project can contribute something the
ecosystem lacks ([research/G4](research/G4-side-channel-evaluation-and-masking-sota.md)):

- **An open evaluation harness** for power and electromagnetic leakage of
  ML-KEM and ML-DSA on common microcontrollers: capture scripts, fixed-versus-
  random leakage tests, and published results for widely used
  implementations. Today's implementations put physical attacks out of scope
  and nobody publishes this.
- **A hardened embedded profile** (masking, fault countermeasures), built on
  published gadgets and evaluated with the harness, described by what was
  measured and never by the word "resistant".
- **Guidance the standards lack**: side-channel considerations for ML-DSA in
  JOSE and COSE (FIPS 204 treats verification of bearer tokens as sensitive;
  RFC 9964 has no such section), and a compact proof-of-possession format
  for post-quantum keys.

## Not planned

- Algorithms that are not standardized, outside clearly marked feature flags.
- Any claim of validation, approval or audit before the evidence exists.
