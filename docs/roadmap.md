---
title: Roadmap
status: living document
date: 2026-12-10
---

# Roadmap

Ordered by what makes the next step trustworthy, not by what is most
exciting. The reasoning behind the order is in the research reports linked
from each section.

## 0.1 — Foundation (2026-12-06, experimental)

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

### 0.1.1 — additions and fixes (2026-12-07)

A patch release: nothing in it changes what 0.1.0 does
([versioning.md](versioning.md)).

- Middleware for three more frameworks: `latticegate/koa`,
  `latticegate/elysia` and `latticegate/nestjs`.
- The test suite runs on Windows, with the fixes it needed in the
  command-line tool.
- The seed-format (`tr1`) NIST ACVP vector sets for ML-KEM and ML-DSA.
- Data-independent timing on AArch64 (the `DIT` bit) around operations on
  secret data, as an optional feature
  ([#15](https://github.com/BetaBots-LLC/latticegate/issues/15)).
- The MCP server's setup instructions, tried in the clients themselves.
- ML-DSA needs much less stack, above all in unoptimised builds: the first
  example of its README no longer overflows the main thread of a Windows
  program ([#54](https://github.com/BetaBots-LLC/latticegate/issues/54)).
- `serde_json` 1.0.157 or later is required, for two advisories that the
  0.1.0 packages were not exposed to.

## 0.2 — Adopt it in one command, in any stack

The aim of 0.2: a developer who has never heard of ML-DSA has a protected
route and a passing test in a minute, in the stack they already use, with
the identity provider they already have, and without making a security
decision. Tracked in
[#47](https://github.com/BetaBots-LLC/latticegate/issues/47). Released as
0.2.0 on 2026-12-10 with everything marked done below; the rest is still to
come.

### How the pieces fit

latticegate is a set of small libraries with one job each. They share one
core, and none of them asks you to adopt the others: take the token library
alone, or only the middleware in front of an issuer you already run.

| Piece | Its one job | Rust | npm |
| --- | --- | --- | --- |
| Tokens | Sign and verify ML-DSA tokens and keys (RFC 9964) | `latticegate-jose` | `latticegate` (`jwt`, `jwk`) |
| Issuer | Issue access tokens, rotate the signing key, publish the JWK Set | `AccessTokenIssuer`, `ServeJwks` | `latticegate/issuer`, `latticegate/jwks` |
| Auth | Let a request through only with a valid token | `latticegate-tower` (Tower, axum) | `latticegate/auth` and an adapter per framework |
| Session | An opaque cookie in the browser, the token on the server | | `latticegate/session` |
| Exchange | Turn a hosted provider's token into an ML-DSA token | `latticegate-tower` (the `exchange` feature, since 0.2.0) | `latticegate/exchange`, `latticegate/better-auth` |
| Policy | Which algorithm is allowed until when, and does the token fit | `latticegate-policy` | `latticegate` (`policy`) |
| Testing | Test protected routes without an identity provider | the `testing` feature | `latticegate/testing` |
| Command line | Keys, tokens, policy checks and size checks from a shell | `latticegate-cli` | `latticegate-cli` (the prebuilt binary, since 0.2.0) |
| Assistants | Computed answers and tested recipes for AI coding assistants | | `latticegate-mcp`, `llms.txt`, the agent skill |
| Primitives | ML-KEM and ML-DSA themselves | `latticegate-mlkem`, `latticegate-mldsa` | inside the package |

Four rules hold for every piece, and decide what gets built next:

- **The core knows no framework.** An adapter is a few lines over
  `createAuthenticator` or the Tower layer, and every adapter passes the same
  list of requests. Writing one for a framework we do not ship should take an
  afternoon: the list is published as the adapter kit
  ([Write an adapter](recipes/write-an-adapter.md)).
- **Types carry the configuration.** The claims your handler reads have the
  type your schema produced; a mistake in the options fails at start-up, not
  on the first request.
- **It works with what you have.** Your framework, your identity provider,
  your tokens during the change. Nothing here needs you to replace something
  first.
- **Every example is run.** Code in the documentation comes from files that
  CI executes. An assistant or a person can copy it as it stands.

### 1. Start in one command

- **A starter.** `npm create latticegate` adds a key, an issuer, the JWK Set
  route, a protected route and its test to an existing app or an empty
  folder. Done in 0.2.0
  ([#25](https://github.com/BetaBots-LLC/latticegate/issues/25),
  [ADR 0009](decisions/0009-starter-create-latticegate.md)).
- **The command-line tool without a Rust toolchain**: `npx latticegate-cli`,
  `cargo binstall`, Homebrew. Done in 0.2.0
  ([#24](https://github.com/BetaBots-LLC/latticegate/issues/24),
  [ADR 0008](decisions/0008-command-line-tool-on-npm-and-binstall.md)).
- **One small runnable example per framework** (done in 0.2.0:
  [`examples/`](https://github.com/BetaBots-LLC/latticegate/tree/main/examples);
  [#26](https://github.com/BetaBots-LLC/latticegate/issues/26)), a quick
  start per framework behind a "pick your stack" front door (done in
  0.2.0: [quick starts](https://latticegate.dev/docs/start);
  [#27](https://github.com/BetaBots-LLC/latticegate/issues/27)), and
  migration guides from the token libraries people use today (done in
  0.2.0: [`jsonwebtoken`](recipes/migrate-from-jsonwebtoken.md),
  [`jose`](recipes/migrate-from-jose.md), the
  [Rust `jsonwebtoken` crate](recipes/migrate-from-jsonwebtoken-rust.md);
  [#28](https://github.com/BetaBots-LLC/latticegate/issues/28)).

### 2. Every framework

- SvelteKit, Nuxt / H3, Astro and React Router (done in 0.2.0;
  [#29](https://github.com/BetaBots-LLC/latticegate/issues/29)); actix-web
  (`latticegate-actix`) and tonic (a feature of `latticegate-tower`) in Rust
  (done in 0.2.0;
  [#30](https://github.com/BetaBots-LLC/latticegate/issues/30)).
- The adapter kit: the request cases every adapter must pass, published, so
  that adapters can live outside this repository. Done in 0.2.0
  ([#31](https://github.com/BetaBots-LLC/latticegate/issues/31)).
- Fastify refuses an unauthenticated request before its body is parsed
  (done in 0.2.0;
  [#59](https://github.com/BetaBots-LLC/latticegate/issues/59)), and NestJS
  and Elysia have an early form that does the same (done in 0.2.0;
  [#60](https://github.com/BetaBots-LLC/latticegate/issues/60)).

### 3. Every identity provider

- Presets for WorkOS, Firebase Auth, Amazon Cognito, Microsoft Entra ID, Okta
  and Keycloak (done in 0.2.0;
  [#32](https://github.com/BetaBots-LLC/latticegate/issues/32)), and the
  exchange in Rust (done in 0.2.0: the `exchange` feature of
  `latticegate-tower`;
  [#33](https://github.com/BetaBots-LLC/latticegate/issues/33)). The
  reasoning is in the section on identity providers below.

### 4. See what is happening

- **A playground** on latticegate.dev: paste a token, see what is in it,
  verify it and check its size, without a request leaving the page. Done in
  0.2.0 ([#34](https://github.com/BetaBots-LLC/latticegate/issues/34)).
- **Telemetry.** OpenTelemetry spans and metrics for every verification, so a
  migration can be watched: which algorithms the tokens you accept really
  use. Done in 0.2.0 ([telemetry.md](telemetry.md),
  [#35](https://github.com/BetaBots-LLC/latticegate/issues/35)).
- **Discovery.** `latticegate scan` reports the classical signatures in a
  codebase and what a TLS endpoint negotiates, and writes a cryptographic bill
  of materials (CycloneDX). Inventory is the first action in the NSA advisory
  of December 2026. Done in 0.2.0
  ([ADR 0020](decisions/0020-scan.md),
  [research/G1](research/G1-nsa-primary-and-revised-deprecation-timeline.md),
  [#36](https://github.com/BetaBots-LLC/latticegate/issues/36)).

### 5. Production

- **Signers.** Sign with a key held by a key-management service; AWS KMS,
  which already signs with ML-DSA, first. Done in 0.2.0 for Rust and
  TypeScript, tested against a stand-in for the service and not yet against
  the service itself ([ADR 0019](decisions/0019-remote-signers.md),
  [#37](https://github.com/BetaBots-LLC/latticegate/issues/37)).
- **Native-first in JavaScript.** Use the runtime's own ML-KEM and ML-DSA
  where it exists (Node.js, Deno, Bun, Chromium, Cloudflare Workers) and fall
  back to WebAssembly elsewhere, behind the same API. Done in 0.2.0:
  Node.js and Chrome get the runtime's, after a self-test
  ([ADR 0014](decisions/0014-runtime-cryptography-in-javascript.md),
  [research/12](research/12-frontend-mobile.md),
  [#38](https://github.com/BetaBots-LLC/latticegate/issues/38)).
- **A second backend.** AWS-LC through `aws-lc-rs` behind the backend
  interface, for deployments that want an independently developed
  implementation or are working toward a validated module. Done in 0.2.0
  as the opt-in feature `aws-lc`, for ML-DSA in full and for ML-KEM without
  key generation, which waits for seed support in `aws-lc-rs`
  ([ADR 0016](decisions/0016-a-second-backend-aws-lc.md),
  [ADR 0002](decisions/0002-first-party-primitives-with-a-backend-seam.md),
  [#39](https://github.com/BetaBots-LLC/latticegate/issues/39)).

### 6. More languages

- **Python**, with FastAPI, Django and Flask middleware. Done in 0.2.0
  ([ADR 0017](decisions/0017-python-package.md),
  [#40](https://github.com/BetaBots-LLC/latticegate/issues/40)).
- **A native Go SDK** on Go's standard library, sharing the profiles and
  vectors. Done in 0.2.0 ([ADR 0015](decisions/0015-go-module.md),
  [ADR 0001](decisions/0001-rust-as-the-implementation-language.md),
  [#41](https://github.com/BetaBots-LLC/latticegate/issues/41)).

### 7. Trust, alongside all of it

- **Human review of every line of the primitives**
  ([status](ai-assistance.md#human-review-status),
  [#43](https://github.com/BetaBots-LLC/latticegate/issues/43)). Nothing in
  0.2 changes the maturity label until this is done.
- **Continuous fuzzing** of the parsers and an OpenSSF Scorecard: done in
  0.2.0 ([fuzzing.md](fuzzing.md),
  [#44](https://github.com/BetaBots-LLC/latticegate/issues/44)). Still to
  come: bounded proofs of the arithmetic kernels (value ranges, absence of
  overflow and panics).
- **Data-independent timing on AArch64** by default, once one release of
  evidence supports it
  ([#45](https://github.com/BetaBots-LLC/latticegate/issues/45)).
- **SLH-DSA (FIPS 205)**, a signature scheme that does not rest on lattices.
  Algorithm agility is only real if there is something to move to. Done in
  0.2.0 for the SHAKE parameter sets, for detached signatures
  ([ADR 0012](decisions/0012-slh-dsa.md),
  [#46](https://github.com/BetaBots-LLC/latticegate/issues/46)). ML-DSA's
  pre-hashed signing has the same safe default in 0.2.0
  ([ADR 0018](decisions/0018-pre-hash-strength-is-checked-by-default.md),
  [#66](https://github.com/BetaBots-LLC/latticegate/issues/66)).

Done in 0.2.0: a client-side `fetch` that attaches the token only to
listed origins and refreshes it once, `latticegate/client`
([#42](https://github.com/BetaBots-LLC/latticegate/issues/42)).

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
Better Auth plugin, `latticegate/better-auth`. In 0.2.0: presets for
WorkOS, Firebase Auth, Amazon Cognito, Microsoft Entra ID, Okta and Keycloak
([#32](https://github.com/BetaBots-LLC/latticegate/issues/32)), and the
same exchange in Rust
([#33](https://github.com/BetaBots-LLC/latticegate/issues/33)). Still to
come: plugins for Keycloak and Ory, and the gateway that runs it without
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
