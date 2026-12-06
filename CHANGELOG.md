# Changelog

Notable changes to latticegate. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). All crates and
both npm packages share one version number.

Before 1.0, a minor version may change public APIs
([docs/versioning.md](docs/versioning.md) says what counts as a change).
Every release is **experimental and unaudited** until this file says
otherwise; see [docs/compliance.md](docs/compliance.md) for what each
maturity label means.

## [Unreleased]

### Added

- `latticegate/exchange`: keep a hosted identity provider and make
  everything behind it post-quantum. `createTokenExchange` verifies a
  provider's RS256, ES256 or EdDSA token once (WebCrypto only, a strict JOSE
  parser, the provider's keys through the remote JWK Set cache) and mints a
  short-lived ML-DSA access token for one of your services, as a function
  and as an RFC 8693 token endpoint (`handler` for Fetch, `nodeHandler` for
  Express and Fastify). Presets `clerk`, `auth0`, `supabase` and `oidc` each
  accept one kind of token (Supabase projects on the shared HS256 secret are
  refused). Minted tokens never outlive the provider's, carry only `sub`
  unless mapped, grant no scope unless allowed, and record their classical
  origin in `latticegate_upstream`. The provider's own login stays classical:
  a forged provider token would still be exchanged. Tokens the provider
  restricted are refused rather than unbound (sender-constrained `cnf`,
  `authorization_details`, ID tokens); impersonation and agent sessions
  (`act`) are carried as `act.sub`, or refused with `actors: "refuse"`;
  Auth0 machine-to-machine tokens and Supabase anonymous users only on
  request; `onExchange` lets an application refuse a provider token it has
  seen before. Classical keys held for this are refused by name by
  `jwt.verify` and `latticegate/auth`, which stay post-quantum only. Six
  error codes:
  `ERR_EXCHANGE_REQUEST`, `ERR_EXCHANGE_GRANT_TYPE`, `ERR_EXCHANGE_TARGET`,
  `ERR_EXCHANGE_SCOPE`, `ERR_EXCHANGE_TOKEN_KIND`, `ERR_EXCHANGE_DENIED`.
- `latticegate/better-auth`: a Better Auth plugin, `postQuantumTokens`, that
  issues ML-DSA access tokens for the signed-in user (server-only, from the
  session in the database; an impersonated session gets `act.sub`, the
  administrator) and serves their JWK Set. `better-auth` is an optional peer
  dependency; Better Auth without a database or secondary storage is
  refused.
- Recipes for exchanging Clerk, Auth0 and Supabase tokens and for Better
  Auth.

### Changed

- `createIssuer`, `createAuthenticator` (static `keys`) and
  `createRemoteJwkSet` (`fetch`) read their options once, at creation:
  changing the objects passed in afterwards no longer changes them.

## [0.1.0] - 2026-12-05

The first release, to crates.io and npm. Experimental and unaudited: the
primitives are tested against the official vectors and other
implementations, and their compiled code is checked for secret-dependent
timing, but they have had neither a line-by-line human review nor an
independent audit, and nothing here is FIPS 140-3 validated. Do not rely on
it to protect production secrets yet.

### Added

- `latticegate-mlkem`: ML-KEM-512/768/1024 (FIPS 203) in safe `no_std` Rust.
- `latticegate-mldsa`: ML-DSA-44/65/87 (FIPS 204): pure, HashML-DSA with all
  twelve pre-hash functions, and external μ.
- `latticegate-keccak`, `latticegate-ct`, `latticegate-rng`: SHA-3 and SHAKE
  (FIPS 202), constant-time helpers, and the random-source interface.
- `latticegate`: algorithms chosen at run time, PKIX key encodings (RFC 9881,
  RFC 9935), and X25519MLKEM768 (RFC 10024) and X-Wing behind the `hybrid`
  feature.
- `latticegate-jose`: ML-DSA JWS, JWT and JWK (RFC 9964), and a verifier that
  accepts classical and post-quantum tokens side by side during a migration.
- `latticegate-tower`: a Tower layer and axum extractor that admit only
  requests with a valid ML-DSA access token (`typ` `at+jwt` by default) and
  answer 400, 401, 403 or 503 as RFC 6750 describes, and `RemoteJwks`, a
  JWK Set cache with one shared fetch, a refetch cool-down, a timeout and
  size limits. An HTTPS client (rustls with aws-lc-rs, X25519MLKEM768
  offered first) is behind the `fetch` feature.
- `latticegate-policy`: the profiles `cnsa2-strict`, `cnsa2-transitional`,
  `nist-default`, `eu-hybrid`, `pq-web` and `compat` as versioned data, a
  decision engine, and token size budgets.
- The `latticegate` command-line tool: `keygen`, `sign`, `verify`, `kem`,
  `jwt`, `jwk`, `policy`, `doctor`, `info`.
- The `latticegate` npm package: the same API in TypeScript on a WebAssembly
  build, for browsers, Node.js, Deno, Bun and Cloudflare Workers.
- The auth kit, as subpath exports of the npm package: `latticegate/issuer`
  (signing and key rotation), `latticegate/jwks` (a cached remote JWK Set
  that `jwt.verify` accepts), `latticegate/session` (an opaque session
  cookie), `latticegate/auth` (bearer authentication for any framework) and
  `requireAuth` middleware in `latticegate/hono`, `/express`, `/fastify` and
  `/tanstack-start`. New error kinds `request` and `unavailable` and seven
  error codes for them.
- A TanStack Start example with a complete post-quantum sign-in flow.
- For AI coding assistants: `llms.txt` and `llms-full.txt`, an error
  reference (`docs/errors.md`), recipes whose code runs in CI
  (`docs/recipes`), the `latticegate-mcp` MCP server (`packages/mcp`), and an
  agent skill and Cursor rule (`skills/`).
- Verification: pinned NIST ACVP, Wycheproof and C2SP CCTV vectors;
  differential tests against AWS-LC, RustCrypto, libcrux, `fips204`, Go and
  Node.js; Valgrind taint checks and a division-instruction scan on compiled
  binaries.

[Unreleased]: https://github.com/BetaBots-LLC/latticegate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/BetaBots-LLC/latticegate/releases/tag/v0.1.0
