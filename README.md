# latticegate

Post-quantum authentication you can adopt in an afternoon: ML-DSA signed
tokens (FIPS 204, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)),
ML-KEM key establishment (FIPS 203), and migration policy as data — from
Rust, the command line, and JavaScript in the browser, Node.js, Deno, Bun
and Cloudflare Workers.

Documentation, recipes and the error reference: **[latticegate.dev](https://latticegate.dev)**.

> [!warning] Experimental and unaudited
> latticegate's ML-KEM and ML-DSA are its own Rust implementations. They are
> tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors and against
> independent implementations, and their compiled code is checked for
> secret-dependent timing, but they have **not** been independently audited,
> are **not** FIPS 140-3 validated, and no code here is approved by NSA or
> NIST. Do not rely on it to protect production secrets yet. What would change
> that, step by step: [docs/compliance.md](docs/compliance.md).

## Why

Large quantum computers would forge today's RS256 and ES256 tokens. NIST
deprecates those algorithms after 2030 and disallows them after 2035
([NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547)); NSA's CNSA 2.0 moves
national-security systems sooner. Almost no identity provider or JWT library
issues post-quantum tokens yet. latticegate is the missing piece: safe
defaults, one obvious way to do each task, and errors that say what to
change.

## Five minutes

**One command** adds post-quantum tokens to a Hono, Express, Fastify,
TanStack Start, Koa, Elysia, NestJS, SvelteKit, H3, Astro or React Router
app, or makes a new one: a signing key kept out of git, an issuer and its JWK
Set route, `requireAuth` on a route, and that route's test, all copied from
examples this repository tests ([create-latticegate](packages/create-latticegate/README.md)).

> [!note] Not in 0.1.1
> `npm create latticegate` (or `pnpm create`, `yarn create`, `bun create`)
> is published with the next release. Until then, follow the
> [quick start](https://latticegate.dev/docs/start) for your framework.

**JavaScript / TypeScript** ([full guide](packages/latticegate/README.md)):

```ts
import { jwk, jwt } from "latticegate";

const privateKey = await jwk.generate();              // ML-DSA-65, seed private key
const publicKey = await jwk.toPublic(privateKey);

const token = await jwt.sign(
  { iss: "https://id.example.com", sub: "user-123", aud: "orders-api" },
  privateKey,                                         // expires in 5 minutes
);

const { claims } = await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"],                          // required: no default to forget
  issuer: "https://id.example.com",
  audience: "orders-api",
});
```

**Rust** ([full guide](crates/jose/README.md)):

```rust
use latticegate_jose::{AccessClaims, AccessTokenIssuer, Issuer, SigningKey, Verifier, profile};

let issuer = AccessTokenIssuer::builder()
    .issuer("https://id.example.com")
    .audience("orders-api")
    .key(SigningKey::from_jwk(&private_jwk)?) // from your secret store
    .build()?;
let token = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;

let verifier = Verifier::builder()
    .allow(profile::PQ_WEB)
    .issuer(Issuer::new("https://id.example.com").key_set(issuer.jwk_set()))
    .audience("orders-api")
    .require_type("at+jwt")
    .build()?;
let verified = verifier.verify(&token)?;
```

**Command line** ([full guide](crates/cli/README.md)):

```sh
latticegate keygen --out issuer.jwk
latticegate jwt sign --key issuer.jwk --claims claims.json > token.jwt
latticegate jwt verify --key issuer.pub.jwk --issuer https://id.example.com --audience orders-api token.jwt
latticegate doctor     # will these tokens fit through my cookies, proxies and load balancers?
```

**Protect an API** ([five-minute guide](packages/latticegate/README.md#protect-an-api-in-five-minutes)):
one middleware call for Hono, Express, Fastify, TanStack Start, Koa, Elysia
or NestJS, or a Tower layer for axum ([`latticegate-tower`](crates/tower));
from 0.2.0 also tonic gRPC servers and actix-web ([`latticegate-actix`](crates/actix)).

```ts
import { requireAuth } from "latticegate/hono";

app.use("/api/*", requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
}));
```

It fetches and caches the issuer's keys, accepts only post-quantum access
tokens, and answers refused requests as RFC 6750 describes without saying
why. `createIssuer` (`latticegate/issuer`; in Rust `AccessTokenIssuer` and
`ServeJwks`) signs the tokens and publishes the keys, with rotation; `createSessionManager` (`latticegate/session`) keeps the
token on the server behind an opaque cookie.

**A whole login flow:** [examples/tanstack-start-auth](examples/tanstack-start-auth)
signs ML-DSA tokens on the server, keeps a small session cookie in the
browser, verifies at a separate service, and switches policy profile with one
environment variable.

**Coming from another library?** Side-by-side guides for
[`jsonwebtoken` on npm](docs/recipes/migrate-from-jsonwebtoken.md),
[`jose`](docs/recipes/migrate-from-jose.md) and the
[`jsonwebtoken` crate](docs/recipes/migrate-from-jsonwebtoken-rust.md): each
call and its replacement, what does not carry over, and how to accept both
kinds of token during the change.

> [!tip] Post-quantum tokens are big
> An ML-DSA-65 JWT is about 4.7 KB — more than the 4,096 bytes a browser must
> keep per cookie. Keep tokens on the server behind an opaque session cookie,
> or send them in `Authorization` headers. `latticegate doctor` and
> `policy.tokenBudget` check this for you.

## What's in the box

| Package | What it does |
| --- | --- |
| [`latticegate-mlkem`](crates/mlkem) | ML-KEM-512/768/1024 (FIPS 203), safe `no_std` Rust |
| [`latticegate-mldsa`](crates/mldsa) | ML-DSA-44/65/87 (FIPS 204), pure, HashML-DSA and external μ |
| [`latticegate`](crates/latticegate) | Algorithm chosen at run time, PKIX keys (RFC 9881, RFC 9935), hybrids X25519MLKEM768 (RFC 10024) and X-Wing behind a feature |
| [`latticegate-jose`](crates/jose) | RFC 9964 JWS, JWT and JWK; `AccessTokenIssuer` for access tokens; a verifier that accepts classical and post-quantum tokens side by side during migration |
| [`latticegate-tower`](crates/tower) | Tower and axum middleware: admits only requests with a valid ML-DSA bearer token, keeps the issuer's JWK Set fresh, answers 400, 401, 403 or 503 as RFC 6750 describes; `ServeJwks` for the issuer's keys; `TestIssuer` (feature `testing`) to test protected routes |
| [`latticegate-actix`](crates/actix) | The same checks and answers for actix-web (from 0.2.0): `AuthMiddleware` and the `Auth` extractor, over `latticegate-tower`'s core; gRPC servers (tonic) use `latticegate-tower`'s feature `tonic` |
| [`latticegate-policy`](crates/policy) | Profiles as versioned data — `cnsa2-strict`, `cnsa2-transitional`, `nist-default`, `eu-hybrid`, `pq-web`, `compat` — with dates and sources ([docs/profiles.md](docs/profiles.md)) |
| [`latticegate` CLI](crates/cli) | Keys, signatures, tokens, profiles, and `doctor` for token sizes |
| [`latticegate` on npm](packages/latticegate) | The same API in TypeScript, built to WebAssembly, plus the auth kit: `latticegate/issuer`, `/jwks`, `/session`, `/auth`, middleware for Hono, Express, Fastify, TanStack Start, Koa, Elysia and NestJS (SvelteKit, H3, Astro and React Router from 0.2.0; and [any other framework](docs/recipes/any-framework.md)), typed claims with any Standard Schema, `/testing` to test protected routes and [to test an adapter you write](docs/recipes/write-an-adapter.md), `/exchange` for Clerk, Auth0, Supabase and OpenID Connect tokens, and `/better-auth`. The same behaviour as the Rust kit: [docs/parity.md](docs/parity.md) |
| [`latticegate-mcp`](packages/mcp) | MCP server that gives AI assistants computed answers: policy decisions, token sizes, token inspection, error explanations |
| [`latticegate-keccak`](crates/keccak), [`-ct`](crates/ct), [`-rng`](crates/rng) | SHA-3/SHAKE, constant-time helpers, randomness |

## Install

```sh
npm install latticegate                  # or pnpm, yarn, bun; Deno: deno add npm:latticegate
cargo add latticegate-jose               # or any crate above; API docs at https://docs.rs/<crate>
cargo install latticegate-cli --locked   # the `latticegate` command
```

Prebuilt `latticegate` binaries for Linux, macOS and Windows are on
[GitHub Releases](https://github.com/BetaBots-LLC/latticegate/releases).
Each package's guide (linked in the table) has the details.

> [!note] Not in 0.1.1
> From the next release, `npm create latticegate` sets up an app in one
> command ([above](#five-minutes)), and the same binaries install without a
> Rust toolchain:
> `npx latticegate-cli doctor` runs the command-line tool from npm (or
> `npm install --save-dev latticegate-cli`, then `npx latticegate`; the
> library `latticegate` does not contain it), `cargo binstall latticegate-cli`
> downloads the release archive, and each GitHub release carries a Homebrew
> formula, `latticegate.rb`. The Linux binaries become static (musl), for any
> distribution, Alpine included. See [packages/cli](packages/cli/README.md).

## Using latticegate with an AI assistant

The project is written to be used correctly by coding assistants as well as
people: one obvious call per task, required options instead of defaults you
can forget, unknown options rejected instead of ignored, and stable error
codes whose messages say what to change.

- Point your assistant at [llms.txt](llms.txt): the rules, the quick starts
  and links to every guide, in one small file. [llms-full.txt](llms-full.txt)
  is everything in one large file.
- [Recipes](docs/recipes/README.md) are task-sized pages whose code runs in
  CI, and the [error reference](docs/errors.md) explains every `ERR_*` code:
  what it means and what to change.
- The [MCP server](packages/mcp/README.md) gives an assistant computed
  answers instead of guesses: policy decisions for a date, whether tokens
  fit your cookies and proxies, what a token contains, why verification
  failed.
- An [agent skill](skills/latticegate/SKILL.md) and a
  [Cursor rule](skills/cursor/latticegate.mdc) walk an assistant through
  migrating an app's token auth; [docs/ai-assistants.md](docs/ai-assistants.md)
  explains how to install each of these.
- [context7.json](context7.json) carries the same rules for documentation
  servers such as Context7.
- Assistants working *in* this repository read [AGENTS.md](AGENTS.md).

## How it is checked

- **Vectors:** NIST ACVP, C2SP Wycheproof and CCTV, pinned in [vectors/](vectors/README.md);
  one-million-case accumulated digests agree with Go and OpenSSL.
- **Other implementations:** [interop/](interop/README.md) compares bytes and
  verdicts with AWS-LC, RustCrypto, libcrux, `fips204`, Go and Node.js, and
  a mutation script shows the harness catches eight planted bugs; the token
  layer is tested against Node.js and panva/jose.
- **Timing:** secrets never choose a branch, an index or a division; this is
  checked on compiled binaries in CI, on x86-64 and arm64, with Valgrind
  taint tracking at several optimisation levels and a division scan
  ([ADR 0003](docs/decisions/0003-constant-time-strategy.md)). These are
  targeted checks, not a guarantee.
- **No `unsafe`** in any primitive.
- **Fuzzing:** [cargo-fuzz targets](docs/fuzzing.md) for the parsers an
  attacker reaches first (tokens, JWKs, key and signature encodings,
  PKCS#8 and PEM, the `Authorization` header, the token exchange) check
  properties beyond "no panic"; pull requests fuzz the targets whose code
  changed, and a planted panic in each parser must be found within that
  budget. Fuzzing finds bugs; a run that finds none does not show there are
  none.
- **Supply chain:** the [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/BetaBots-LLC/latticegate)
  of this repository, published by a weekly run.

How it fits together: [docs/architecture.md](docs/architecture.md). What it
defends against and what it doesn't: [docs/threat-model.md](docs/threat-model.md).

## Roadmap

1. **0.1 Foundation** (now): the primitives, tokens, CLI, npm package.
2. **Make existing identity providers post-quantum:** verify Clerk, Auth0 or
   Okta tokens at the edge and exchange them for ML-DSA tokens between your
   services (RFC 8693); plugins for Better Auth, Keycloak and Ory.
   The first part is in 0.1.0: `latticegate/exchange` (Clerk, Auth0,
   Supabase Auth and any OpenID Connect provider) and `latticegate/better-auth`
   ([guide](packages/latticegate/README.md#keep-your-identity-provider-make-everything-behind-it-post-quantum)).
   The provider's own sign-in and token stay classical: a forged provider
   token would still be exchanged.
3. **The gateway:** a reverse proxy, in the spirit of nginx and Caddy, whose
   default configuration is post-quantum.
4. **Later:** a self-hostable post-quantum OpenID Connect provider — after an
   independent audit.

Details and the assurance track: [docs/roadmap.md](docs/roadmap.md).

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md), the [Code of Conduct](CODE_OF_CONDUCT.md)
and [GOVERNANCE.md](GOVERNANCE.md). Questions go to
[Discussions](https://github.com/BetaBots-LLC/latticegate/discussions).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Much of this code was drafted with AI
assistance and is awaiting line-by-line human review:
[docs/ai-assistance.md](docs/ai-assistance.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
