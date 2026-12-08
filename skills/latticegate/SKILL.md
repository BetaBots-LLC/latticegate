---
name: latticegate
description: Migrate an application's token authentication (JWTs, access tokens, JWK Sets, API middleware) to post-quantum ML-DSA signatures with latticegate, or write new code that issues post-quantum access tokens or protects an API with them (Hono, Express, Fastify, TanStack Start, axum). Use when the user asks to add post-quantum or quantum-safe auth, to replace RS256/ES256/EdDSA tokens, to use ML-DSA or ML-KEM, or mentions latticegate.
when_to_use: '"add post-quantum auth", "make our JWTs quantum-safe", "migrate RS256 to ML-DSA", "protect this API with post-quantum tokens", "use latticegate", "PQC tokens", "ML-DSA JWT"'
license: MIT OR Apache-2.0
---

# Post-quantum token auth with latticegate

latticegate signs and verifies JSON Web Tokens with ML-DSA (FIPS 204, as
standardized for JOSE in RFC 9964), offers ML-KEM (FIPS 203), and answers
policy questions from dated profiles. TypeScript: the npm package
`latticegate` (WebAssembly), with an auth kit: `latticegate/issuer`,
`latticegate/jwks`, `latticegate/session`, `latticegate/auth`,
`requireAuth` for Hono, Express, Fastify, TanStack Start, Koa, Elysia and
NestJS, `latticegate/exchange`, `latticegate/better-auth`, and, for tests only,
`latticegate/testing`. Rust: `latticegate-jose` (`AccessTokenIssuer`),
`latticegate`, and `latticegate-tower` (axum and Tower middleware,
`ServeJwks`, `TestIssuer`). CLI: `latticegate`. All of it is in 0.1.0,
except `latticegate/koa`, `/elysia` and `/nestjs`, which need 0.1.1 or later
(with 0.1.0, use `createAuthenticator` there).
It is **experimental and unaudited**: say so when you introduce it, and
follow "What you must not claim" below.

Work in five steps. Do not skip the inventory, and do not write latticegate
code from memory: copy it from the recipes.

## Where the facts are

- If the `latticegate` MCP server is connected, use its tools: `get_recipe`
  and `list_recipes` (tested code), `auth_check` (what the middleware
  answers for a request), `policy_check` and `policy_describe`,
  `token_budget`, `jwt_inspect` (decodes without verifying), `jwt_verify`,
  `explain_error`, `generate_signing_key`.
- Otherwise read
  <https://latticegate.dev/llms.txt>
  (rules and links) or `llms-full.txt` (everything in one file), and the
  recipes under `docs/recipes/` of
  <https://github.com/BetaBots-LLC/latticegate>.
- If something is not in those documents, it does not exist. Say so; do not
  invent an API, an option or a package.

## 1. Inventory

Find every place tokens are **signed** and **verified**, and record for each:
the library, the algorithm, who holds the key, where the token travels, and
its lifetime. Search, for example:

```sh
git grep -nE "jsonwebtoken|from ['\"]jose['\"]|jwt\.(sign|verify|decode)|jwtVerify|SignJWT|createRemoteJWKSet|passport-jwt|express-jwt|jwks|RS256|ES256|PS256|EdDSA|HS256" -- ':!*.lock'
git grep -nE "Authorization|Bearer|Set-Cookie|cookies?\.set|localStorage\.setItem" -- '*.ts' '*.tsx' '*.js' '*.mjs'
```

Sort what you find:

- **Tokens your code signs** with a public-key algorithm (RS*, PS*, ES*,
  EdDSA, Ed25519): these are what latticegate replaces.
- **Tokens an external identity provider signs** (Auth0, Okta, Entra ID,
  Cognito, Google, Clerk, Keycloak ...): you cannot change their algorithm.
  They stay classical until the provider offers ML-DSA. Your options: keep
  verifying them as they are, or exchange them at your edge for your own
  short-lived ML-DSA token with `createTokenExchange` from
  `latticegate/exchange` and the provider's preset (`clerk`, `auth0`,
  `supabase`, `workos`, `firebase`, `cognito`, `entra`, `okta`, `keycloak`,
  `oidc`; a recipe `exchange-<preset>-token` for each but `oidc`).
  Say that the provider's login stays classical:
  a forged provider token would still be exchanged.
  Better Auth: the `postQuantumTokens` plugin of `latticegate/better-auth`
  (recipe `better-auth`).
- **HMAC tokens and sessions** (HS256 with a random secret of 256 bits):
  not what a quantum computer breaks. NIST IR 8547, Section 4.1.3, says
  approved symmetric primitives with at least 128 bits of classical security
  are believed to meet at least Category 1 against quantum attack. Do not
  migrate them for quantum reasons; check the secret's length instead.
  latticegate's verifiers never accept HS* (they verify public-key tokens).
- **Tokens stored in cookies or browser storage**: ML-DSA tokens do not fit
  (step 2).

## 2. Decide the pattern

Every pattern uses the auth kit of the npm package (subpaths
`latticegate/issuer`, `/jwks`, `/session`, `/auth` and the framework
adapters) or the Rust crate `latticegate-tower`. Do not hand-roll a JWK Set
cache, a session cookie or a bearer-header parser.

- **Your auth server issues the tokens**: `createIssuer` from
  `latticegate/issuer` (ML-DSA-65 access tokens with `typ: "at+jwt"`, five
  minutes), serving `issuer.jwksResponse()` at `/.well-known/jwks.json`;
  in Rust `AccessTokenIssuer` (`latticegate-jose`) and the route
  `ServeJwks` (`latticegate-tower`, feature `axum`). Recipes
  `issue-and-verify`, `publish-jwks`, `protect-an-axum-api`.
- **An API accepts them**: `requireAuth` from `latticegate/hono`,
  `/express`, `/fastify`, `/tanstack-start`, `/koa`, `/elysia` (a
  `.derive()` step) or `/nestjs` (a guard), and from 0.2.0 `/sveltekit`
  (a `handle` hook), `/h3` (Nitro and Nuxt too), `/astro` (`onRequest`)
  or `/react-router` (`auth.protect(fn)` around a loader or action),
  `createAuthenticator` from `latticegate/auth` for any other framework (it
  takes a Fetch `Request` or a Node.js request; recipe `any-framework` shows
  Next.js),
  `AuthLayer` from `latticegate-tower` in Rust; each with `issuer`,
  `audience`, `jwksUri`, the scopes the routes need and, if the
  routes read claims beyond `sub`, a `claims` schema (recipe
  `typed-claims`). Never `jwt.verify` in each handler. Recipes
  `protect-an-api`, `protect-an-axum-api`.
- **Tests of the protected routes**: `createTestIssuer` from
  `latticegate/testing`, in tests only; recipe `test-protected-routes`
  (step 5).
- **Browser to your backend**: keep the token on the server; the browser
  gets an opaque `__Host-` session cookie from `createSessionManager`
  (`latticegate/session`), and the backend sends the token on in
  `Authorization: Bearer`. Recipe `server-side-session`; complete example in
  `examples/tanstack-start-auth`.
- **Service to service**: the caller sends a token from the issuer for the
  callee's audience and scopes; the callee uses the middleware. Recipe
  `service-to-service`.
- **Existing classical tokens still in flight**: the middleware accepts
  post-quantum tokens only, by design. During the window, use the Rust
  migration verifier (`latticegate-jose` with feature `classical`) or route
  classical tokens to the existing library as recipe `migration-verify`
  shows; then switch to the middleware. Move verifiers before issuers.

ML-DSA tokens are large: about 3.5 KB (ML-DSA-44), 4.7 KB (ML-DSA-65),
6.5 KB (ML-DSA-87). Browsers only guarantee 4,096 bytes per cookie. Check
with `token_budget`, `policy.tokenBudget` or `latticegate doctor`.

## 3. Choose a profile

- `pq-web`: ordinary web products; ML-DSA-65 (default) or ML-DSA-44. The
  middleware uses it when you set neither `algorithms` nor `profile`.
- `compat`: first migration step; tolerates the classical algorithms in use
  on NIST IR 8547's schedule (for the migration verifier, not the
  middleware, which never accepts them).
- `nist-default`, `cnsa2-strict`, `cnsa2-transitional`, `eu-hybrid`: when the
  user names U.S. federal, U.S. national-security or EU/BSI/ANSSI
  requirements. `profile: "cnsa2-strict"` on the middleware accepts
  ML-DSA-87 only; give the issuer an ML-DSA-87 key.

Ask instead of guessing: `policy_check` / `policy.check(profile, algorithm,
use, { date })`, including a future date ("what breaks in 2031?"), and
`policy_describe` / `policy.describe(profile)`. Put the profile name in
configuration (an environment variable), not in code.

## 4. Implement with the recipes

Copy from `protect-an-api`, `any-framework`, `typed-claims`,
`test-protected-routes`, `protect-an-axum-api`, `issue-and-verify`,
`service-to-service`, `server-side-session`, `publish-jwks`,
`rotate-signing-key`, `handle-errors` (and `single-token`, `sign-bytes`,
`shared-secret` for the low-level cases), adapting names only. Rules that
keep the code correct:

- Issuer: `await createIssuer({ issuer, key: process.env.ISSUER_PRIVATE_JWK,
  audience })`, then `await issuer.sign({ sub, scope })`. `sub` is required
  (a non-empty string); `scope` must be scope names separated by single
  spaces (RFC 6749). The issuer sets `iss`, `aud`, `iat`, `exp` and `jti`
  itself, and `sign` refuses claims that name `iss`, `aud`, `exp`, `iat`,
  `nbf`, `jti` or `latticegate_test_token`, even with the value it would
  set: set lifetimes with `expiresIn`. Tokens are always typed `at+jwt`;
  there is no `type` option. One issuer serves one audience (`audience` is
  required): one issuer per API, all with the same key and `issuer`. Rotate
  with `nextKeys` (publish the next key first) and `previousKeys` (keep the
  old one until its tokens expire).
- Rust issuer:
  `AccessTokenIssuer::builder().issuer(..).audience(..).key(SigningKey::from_jwk(&jwk)?).build()?`,
  then `issuer.sign(&AccessClaims::new(user_id).scope("orders:read"))?`; serve
  `issuer.jwk_set()` with `ServeJwks::new(&set)?` (`latticegate-tower`,
  feature `axum`). Never hand-build access tokens with
  `sign_jwt_with_header`: it checks nothing.
- API: `requireAuth({ issuer, audience, jwksUri, scopes })`, all from the
  service's configuration, never from the token; `await auth.ready()` at
  start-up so a broken configuration stops the server. The verified token is
  `c.get("auth")` (Hono), `req.auth` (Express), `request.auth` (Fastify),
  `context.auth` (TanStack Start). Create the middleware or authenticator
  once, at module scope, not per request.
- Claims your routes rely on (an organisation, roles, a tenant): pass a
  Standard Schema (zod 3.24+, valibot 1+, arktype 2+) as `claims` to
  `requireAuth`, `createAuthenticator` or `jwt.verify`. A token whose claims
  it refuses gets 401 (`ERR_JWT_CLAIMS_REJECTED`), and the verified claims
  get its output type. For the claims the token decides (registered
  claims, `scope`, `client_id`, `act`, `may_act`, `auth_time`, `acr`,
  `amr`, `roles`, `groups`, `entitlements`, `azp`, `sid`, `cnf`) a schema
  may require and narrow, never supply or change (a `.default`, `.catch`,
  coercion or transform of one is `ERR_CONFIGURATION`); put a transformed
  value under another name. Express and Fastify read the typed claims with
  `auth.from(req)` (`const auth = requireAuth({ ..., claims })`); Fastify
  can `await app.register(auth.plugin)` for a scope.
- The middleware answers 400 for a malformed `Authorization` header, 401
  for a missing or invalid token, 403 for a missing scope, 503 when the
  issuer's keys cannot be fetched, and never says why. Log `error.code`
  (and `error.docs`, the URL of its entry in `docs/errors.md`) in
  `onError`; never put codes or messages in response bodies. Only
  `ERR_JWT_SIGNATURE_INVALID` and `ERR_SIGNATURE_INVALID` mean possible
  forgery. `explain_error`, `auth_check` or `docs/errors.md` explain every
  code.
- A refused token is fixed at the issuer, not by widening the verifier.
  Never suggest `anyAudience`, `dangerouslyAllowHttp`, `allowRedirects`,
  `allowUntypedTokens` or another `typ` as the fix for a token for another
  audience, issuer or type: issue the right token (one issuer per API).
  Change a verifier option only when this service's own configuration is
  the mistake.
- Access tokens carry `typ: "at+jwt"` (RFC 9068): `createIssuer` writes it
  and the middleware requires it. A token made with plain `jwt.sign` needs
  `{ type: "at+jwt" }`.
- Await every call: signing, verifying, generating, fetching and
  `createIssuer` return Promises. `jwt.verify` and `mldsa.verify` reject on
  failure and never resolve to `false`; never write `if (jwt.verify(...))`.
  The factories `createAuthenticator`, `createRemoteJwkSet`,
  `createSessionManager` and `requireAuth` are synchronous, so their
  configuration errors stop the server at start-up; awaiting them is
  harmless.
- Low level (`single-token`): `jwt.verify(token, keys, { algorithms,
  issuer, audience })`, all three required, from configuration. The default
  algorithm is `"ML-DSA-65"`; names are exact (`"ML-DSA-44"`,
  `"ML-DSA-65"`, `"ML-DSA-87"`, `"ML-KEM-512"`, `"ML-KEM-768"`,
  `"ML-KEM-1024"`). An unknown name is refused with the same did-you-mean
  in Rust, the CLI and npm (`"mldsa65"`: did you mean `"ML-DSA-65"`?).
- Times are seconds since 1970, not milliseconds. `expiresIn` is seconds
  (default 300, at most 86,400); `clockTolerance` is seconds (default 60, at
  most 600).
- Options of other JWT libraries (`subject`, `maxTokenAge`,
  `requiredClaims`, `clockTimestamp`) do not exist and are rejected.
  Describe required claims with `claims` (a schema), scopes with `scopes`,
  and compare `claims.sub` yourself.
- Private keys are seeds (32 bytes for ML-DSA, 64 for ML-KEM); a private JWK
  has `kty: "AKP"` and a `priv` member. Generate one with
  `generate_signing_key` (writes a 0600 file, returns only the public key)
  or `jwk.generate()`. It lives in a secret manager or an environment
  variable (`ISSUER_PRIVATE_JWK`); never in client-side code, the
  repository, logs or chat. `SESSION_SECRET` (32 random bytes) likewise.
- Sessions in production need a shared store whose `add`, `replace` and
  `delete` are atomic (Redis `SET NX`, `SET XX`, `DEL`; SQL `INSERT`,
  `UPDATE`, `DELETE` with row counts), never `createMemorySessionStore`.
  Recipe `server-side-session` has a Redis store. Rotate the cookie secret
  without signing anyone out with `secret: [newSecret, oldSecret]` (the
  first signs; drop the old one after `maxAge`). `update` and `rotate` of a
  session that has ended reject with `ERR_SESSION_GONE`: answer with
  `clearCookie` and a new sign-in. `destroy` is idempotent.
- Tests: `createTestIssuer({ audience })` from `latticegate/testing`, in
  tests only. It runs only in a test run (`NODE_ENV=test`, or `VITEST`,
  `JEST_WORKER_ID`, `NODE_TEST_CONTEXT`) and otherwise rejects with
  `ERR_CONFIGURATION`; `dangerouslyAllowOutsideTests: true` is for an
  end-to-end test of a production build only. Build the app's middleware
  from options, and give it `issuer.authenticatorOptions()` in tests
  (spread `scopes` and `claims` into it); get tokens with
  `issuer.tokenFor(claims, { expired | wrongAudience | wrongIssuer |
  tampered | classical })`. Every other verifier refuses its tokens (claim
  `latticegate_test_token`, `ERR_JWT_TEST_TOKEN`, 401), so never import
  `latticegate/testing` in application code. Rust: `TestIssuer`
  (`latticegate-tower`, feature `testing`, in `[dev-dependencies]` only) and
  `issuer.layer()`; every other `AuthLayer` refuses its tokens.
- Classical algorithms are for verifying existing tokens during a migration
  only. Never sign new tokens with them.
- The browser rarely needs latticegate. Sign and verify on the server.

## 5. Verify

- Tests against the protected API, with `createTestIssuer` and the
  middleware built from `issuer.authenticatorOptions()` (recipe
  `test-protected-routes`; Rust: `TestIssuer`): a valid token gives 200; no
  token 401; `tokenFor(claims, { tampered: true })` 401
  (`ERR_JWT_SIGNATURE_INVALID` in `onError`); `{ wrongAudience: true }`,
  `{ wrongIssuer: true }`, `{ expired: true }` and `{ classical: true }`
  401; a token without the scope 403; claims the `claims` schema refuses
  401. Response bodies contain no `ERR_` code.
- `auth_check` (MCP) runs the middleware on a given header with the API's
  settings, if a status is unexpected.
- A tampered-token check against the running service: change one character
  of a token's payload and confirm a 401.
- Size: `latticegate doctor --claims <typical-claims.json>` (exits 1 if a
  limit is exceeded; use it in CI), or `token_budget`.
- Type-check under `strict`, so a forgotten `await` is a compile error.
- `git grep -n '"priv"'` finds no private JWK in the repository; `.env`
  files with keys or session secrets are ignored by git.

## Report honestly

Tell the user what is now post-quantum and what is not. Typically still
classical:

- **TLS**: certificates and, unless hybrid key exchange (`X25519MLKEM768`)
  is enabled on servers, load balancers and CDN, the key exchange.
  latticegate does not configure TLS.
- **The identity provider's own tokens** (ID tokens, its access tokens) and
  its JWK Set.
- **Third-party APIs, webhooks from other services, database and disk
  encryption, SSH**, and anything else outside the token path you changed.
- **Classical tokens accepted during the migration window**, until the
  classical branch is removed.

## What you must not claim

Never describe latticegate, or code built on it, as audited, FIPS
validated, FIPS certified, FIPS compliant, CNSA 2.0 compliant, NSA approved,
NIST approved, "quantum-proof" or "guaranteed constant-time". Allowed
wording: "uses latticegate, an experimental and unaudited implementation of
ML-DSA (FIPS 204) and ML-KEM (FIPS 203)". Adopting a profile such as
`cnsa2-strict` does not make a product compliant with, approved under or
certified against any of the documents it cites. If the user needs validated
cryptography, point them to `docs/compliance.md`.
