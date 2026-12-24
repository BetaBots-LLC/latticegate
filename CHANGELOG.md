# Changelog

Notable changes to latticegate. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). All crates and
all npm packages share one version number.

Before 1.0, a minor version may change public APIs
([docs/versioning.md](docs/versioning.md) says what counts as a change).
Every release is **experimental and unaudited** until this file says
otherwise; see [docs/compliance.md](docs/compliance.md) for what each
maturity label means.

## [Unreleased]

## [0.2.1] - 2026-12-23

Fixes for 0.2.0. Some of them close ways past the middleware, so read
"Security" first: some of its entries need an edit in your own code or a
look at your configuration, and the list below names those. Almost every
finding came from an automated adversarial review of all packages. The
fixes went through five more such reviews. Each of the first four found
more, which is fixed here too or named below as something the fix does not
cover; the fifth found a gap in the documentation. The entry about byte
arrays came from a later automated review, of code that was not released
at the time, and the two about rustls 0.23.49 from the check of the
dependency updates. No human has reviewed the findings or the fixes. Still
experimental and unaudited.

**After 0.2.0, check these.**

- A SvelteKit or Astro app made with `npm create latticegate` 0.2.0, or
  written after the 0.2.0 quick start: its hook compares the request path
  itself. Change `src/hooks.server.ts` to
  `export const handle = requireToken.under("/api");` (Astro:
  `export const onRequest = requireToken.under("/api");` in
  `src/middleware.ts`). Upgrading the package alone does not change your
  file. Until you can upgrade, export the hook itself, which asks every
  request for a token, or read the token in each protected route with
  `auth.from(event)`, which throws when the hook did not check the request.
  **An Astro site with a `base` is open with the 0.2.0 file: change it now.**
- An Astro site with a route cache (`cache` in its configuration) and a
  cached route behind the middleware: upgrade. Until then, take `cache.set`,
  the route rule and any `CDN-Cache-Control` field away from every route
  that needs a token.
- Python, `AuthMiddleware(paths=[...])` and Django's `LATTICEGATE["PATHS"]`:
  upgrade. Prefixes are now compared without regard to case, `"/api/"` also
  covers `/api`, and an empty list or a pattern such as `"/api/*"` is refused
  at start-up.
- `latticegate-actix` with an `AuthMiddleware` in a scope's app data under an
  application-wide `.wrap(..)`: upgrade; the scope's own rules were not
  applied.
- `latticegate-tower` and `latticegate-actix`: a layer with an empty issuer
  or audience, and a JWK Set URL whose port is not a number from 0 to 65535,
  no longer build. Both were mistakes that 0.2.0 let through.
- npm, `mldsa`, `mlkem`, `jwk.fromKeyPair`: code that wipes or reuses a
  `Uint8Array` after calling one of them and before awaiting it, for example
  `try { return mldsa.sign(alg, seed, message); } finally { seed.fill(0); }`.
  Such a call used the wiped bytes: **what it returned was made with the
  all-zero seed, which anyone can compute**, and `jwk.fromKeyPair` given a
  seed without its public key returned that seed's private JWK. Upgrade and
  make those keys again; the entry under "Security" says how to recognise
  one. Code that awaits each call first was never affected.

### Security

- `latticegate/sveltekit` 0.2.0, set up as its documentation and
  `npm create latticegate` set it up: the hook protected `/api` by comparing
  `event.url.pathname` with `"/api/"`. SvelteKit matches a route on the
  decoded path and leaves `event.url.pathname` as the client wrote it, so
  `GET /%61pi/orders` reached the route `/api/orders` and the hook let it
  through without a token. The generated route read
  `locals.auth?.claims.sub` and answered 200; a route that reads the token
  with `auth.from(event)` fails with a 500 instead of answering. The new
  `requireAuth(options).under("/api")` (under Added) decides by the route
  SvelteKit matched and by the path at every level of percent-decoding, and
  the starter, the example and the documentation use it. The same
  comparison missed a route with an optional or a rest parameter in front
  (`[[lang]]/api/orders` asked for as `/en/api/orders`), which `under`
  covers. **An app that exists keeps its hook: see the list above.**
- `latticegate/astro` 0.2.0, set up as its documentation and
  `npm create latticegate` set it up: the middleware compared
  `context.url.pathname` with `"/api/"`. On a site with a `base`, that path
  starts with the base (`/app/api/orders`), the comparison never holds, and
  **every route is served without a token**. Without a `base`, no spelling
  of a path was found that passes the comparison (4,800 tried on a
  production build of Astro 7.4, which decodes the path before the
  middleware runs), but a route with a rest parameter in front
  (`[...locale]/api/orders` asked for as `/en/api/orders`) does. The
  starter and the documentation use `requireAuth(options).under("/api")`
  now, which goes by the route Astro matched. **A site that exists keeps
  its middleware: see the list above.**
- `latticegate/astro` 0.2.0 on a site with Astro's route cache on (a
  `cache` provider in the configuration): Astro answers a cached address
  before any middleware runs. A route behind the middleware that asked for
  its answer to be cached (`cache.set(...)`, a rule in the configuration,
  or a `CDN-Cache-Control` field of its own) answered the first valid
  request, and then every request for that address from the cache: without
  a token, and with the first user's data. A refusal was stored in the same
  way where a rule cached the route, and then answered clients with a valid
  token. Where the route cache is on, the middleware now works against a
  stored answer for each request it asks for a token, the ones it refuses
  included: it turns the cache off for the request, makes a later
  `cache.set(...)` for that request do nothing (a page's component can
  call it after the middleware has returned), and takes `CDN-Cache-Control`
  and `Cache-Tag` off the answer that passes through it. That holds through
  a rewrite and the i18n fallback. It does not cover an answer that is made
  or stored where the middleware cannot reach it, and the package's README
  lists the cases: a public cached page or endpoint that rewrites to a
  route behind the token while its answer streams, a `src/fetch.ts` of
  your own that runs `middleware()` outside `cache()`, a middleware in
  front that adds the fields afterwards, a cache provider that stores by
  anything but those fields, and any cache outside Astro. The rule that
  needs none of this: do not ask for the cache on a route behind a token.
- `latticegate/sveltekit` 0.2.0 on adapter-node: a request the app makes to
  itself (`event.fetch` in a `load` function or a route) was judged by the
  `Authorization` field of the request it was made in. A route called that
  way with another user's token, an expired token or no bearer token at all
  ran as the user of the outer request, and a page loaded without a token
  whose server code called the API with a valid one got 401. A sub-request
  is now judged by its own `Authorization` field (SvelteKit copies the outer
  one only into a sub-request that sets none).
- Python package 0.2.0, `latticegate.wsgi.AuthMiddleware(paths=[...])`, the
  documented way to protect a Flask application: the path was compared as
  the server handed it over, and servers and routers do not read a path
  alike. Behind gunicorn, `GET //api/orders`, `///api/orders` and
  `/%2Fapi/orders` reached a Flask view under `paths=["/api/"]` without a
  token, because Werkzeug routes them to `/api/orders`; Werkzeug's own
  server let `/%2Fapi/orders` through. Without `paths`, where every request
  is to be protected, a request line without a leading slash
  (`GET api/orders HTTP/1.1`) passed on waitress and on Werkzeug's server. A
  view that calls `current_auth()` then failed with a 500; any other view
  ran. Now no path is compared when there is no `paths`, and with it a
  request needs a token when any reading of its path falls under a prefix:
  repeated or missing leading slashes, backslashes, `.` and `..` segments,
  percent-escapes decoded until nothing changes, and letter case. Django's
  `LATTICEGATE["PATHS"]` used the same comparison and follows the same rule
  now; no request was found that passes it through Django's URL resolver.
  The price is a 401 for a public path that only looks like a protected one
  (`/API/` next to `/api/`).
- `latticegate-actix` 0.2.0: the `Auth` extractor took the token that an
  `AuthMiddleware` in front of the route had verified, without looking at
  the `AuthMiddleware` registered as app data for the route's scope. A scope
  with stricter rules in its app data (another audience, other keys,
  required scopes) under an application-wide `.wrap(..)` was not enforced: a
  token good for the application was enough. `Auth` now verifies the request
  again with the nearest app data when that is another middleware than the
  one that ran, and answers with its refusal. A clone of the same middleware
  is not checked twice. App data built for another claims type than the
  handler's `Auth<T>` is not consulted, as before.
- Python package 0.2.0, remote JWK Set (`create_remote_jwk_set`, an
  authenticator with `jwks_uri`): a request cancelled while its key fetch
  waited for a thread left the cache waiting for a fetch that nobody ran,
  and every later request got 503 until the process restarted. With Django's
  ASGI handler, which cancels a request when its client disconnects, a
  client without a valid token could cause this while the thread pool was
  busy. The same state followed a thread that could not be started (a
  thread limit) and, in a pre-fork server, a `fork` during a fetch. A fetch
  now goes on when the request that started it is cancelled, a thread that
  cannot start is a failed fetch, and a forked child starts with the cached
  set and no fetch of its parent's.
- The npm package and the Python package: a clock that goes back no longer
  keeps a cached JWK Set, and so a key the issuer has withdrawn, trusted
  past `maxAge`. A set fetched while the clock was ahead was used until the
  corrected clock caught up (the npm package times its cache with
  `Date.now`; in Python only a `now` of your own that goes back is
  affected). A set whose fetch time is in the future is now fetched again,
  and a cool-down in progress ends at most one cool-down after the step.
- Python package 0.2.0: an error about key text that cannot be read could
  carry the text. A private JWK with a lone surrogate (what `os.environ`
  gives for a variable with a byte that is not UTF-8) raised a
  `UnicodeEncodeError`, and a list entry that is not JSON a
  `JSONDecodeError`; both hold the whole input, so the seed appeared in the
  exception's `repr`, which loggers and error trackers record. These are now
  `LatticegateError`s that do not hold the text, also not as their context.
- Go module 0.2.0: a `PrivateKey` held by value (a dereferenced key, or a
  struct with a `PrivateKey` field) printed its seed with the `fmt` verbs
  `%s`, `%q` and `%t`. The functions of the module return pointers, whose
  output was and is redacted. No verb or flag shows the seed now, for a key
  held by value, by pointer or inside another value, and neither does
  `log/slog` or `encoding/json`.
- Command-line tool 0.2.0, `latticegate jwt inspect` and `jwt verify`:
  strings from the token were written to the terminal as they were. A token
  (which `inspect` does not verify) could carry escape sequences that act on
  the terminal, and bidirectional or invisible characters that make one
  value read as another. In what is printed for people, such characters are
  now written as `\uXXXX`. With `--json` the strings stay the token's own
  (JSON escapes ASCII control characters, nothing else): escape them before
  you show them to anyone.
- The npm package, every release up to 0.2.0: `mldsa.getPublicKey`,
  `mldsa.sign`, `mldsa.verify`, `mlkem.getPublicKey`, `mlkem.encapsulate`,
  `mlkem.decapsulate`, `jwk.fromKeyPair` and `jwk.fromPublicKey` read their
  `Uint8Array` arguments only after they had returned their promise. An
  array the caller changed or wiped before the promise settled was used as
  changed, without an error. With `seed.fill(0)` right after the call,
  `mldsa.sign` signed with the all-zero seed, `mlkem.decapsulate` returned
  the secret that seed gives, and `jwk.fromKeyPair({ algorithm, privateKey })`
  returned the private JWK of the all-zero seed, whose tokens verify under
  the public key it publishes (given the public key as well, it refused the
  pair with `ERR_INVALID_PRIVATE_KEY`). Careful code does this by accident:
  `try { return mldsa.sign(alg, seed, message); } finally { seed.fill(0); }`
  runs the `finally` before the promise settles, and so does starting two
  calls, wiping the seed and awaiting both. Where the runtime's own ML-KEM
  runs, `mlkem.encapsulate` also checked the public key and then read the
  array a second time to use it. Each function now copies its byte
  arguments when it is called, as WebCrypto does, uses the copies on every
  implementation it tries, and zeroes them when it settles. Code that
  awaits each call before it touches the arrays was never affected.
  **To recognise an affected key:** an ML-DSA public key equal to
  `await mldsa.getPublicKey(alg, new Uint8Array(32))`, an ML-KEM public key
  equal to `await mlkem.getPublicKey(alg, new Uint8Array(64))`. Replace such
  a key and whatever it signed or protected. An array whose buffer was
  transferred is now refused as the empty input it is (`ERR_INVALID_LENGTH`,
  where it was `ERR_INTERNAL`).
- `latticegate-jose`: every copy this crate makes of a private JWK's strings
  is wiped before it is freed, also when the JWK is refused (a duplicate
  member, text cut short, a private key given where a public one belongs, a
  private key in a JWK Set). 0.2.0 freed those copies as they were. What
  `serde_json` keeps in its own buffer for a `priv` written with escapes is
  out of reach; `tools/seed-wiping` checks the rest by looking at the memory
  that is freed.
- `latticegate-tower`: an error message or `Debug` output no longer shows a
  password from a JWK Set URL that is not the URL that was meant
  (`https://user:pass/word@host/`, a missing scheme or slash). A valid URL
  is shown as before, without its query.

### Added

- `latticegate/sveltekit` and `latticegate/astro`:
  `requireAuth(options).under("/api", ...)` returns a hook (a middleware in
  Astro) that asks for a token at or below the given path prefixes and lets
  every other request through without a check and without `locals.auth`. It
  decides by the route the framework matched, with the request's parameters
  filled in, and by the request path at every level of percent-decoding, so
  that a base path, a `reroute` hook, a rewrite from a page or an endpoint,
  a route group, an optional or a rest parameter in front of the prefix, or
  another spelling of the path does not get around it; what it cannot read,
  it protects. A prefix covers whole segments, without regard to case; a
  prefix that is a pattern, or that would cover nothing, is refused when the
  hook is made. Two hooks in one `sequence()`, each for its own prefixes,
  leave each other's token in `locals.auth`, and a request that a rewrite
  takes out of the prefix keeps the token that was verified for it. What a
  prefix does not cover is in the package's README, and it is not nothing:
  - a route with a required parameter in front of the prefix:
    `[lang]/api/orders` is never below `/api`, and naming `/en/api` covers
    that value only (`/fr/api/orders` reaches the same route). Put the
    fixed part in front, or use the hook for every request. And a
    prerendered page, which is a file;
  - SvelteKit: with a `reroute` hook, a parameter whose matcher returns
    another value than the text it matched. With remote functions on,
    `under` asks every remote function call a client makes for a token,
    whatever the prefixes, also a form posted to a page with `?/remote=`
    in its address; a remote function that server code calls itself is
    not a request;
  - Astro: actions and server islands, which have paths of their own
    (`under("/api", "/_actions", "/_server-islands")` covers every action
    call, in both ways Astro takes one, and every island; `"/_actions/admin"`
    covers the actions of that group, and a group in a group is named with
    dots or as a path), and a rewrite that a later middleware of yours
    makes with `next("/api/...")`.
- `latticegate-tower`: `AuthLayer::is_same_layer`, which says whether two
  layers are one (a layer and its clones). `latticegate-actix` uses it.
- Python package: `require_auth` of `latticegate.fastapi` works on WebSocket
  routes (0.2.0 failed there with a `TypeError`, with a valid token too): it
  refuses by closing before the handshake is accepted, with code 1008, as
  the ASGI middleware does.
- An option that would exempt paths (`paths`, `path`, `only`, `exclude`,
  `unless`, `publicPaths`) given to an npm `requireAuth` or
  `createAuthenticator` is refused with what to do instead (the framework's
  own routing, or `under` in SvelteKit and Astro), as every unknown option
  is.

### Fixed

- The npm package on Cloudflare Workers: `createRemoteJwkSet`,
  `createAuthenticator({ jwksUri })` and `createTokenExchange` answered 503
  `ERR_JWKS_UNAVAILABLE` to every request, because workerd refuses
  `fetch(..., { redirect: "error" })` unless the `fetch_redirect_error`
  compatibility flag is set. The key fetch asks for `redirect: "manual"`
  now and refuses a redirect itself, as it did when redirects are allowed;
  `scripts/test-workerd.mjs` runs it on workerd. The hint about a redirect
  no longer appears for failures that are not one.
- `latticegate/client`: a 3xx answer without a `Location` field is returned
  with its body readable (0.2.0 returned it with the body already
  discarded).
- `latticegate-jose` in a build where some crate enables `serde_json`'s
  `arbitrary_precision` feature (Cargo then builds this crate with it too):
  `verify_as::<T>` refused a claim with a fraction or an exponent for a
  typed field, and a claim outside the range of an `f64` (`1e400`) was
  accepted where it is refused otherwise. Tokens are read alike with and
  without the feature now (`tools/serde-json-unification`). `exp`, `nbf`
  and `iat` were not affected.
- `latticegate-tower`: a JWK Set URL whose port is not a number from 0 to
  65535 (`https://id.example.com:notaport/jwks`) is refused when the set is
  built, and so is such a redirect target. 0.2.0 fetched from the default
  port without a word.
- `latticegate-tower` and `latticegate-actix`: an empty issuer or audience
  is a configuration error when the layer is built, as in
  `AccessTokenIssuer` and the npm package. 0.2.0 built a layer that refused
  every ordinary token.
- Python package: a JWK Set URL with text around the brackets of an IPv6
  address (`https://[::1]x/`) is a configuration error on every Python.
  Releases without CPython's fix gh-105704 (3.11.9 and 3.12.3, for example)
  dropped the extra text and used the address.
- Python package: a JWK with a duplicate member name is refused in every
  form a key is given in (0.2.0 took the last value when the key was
  configured, and refused the same key in a fetched set); a fetched set with
  one `kid` under two algorithms is refused (`ERR_JWKS_INVALID`), as the npm
  package and the Go module refuse it, and `jwk.key_set` does not make such
  a set; a URL or key text that cannot be read raises a `LatticegateError`
  (0.2.0: `ValueError`, `JSONDecodeError`, `UnicodeEncodeError`); the ASGI
  middleware refuses a scope type other than `http`, `websocket` and
  `lifespan` instead of passing it on.
- The workspace's lockfile no longer names `ecdsa` 0.17.0, which crates.io
  yanked after it was locked (`cargo install latticegate-cli --locked`
  warned about it); it takes 0.17.1, and `elliptic-curve` 0.14.3 with it.
  Both are used only by the `classical` feature.
- `latticegate-tower`, feature `fetch`, built with rustls 0.23.49 or later
  (which Cargo selects for a new application, also with 0.2.0): the JWK Set
  fetcher sent key shares for X25519MLKEM768 and P-384, where the
  documentation says X25519MLKEM768 and its X25519 half. rustls 0.23.49
  changed which key shares a client sends by default. Nothing was less
  protected; every connection made a P-384 key it did not need, and a
  server without the hybrid that prefers X25519 had to ask again. The
  fetcher now says which key shares it sends, and a test reads them off
  the wire. The crate requires rustls 0.23.49.
- `latticegate scan tls` built with rustls 0.23.49: the scan chooses its
  key shares itself, so the first handshake goes on sending the two the
  documentation names, for X25519MLKEM768 and X25519. With that release's
  default it would send one for SecP384r1MLKEM1024 in place of X25519, and
  a classical server would answer with a HelloRetryRequest, which the
  report shows. The released binaries of 0.2.0, and an installation with
  `--locked`, hold rustls 0.23.48 and are not affected.

### Changed

- Dependencies are brought up to date in every lockfile: rustls 0.23.49,
  `aws-lc-rs` 1.20.0 with AWS-LC 5.16.0 (the `aws-lc` backend's tests, its
  self-test and the differential tests pass with it; its refusals are
  unchanged, though that release can sign with a context), `serde` 1.0.230
  in place of the yanked 1.0.229 in five more lockfiles, and the test
  oracles `ml-kem` 0.3.5, `ml-dsa` 0.1.3 and `fips204` 0.5.2 (0.5.0 has
  RUSTSEC-2026-0682 and RUSTSEC-2026-0707; it is an oracle of the tests
  only, never part of a build of this project). The primitives are
  unchanged.

### Documentation

- `latticegate-rng` and the threat model said that the system random source
  keeps no state in the process, and is therefore safe across `fork` and
  virtual-machine snapshots. That is true of this project's code, not of
  every operating system's interface: Windows, browsers and Apple's systems
  run their generator inside the process and reseed it themselves (macOS
  from `getrandom` 0.4.4, which calls `CCRandomGenerateBytes` and which
  Cargo selects for a new application). The texts say whose state it is
  now. No code changed.
- axum: `.layer(auth)` covers what the router has at that moment. A route,
  a merged or nested router or a fallback added after it answers anyone,
  and `.route_layer(auth)` never covers the fallback. The crate's README
  and the axum recipe show it, with the `Auth` extractor as the safety net.
- H3 1 (Nitro 2, Nuxt 3 and 4): WebSocket routes are not behind any
  middleware. `latticegate/h3` shows the check to put in the route's
  `upgrade` hook; H3 2 runs the middleware for the upgrade request.
- NestJS on Express: a catch-all exception filter must return at once when
  the response has been sent, or the connection is closed after each
  refusal.
- FastAPI: `dependencies=[...]` on the application does not cover mounted
  applications, `/docs`, `/redoc` and `/openapi.json`. Flask:
  `@require_auth(auth)` goes below the route decorator; above it, the route
  is open. gin: call `r.Use(...)` before the routes are registered.
- `latticegate-tower`: on a host that is suspended (a laptop, a paused
  virtual machine), the time asleep does not count for the cache's
  lifetime on platforms whose monotonic clock stops, so a cached set may be
  used for the rest of its lifetime after waking ([parity](docs/parity.md)).
- The answer for a fetched JWK Set that holds no key of an accepted
  algorithm differs between the packages (500 in the npm package and Go,
  503 in Rust and Python); [parity](docs/parity.md) lists it.

## [0.2.0] - 2026-12-11

Additions and fixes on top of 0.1.1, and some changes that can break code
written for 0.1 ([docs/versioning.md](docs/versioning.md)): before you
upgrade, read the list of them at the top of this release's changelog, each
with what to do. Still experimental and unaudited.

**Upgrading from 0.1.** Each of these can break code written for 0.1:

- Every crate and npm package: depend on 0.2 (`latticegate-jose = "0.2"`,
  `"latticegate": "^0.2.0"`); `"0.1"` and `^0.1.0` never select it.
- `latticegate-mldsa`: `sign_prehashed` and `verify_prehashed` refuse a
  pre-hash function weaker than the parameter set (`Error::PreHashTooWeak`),
  for signatures made with 0.1 too: pre-hash with SHA2-512, SHA3-512 or
  SHAKE256 and sign again, or sign the message itself with `sign` (the list
  of pairings is under Changed).
- `latticegate-tower` (and the new `latticegate-actix`): a refusal carries a
  JSON body instead of an empty one, and `Rejection::response` and
  `AuthService` need a body type that can be made from `&'static str`: use
  axum's `Body`, `Full<Bytes>`, `String`, `Bytes` or `Vec<u8>` instead of
  `Empty` or `BoxBody`, put `auth.grpc()` in front of a tonic server, and
  update tests that expect an empty body.
- `latticegate-tower`: `Bearer` after a comma in one `Authorization` value
  is 400 `ERR_BEARER_MULTIPLE` (0.1: 401 without a code, or 400
  `ERR_BEARER_MALFORMED`), and a value over the token limit plus 64 bytes
  is 401 `ERR_JWT_TOO_LARGE` before it is parsed: update tests and alerts
  that expect 0.1's answers (the npm middleware, too, now looks for a second
  credential before it reads the scheme).
- `latticegate-mlkem` and `latticegate`: importing an expanded ML-KEM
  decapsulation key refuses one whose secret part does not belong to its
  public part (and, with `aws-lc`, one with a coefficient of ŝ encoded at or
  above q): replace such a stored key, from its seed if you have it; keys
  from key generation or from seeds are not affected.
- Command-line tool: the Linux release archives are named
  `…-unknown-linux-musl.tar.gz` instead of `…-unknown-linux-gnu.tar.gz`:
  change scripts that download an archive by name.
- `latticegate/fastify`: `requireAuth` is an `onRequest` hook, so a request
  without a token gets 401 instead of Fastify's 415 or 400: give it to
  routes as `{ onRequest: auth }`; `{ preHandler: auth }` still protects the
  route, after the body is parsed.
- `latticegate-jose` does every ML-DSA operation through `latticegate`, a new
  dependency: in a build where any crate enables `latticegate/aws-lc`, its
  tokens are signed and verified in AWS-LC and `sign_with_rng` returns
  `Error::Configuration`; check `latticegate::backend::active()` if your
  build must use the first-party code.
- npm: on Node.js 24.7 or later and in Chrome, `mldsa`, `mlkem`,
  `jwk.generate`, `jwt.sign` and `jwt.verify` run the primitive in the
  runtime's WebCrypto after a self-test, and `info().backend` can be
  `"runtime"`, `"none"` or `"mixed"`: `init({ crypto: "wasm" })` or
  `LATTICEGATE_CRYPTO=wasm` keeps 0.1's WebAssembly-only path, and
  TypeScript that switches on `info().backend` must handle the new values.
- npm: an SLH-DSA algorithm name is answered with
  `ERR_ALGORITHM_NOT_ENABLED` instead of `ERR_UNKNOWN_ALGORITHM`: match on
  the new code.

### Added

- `npm create latticegate` (also `pnpm`, `yarn` and `bun create`), the new
  package `create-latticegate`: in a Hono, Express, Fastify, TanStack Start,
  Koa, Elysia, NestJS, SvelteKit, H3, Astro or React Router project it
  writes a development signing key outside the tracked files
  (`.latticegate/issuer.env`, mode 0600, ignored by git, made by the
  project's own `jwk.generate()`), the issuer with its JWK Set route,
  `requireAuth` on one route, and that route's test with
  `latticegate/testing`; in an empty folder it makes a minimal app with a
  README. The files are the quick starts' tested examples. It never
  overwrites a file, `--dry-run` changes nothing, and running it again
  changes nothing. No dependencies, no install script
  ([ADR 0009](docs/decisions/0009-starter-create-latticegate.md),
  [#25](https://github.com/BetaBots-LLC/latticegate/issues/25)).
- One small runnable app per framework under `examples/` (Hono, Express,
  Fastify, Koa, Elysia, NestJS, SvelteKit, H3, Astro, React Router): each
  is exactly what `npm create latticegate` writes into an empty folder, CI
  fails when one drifts, and each one's test runs. `examples/axum` is the
  axum quick start as a program. Each quick start links to its example
  ([#26](https://github.com/BetaBots-LLC/latticegate/issues/26)).
- Quick starts on the website, one per framework at
  `/docs/start/<framework>` (every npm adapter, and axum): install, where
  the tokens come from (your own sign-in, Clerk, Auth0, Supabase, Better
  Auth or any OpenID Connect provider), the protected route, its test, and
  what a refused request gets. They are generated from tested files, and
  the site's build check confirms that every code block matches one. A
  "Choose your stack" picker leads to them from the landing page, and code
  blocks that show one framework have tabs for the others
  ([#27](https://github.com/BetaBots-LLC/latticegate/issues/27)).
- Migration guides for code that signs and verifies tokens with another
  library today: [`jsonwebtoken` on npm](docs/recipes/migrate-from-jsonwebtoken.md),
  [`jose`](docs/recipes/migrate-from-jose.md) and the
  [Rust `jsonwebtoken` crate](docs/recipes/migrate-from-jsonwebtoken-rust.md).
  Each maps the calls people use to their replacement, says what does not
  carry over (HS256 shared-secret tokens, reading a token without verifying
  it, PEM key files), shows how to accept both kinds of token during the
  change, and how much tokens grow. Every "after" block runs in CI
  ([#28](https://github.com/BetaBots-LLC/latticegate/issues/28)).
- [What changes for you](docs/what-changes.md): post-quantum signatures in
  one screen, for people new to them.
- [latticegate.dev/playground](https://latticegate.dev/playground) runs
  the npm package's WebAssembly build in your browser. Paste a token to see
  its header and claims (labelled not verified), whether its algorithm is
  post-quantum or quantum-vulnerable, its times in words, and its size
  against the cookie and header limits of `policy.tokenBudget`. Verify it
  with `jwt.verify` against a public JWK, a JWK Set, or a JWK Set URL you
  choose to fetch, or make a throwaway ML-DSA key and token. Nothing you
  paste is sent anywhere, and private keys are refused. Every `ERR_*`
  section of the error reference and every quick start links to it
  ([#34](https://github.com/BetaBots-LLC/latticegate/issues/34)).
- `latticegate/sveltekit`, `latticegate/h3`, `latticegate/astro` and
  `latticegate/react-router`: `requireAuth` for SvelteKit 3 (a `handle`
  hook, `event.locals.auth`), H3 2 and 1 (middleware, and
  `auth.protect(fn)` for Nitro and Nuxt server routes), Astro 7
  (`onRequest`, `context.locals.auth`) and React Router 8 in framework mode
  (`auth.protect(fn)` for loaders and actions, `auth.middleware`). Same
  options, typed claims, start-up check and answers as the other adapters.
  Each is held to the adapter kit through the framework's own request
  handling. Two framework limits are documented and asserted by the tests:
  SvelteKit's CSRF check answers some requests without a token with 403
  before any hook runs, and Astro on Node.js sees only the first of two
  `Authorization` fields
  ([#29](https://github.com/BetaBots-LLC/latticegate/issues/29)).
- `latticegate/nestjs`: `auth.middleware`, for `app.use()` in `main.ts`,
  refuses a request without a valid token before Nest parses its body, on
  Express and on Fastify; the guard takes the token it verified, never a
  value on the request, so controllers need no change. `latticegate/elysia`:
  `auth.onRequest`, for `.onRequest()` before `.derive(auth)`, does the same
  for Elysia. Both early forms pass every case of the adapter kit
  ([#60](https://github.com/BetaBots-LLC/latticegate/issues/60)).
- `latticegate/testing`: the adapter kit. `createAdapterFixture`,
  `adapterCases(fixture)` and `checkAdapter({ fixture, send })` publish the
  57 requests every adapter must answer correctly, so that an adapter for
  any framework can be held to the same bar. The requests cover header
  spellings and malformations, two `Authorization` fields, two Bearer
  credentials joined by a comma, a second word after a valid token, a token
  in the URL, bad tokens, claims changed after signing, scopes, every method
  (OPTIONS, POST, PUT, PATCH and DELETE with a valid token among them), a
  value planted before the adapter (alone, and followed by an expired
  token), a body that the server cannot parse (a request without a token
  must be refused before its body is parsed), and a JWK Set outage. The
  runner works with any test runner: it resolves to a report and asserts
  nothing itself
  ([#31](https://github.com/BetaBots-LLC/latticegate/issues/31),
  [#68](https://github.com/BetaBots-LLC/latticegate/issues/68)).
- The recipe [Write an adapter](docs/recipes/write-an-adapter.md): an
  adapter for Node.js `http` in about thirty lines, tested with the kit, and
  a list of adapters maintained elsewhere that pass it (empty for now).
  Adding a kit case is a minor release
  ([docs/versioning.md](docs/versioning.md#the-adapter-kit)).
- Tested examples for testing Fastify, Koa, Elysia, NestJS, SvelteKit, H3,
  Astro and React Router routes, and for exchanging Auth0, Supabase and
  OpenID Connect tokens (`packages/latticegate/examples/kit/`).
- The adapter kit's request cases as data for other languages,
  `vectors/adapter-cases/cases.json`: the Go middleware, the Python
  adapters and the Rust adapters (axum, actix-web, tonic) run them, and
  each runner asserts its count. Next to it, `bearer-values.json`: 2,038
  `Authorization` values with the outcome of each, written by the Rust
  reference and run by TypeScript, Go and Python, so that "the same rules"
  is a file ([#68](https://github.com/BetaBots-LLC/latticegate/issues/68)).
  `scripts/interop.sh` exchanges tokens and JWKs between Rust, TypeScript,
  Go and Python in every direction.
- `latticegate-actix`: actix-web middleware (`AuthMiddleware`) and an
  extractor (`Auth<C>`) with the checks, answers and error codes of
  `AuthLayer`. It refuses before the body is read and never takes a planted
  token as verified. Needs Rust 1.89, because every actix-web release that
  builds with 1.85 has open advisories
  ([ADR 0013](docs/decisions/0013-actix-web-and-tonic.md),
  [#30](https://github.com/BetaBots-LLC/latticegate/issues/30)).
- `latticegate-tower`: a feature `tonic` for gRPC. `auth.grpc()` is a Tower
  layer for a tonic server; `auth.interceptor()` is for keys held in memory
  only. Refusals map to `UNAUTHENTICATED`, `PERMISSION_DENIED` and
  `UNAVAILABLE`, with the error code in the metadata entry
  `latticegate-error-code`. `authorization-bin` is refused as malformed
  (`ERR_BEARER_MALFORMED`).
- `latticegate-tower`: `AuthLayer::authenticate_values()`, the entry point
  that every Rust adapter uses, `Rejection::code()`, the stable error code,
  `Rejection::body`, `Rejection::keys_unavailable`, `server_error_response`,
  `MalformedCredentials::MultipleCredentials` and `GrpcAuthService`;
  `latticegate-jose`: `Verifier::max_token_len`. Recipes
  [Protect an actix-web API](docs/recipes/protect-an-actix-web-api.md) and
  [Protect a gRPC service](docs/recipes/protect-a-grpc-service.md).
- `latticegate-jose`: an `AccessTokenIssuer` can serve several audiences:
  call `.audience(..)` once for each (a second call was an error in 0.1).
  With several audiences, `sign` refuses to guess; `sign_with` with
  `IssueOptions` chooses the audience, the lifetime or the time of issue of
  one token.
- Remote signers: `createIssuer({ signer })` in `latticegate/issuer`, and
  `AccessTokenIssuerBuilder::signer` with `sign_async` in `latticegate-jose`.
  The issuer verifies every signature it gets back before it returns a
  token; a wrong signature, a refusal, a panic or a missed deadline ends in
  `ERR_SIGNER_SIGNATURE_INVALID`, `ERR_SIGNER_REFUSED` or
  `ERR_SIGNER_UNAVAILABLE` and no token. One timer thread per process in
  Rust, and at most 128 signatures in flight per issuer by default
  ([ADR 0019](docs/decisions/0019-remote-signers.md),
  [#37](https://github.com/BetaBots-LLC/latticegate/issues/37)).
- `latticegate-aws-kms`, on npm (`createAwsKmsSigner`) and on crates.io
  (`AwsKmsSigner`; Rust 1.94.1, the AWS SDK's minimum): sign tokens with an
  ML-DSA key held in AWS KMS. The key's ARN is pinned at start-up, and the
  expected public key can be pinned by thumbprint. Each token's header and
  claims go to the service to be signed; a signing input over 4,096 bytes
  is refused. Tested against a local stand-in for the service, not yet
  against the service itself: see the package's README and the recipe
  "Sign tokens with a key in AWS KMS".
- `latticegate-tower`: a new `exchange` feature, the RFC 8693 token exchange
  in Rust (`TokenExchange`, `Upstream` presets for Clerk, Auth0, Supabase
  Auth and OpenID Connect, `TokenEndpoint` for axum and Tower). It verifies
  an identity provider's classical, quantum-vulnerable token (RS256, ES256
  or EdDSA; verification only,
  [ADR 0006](docs/decisions/0006-token-exchange-accepts-classical-signatures.md))
  and mints a new, short-lived ML-DSA token in exchange, with the same
  checks, error codes and HTTP answers as `latticegate/exchange`. The
  provider's sign-in stays classical. Needs Rust 1.87. Both languages run
  the same 145 cases, and a differential test sends the same requests to
  both; what still differs is in [docs/parity.md](docs/parity.md)
  ([#33](https://github.com/BetaBots-LLC/latticegate/issues/33)).
- `latticegate/exchange` and `latticegate-tower` (feature `exchange`):
  presets `workos`, `firebase`, `cognito`, `entra`, `okta` and `keycloak`
  (`workos(...)` and the others in TypeScript, `Upstream::preset("okta")`
  in Rust), each with the provider's documented issuer, key set, algorithm
  and token rules, cited in the preset data, and a recipe
  `docs/recipes/exchange-<provider>-token.md`. The providers' tokens stay
  classical and quantum-vulnerable; the exchange mints a new ML-DSA token.
  The quick starts' stack picker offers the six
  ([#32](https://github.com/BetaBots-LLC/latticegate/issues/32)).
- `latticegate/client`: `createAuthFetch({ origins, getToken, refresh })`
  returns a `fetch` that attaches `Authorization: Bearer` only to the exact
  origins listed (no wildcards, `http:` only for loopback). It refuses a
  request that already has an `Authorization` header, sends with
  `redirect: "manual"` and follows redirects only to listed origins (at most
  5), and on a 401 `Bearer error="invalid_token"` calls `refresh` once for
  every waiting request and sends each again once. Bodies up to 1 MiB are
  kept to be sent again. `readAuthFailure(response)` reads the refusals of
  `latticegate/auth` into their codes. No dependency and no WebAssembly
  (about 15 KB minified, under 6 KB gzipped, in a browser app); runs in
  browsers, Node.js, Deno, Bun and Cloudflare Workers; not specific to
  post-quantum tokens
  ([ADR 0010](docs/decisions/0010-a-client-fetch-in-the-npm-package.md),
  [#42](https://github.com/BetaBots-LLC/latticegate/issues/42)).
- Error kind `client`, with `ERR_CLIENT_TOKEN_FAILED`,
  `ERR_CLIENT_REFRESH_FAILED`, `ERR_CLIENT_BODY_NOT_REPLAYABLE` and
  `ERR_CLIENT_REDIRECT_REFUSED`, and the recipe
  [Call an API with the token](docs/recipes/call-an-api.md).
- A `telemetry` option of `createAuthenticator`, `requireAuth` and
  `createRemoteJwkSet`: OpenTelemetry metrics and spans for every
  verification and JWK Set fetch, with no dependency (pass a `Meter` and a
  `Tracer` of `@opentelemetry/api`). In Rust, the feature `telemetry` of
  `latticegate-tower` records the same signals through the `metrics` and
  `tracing` facades, and `telemetry::verify` records the migration
  verifier, where a classical token counts as accepted and classical.
  Attribute values come from closed sets only, so that tokens cannot create
  time series; the names are API ([docs/telemetry.md](docs/telemetry.md),
  [ADR 0011](docs/decisions/0011-telemetry.md),
  [#35](https://github.com/BetaBots-LLC/latticegate/issues/35)). The recipe
  [Watch a migration](docs/recipes/watch-a-migration.md) shows the share of
  classical tokens over time.
- A Go module, `github.com/BetaBots-LLC/latticegate/go` (Go 1.27, the
  standard library only, no cgo): RFC 9964 tokens and AKP JWKs, a
  `Verifier`, an `issuer`, a cached remote JWK Set (`jwks`), `net/http`
  `middleware` with chi, gin and echo adapters, `latticegatetest`, and the
  policy profiles, with the checks and `ERR_*` codes of the other kits
  ([ADR 0015](docs/decisions/0015-go-module.md),
  [#41](https://github.com/BetaBots-LLC/latticegate/issues/41)).
- The Python package `latticegate` (`pip install latticegate`; CPython 3.11
  to 3.15; abi3 wheels for Linux with glibc and musl on x86-64 and arm64,
  macOS and Windows), built on the Rust core: `jwt.sign` and `jwt.verify`,
  `jwk`, `create_issuer`, `create_remote_jwk_set`, `create_authenticator`,
  adapters for FastAPI, any ASGI or WSGI application, Django and Flask,
  typed claims with Pydantic models, and `latticegate.testing`. The remote
  JWK Set is fetched directly over TLS 1.3 within one deadline, and no
  proxy setting is read. The header checks and the answers are the Rust
  core's; the binding has none of its own. Django: a request whose bearer
  token the adapter verified skips Django's CSRF check only if it carries
  no ambient credential (no cookie named in `LATTICEGATE["AMBIENT_COOKIES"]`,
  by default the session cookie); with one, Django's check runs as usual.
  Published from the release workflow with PyPI trusted publishing and
  attestations
  ([ADR 0017](docs/decisions/0017-python-package.md),
  [#40](https://github.com/BetaBots-LLC/latticegate/issues/40)).
- `latticegate-cli` on npm: `npx latticegate-cli doctor` runs the
  command-line tool with nothing compiled, on Linux (x86-64, arm64), macOS
  (arm64, x86-64) and Windows (x86-64), with Node.js 20 or later. npm
  installs one `latticegate-cli-<platform>` package that holds the release
  binary; the launcher checks that package's version and passes arguments,
  streams, exit status and signals through. Nothing is downloaded and
  nothing runs at install time. If the launcher cannot run the binary it
  exits with status 5 and one of `unsupported-platform`,
  `binary-not-installed`, `binary-version-mismatch` or `binary-not-started`,
  and says what to do next
  ([ADR 0008](docs/decisions/0008-command-line-tool-on-npm-and-binstall.md),
  [#24](https://github.com/BetaBots-LLC/latticegate/issues/24)).
- `cargo binstall latticegate-cli` downloads the release archive instead of
  compiling.
- Each GitHub release carries a Homebrew formula, `latticegate.rb`.
- `npx latticegate …` now says that the tool is `npx latticegate-cli …`,
  through a 592-byte `bin` in the library package. The library has no binary
  and no install script.
- `latticegate scan code [PATH]`: classical token and signature algorithms
  in a codebase, each with file, line, kind and confidence, judged against
  a policy profile. It finds calls of jsonwebtoken, jose, PyJWT, golang-jwt
  and Rust's jsonwebtoken, `alg` settings in configuration, JWKs, defaults
  in expressions, and verify calls that pin no algorithm (`unpinned`). It
  reads only: no file is opened through a link, nothing is executed, no
  network is used. Everything it did not read is listed, and exit status 0
  means "nothing classical found in what was read". Suppressions need a
  reason and stay in the report; `--suppressions FILE`,
  `--no-suppression-file` and `--strict` are for CI
  ([ADR 0020](docs/decisions/0020-scan.md), [docs/scan.md](docs/scan.md),
  [#36](https://github.com/BetaBots-LLC/latticegate/issues/36)).
- `latticegate scan tls HOST[:PORT]` (feature `scan-tls`, in the released
  binaries): the key-exchange group, the handshake signature and every
  certificate an endpoint presents, and whether a post-quantum group was
  offered, chosen or supported. It reports and does not trust; a handshake
  whose signature does not verify is "could not scan". The TLS client is
  rustls with a provider made in this repository from pure-Rust crates and
  the first-party ML-KEM, so that the static binaries need no C compiler.
- `--cbom FILE` on both: a CycloneDX 1.7 cryptographic bill of materials.
- npm: where the JavaScript runtime has ML-DSA or ML-KEM in WebCrypto and
  passes a known-answer self-test at first use, `mldsa`, `mlkem`,
  `jwk.generate`, `jwt.sign` and `jwt.verify` run the primitive there
  (Node.js 24.7 or later, Chrome); elsewhere, or if anything disagrees with
  the Rust core, WebAssembly as before. Same API, results and errors. The
  core keeps every check, and a token is accepted only on a verdict that is
  exactly true. Seeds do not enter WebAssembly memory on that path, refusals
  included (except a call the runtime threw on, or a JWK whose `priv` cannot
  be cut out of its text). The runtime's `crypto.subtle` functions are
  captured before the self-test. `init({ crypto: "auto" | "wasm" |
  "runtime" })` and `LATTICEGATE_CRYPTO` force a path; forced `runtime` runs
  the primitive there or fails the call with `ERR_CONFIGURATION`. No claim
  is made about the runtime's implementation
  ([ADR 0014](docs/decisions/0014-runtime-cryptography-in-javascript.md),
  [#38](https://github.com/BetaBots-LLC/latticegate/issues/38)).
- npm: `info()` adds `crypto` and, per parameter set, `primitives` (the path
  in use, the implementation, the reason, the self-test).
- `latticegate-jose`: a feature `hazmat-external-signature`, for the
  WebAssembly bindings and not for applications (`Verifier::verify_external`,
  `DetachedSigningKey`, `jws::UnsignedJws`).
- `latticegate-slhdsa`: SLH-DSA (FIPS 205) in safe, allocation-free, `no_std`
  Rust, for the six SHAKE parameter sets (SLH-DSA-SHAKE-128s, -128f, -192s,
  -192f, -256s, -256f). Seeds as private keys, with a checked import of the
  FIPS 205 key; hedged pure and pre-hashed signing with context strings, and
  `sign_prehashed` and `verify_prehashed` refuse a pre-hash function weaker
  than the parameter set (`Error::PreHashTooWeak`); the `dit` feature.
  Tested against every NIST ACVP SHAKE case of both revisions (1,248),
  compared with RustCrypto `slh-dsa`, `fips205`, Cloudflare CIRCL and
  OpenSSL through Node.js, checked under Valgrind and for divisions,
  fuzzed, and checked for secrets left on the stack. Signatures are 7,856 to
  49,856 bytes: this is for detached signatures, not for tokens. The
  SLH-DSA-SHA2 parameter sets are not implemented
  ([ADR 0012](docs/decisions/0012-slh-dsa.md),
  [#46](https://github.com/BetaBots-LLC/latticegate/issues/46)).
- `latticegate` and `latticegate-cli`: a feature `slh-dsa`, off by default
  in the library and built into the released binaries. The six sets are
  `SignatureAlgorithm` values beside ML-DSA; keys in files follow RFC 9909;
  `latticegate keygen --alg SLH-DSA-SHAKE-128s`, `sign` and `verify` work,
  with a warning that the "s" sets sign slowly. There is no JOSE form: no
  SLH-DSA identifier is registered, so `jwk` and every `jwt` command refuse
  such a key and say to use ML-DSA for tokens. Not in the npm package.
- Every policy profile says what it allows for SLH-DSA, with the sentence of
  its source quoted: `nist-default`, `pq-web` and `compat` allow all six
  sets, `eu-hybrid` the 192 and 256 sets, and the two CNSA 2.0 profiles
  none. SLH-DSA never appears in a token budget.
- A second backend: the feature `aws-lc` of `latticegate` (passed on by
  `latticegate-jose`, `-tower`, `-actix` and `-cli`) runs ML-DSA and ML-KEM
  in AWS-LC through `aws-lc-rs`. The default does not change. Tokens, keys
  from seeds and signatures cross between the backends. What AWS-LC cannot
  do as this API promises is refused with `Error::NotSupportedByBackend`
  (the command-line tool: `not-supported-by-backend`): context strings,
  pre-hashed signing, external μ, caller-supplied randomness, ML-KEM key
  generation and seeds, SLH-DSA, the hybrids. A self-test of the linked
  AWS-LC runs before the first key. `backend::active()` and `latticegate
  info` name the backend and what is linked; no audit or validation claim
  is made for it. Needs a C compiler; not in the released binaries or the
  WebAssembly build
  ([ADR 0016](docs/decisions/0016-a-second-backend-aws-lc.md),
  [#39](https://github.com/BetaBots-LLC/latticegate/issues/39)).
- `Backend::fips_mode()`, `self_test_failures()` and `check_context()`.
- `DecapsulationKey::from_expanded_bytes_expecting(expected, bytes)` in
  `latticegate-mlkem` and `latticegate`: an import that first compares the
  embedded encapsulation key with the one the caller expects
  (`Error::EncapsulationKeyMismatch`).
- The NIST ACVP and Wycheproof vectors also run through `latticegate`'s
  public API, under either backend, with the cases a backend cannot
  express counted as not runnable.
- Fuzzing: ten cargo-fuzz targets for tokens, JWKs, ML-DSA, SLH-DSA and
  ML-KEM encodings, PKCS#8, SPKI and PEM, the `Authorization` header, the
  token exchange and policy profiles, each with property checks. Pull
  requests fuzz the targets whose code changed, a panic planted in each
  parser must be found within that budget, and the files for OSS-Fuzz are
  included ([docs/fuzzing.md](docs/fuzzing.md),
  [#44](https://github.com/BetaBots-LLC/latticegate/issues/44)). An OpenSSF
  Scorecard workflow publishes its result.

### Changed

- `latticegate/fastify`: `requireAuth` is an `onRequest` hook, and
  `authPlugin` and `auth.plugin` add it in `onRequest`. A request without a
  token now gets 401 instead of Fastify's 415 or 400, and its body is never
  parsed. Give it to routes as `{ onRequest: auth }`. `{ preHandler: auth }`
  from 0.1 still compiles and protects the route, but runs after body
  parsing ([#59](https://github.com/BetaBots-LLC/latticegate/issues/59)).
- The guard form of `latticegate/nestjs` and the `derive` form of
  `latticegate/elysia` cannot refuse before the framework parses the body
  (NestJS on Fastify answers 415 or 400, on Express 400 for JSON that does
  not parse; Elysia answers 400 for such JSON on a route that reads its
  body). Their documentation says so, and the early forms under Added are
  the answer.
- The npm package's own adapters (Hono, Express, Fastify, TanStack Start,
  Koa, Elysia, NestJS) are tested through the published adapter kit, which
  adds every method, the planted value and Hono on `@hono/node-server` to
  every run.
- `latticegate-tower` and the new `latticegate-actix`: a refusal carries the
  JSON body of every other latticegate middleware (`{"error": …,
  "message": …}`), `Content-Type: application/json; charset=utf-8` and
  `Cache-Control: no-store`, where `latticegate-tower` 0.1 sent an empty
  body; the extractor's 500 carries `server_error`. `Rejection::response`
  and `AuthService` now need a body type that can be made from
  `&'static str` (axum's `Body`, `Full<Bytes>`, `String`, `Bytes`,
  `Vec<u8>`): `Empty`, `BoxBody` and tonic's body no longer work with the
  plain layer, so put `auth.grpc()` in front of a tonic server
  ([#68](https://github.com/BetaBots-LLC/latticegate/issues/68)).
- One reading of the `Authorization` header in Rust, TypeScript, Go and
  Python (docs/parity.md, "The Authorization header"). In Rust, a comma
  followed by `Bearer` in one value is 400 `ERR_BEARER_MULTIPLE` (0.1: 401
  without a code, or 400 `ERR_BEARER_MALFORMED`), and a value over the
  token limit plus 64 bytes (16,448 by default) is 401 `ERR_JWT_TOO_LARGE`
  before it is parsed. In npm and Go the check for a second credential
  runs before the scheme is read, and `Bearer` followed directly by a
  comma counts as one
  ([#68](https://github.com/BetaBots-LLC/latticegate/issues/68)).
- The provider presets of the token exchange are data shared by both
  languages (`crates/tower/src/exchange/presets.json`); the npm presets are
  generated from it, with no change to their API.
- Error messages of the token exchange no longer contain C1 controls, line
  or paragraph separators, or bidirectional controls taken from token
  values. Codes are unchanged.
- `RESTRICTING_CLAIMS` of the token exchange: `client_id` is now `checked`
  (Amazon Cognito and WorkOS match it instead of `aud`), and `auth_time`
  has its own row, `checked` (the `firebase` preset requires it and refuses
  one in the future); `acr, amr` stay `ignored`.
- The Linux binaries of the command-line tool are static (musl) and run on
  any distribution, Alpine included. The release archives are named
  `…-x86_64-unknown-linux-musl.tar.gz` and
  `…-aarch64-unknown-linux-musl.tar.gz` instead of `-unknown-linux-gnu`: a
  script that downloads an archive by name must change.
- npm: `info().backend` can now be `"runtime"`, `"none"` or `"mixed"` as well
  as `"wasm"` (a wider type for TypeScript callers that switch on it).
- The npm package answers an SLH-DSA algorithm name with
  `ERR_ALGORITHM_NOT_ENABLED` instead of `ERR_UNKNOWN_ALGORITHM`.
- `latticegate-jose` does every ML-DSA operation through `latticegate`, so
  that the backend of a build is decided in one crate; its API is
  unchanged.
- `latticegate-jose`: a `VerifyingKey` is expanded at its first verification,
  not at import; import accepts and refuses the same keys with the same
  errors.
- `latticegate-mldsa`: `sign_prehashed` and `verify_prehashed` refuse a
  pre-hash function weaker than the parameter set with the new
  `Error::PreHashTooWeak` (FIPS 204, Section 5.4), as `latticegate-slhdsa`
  does ([ADR 0018](docs/decisions/0018-pre-hash-strength-is-checked-by-default.md),
  [#66](https://github.com/BetaBots-LLC/latticegate/issues/66)). These
  calls now fail when signing and when verifying, signatures made with 0.1
  included:
  - SHA2-224, SHA2-512/224 and SHA3-224 with every parameter set;
  - SHA2-256, SHA2-512/256, SHA3-256 and SHAKE128 with ML-DSA-65 and
    ML-DSA-87;
  - SHA2-384 and SHA3-384 with ML-DSA-87.

  Pre-hash with SHA2-512, SHA3-512 or SHAKE256, which suit every set, and
  sign again, or sign the message itself with `sign`.
  `PreHash::is_adequate_for(LAMBDA)` checks a choice at start-up. Old weak
  signatures can only be checked with the `hazmat`-only
  `verify_prehashed_unchecked`, which, like `sign_prehashed_unchecked`,
  exists for test vectors and interoperability tests. `latticegate`
  already refused these pairings; its `Error::WeakPreHash` message now
  names the adequate functions. Both primitives and `latticegate` check in
  one order: context length, strength, digest length.
- The privacy notice of latticegate.dev describes the browser's local
  storage (the chosen framework and provider) and the playground's one
  request, which happens only when you ask for it (effective 8 December
  2026).

### Security

- `latticegate-jose` and `latticegate-tower` 0.1.0 and 0.1.1, and the npm
  package `latticegate` 0.1.0 and 0.1.1: a `Verifier` that requires a token
  type (as `AuthLayer`, and the npm package's `createAuthenticator` and
  every `requireAuth`, do by default) panicked on a token with an allowed
  `alg` whose `typ` header has a multi-byte character across its 13th byte
  (its 12th and 13th bytes belong to one character). The type is checked
  before the signature, so the token did not
  need to be signed. No token was accepted. In a Tower or axum server the
  panic ends the request's connection; a program built with
  `panic = "abort"` exits. In the npm package the same token made the
  WebAssembly module trap, which the package reports as `ERR_INTERNAL` (a
  500 answer where 401 belongs) and then goes on working. The command-line
  tool's `jwt verify --require-type` stopped with a panic. Such a token is
  now refused as a type mismatch. Found by this project's fuzzing (the
  `jws` and `bearer` targets;
  [#63](https://github.com/BetaBots-LLC/latticegate/pull/63)).
- An over-long token is refused before any key is looked up, in Rust, npm
  and Go as in Python: it gets 401 `ERR_JWT_TOO_LARGE` and cannot cause a
  JWK Set fetch. In 0.1.0 and 0.1.1 the Rust layer with `RemoteJwks` and
  the npm middleware fetched first, so that during a key outage such a
  request got 503
  ([#68](https://github.com/BetaBots-LLC/latticegate/issues/68)).
- `latticegate-mlkem` and `latticegate`: importing an expanded ML-KEM
  decapsulation key now checks deterministically that its secret part
  belongs to its public part (s and e = NTT⁻¹(t̂ − Â∘ŝ) within [−η₁, η₁]),
  under both backends. The one encapsulate/decapsulate trial of 0.1.0 and
  0.1.1 let 6 to 12 of the 36 NIST ACVP `FIPS203-tr1` "m′ mismatch" keys
  through in each run; all 36 are refused every time now. Keys made by
  ML-KEM.KeyGen and keys made from seeds are not affected. What changes:
  `from_expanded_bytes` refuses inconsistent keys (same error); with
  `aws-lc`, keys with a coefficient of ŝ encoded at or above q are refused
  as with the first-party backend; `from_expanded_bytes_with_rng` returns
  `InvalidPrivateKey` for such keys. A limit to know: once the public part
  of a stored expanded key has been altered, whether the import accepts
  depends on the secret part, so keep expanded keys in storage with
  integrity protection (an AEAD or a MAC, not encryption alone), use
  `from_expanded_bytes_expecting`, or store seeds
  ([ADR 0021](docs/decisions/0021-expanded-ml-kem-key-import-check.md),
  [#70](https://github.com/BetaBots-LLC/latticegate/issues/70)).

## [0.1.1] - 2026-12-07

Additions and fixes on top of 0.1.0; nothing in it changes what 0.1.0 does
([docs/versioning.md](docs/versioning.md)). Still experimental and
unaudited.

### Added

- `latticegate/koa`, `latticegate/elysia` and `latticegate/nestjs`:
  `requireAuth` for Koa (3 and 2), Elysia and NestJS (on Express and on
  Fastify), with the same options, typed claims, start-up check and answers
  as the other adapters. Each passes the shared request cases against the
  real framework.
- `latticegate-dit`, and a `dit` feature on `latticegate-mlkem`,
  `latticegate-mldsa`, `latticegate`, `latticegate-jose`, `latticegate-tower`
  and the command-line tool: on AArch64 processors that have it, the `DIT`
  bit (data-independent timing) is set around every operation on secret data
  and restored afterwards. Off by default; does nothing on other
  architectures. It is one hardening measure and not a claim of
  constant-time behaviour
  ([ADR 0007](docs/decisions/0007-data-independent-timing-on-aarch64.md)).
- `latticegate::backend::active().data_independent_timing()`, and a `timing`
  line and a `backend.data_independent_timing` member in `latticegate info`,
  say whether that bit is set in the running build.
- The seed-format (`tr1`) NIST ACVP vector sets for ML-KEM encapsulation and
  decapsulation and for ML-DSA signature generation are vendored and run:
  261 and 720 cases, from the seed and from the expanded private key.
- The test suite runs on Windows in CI.
- `code --add-mcp` and Cursor's `cursor-agent mcp enable` in the MCP
  server's setup instructions, which now say for each client what was tried
  in the client itself.

### Fixed

- Command-line tool on Windows: writing several output files is all or
  nothing again, and two spellings of one file are recognised. Before,
  `keygen --out c.jwk --public-out C.jwk` could leave a file behind, and with
  `--force` could overwrite the public key with the private one.
- Command-line tool on Windows: commands run on a thread with an 8 MiB stack.
  The main thread there has 1 MiB, which ML-DSA-87 key generation came close
  to in a release build and exceeded in an unoptimised one.
- Command-line tool on Windows: the summaries of `keygen` and `jwt sign` no
  longer say that a key file is owner-only (mode 0600), which Windows does
  not enforce; they say that it inherits its folder's permissions.
- Key, token and claims files with CRLF line endings are accepted.
- The home page listed the token exchange, the Better Auth plugin and the
  test helpers as frameworks.
- `latticegate-mldsa` uses much less stack, above all in unoptimised builds
  (`cargo run` and `cargo test` without a profile of your own). The first
  example of its README needed 996 KiB of stack unoptimised and overflowed
  the 1 MiB main thread of a Windows program; it now needs 724 KiB.
  ML-DSA-87 key generation went from 1044 KiB to 596 KiB unoptimised, from
  468 KiB to 372 KiB under an optimised profile with debug assertions, and
  its peak inside the crate from 263 KiB to 205 KiB in release builds
  (aarch64-apple-darwin). Nothing about what is computed changed: zeroed key
  objects now come from constants instead of constructors that copied them,
  public keys are copied in place, the key-generation self-test holds its
  decoded public key only while it verifies, and builds with debug
  assertions no longer overwrite a key size more of stack than they used.
  The check that no secret stays in dead stack frames passes at every
  optimisation level. The README has the figures and a new test,
  `tests/stack_usage.rs`, measures them on every platform in CI.

### Changed

- `LatticegateError.docs`, and the links the MCP server gives for error
  codes and recipes, point to the website
  (`https://latticegate.dev/docs/reference/errors#err_jwt_expired`) instead
  of files on GitHub. The anchors are the same.
- The package READMEs, the agent skill, the Cursor rule and the
  instructions block link to the documentation on latticegate.dev, and read
  `llms.txt` and `llms-full.txt` from there.

### Security

- `serde_json` 1.0.157 or later is now required, for RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650. Both are in code that exists only with `serde_json`'s
  `raw_value` feature, which no latticegate crate, binary or package enables,
  and `latticegate-jose` parses tokens and keys with its own parser, which
  gives the special member name no meaning (a test now holds that). So 0.1.0
  as published is not affected. If your application enables `raw_value` for
  its own JSON, run `cargo update -p serde_json`.

## [0.1.0] - 2026-12-06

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
  `AccessTokenIssuer` and `AccessClaims`, the one way to issue access tokens
  in Rust: tokens typed `at+jwt` whose `iss`, `aud`, `iat`, `exp` (300 s by
  default, at most 86,400 s) and random `jti` the issuer sets itself (claims
  that name them, or the test marker `latticegate_test_token`, are
  refused); a token longer than a verifier accepts by
  default (16 KiB) is not signed, and the error names its largest claim; a
  public JWK Set with next and previous keys for rotation.
- `latticegate-tower`: a Tower layer and axum extractor that admit only
  requests with a valid ML-DSA access token (`typ` `at+jwt` by default) and
  answer 400, 401, 403 or 503 as RFC 6750 describes, and `RemoteJwks`, a
  JWK Set cache with one shared fetch, a refetch cool-down, a timeout and
  size limits. An HTTPS client (rustls with aws-lc-rs, X25519MLKEM768
  offered first) is behind the `fetch` feature. `ServeJwks` (feature
  `axum`) serves an issuer's JWK Set with the headers of `jwksResponse()`
  and refuses a set `RemoteJwks` would refuse. `TestIssuer` (feature
  `testing`, for `[dev-dependencies]`): valid tokens, the failure cases
  worth testing and a layer that trusts them, without an identity provider;
  every other `AuthLayer` refuses a token carrying the claim
  `latticegate_test_token` (`Rejection::TestToken`, 401 `invalid_token`).
- `latticegate-policy`: the profiles `cnsa2-strict`, `cnsa2-transitional`,
  `nist-default`, `eu-hybrid`, `pq-web` and `compat` as versioned data, a
  decision engine, and token size budgets. A did-you-mean for every name the
  registry knows (`registry::suggest`: case, hyphens, underscores and spaces
  ignored, then an edit distance of at most 2, or 1 for names of four
  characters or fewer; nothing for a name as close to two algorithms, for
  `HS256`, `ES256K` or names over 128 bytes), the same in the Rust API, the
  command-line tool and the npm package.
- The `latticegate` command-line tool: `keygen`, `sign`, `verify`, `kem`,
  `jwt`, `jwk`, `policy`, `doctor`, `info` (`did_you_mean` in `--json`
  output for an unknown algorithm name).
- The `latticegate` npm package: the same API in TypeScript on a WebAssembly
  build, for browsers, Node.js, Deno, Bun and Cloudflare Workers. Every
  `LatticegateError` has a stable `code`, a `kind` and `docs`, the URL of its
  entry in the error reference.
- The auth kit, as subpath exports of the npm package: `latticegate/issuer`
  (signing and key rotation; it sets `iss`, `aud`, `iat`, `exp` and `jti`
  itself, requires `sub` and validates `scope`, as the Rust issuer does),
  `latticegate/jwks` (a cached remote JWK Set that `jwt.verify` accepts),
  `latticegate/session` (an opaque session cookie, with a list of secrets to
  rotate the cookie secret without signing anyone out), `latticegate/auth`
  (bearer authentication for any framework that hands over a `Request`) and
  `requireAuth` middleware in `latticegate/hono`, `/express`, `/fastify` and
  `/tanstack-start`.
- Typed, validated claims: a `claims` option taking any Standard Schema
  (zod, valibot, arktype; no dependency) on `jwt.verify`,
  `createAuthenticator` and every `requireAuth`. A token whose claims the
  schema refuses is answered 401; the verified claims have the schema's
  output type in every adapter (Express and Fastify: `auth.from(req)`); for
  the claims the token decides (who, for whom, until when, how they
  authenticated, what they may do) a schema may require and narrow, never
  supply or change.
- `latticegate/testing`: `createTestIssuer`, a test issuer with a fresh key,
  the failure cases worth testing and the options for the middleware under
  test. It runs only in a test run, and every verifier not built from its
  options refuses its tokens (`latticegate_test_token`), as in Rust.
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
  `jwt.verify` and `latticegate/auth`, which stay post-quantum only.
- `latticegate/better-auth`: a Better Auth plugin, `postQuantumTokens`, that
  issues ML-DSA access tokens for the signed-in user (server-only, from the
  session in the database; an impersonated session gets `act.sub`, the
  administrator) and serves their JWK Set. `better-auth` is an optional peer
  dependency.
- Error messages that say what to do next, the safe fix first, in Rust and
  TypeScript alike: a token issued for another service or of another kind
  is fixed at the issuer, and a setting that widens the verifier is named
  only for when this service's configuration is the mistake.
- A TanStack Start example with a complete post-quantum sign-in flow.
- Recipes whose code runs in CI (`docs/recipes`): protecting an API in Hono,
  Express, Fastify, TanStack Start, axum and any other framework, issuing
  and rotating keys, typed claims, testing protected routes, server-side
  sessions, service-to-service calls, exchanging Clerk, Auth0 and Supabase
  tokens, Better Auth, migrations, profiles and token sizes; and the parity
  of the Rust and TypeScript kits (`docs/parity.md`).
- The website, [latticegate.dev](https://latticegate.dev): this
  repository's documentation, recipes and error reference as pages, each
  with a Markdown copy, plus `llms.txt` and `llms-full.txt`.
- For AI coding assistants: `llms.txt` and `llms-full.txt`, an error
  reference (`docs/errors.md`), the `latticegate-mcp` MCP server
  (`packages/mcp`), and an agent skill and Cursor rule (`skills/`).
- Verification: pinned NIST ACVP, Wycheproof and C2SP CCTV vectors;
  differential tests against AWS-LC, RustCrypto, libcrux, `fips204`, Go and
  Node.js; Valgrind taint checks and a division-instruction scan on compiled
  binaries; mutation checks of the auth kit's security-relevant lines.

[Unreleased]: https://github.com/BetaBots-LLC/latticegate/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/BetaBots-LLC/latticegate/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/BetaBots-LLC/latticegate/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/BetaBots-LLC/latticegate/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/BetaBots-LLC/latticegate/releases/tag/v0.1.0
