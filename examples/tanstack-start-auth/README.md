# Post-quantum sign-in with TanStack Start

A small, runnable app that moves a login flow to post-quantum signatures with
the [`latticegate`](../../packages/latticegate) npm package, in the shape the
project's research recommends: **ML-DSA tokens on the server, an opaque
session cookie in the browser.** Copying it is copying the pattern, not just
the API calls. Every security-relevant piece comes from the package's auth
kit: `latticegate/issuer` signs and publishes the keys, `latticegate/session`
makes the cookie, `latticegate/jwks` fetches and caches the JWK Set,
`latticegate/tanstack-start` is the orders service's request middleware, and
`latticegate/client` is how the backend-for-frontend calls that service with
the session's token.

> [!warning] Teaching example, not a production template
> Sessions are kept in the server's memory (lost on restart, not shared
> between instances). The signing key is a demo key made from a random seed at
> start-up unless you pass one in. There is no real login: a button signs you
> in as `demo-user`. latticegate itself is experimental and **unaudited**, is
> **not FIPS 140-3 validated**, and its WebAssembly build makes **no timing
> guarantee**. See [What to change before production](#what-to-change-before-production).

## What it teaches

The page walks through five steps and shows the real values at each one.

| Step | What happens | Why |
| --- | --- | --- |
| 1. Issuer | At start-up the server derives an ML-DSA signing key from a 32-byte seed, hands it to `createIssuer` (`latticegate/issuer`), and publishes the public key at [`/.well-known/jwks.json`](http://localhost:3030/.well-known/jwks.json) as an RFC 9964 `AKP` key. | The seed **is** the private key (RFC 9964 `priv`). In production it comes from a secret store (`ISSUER_PRIVATE_JWK`), so restarts and replicas share it. |
| 2. Sign in | The server signs an ML-DSA access token (`typ: at+jwt`) and keeps it in the server-side session (`createSessionManager`, `latticegate/session`). The browser gets `__Host-session`: a 90-byte value, `HttpOnly; Secure; SameSite=Lax`, protected by HMAC-SHA-256. The page shows the token's size next to the 4,096-byte cookie limit, computed by `policy.tokenBudget`. | This example's ML-DSA-65 token is 4,695 bytes and its ML-DSA-87 token 6,453 bytes; browsers only have to keep 4,096 bytes per cookie and may drop a larger one without an error. [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) (October 2026), Section 4.1.3, says that approved symmetric primitives with at least 128 bits of classical security "are believed to meet the requirements of at least Category 1 security" against quantum attack; HMAC-SHA-256 with a 256-bit key is one, so the cookie needs no post-quantum signature. |
| 3. APIs | `GET /api/me` is authenticated by the session cookie alone. `GET /api/me/orders` is the backend-for-frontend: it takes the session's token and calls the separate orders service, `GET /api/orders`, with `Authorization: Bearer`, through `createAuthFetch` (`latticegate/client`): the token goes to the service's origin and to no other, a redirect elsewhere is refused, and if the service refuses the token as invalid (`401 invalid_token`) the session gets one new token and the call is sent again, once. The service's route runs `requireAuth` from `latticegate/tanstack-start` as request middleware: it reads the bearer header (RFC 6750), fetches the JWK Set through `createRemoteJwkSet` (one fetch at a time, cached five minutes, a refetch for an unknown key ID at most every 30 seconds, failed fetches included, a 5-second timeout, 503 rather than stale keys), and verifies the token with the algorithms the profile allows, the issuer, audience `orders-api` and type `at+jwt`; the handler gets `context.auth`. Buttons send it a tampered token, a token for another audience, and no token: the answers say only `invalid_token` or `Bearer`, and the page shows the reason from the service's log (its `onError`), matched by a log ID the service generates and returns in `X-Service-Log-Id` (demo only). | Browser to your backend: a session. Backend to another service: the token. A verifier takes its algorithms, issuer and audience from its own configuration, never from the token. |
| 4. Migration switch | `LATTICEGATE_PROFILE` selects `compat`, `pq-web` (default) or `cnsa2-strict`. The page shows, from `policy.describe` and `policy.check`, what the profile allows for signing and verification today and on each date it tightens. Under `cnsa2-strict` the issuer signs with ML-DSA-87 and the service accepts nothing else. `compat` still allows signed tokens in cookies; this example keeps them on the server under every profile. | The algorithms are configuration with dates attached, not code. |
| 5. Browser check (optional) | A button loads the WebAssembly build, fetches the JWK Set and a 60-second demo token, and verifies it in the page. The demo token has its own issuer (`<origin>/browser-demo`), its own audience (`browser-demo`) and no scope, so no verifier configured for the real issuer accepts it, even one that accepts any audience. | Browsers rarely need this: the server verifies every token anyway, and the browser should not hold your access token. The browser's own traffic gets post-quantum protection from hybrid TLS (X25519MLKEM768), configured on your servers and CDN. |

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as App server (issuer + backend-for-frontend)
    participant S as Orders service
    B->>A: POST /auth/sign-in
    A->>A: issuer.sign(claims)<br/>store token in session
    A-->>B: Set-Cookie: __Host-session=v1.<id>.<hmac> (about 90 bytes)
    B->>A: GET /api/me/orders (cookie)
    A->>S: GET /api/orders<br/>Authorization: Bearer <ML-DSA token, about 4.7 KB>
    S->>A: GET /.well-known/jwks.json (cached 5 minutes)
    S->>S: requireAuth: jwt.verify(token, jwks, { algorithms, issuer, audience, typ })
    S-->>A: 200 orders
    A-->>B: 200 orders
```

## Run it

Requirements: Node.js 24 or later, pnpm, and a built copy of the
`latticegate` package. The package's `dist/` is not committed; building it
needs Rust with the `wasm32-unknown-unknown` target (see the package's
[Building from source](../../packages/latticegate/README.md#building-from-source)).

```sh
# at the repository root
pnpm install
pnpm --filter latticegate build          # once, and after changes to the package
pnpm --filter tanstack-start-auth dev    # http://localhost:3030
```

Open <http://localhost:3030> (use `localhost`, not `127.0.0.1`: sign-in
checks the `Origin` header against `PUBLIC_ORIGIN`). The cookie is `Secure`.
Chrome stores Secure cookies on `http://localhost` (checked with Chrome 158);
a browser that does not will appear to ignore the sign-in button. Then use
Chrome, or serve the app over HTTPS.

Switch the profile by restarting with another value:

```sh
LATTICEGATE_PROFILE=compat       pnpm --filter tanstack-start-auth dev
LATTICEGATE_PROFILE=cnsa2-strict pnpm --filter tanstack-start-auth dev
```

Production build:

```sh
pnpm --filter tanstack-start-auth build
PORT=3030 pnpm --filter tanstack-start-auth start   # node .output/server/index.mjs
```

### Try it with curl

```sh
curl -s localhost:3030/.well-known/jwks.json
curl -si -X POST localhost:3030/auth/sign-in | grep -i set-cookie
# copy the value after __Host-session= into C, then:
curl -s -H "cookie: __Host-session=$C" localhost:3030/api/me
curl -s -H "cookie: __Host-session=$C" localhost:3030/api/me/orders
curl -si localhost:3030/api/orders                      # 401, WWW-Authenticate: Bearer
curl -si -H "authorization: Bearer x y" localhost:3030/api/orders   # 400, error="invalid_request"
```

## Configuration

Every variable is optional; the defaults are the safe ones. A bad value
stops the production server at start-up with a message that says what to
change; under `vite dev` the message is printed and every request fails until
you fix it and restart.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LATTICEGATE_PROFILE` | `pq-web` | `compat`, `pq-web` or `cnsa2-strict`. Any other value stops the server with the list of valid ones. |
| `ISSUER_PRIVATE_JWK` | a demo key from a fresh seed | The issuer's private JWK as JSON (`{"kty":"AKP","alg":"ML-DSA-65","kid":…,"pub":…,"priv":…}`), from your secret store. Its `alg` must be one the profile allows for signing: an ML-DSA-65 key under `cnsa2-strict` stops the server with the command that makes an ML-DSA-87 key. Use one key per algorithm; never reuse a seed across parameter sets. |
| `SESSION_SECRET` | random per process | At least 32 random bytes, base64url, for the session HMAC. Make one with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`. |
| `PUBLIC_ORIGIN` | `http://localhost:$PORT` | Where the app is served. Also the token issuer (`iss`), the origin sign-in accepts, and the base of the JWK Set and service URLs. Use `https://`, or `http://` with a loopback host (`localhost`, `127.0.0.1`): the JWK Set client refuses plain http to any other host, and the server stops at start-up if it would. |
| `PORT` | `3030` | Port of the dev server and the production server (`pnpm start`). It also sets the default `PUBLIC_ORIGIN`, so set `PUBLIC_ORIGIN` too when the browser reaches the app at another address. |

The orders service gets the JWK Set from a **configured** URL. Deriving it from
the request's `Host` header would let anyone point the verifier at their own
keys.

## Where the code is

| File | What it does |
| --- | --- |
| [`src/server/issuer.server.ts`](src/server/issuer.server.ts) | The signing key from a seed or a JWK, checked against the profile, handed to `createIssuer` (`latticegate/issuer`): `sign`, the JWK Set, and the step 5 demo issuer. |
| [`src/server/service.server.ts`](src/server/service.server.ts) | The orders service: `createRemoteJwkSet` (`latticegate/jwks`) and `requireAuth` (`latticegate/tanstack-start`), and the handler behind them. |
| [`src/routes/api/orders.ts`](src/routes/api/orders.ts) | The orders route: the service's middleware in `server.middleware`, its handler reading `context.auth`. |
| [`src/start.ts`](src/start.ts) | TanStack Start's CSRF middleware for every server function (`createCsrfMiddleware`). |
| [`src/server/policy.server.ts`](src/server/policy.server.ts) | The profile table of step 4. |
| [`src/server/config.server.ts`](src/server/config.server.ts) | Environment variables. |
| [`src/server/app.server.ts`](src/server/app.server.ts) | Wires the above together, with the sessions (`createSessionManager` and `createMemorySessionStore`, `latticegate/session`) and the backend-for-frontend's client for the orders service (`createAuthFetch`, `latticegate/client`); one handler per route. |
| [`src/nitro/check-config.ts`](src/nitro/check-config.ts) | Checks the configuration when the server starts. |
| [`src/routes/`](src/routes) | File routes: the page (`index.tsx`) and one-line server routes. |
| [`src/functions.ts`](src/functions.ts) | Server functions the page calls (`createServerFn`). |

Files named `*.server.ts` never reach the browser: TanStack Start refuses to
bundle them into client code.

`latticegate/client` runs on the server here, on purpose. The point of this
example is that the browser never holds the access token, so there is no
place in the page for a client that attaches one; the token is used by the
backend-for-frontend, and that is where the client is. An app whose browser
must hold a token (a single-page app that calls a separate API) uses the same
`createAuthFetch` in the page; see the package README's
[`latticegate/client`](../../packages/latticegate/README.md#latticegateclient-call-an-api-with-the-token).

`vite.config.ts` keeps `latticegate` external to the SSR bundle. That line is
load-bearing: without it the production build inlines the package without
its `.wasm` file, and a copied `.output` directory fails on the first request.

## Tests

```sh
pnpm --filter tanstack-start-auth test        # builds, then runs vitest
pnpm --filter tanstack-start-auth typecheck
pnpm --filter tanstack-start-auth lint        # Biome
```

- [`test/app.test.ts`](test/app.test.ts) drives the route handlers in-process
  with real `Request` objects (the orders route through the same
  `requireAuth` middleware function Start calls): the JWK Set; sign-in (cookie attributes, no
  token in the cookie, the size budget, cross-origin and look-alike origins
  refused, `no-store` on session responses, a new session per sign-in,
  sign-out, cross-origin sign-out refused); session expiry after 15 minutes,
  renewal of the 5-minute token inside a longer session, and the cap on the
  session store; the session route against missing, forged, altered and
  foreign cookies; the service against a valid token and eleven kinds of bad
  one (edited payload, edited signature, signature cut short, two other
  audiences, other issuer, attacker's key with our issuer, wrong `typ`,
  expired, two-part token, unsigned `alg: none`), each answered with a
  generic `invalid_token` while the service's log gets the reason; missing
  and malformed `Authorization` headers (401 and 400); the backend-for-frontend's
  client (`latticegate/client`): a token the service refuses is replaced once
  and the call sent again once, after which the session holds the new token,
  and a redirect from the service to another origin is refused (502) with
  nothing sent there; the browser demo
  token, which the service and an any-audience verifier of the real issuer
  both refuse; the JWK Set cache (20 concurrent requests share one fetch, 20
  tokens with unknown key IDs share one refetch and then cause none for 30
  seconds, a rotated key is picked up with one refetch, the set is refreshed
  within five minutes and never used longer, failed fetches are
  rate-limited and their details stay in the service's log, a hanging fetch
  is aborted); the profile switch for all three profiles, including the
  refusal of an ML-DSA-65 key under `cnsa2-strict`. The package's own tests
  (`packages/latticegate/test/jwks.test.ts`, `session.test.ts`,
  `auth.test.ts`, `adapters.test.ts`) cover the same modules in depth.
- Randomized input, seeded (a failure prints the seed; replay it with
  `FUZZ_SEED=<seed>`), every input a legal header value so that none is
  skipped: 900 session cookies (random, mutated, and well-formed with a
  forged HMAC tag), all answered 401; and 2,271 bearer tokens, all refused
  (401, or 400 when the `Authorization` header itself is malformed), of
  which at least 1,671 are answered by `jwt.verify` itself rather than by
  the `Bearer` syntax check: 768 well-formed JWS with hostile headers
  and claims (wrong member types, `crit`, `b64: false`, duplicate members,
  `exp` of 1e400), 3 tokens over the 16,384-byte limit, 300 mutations of a
  valid token, 300 triples of random base64url, and 300 random strings of
  token characters. The other 600 are random printable ASCII.
- [`test/e2e.test.ts`](test/e2e.test.ts) starts the production build with
  `node .output/server/index.mjs` and repeats the main paths over HTTP,
  including tamper, wrong-audience and demo-token rejection (the reason
  checked in the server's log, not in the response), `private,
  no-store` on the page and on the server function that returns session data,
  the `.wasm` asset, a server under `cnsa2-strict`, a server under `compat`
  (the page's note on cookies), and two servers that must refuse to start
  (unknown profile; an ML-DSA-65 key under `cnsa2-strict`).

Not covered by automated tests: the page's buttons in a browser (checked by
hand in headless Chrome 158 during development; no browser test is part of
`pnpm test`), Firefox and Safari, and deployment presets other than Nitro's
`node-server`.

## What to change before production

- **Login.** Replace the demo button with your real authentication.
- **Sessions.** Give `createSessionManager` a shared store (Redis, a
  database) instead of `createMemorySessionStore`, which forgets everything
  on restart and lets anyone who signs in often enough evict everyone else
  (this example ends the oldest session beyond 10,000). The store's `add`,
  `replace` and `delete` must be atomic (Redis `SET NX`, `SET XX`, `DEL`);
  see the package README. Set `SESSION_SECRET` from your secret manager;
  changing it ends every session.
- **Remove the service log hand-off.** `X-Service-Log-Id` and the probe's
  `serviceLog` exist only so that this page can show why the orders service
  refused a call. A real service writes the reason to its log and returns
  nothing about it.
- **Keys.** Load `ISSUER_PRIVATE_JWK` from a secret manager or a KMS. Rotate
  with `createIssuer`'s `nextKeys` and `previousKeys`: publish the next
  public key before signing with it, and keep the old one published until its
  last token has expired (the package README's "Key rotation").
- **HTTPS everywhere**, with hybrid post-quantum key exchange
  (X25519MLKEM768) turned on at your load balancer or CDN.
- **Remove `/api/me/demo-token`** and the step 5 code unless you have a reason
  for browsers to verify tokens. If you keep it, a `Content-Security-Policy`
  must allow `'wasm-unsafe-eval'`.
- **Rate-limit** sign-in and the token-authenticated routes. Sign-in refuses
  a foreign `Origin`, but accepts requests without one (curl, other
  non-browser clients), as login CSRF only concerns browsers. Server
  functions are behind TanStack Start's CSRF middleware (`src/start.ts`),
  which refuses any call a browser cannot prove same-origin; keep it if you
  add your own `src/start.ts` middleware.
- **Decide on your profile**, and read what it does not mean: the profiles are
  latticegate's reading of published guidance; adopting one does not make a
  product compliant with, approved under or certified against any of them
  ([docs/profiles.md](../../docs/profiles.md)).

## Background

- Why tokens do not belong in cookies, the backend-for-frontend pattern, and
  migration phases: [docs/research/06-auth-token-migration.md](../../docs/research/06-auth-token-migration.md)
- What browsers should and should not do with post-quantum cryptography:
  [docs/research/12-frontend-mobile.md](../../docs/research/12-frontend-mobile.md)
- What latticegate claims and does not claim: [docs/compliance.md](../../docs/compliance.md)
