# Issue post-quantum tokens from Better Auth

> [!note] Not in 0.1.0
> This recipe uses a module that is on `main` and ships in the next release.

**Use it when** your app signs users in with [Better Auth](https://www.better-auth.com)
and your services should accept post-quantum tokens for those users. The
`postQuantumTokens` plugin (`latticegate/better-auth`) signs ML-DSA access
tokens for the signed-in user with the defaults of `createIssuer` (`typ`
`at+jwt`, five minutes, a random `jti`, `aud` from the plugin's options
only) and serves their JWK Set. Unlike a hosted provider's token, nothing
classical stands between the session and your services: Better Auth's
session cookie is an opaque reference (signed with HMAC, a symmetric
primitive) checked against its database, and the token is ML-DSA from the
start. If users sign in through a social provider, that provider's own
sign-in is unchanged.

- `auth.api.postQuantumToken({ headers })` resolves to `{ token, expiresIn }`
  for the user whose session cookie is in `headers`. It is server-only (no
  HTTP route), so the browser never receives a token; it reads the session
  from the database, never from Better Auth's cookie cache, so a revoked
  session gets nothing; it takes no parameters, so a session cookie can never
  obtain a token for another service.
- `GET /api/auth/latticegate/jwks` serves the public keys for your services'
  `jwksUri`.
- An administrator impersonating a user (Better Auth's admin plugin) gets a
  token with the user's `sub` and `act: { sub: <the administrator> }`, so the
  token tells the truth about who is acting; `actors: "refuse"` issues none.
- Better Auth needs a database or secondary storage for this: a stateless
  setup, where the session is only its signed cookie, is refused at
  start-up, because a revoked session would still get tokens.

Better Auth's own `jwt` plugin is not used: delegating its signing would
mean declaring a classical algorithm it advertises, disabling its key
endpoint, and handing tokens to the browser; see the
[package README](../../packages/latticegate/README.md#latticegatebetter-auth-post-quantum-tokens-for-better-auth).

The block below runs as written in this project's checks, with Better Auth's
in-memory adapter (use your database in production), `ISSUER_PRIVATE_JWK`
holding the ML-DSA key and `BETTER_AUTH_SECRET` Better Auth's secret.

## TypeScript

```ts
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { Hono } from "hono";
import { postQuantumTokens } from "latticegate/better-auth";
import { requireAuth } from "latticegate/hono";
import { createRemoteJwkSet } from "latticegate/jwks";

export const auth = betterAuth({
  baseURL: "https://app.example.com",
  secret: process.env.BETTER_AUTH_SECRET,
  database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
  emailAndPassword: { enabled: true },
  plugins: [
    postQuantumTokens({
      issuer: "https://app.example.com",
      key: process.env.ISSUER_PRIVATE_JWK,
      audience: "orders-api",
    }),
  ],
});

// The orders service, which knows the app only by its public keys.
const orders = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "https://app.example.com",
      audience: "orders-api",
      // In production: jwksUri: "https://app.example.com/api/auth/latticegate/jwks". Here the app runs in-process.
      keys: createRemoteJwkSet("https://app.example.com/api/auth/latticegate/jwks", {
        fetch: (url) => auth.handler(new Request(url)),
      }),
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));

// A user signs up (or in); the browser keeps Better Auth's session cookie.
const signedUp = await auth.api.signUpEmail({
  body: { email: "ada@example.com", password: "correct horse battery staple", name: "Ada" },
  asResponse: true,
});
const cookie = signedUp.headers
  .getSetCookie()
  .map((c) => c.split(";")[0])
  .join("; ");

// In your server code, for the user of a request: a token for the orders API, never sent to the browser.
const request = new Request("https://app.example.com/dashboard", { headers: { cookie } });
const { token } = await auth.api.postQuantumToken({ headers: request.headers });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${token}` } });
console.log(ok.status, await ok.json()); // 200 { user: "<the user's ID>", orders: [] }

// Signed out: nothing.
await auth.api.postQuantumToken({ headers: new Headers() }).catch((error) => console.log(error.statusCode)); // 401
```

To put more than the user's ID in the token, pass `mapClaims: ({ user,
session }) => ({ ... })`; it may not set `iss`, `sub`, `aud`, `exp`, `iat`,
`nbf`, `jti`, `act`, `may_act` or `cnf`. Rotate the key with `nextKeys` and
`previousKeys`, as in [Rotate a signing key](rotate-signing-key.md).

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| `postQuantumToken` rejects with 401 | Better Auth's `UNAUTHORIZED` | No current session in `headers`: pass the request's headers (with its cookie), and check that the session was not revoked. |
| `postQuantumToken` rejects with 400 | Better Auth's `BAD_REQUEST` | It takes no parameters: the audience and the lifetime are the plugin's options. For tokens another service accepts, issue them on the server with `createIssuer` and the same key, with that service as `audience`. |
| Every request to Better Auth fails at start-up | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | The plugin's `key` is not a usable ML-DSA private JWK. |
| The service answers 401 | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer), [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) in its `onError` | The service's `issuer` and `audience` must be the plugin's. |
| The service answers 503 | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The service cannot reach `<baseURL>/api/auth/latticegate/jwks`. |
