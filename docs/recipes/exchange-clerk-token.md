# Exchange a Clerk session token for a post-quantum token

> [!note] Not in 0.1.0
> This recipe uses a module that is on `main` and ships in the next release.

**Use it when** your users sign in with [Clerk](https://clerk.com) and the
services behind your app should accept post-quantum tokens only. Clerk signs
its session tokens with RS256 and you cannot change that, so do not try:
verify Clerk's token once, at your edge, with `createTokenExchange` and the
`clerk` preset, and exchange it for a short-lived ML-DSA access token for one
service (RFC 8693 token exchange). The services protect their routes with
`requireAuth`, exactly as in [Protect an API](protect-an-api.md), and never
see Clerk's token.

> **What stays classical.** Clerk's sign-in and its session token are still
> RS256. Anyone who can forge Clerk's signature (with a large quantum
> computer, or with Clerk's private key) gets a token the exchange will
> exchange. The exchange moves every hop behind it to ML-DSA today and is the
> one place to change when Clerk signs with a post-quantum algorithm. Each
> minted token says where it came from: `latticegate_upstream` is
> `{"iss": "https://clerk.example.com", "alg": "RS256"}`.

What the `clerk` preset accepts, from Clerk's documentation
([session tokens](https://clerk.com/docs/guides/sessions/session-tokens),
[manual verification](https://clerk.com/docs/guides/sessions/manual-jwt-verification)):
session tokens signed RS256 with a key from
`<frontendApi>/.well-known/jwks.json`, whose `iss` is your Frontend API URL,
whose `azp` (the `Origin` of the request that obtained the token) is one of
`authorizedParties`, and whose session (`sid`) is active. Refused: tokens
without `azp` (Clerk's own SDK lets them through; here they are not),
JWT-template tokens (no `sid`), sessions still `pending`.

The blocks below run as written in this project's checks, against a fake
Clerk instance at `https://clerk.example.com` whose session token is in
`CLERK_SESSION_TOKEN`; `ISSUER_PRIVATE_JWK` is the exchange's ML-DSA key and
`https://id.example.com/.well-known/jwks.json` serves its public key.

## In-process, at your edge

```ts
import { Hono } from "hono";
import { clerk, createTokenExchange } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

// The exchange: it verifies Clerk's token and mints ML-DSA tokens as your services' issuer.
const tokens = createTokenExchange({
  upstream: clerk({
    frontendApi: "https://clerk.example.com", // your Frontend API URL (Clerk Dashboard, API keys)
    authorizedParties: ["https://app.example.com"], // the origins of your app, exactly
  }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  onError: (error) => console.warn(`exchange refused: ${error.code}`), // your log; never the client
});
await tokens.ready(); // at start-up: a key that does not work fails here

// A service behind the edge: post-quantum tokens only, as in "Protect an API".
const orders = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));

// Your backend receives Clerk's session token from the browser (Authorization: Bearer for
// cross-origin requests, the __session cookie for same-origin ones). Here: the fake instance's.
const clerkToken = process.env.CLERK_SESSION_TOKEN ?? "";
const { accessToken, expiresIn } = await tokens.exchange(clerkToken, { audience: "orders-api" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json(), `the minted token lives ${expiresIn} s`); // 200, at most 60 s

// Clerk's own token is never accepted behind the edge.
const classical = await orders.request("/api/orders", { headers: { authorization: `Bearer ${clerkToken}` } });
console.log(classical.status); // 401
```

Clerk session tokens live 60 seconds and a minted token never outlives the
token it came from, so exchange once per request (the exchange is a
signature check and an ML-DSA signature, about a millisecond each), or reuse
the minted token until shortly before it expires.

## As an RFC 8693 token endpoint

When the exchange runs in its own process (an edge worker, a gateway),
mount its `handler` and publish its keys; your app's servers POST Clerk's
token to it:

```ts
import { Hono } from "hono";
import { clerk, createTokenExchange } from "latticegate/exchange";

const tokens = createTokenExchange({
  upstream: clerk({ frontendApi: "https://clerk.example.com", authorizedParties: ["https://app.example.com"] }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api", "billing-api"],
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw))
  .get("/.well-known/jwks.json", () => tokens.jwksResponse());

// A server of your app asks for a token for the billing service.
const response = await edge.request("/oauth/token", {
  method: "POST",
  body: new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token: process.env.CLERK_SESSION_TOKEN ?? "",
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    audience: "billing-api",
  }),
});
console.log(response.status, response.headers.get("cache-control")); // 200 no-store
const { access_token, token_type, expires_in } = (await response.json()) as Record<string, string>;
console.log(token_type, expires_in, access_token?.length); // Bearer, at most 60, about 4.8 KB

// A refused request says only the RFC 6749 error code; the reason goes to onError.
const refused = await edge.request("/oauth/token", {
  method: "POST",
  body: new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token: process.env.CLERK_SESSION_TOKEN ?? "",
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    audience: "payments-api",
  }),
});
console.log(refused.status, await refused.json()); // 400 { error: "invalid_target", ... }
```

The endpoint does not authenticate clients: Clerk's token is the credential,
as it already is for your app's backend. Expose it to your own servers only,
over TLS. For Express, Fastify and TanStack Start, see the
[package README](../../packages/latticegate/README.md#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens).

## What can go wrong

The client gets `invalid_request` (400) for every refused Clerk token; the
code in `onError` says why.

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | The token's `azp` is not in `authorizedParties`: list your app's origin exactly as the browser sends it (`https://app.example.com`, no trailing slash; `http://localhost:3000` in development). |
| Tokens from server-side or native code are refused | [`ERR_JWT_MISSING_CLAIM`](../errors.md#err_jwt_missing_claim) | A request without an `Origin` header gets a token without `azp`, which the preset refuses. Exchange tokens your web app obtained. |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `frontendApi` is another instance's (development and production instances have different Frontend API URLs). |
| Some users are refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | A JWT-template token (call `getToken()` without a template), or a session still `pending` (the user has not finished what Clerk requires, such as choosing an organization). |
| Refused after a minute | [`ERR_JWT_EXPIRED`](../errors.md#err_jwt_expired) | Clerk tokens live 60 s: get a fresh one from Clerk's SDK before exchanging. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The exchange cannot reach `<frontendApi>/.well-known/jwks.json`. |
| `invalid_target` | [`ERR_EXCHANGE_TARGET`](../errors.md#err_exchange_target) | The requested `audience` is not in `audiences`, or none was named while there are several. |
| A minted token has `act` | (accepted) | The session is an impersonation (Clerk puts the impersonator in `act`): the minted token carries `act: { sub: <the impersonator> }`, so services can see who is acting. To refuse such sessions instead, set `actors: "refuse"`. |
| The services refuse the minted token | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) in the service's `onError` | The service's `issuer` and `jwksUri` must be the exchange's, not Clerk's. |
