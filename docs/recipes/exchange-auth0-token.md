# Exchange an Auth0 access token for a post-quantum token

> [!note] Not in 0.1.0
> This recipe uses a module that is on `main` and ships in the next release.

**Use it when** your clients get access tokens from [Auth0](https://auth0.com)
and the services behind your API gateway should accept post-quantum tokens
only. Auth0 signs access tokens for your API with RS256 (or HS256 or PS256,
which this exchange refuses). Verify the Auth0 token once, at the edge, with
`createTokenExchange` and the `auth0` preset, and exchange it for a
short-lived ML-DSA access token for one internal service (RFC 8693 token
exchange). The internal services use `requireAuth` as in
[Protect an API](protect-an-api.md).

> **What stays classical.** Auth0's sign-in and its access tokens are still
> RS256. Anyone who can forge Auth0's signature (with a large quantum
> computer, or with the tenant's private key) gets a token the exchange will
> exchange. The exchange moves every hop behind it to ML-DSA today and is the
> one place to change when Auth0 signs with a post-quantum algorithm. Each
> minted token records `latticegate_upstream`:
> `{"iss": "https://example.us.auth0.com/", "alg": "RS256"}`.

What the `auth0` preset accepts, from Auth0's documentation
([access token profiles](https://auth0.com/docs/secure/tokens/access-tokens/access-token-profiles),
[registering an API](https://auth0.com/docs/get-started/auth0-overview/set-up-apis)):
access tokens for your API, RS256, `iss` `https://<domain>/` (with the
trailing slash), `aud` containing your API's Identifier (compared exactly:
Auth0 tells `https://api.example.com` and `https://api.example.com/` apart),
`typ` `JWT` (the Auth0 token profile) or `at+jwt` (the RFC 9068 profile).
Refused: ID tokens (their `aud` is a client ID), tokens for other APIs, APIs
configured for HS256 or PS256, and machine-to-machine tokens (client
credentials: `gty` `client-credentials`, or a `sub` ending in `@clients`)
unless you set `allowClientCredentials: true`, because a machine is another
kind of subject than the users the exchange is for.

The block below runs as written in this project's checks, against a fake
tenant at `example.us.auth0.com` whose access token for
`https://api.example.com` (with `scope` `"openid profile read:orders"`) is in
`AUTH0_ACCESS_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { auth0, createTokenExchange } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: auth0({
    domain: "example.us.auth0.com", // your tenant's domain, or your custom domain
    audience: "https://api.example.com", // your API's Identifier in Auth0 (Applications > APIs)
  }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // Grant only scopes Auth0 granted: the minted token never has more than the Auth0 token.
  scopes: (claims) => (typeof claims.scope === "string" ? claims.scope.split(" ") : []),
  // Carry the Auth0 organization along, if there is one; nothing else of Auth0's claims is copied.
  mapClaims: (claims) => (typeof claims.org_id === "string" ? { org: claims.org_id } : {}),
  onError: (error) => console.warn(`exchange refused: ${error.code}`),
});
await tokens.ready();

const orders = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      scopes: ["read:orders"],
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));

// The gateway receives the client's Auth0 access token in Authorization: Bearer.
const auth0Token = process.env.AUTH0_ACCESS_TOKEN ?? "";
const { accessToken, scope } = await tokens.exchange(auth0Token, { audience: "orders-api", scope: "read:orders" });
console.log(scope); // "read:orders"
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "auth0|recipe", orders: [] }

// A scope Auth0 did not grant is refused, not silently dropped.
await tokens.exchange(auth0Token, { audience: "orders-api", scope: "write:orders" }).catch((error) => {
  console.log(tokens.failure(error).body); // { error: "invalid_scope", ... }
});
```

The token endpoint, for a gateway in its own process, is
`tokens.handler(request)` (a Fetch handler) or `tokens.nodeHandler` (Express,
Fastify); see [Exchange a Clerk session token](exchange-clerk-token.md#as-an-rfc-8693-token-endpoint)
and the [package README](../../packages/latticegate/README.md#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens).

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `domain` must be the domain the tokens are issued on (your custom domain if you use one); the issuer is `https://<domain>/`. |
| Every token is refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | `audience` must be your API's Identifier exactly, trailing slash included or not. An ID token (`aud` is a client ID) is refused here on purpose: clients must request an access token for your API (`audience` in the authorization request). |
| Every token is refused | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | The API signs with HS256 or PS256: set its signing algorithm to RS256 in the Auth0 dashboard (Applications > APIs > your API > Settings). |
| Every token is refused | [`ERR_JWT_TYPE_MISMATCH`](../errors.md#err_jwt_type_mismatch) | The token's `typ` is neither `JWT` nor `at+jwt`: it is not an Auth0 access token. |
| `invalid_scope` | [`ERR_EXCHANGE_SCOPE`](../errors.md#err_exchange_scope) | The requested scope is not one the `scopes` policy allows for this token. |
| A machine-to-machine token is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Working as intended by default; set `auth0({ ..., allowClientCredentials: true })` if services may receive machine subjects. Auth0's RFC 9068 profile has no `gty`, so a machine token there is recognised by its `@clients` suffix only. |
| A token bound to DPoP or mutual TLS is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | The exchange cannot check the binding (`cnf`), so it will not unbind the token. Not supported. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The exchange cannot reach `https://<domain>/.well-known/jwks.json`. |
