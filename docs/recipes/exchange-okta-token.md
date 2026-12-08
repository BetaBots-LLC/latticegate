# Exchange an Okta access token for a post-quantum token

**Use it when** your users sign in with [Okta](https://developer.okta.com)
and the services behind your API should accept post-quantum tokens only.
Okta signs its access tokens with RS256, and you cannot change that. Verify
the Okta access token for your API once, at your edge, with
`createTokenExchange` and the `okta` preset, and exchange it for a
short-lived ML-DSA access token for one service (RFC 8693 token exchange).
The services use `requireAuth` as in [Protect an API](protect-an-api.md).

> **What stays classical.** Okta's sign-in and its access tokens are still
> RS256. Anyone who can forge the authorization server's signature (with a
> large quantum computer, or with its private key) gets a token the exchange
> will exchange. The exchange moves every hop behind it to ML-DSA today and
> is the one place to change when Okta signs with a post-quantum algorithm.
> Each minted token records `latticegate_upstream`:
> `{"iss": "https://<domain>/oauth2/default", "alg": "RS256"}`.

What the `okta` preset accepts, from Okta's documentation
([authorization servers](https://developer.okta.com/docs/concepts/auth-servers/),
[the OAuth 2.0 API](https://developer.okta.com/docs/api/openapi/okta-oauth/guides/overview/),
[validating access tokens](https://developer.okta.com/docs/guides/validate-access-tokens/dotnet/main/),
checked 2026-12-08): access tokens of a custom authorization server, RS256
("This is always `RS256`"), `iss`
`https://<domain>/oauth2/<authorizationServerId>`, `aud` the authorization
server's audience, signed with a key from
`https://<domain>/oauth2/<authorizationServerId>/v1/keys`
([the keys endpoint](https://developer.okta.com/docs/api/openapi/okta-oauth/oauth/tag/CustomAS/)),
with a client (`cid`) and a user (`uid`). Refused: the org authorization
server's tokens, other authorization servers and audiences, ID tokens, and
tokens with no user unless you set `allowClientCredentials: true`.

**Okta's quirks, and what the preset does about them:**

- *The org authorization server is Okta's.* "Access tokens issued by the org
  authorization server are consumable and verifiable by Okta. They aren't
  intended for validation or use by your own apps or resource servers"; "a
  custom authorization server is necessary when you're building and
  protecting your own APIs" ([authorization servers](https://developer.okta.com/docs/concepts/auth-servers/)).
  The preset cannot be pointed at it, and a token whose issuer is the org
  server's (`https://<domain>`) is refused with a message that says to use a
  custom authorization server.
- *`default` is a custom authorization server.* "The default custom
  authorization server also has `default` as its authorization server ID";
  `authorizationServerId` defaults to it.
- *`aud` is the authorization server's audience*, such as `api://default`
  ("verify that the `aud` (audience) claim equals the audience that is
  configured for your authorization server"), never a client ID: an ID
  token's `aud` is the client, and an ID token has no `cid`, so both refuse
  it.
- *Tokens without a user.* "`uid` ... isn't included in the access token if
  there is no user bound to it" ([OAuth 2.0 API](https://developer.okta.com/docs/api/openapi/okta-oauth/guides/overview/)).
  Such tokens (the client credentials grant) are refused unless
  `allowClientCredentials: true`.
- *`typ` is not documented* for access tokens; none, `JWT` and `at+jwt` are
  accepted, and no other.

The block below runs as written in this project's checks, against a fake
Okta org `example.okta.com` whose user's access token from the `default`
authorization server is in `OKTA_ACCESS_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { createTokenExchange, okta } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: okta({
    domain: "example.okta.com", // your Okta domain, or your custom URL domain
    audience: "api://default", // the authorization server's Audience (Security > API > Authorization Servers)
    // authorizationServerId: "default", // the default; name another custom authorization server here
  }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // Okta's scp is an array of granted scopes: grant only those.
  scopes: (claims) => (Array.isArray(claims.scp) ? claims.scp.filter((s) => typeof s === "string") : []),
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
      scopes: ["orders:read"],
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));

// Your backend receives the user's access token from the custom authorization server.
const oktaToken = process.env.OKTA_ACCESS_TOKEN ?? "";
const { accessToken } = await tokens.exchange(oktaToken, { audience: "orders-api", scope: "orders:read" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "user@example.com", orders: [] }

// The Okta token itself is never accepted behind the edge.
const classical = await orders.request("/api/orders", { headers: { authorization: `Bearer ${oktaToken}` } });
console.log(classical.status); // 401
```

In Rust, the same preset is `Upstream::preset("okta")` with the same option
names (`latticegate-tower`, feature `exchange`; see its
[README](../../crates/tower/README.md)). The token endpoint, for an edge in
its own process, is `tokens.handler(request)`: see
[Exchange a Clerk session token](exchange-clerk-token.md#as-an-rfc-8693-token-endpoint).

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused, the message names the org authorization server | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | The client gets its tokens from the org authorization server (`https://<domain>/oauth2/v1/...`): have it use your custom authorization server (`https://<domain>/oauth2/default/v1/...`). |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `domain` or `authorizationServerId` is not the one the tokens come from. |
| Every token is refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | `audience` must be the authorization server's Audience exactly. An ID token (its `aud` is a client ID) is refused here on purpose. |
| A token without a user is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Working as intended by default; set `okta({ ..., allowClientCredentials: true })` if services may receive machine subjects. |
| `invalid_scope` | [`ERR_EXCHANGE_SCOPE`](../errors.md#err_exchange_scope) | The requested scope is not one the `scopes` policy allows for this token. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The exchange cannot reach `https://<domain>/oauth2/<authorizationServerId>/v1/keys`. |
