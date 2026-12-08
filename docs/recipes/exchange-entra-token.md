# Exchange a Microsoft Entra ID access token for a post-quantum token

**Use it when** your users sign in with
[Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/)
and the services behind your API should accept post-quantum tokens only.
Entra ID signs its access tokens with RS256, and you cannot change that.
Verify the Entra access token for your API once, at your edge, with
`createTokenExchange` and the `entra` preset, and exchange it for a
short-lived ML-DSA access token for one service (RFC 8693 token exchange).
The services use `requireAuth` as in [Protect an API](protect-an-api.md).

> **What stays classical.** Entra ID's sign-in and its access tokens are still
> RS256. Anyone who can forge Microsoft's signature (with a large quantum
> computer, or with the private key) gets a token the exchange will exchange.
> The exchange moves every hop behind it to ML-DSA today and is the one place
> to change when Entra ID signs with a post-quantum algorithm. Each minted
> token records `latticegate_upstream`:
> `{"iss": "https://login.microsoftonline.com/<tenantId>/v2.0", "alg": "RS256"}`.

What the `entra` preset accepts, from Microsoft's documentation
([access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens),
[access token claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference),
checked 2026-12-08): v2.0 access tokens for your API, RS256, `typ` `JWT`,
`iss` `https://login.microsoftonline.com/<tenantId>/v2.0`, `aud` your API's
Application (client) ID, signed with a key from
`https://login.microsoftonline.com/<tenantId>/discovery/v2.0/keys`, issued to
a signed-in user (`scp`). Refused: other tenants, v1.0 tokens, tokens for
Microsoft Graph or any other API, ID tokens, and application tokens (the
client credentials flow) unless you set `allowClientCredentials: true`.

**Entra ID's quirks, and what the preset does about them:**

- *One tenant.* `tenantId` is your Directory (tenant) ID, a GUID. `common`,
  `organizations` and `consumers` are refused at start-up: the
  tenant-independent endpoints return "an issuer value, which is a template
  parametrized by the `tenantid`", and their tokens carry the issuer of the
  tenant the user signed in to ([access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)).
  An exchange accepts the tokens of one tenant; for personal Microsoft
  accounts, that tenant is `9188040d-6c67-4c5b-b112-36a304b66dad`. A
  multi-tenant API needs one exchange per tenant it accepts.
- *v1.0 is the default for many APIs.* "Web APIs have one of the following
  versions selected as a default during registration: v1.0 for Microsoft
  Entra-only applications"; "the values of `null` and `1` result in v1.0
  tokens, and the value of `2` results in v2.0 tokens" for
  `requestedAccessTokenVersion` in the app manifest. A v1.0 token's issuer is
  `https://sts.windows.net/<tenantId>/`; the preset refuses it with a message
  that says to set `requestedAccessTokenVersion` to 2 (Microsoft Entra admin
  center, App registrations, your API, Manifest).
- *`aud` is the API's client ID.* "In v2.0 tokens, this value is always the
  client ID of the API" ([claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)).
  Pass that GUID as `audience`, not an Application ID URI.
- *Tokens for Microsoft Graph are not for you.* "You can't validate tokens
  for Microsoft Graph according to these rules due to their proprietary
  format" ([access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)).
  A Graph token is refused (its `aud` is Graph's, not your API's; a v1.0
  token's issuer is refused before that) with a message that says to request
  a token for your API's scope.
- *Key sets without `alg`.* Entra's key documents give `kty`, `use`, `kid`,
  `x5t`, `x5c` and `issuer` but no `alg`; the exchange takes an RSA key
  without `alg` as an RS256 key. The tenant's own key document scopes every
  key to the tenant's issuer, so the per-key `issuer` check Microsoft asks of
  multi-tenant validators has nothing left to do.
- *Application tokens* (client credentials) carry `roles` and no `scp`;
  "`scp` ... Only included for user tokens"
  ([claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)).
  They are refused unless `allowClientCredentials: true`. A token with
  neither `scp` nor `roles` (an ID token, for example) is always refused.

The block below runs as written in this project's checks, against a fake
tenant `aaaabbbb-0000-cccc-1111-dddd2222eeee` whose user's access token for
the API `11112222-bbbb-3333-cccc-4444dddd5555` is in `ENTRA_ACCESS_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { createTokenExchange, entra } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: entra({
    tenantId: "aaaabbbb-0000-cccc-1111-dddd2222eeee", // Directory (tenant) ID
    audience: "11112222-bbbb-3333-cccc-4444dddd5555", // your API's Application (client) ID
  }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // Entra's scp is the delegated permissions, space-separated: grant only those.
  scopes: (claims) => (typeof claims.scp === "string" ? claims.scp.split(" ") : []),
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
      scopes: ["Orders.Read"],
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));

// Your backend receives the user's access token for your API (scope api://<your API's client ID>/Orders.Read).
const entraToken = process.env.ENTRA_ACCESS_TOKEN ?? "";
const { accessToken } = await tokens.exchange(entraToken, { audience: "orders-api", scope: "Orders.Read" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "HKZpfaHyWadeOouYlitjrI-KffTm222X5rrV3xDqfKQ", orders: [] }

// The Entra token itself is never accepted behind the edge.
const classical = await orders.request("/api/orders", { headers: { authorization: `Bearer ${entraToken}` } });
console.log(classical.status); // 401
```

In Rust, the same preset is `Upstream::preset("entra")` with the same
option names (`latticegate-tower`, feature `exchange`; see its
[README](../../crates/tower/README.md)). The token endpoint, for an edge in
its own process, is `tokens.handler(request)`: see
[Exchange a Clerk session token](exchange-clerk-token.md#as-an-rfc-8693-token-endpoint).

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused, the message names `requestedAccessTokenVersion` | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | Your API issues v1.0 tokens: set `requestedAccessTokenVersion` to 2 in its manifest. Or the client sent a token for Microsoft Graph: it must request a token for your API's scope. |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `tenantId` is another tenant's, or the user signed in to another tenant (a guest's home tenant, a personal account). |
| Every token is refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | `audience` must be your API's Application (client) ID; the client must request a scope of your API, not of Microsoft Graph. |
| Start-up fails naming `common` | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Pass your tenant's GUID; one exchange accepts one tenant. |
| An application's token is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Working as intended by default; set `entra({ ..., allowClientCredentials: true })` if services may receive application subjects. |
| An ID token is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Working as intended: send the access token for your API. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable), [`ERR_JWKS_INVALID`](../errors.md#err_jwks_invalid) | The exchange cannot use `https://login.microsoftonline.com/<tenantId>/discovery/v2.0/keys`. An app with custom signing keys (claims mapping) publishes its keys elsewhere: use `oidc` (with `allowUntypedTokens: true`) and the `jwks_uri` of its metadata with `?appid=`. |
