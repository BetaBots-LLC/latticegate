# Exchange an Amazon Cognito access token for a post-quantum token

**Use it when** your users sign in with an
[Amazon Cognito](https://docs.aws.amazon.com/cognito/) user pool and the
services behind your API should accept post-quantum tokens only. Cognito
signs its tokens with RS256, and you cannot change that. Verify the Cognito
access token once, at your edge, with `createTokenExchange` and the
`cognito` preset, and exchange it for a short-lived ML-DSA access token for
one service (RFC 8693 token exchange). The services use `requireAuth` as in
[Protect an API](protect-an-api.md).

> **What stays classical.** Cognito's sign-in and its access tokens are still
> RS256. Anyone who can forge the user pool's signature (with a large quantum
> computer, or with its private key) gets a token the exchange will exchange.
> The exchange moves every hop behind it to ML-DSA today and is the one place
> to change when Cognito signs with a post-quantum algorithm. Each minted
> token records `latticegate_upstream`:
> `{"iss": "https://cognito-idp.<region>.amazonaws.com/<userPoolId>", "alg": "RS256"}`.

What the `cognito` preset accepts, from AWS's documentation
([verifying JSON web tokens](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html),
[the access token](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html),
checked 2026-12-08): user pool access tokens signed RS256 with a key from
`<issuer>/.well-known/jwks.json`, `iss`
`https://cognito-idp.<region>.amazonaws.com/<userPoolId>`, `token_use`
`"access"`, `client_id` one of your app clients. Refused: ID tokens, other
user pools and app clients, tokens bound to a resource server, and
machine-to-machine tokens unless you set `allowClientCredentials: true`.

**Cognito's quirks, and what the preset does about them:**

- *`client_id`, not `aud`.* "The `aud` claim in an ID token and the
  `client_id` claim in an access token must match the app client ID"; access
  tokens carry "`client_id` and no `aud` unless the request includes a
  resource-server binding" ([verifying JSON web tokens](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html)).
  The preset matches `client_id` against `clientId` (one app client ID, or a
  list).
- *`token_use`.* "If you are only accepting the access token in your web API
  operations, its value must be `access`." An ID token (`token_use` `"id"`,
  with `aud` and no `client_id`) is refused, with a message that says to send
  the access token.
- *Resource binding.* An access token with `aud` was bound to one resource
  server, "the URL of the API that the access token is intended to
  authorize" ([the access token](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html)).
  The exchange cannot carry that limit to the token it mints, so it refuses
  such tokens: request the access token without a resource binding.
- *Machine-to-machine tokens* have no `username`, and their `sub` is the app
  client ([the access token](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html)).
  They are refused unless `allowClientCredentials: true`, because a machine
  is another kind of subject than the users the exchange is for.
- *Two issuer forms.* User pools have an original issuer,
  `https://cognito-idp.<region>.amazonaws.com/<userPoolId>`, and an updated
  one, `https://issuer-cognito-idp.<region>.amazonaws.com/<userPoolId>`
  ([OIDC issuer](https://docs.aws.amazon.com/cognito/latest/developerguide/federation-endpoints.html#user-pool-oidc-issuer)).
  Set `updatedIssuer: true` for the second; a token with the other form is
  refused with a message that says which to set.

The block below runs as written in this project's checks, against a fake
user pool `us-east-1_EXAMPLE` whose user's access token, for the app client
`1example23456789`, is in `COGNITO_ACCESS_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { cognito, createTokenExchange } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: cognito({
    region: "us-east-1", // the part of the user pool ID before the underscore
    userPoolId: "us-east-1_EXAMPLE", // Amazon Cognito console, User pools
    clientId: "1example23456789", // your app client (or a list of them)
  }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // Grant only scopes Cognito granted: the minted token never has more than the Cognito token.
  scopes: (claims) => (typeof claims.scope === "string" ? claims.scope.split(" ") : []),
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
      scopes: ["orders/read"],
    }),
  )
  .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub, orders: [] }));

// Your backend receives the user's Cognito access token (not the ID token).
const cognitoToken = process.env.COGNITO_ACCESS_TOKEN ?? "";
const { accessToken } = await tokens.exchange(cognitoToken, { audience: "orders-api", scope: "orders/read" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", orders: [] }

// A scope Cognito did not grant is refused, not silently dropped.
await tokens.exchange(cognitoToken, { audience: "orders-api", scope: "orders/write" }).catch((error) => {
  console.log(tokens.failure(error).body); // { error: "invalid_scope", ... }
});
```

In Rust, the same preset is `Upstream::preset("cognito")` with the same
option names (`latticegate-tower`, feature `exchange`; see its
[README](../../crates/tower/README.md)). The token endpoint, for an edge in
its own process, is `tokens.handler(request)`: see
[Exchange a Clerk session token](exchange-clerk-token.md#as-an-rfc-8693-token-endpoint).

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `region` or `userPoolId` is not the pool's; or the pool uses the other issuer form, which the message names: set or leave out `updatedIssuer`. |
| Every token is refused, the message says to send the access token | [`ERR_JWT_MISSING_CLAIM`](../errors.md#err_jwt_missing_claim) | The client sends its ID token: send the access token. |
| Every token is refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | `clientId` does not name the app client the tokens were issued to. |
| Tokens bound to a resource server are refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Request the access token without a resource binding. |
| A machine-to-machine token is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Working as intended by default; set `cognito({ ..., allowClientCredentials: true })` if services may receive machine subjects. |
| `invalid_scope` | [`ERR_EXCHANGE_SCOPE`](../errors.md#err_exchange_scope) | The requested scope is not one the `scopes` policy allows for this token. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The exchange cannot reach `<issuer>/.well-known/jwks.json`. |
