# Exchange a WorkOS access token for a post-quantum token

**Use it when** your users sign in with [WorkOS AuthKit](https://workos.com/docs/authkit)
and the services behind your app should accept post-quantum tokens only.
WorkOS signs its access tokens with a classical, quantum-vulnerable
algorithm, and you cannot change that. Verify the WorkOS token once, at your
edge, with `createTokenExchange` and the `workos` preset, and exchange it for
a short-lived ML-DSA access token for one service (RFC 8693 token exchange).
The services use `requireAuth` as in [Protect an API](protect-an-api.md).

> **What stays classical.** WorkOS's sign-in and its access tokens stay
> classical. Anyone who can forge WorkOS's signature (with a large quantum
> computer, or with the environment's private key) gets a token the exchange
> will exchange. The exchange moves every hop behind it to ML-DSA today and
> is the one place to change when WorkOS signs with a post-quantum
> algorithm. Each minted token records `latticegate_upstream`:
> `{"iss": "https://api.workos.com/user_management/client_123456789", "alg": "RS256"}`.

What the `workos` preset accepts, from WorkOS's documentation
([sessions](https://workos.com/docs/authkit/sessions),
[the JWKS endpoint](https://workos.com/docs/reference/authkit/session-tokens/jwks),
checked 2026-12-08): AuthKit session access tokens whose `iss` is `issuer`,
signed with a key from `https://api.workos.com/sso/jwks/<clientId>`, whose
`client_id` is `clientId`, with a session (`sid`). Refused: tokens issued to
another application, tokens of another environment, tokens without a session
(WorkOS Connect or machine-to-machine tokens, for example), tokens with an
`aud`.

**WorkOS's quirks, and what the preset does about them:**

- *No `aud`.* "AuthKit access tokens do not include an `aud` claim by
  default"; WorkOS says to "compare `client_id` with that application's
  client ID" ([sessions](https://workos.com/docs/authkit/sessions)). The
  preset matches `client_id` against `clientId` instead of `aud`. A token
  with an `aud` you added with a JWT template is refused: that `aud` limits
  the token to one audience, which this preset neither checks nor carries.
  Remove it from the template, or use the `oidc` preset, whose `audience`
  checks it.
- *Several issuer forms.* With the default issuer mode the issuer is the
  `issuer` of `https://api.workos.com/user_management/<clientId>/.well-known/openid-configuration`
  (an example token has `https://api.workos.com/user_management/client_123456789`);
  legacy and alternate issuer modes and custom authentication domains change
  it, and discovery does not show them
  ([sessions](https://workos.com/docs/authkit/sessions)). So `issuer` is a
  required option, with no default: copy your environment's.
- *The signing algorithm is not documented* for access tokens (checked
  2026-12-08), so `algorithms` is required too: read `alg` in the header of
  one of your tokens, or the keys at `https://api.workos.com/sso/jwks/<clientId>`.
- *Impersonation.* A token whose `act` names an impersonator
  ([the JWKS reference's example](https://workos.com/docs/reference/authkit/session-tokens/jwks))
  is exchanged for one with `act: { sub: <the impersonator> }`; set
  `actors: "refuse"` to refuse it instead.
- *The session cookie is not the token.* Send the session's access token,
  not the sealed cookie.

The block below runs as written in this project's checks, against a fake
WorkOS environment whose client ID is `client_123456789` and whose user's
access token is in `WORKOS_ACCESS_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { createTokenExchange, workos } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: workos({
    clientId: "client_123456789", // WorkOS Dashboard, API Keys
    issuer: "https://api.workos.com/user_management/client_123456789", // your environment's issuer
    algorithms: ["RS256"], // the alg of your environment's access tokens
  }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // Carry the organization along; nothing else of WorkOS's claims is copied.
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
    }),
  )
  .get("/api/orders", (c) => {
    const { claims } = c.get("auth");
    return c.json({ user: claims.sub, org: claims.org, orders: [] });
  });

// Your backend receives the user's WorkOS access token.
const workosToken = process.env.WORKOS_ACCESS_TOKEN ?? "";
const { accessToken } = await tokens.exchange(workosToken, { audience: "orders-api" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "user_01HRECIPE", org: "org_01HRECIPE", orders: [] }

// The WorkOS token itself is never accepted behind the edge.
const classical = await orders.request("/api/orders", { headers: { authorization: `Bearer ${workosToken}` } });
console.log(classical.status); // 401
```

In Rust, the same preset is `Upstream::preset("workos")` with the same
option names (`latticegate-tower`, feature `exchange`; see its
[README](../../crates/tower/README.md)). The token endpoint, for an edge in
its own process, is `tokens.handler(request)`: see
[Exchange a Clerk session token](exchange-clerk-token.md#as-an-rfc-8693-token-endpoint).

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `issuer` is not your environment's: copy `issuer` from `https://api.workos.com/user_management/<clientId>/.well-known/openid-configuration`, or the issuer of your legacy or alternate issuer mode or custom authentication domain. The comparison is exact, trailing slash included. |
| Every token is refused | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | `algorithms` does not name the `alg` of your tokens. |
| Every token is refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | The tokens' `client_id` is another application's: `clientId` must be the application the tokens were issued to. |
| A token is refused for having no session | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Working as intended: only AuthKit session access tokens (with `sid`) are exchanged. |
| Every token is refused, the message names a JWT template | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | A JWT template adds `aud`: remove it, or use `oidc` with that `audience`. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable), [`ERR_JWKS_INVALID`](../errors.md#err_jwks_invalid) | The exchange cannot use `https://api.workos.com/sso/jwks/<clientId>`: check `clientId`, and that `algorithms` matches the keys there. |
| A minted token has `act` | (accepted) | An impersonation: the minted token says who is acting. To refuse such sessions instead, set `actors: "refuse"`. |
