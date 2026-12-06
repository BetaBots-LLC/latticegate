# Exchange a Supabase access token for a post-quantum token

> [!note] Not in 0.1.0
> This recipe uses a module that is on `main` and ships in the next release.

**Use it when** your users sign in with [Supabase Auth](https://supabase.com/docs/guides/auth)
and your own backend services should accept post-quantum tokens only.
Supabase signs user access tokens with ES256 or RS256 once the project uses
asymmetric JWT signing keys. Verify the Supabase token once, at your edge,
with `createTokenExchange` and the `supabase` preset, and exchange it for a
short-lived ML-DSA access token for one service (RFC 8693 token exchange).
The services use `requireAuth` as in [Protect an API](protect-an-api.md).

> **What stays classical.** Supabase's sign-in and its access tokens are
> still ES256 or RS256. Anyone who can forge the project's signature (with a
> large quantum computer, or with its private key) gets a token the exchange
> will exchange. The exchange moves every hop behind it to ML-DSA today and is
> the one place to change when Supabase signs with a post-quantum algorithm.
> Each minted token records `latticegate_upstream`:
> `{"iss": "https://<project>.supabase.co/auth/v1", "alg": "ES256"}`.

**Projects on the shared JWT secret are refused.** A project that still
signs with the legacy HS256 secret publishes no public key, and an HS256
token can be forged by anyone who can verify it. The exchange refuses both,
with an error that says to switch the project to asymmetric JWT signing keys
(Supabase dashboard, Project Settings > JWT Keys; ES256 is Supabase's
recommendation). Supabase's [signing keys guide](https://supabase.com/docs/guides/auth/signing-keys)
describes the switch.

What the `supabase` preset accepts, from Supabase's documentation
([JWTs](https://supabase.com/docs/guides/auth/jwts),
[JWT claims](https://supabase.com/docs/guides/auth/jwt-fields)): access
tokens of users with a session (anonymous users only with `allowAnonymous: true`), ES256 or RS256 with a key from
`<projectUrl>/auth/v1/.well-known/jwks.json`, `iss` `<projectUrl>/auth/v1`,
`aud` `"authenticated"`, with a `session_id`. Refused: API keys (`anon`,
`service_role`), tokens Supabase's OAuth server issued to third-party clients
(they carry `client_id`), EdDSA (listed by Supabase as coming soon).

The block below runs as written in this project's checks, against a fake
project at `https://abcdefghijklmnopqrst.supabase.co` whose user access token
is in `SUPABASE_ACCESS_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { createTokenExchange, supabase } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: supabase({ projectUrl: "https://abcdefghijklmnopqrst.supabase.co" }), // SUPABASE_URL
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // The services may want to know whether the user signed in with a second factor.
  mapClaims: (claims) => ({ aal: claims.aal === "aal2" ? "aal2" : "aal1" }),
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
    return c.json({ user: claims.sub, aal: claims.aal, orders: [] });
  });

// Your backend receives the user's Supabase access token (session.access_token in supabase-js).
const supabaseToken = process.env.SUPABASE_ACCESS_TOKEN ?? "";
const { accessToken } = await tokens.exchange(supabaseToken, { audience: "orders-api" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "8d7c6b5a-…", aal: "aal1", orders: [] }

// The Supabase token itself is never accepted behind the edge.
const classical = await orders.request("/api/orders", { headers: { authorization: `Bearer ${supabaseToken}` } });
console.log(classical.status); // 401
```

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| 503 for every exchange, the message says to switch to asymmetric signing keys | [`ERR_JWKS_INVALID`](../errors.md#err_jwks_invalid) | The project publishes no public key: it still uses the legacy HS256 secret. Switch it to asymmetric JWT signing keys. |
| Every token is refused, the message says to switch to asymmetric signing keys | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | The token is HS256 (signed before the switch, or the project has not switched). Users get ES256 tokens once the new key is in use. |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `projectUrl` must be the URL the project issues tokens on: `https://<project-ref>.supabase.co`, or your custom domain. |
| An API key is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Working as intended: only signed-in users' access tokens are exchanged, never `anon` or `service_role` keys, nor tokens of Supabase's OAuth server for third-party clients. |
| An anonymous user's token is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Anonymous sign-ins (`is_anonymous: true`) are refused by default: anyone can start one where the project allows them. If your services may receive anonymous subjects, set `supabase({ projectUrl, allowAnonymous: true })` and map `is_anonymous` with `mapClaims` so they can tell them apart. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The exchange cannot reach `<projectUrl>/auth/v1/.well-known/jwks.json`. |
