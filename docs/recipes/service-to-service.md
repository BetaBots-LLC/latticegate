# Call one service from another

**Use it when** a backend service (here `billing`) calls another (`orders`)
and the callee must know who is calling and what it may do. The caller
sends an access token from your issuer, for the callee's audience and with
the scopes the call needs, in `Authorization: Bearer`. The callee protects
its routes with the middleware, which fetches the issuer's keys from
`jwksUri` and requires the scopes. Neither service holds the other's
secrets, and the callee holds no secret at all: only the issuer's public
keys.

How the caller obtains its token is between it and your authorization
server, usually an OAuth client-credentials request (RFC 6749,
Section 4.4) authenticated with a client secret or mutual TLS. latticegate
signs and verifies the token; it does not implement that token endpoint.
Below, the issuer is called in-process where your token endpoint would be.

## TypeScript

```ts
import { Hono } from "hono";
import { createIssuer } from "latticegate/issuer";
import { requireAuth } from "latticegate/hono";

// The issuer (your authorization server). An issuer is made for one audience: tokens for the
// orders service come from this one (another API gets another issuer, which may share the key).
// It signs service tokens like user tokens: sub names the calling service, scope what it may do.
const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audience: "orders-api",
});

// --- The callee: the orders service -------------------------------------------------------
export const orders = new Hono()
  .use(
    "/internal/*",
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      scopes: ["orders:read"],
      onError: (error) => console.warn(`orders refused a call: ${error.code}`),
    }),
  )
  .get("/internal/orders", (c) => {
    const { claims } = c.get("auth");
    // Which services may call this route is your decision: check the caller by name.
    if (claims.sub !== "service:billing") return c.json({ error: "forbidden" }, 403);
    return c.json({ caller: claims.sub, orders: [{ id: "ord_1001", total: "12.00 EUR" }] });
  });

// --- The caller: the billing service --------------------------------------------------------
type TokenResponse = { accessToken: string; expiresIn: number }; // as a token endpoint returns it

/** Reuses one token until a minute before it expires; concurrent calls share one request. */
function cachedToken(fetchToken: () => Promise<TokenResponse>) {
  let current: { token: string; renewAt: number } | undefined;
  let inflight: Promise<string> | undefined;
  return async (): Promise<string> => {
    if (current !== undefined && Date.now() < current.renewAt) return current.token;
    inflight ??= fetchToken()
      .then(({ accessToken, expiresIn }) => {
        current = { token: accessToken, renewAt: Date.now() + (expiresIn - 60) * 1000 };
        return accessToken;
      })
      .finally(() => {
        inflight = undefined;
      });
    return inflight;
  };
}

// In production: a client-credentials request to your authorization server.
const billingToken = cachedToken(async () => ({
  accessToken: await issuer.sign({ sub: "service:billing", scope: "orders:read" }),
  expiresIn: 300,
}));

/** billing → orders. `send` is fetch in production. */
export async function listOrders(send: (request: Request) => Promise<Response>) {
  const request = new Request("https://orders.internal.example.com/internal/orders", {
    headers: { authorization: `Bearer ${await billingToken()}` },
  });
  const response = await send(request);
  if (!response.ok) throw new Error(`orders answered ${response.status}`); // 401, 403 or 503: the log of orders says why
  return response.json();
}

// Try it: here the orders service runs in-process instead of behind fetch.
console.log(await listOrders(async (request) => orders.fetch(request)));

// A token without the scope, or for another audience, never reaches the handler.
const tooNarrow = await issuer.sign({ sub: "service:billing", scope: "orders:write" });
const refused = await orders.request("/internal/orders", { headers: { authorization: `Bearer ${tooNarrow}` } });
console.log(refused.status, refused.headers.get("www-authenticate")); // 403 Bearer error="insufficient_scope", scope="orders:read"
```

Things to get right:

- **One audience per service, one issuer per audience.** The issuer puts
  the callee's name in `aud`; the callee refuses tokens for anyone else, so
  a token billing obtained for orders cannot be replayed against payments.
  `createIssuer` enforces it on the issuing side: an issuer signs for the
  one `audience` it was created with, and `sign` refuses another `aud`. A
  caller of several services gets its tokens from several issuers that
  share one key (below).
- **Scopes say what, `sub` says who.** Require the scope in the middleware;
  check the calling service's identity in the handler where it matters.
- **Short tokens, cached.** The default five-minute lifetime is fine for
  services; reuse a token until shortly before `exp` instead of requesting
  one per call. ML-DSA signing is about a millisecond, but each token is
  about 4.7 KB on the wire.
- **The callee never trusts the caller's word** for the issuer or the keys:
  `issuer`, `audience` and `jwksUri` are the callee's configuration.

### Calling several services

One issuer serves one audience. For a second callee, create a second issuer
with the same key and the same `issuer`: verifiers see one issuer and one
JWK Set, and each token names exactly one service.

```ts
import { createIssuer } from "latticegate/issuer";

const shared = { issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK };
const forOrders = await createIssuer({ ...shared, audience: "orders-api" });
const forPayments = await createIssuer({ ...shared, audience: "payments-api" });

const toOrders = await forOrders.sign({ sub: "service:billing", scope: "orders:read" });
const toPayments = await forPayments.sign({ sub: "service:billing", scope: "payments:write" });
console.log(toOrders.length > 0 && toPayments.length > 0); // true: one token per service
console.log(JSON.stringify(await forOrders.jwks()) === JSON.stringify(await forPayments.jwks())); // true: one JWK Set

// An issuer never signs for another audience: a token for orders cannot be made to name payments.
await forOrders.sign({ sub: "service:billing", aud: "payments-api" }).catch((error: { code: string }) => {
  console.log(error.code); // ERR_INVALID_ARGUMENT
});
```

A Rust callee uses the same tokens behind `AuthLayer`
([Protect an axum API](protect-an-axum-api.md)).

## What can go wrong

| Symptom | Code in the callee's `onError` | Fix |
| --- | --- | --- |
| 401 for every call | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | The token's `aud` must be the callee's `audience`. |
| 401 for every call | [`ERR_JWT_TYPE_MISMATCH`](../errors.md#err_jwt_type_mismatch) | The caller's token lacks `typ: "at+jwt"`: issue it with `createIssuer`. |
| 403 | [`ERR_INSUFFICIENT_SCOPE`](../errors.md#err_insufficient_scope) | Ask the authorization server for the scope the route requires. |
| 401 after a while | [`ERR_JWT_EXPIRED`](../errors.md#err_jwt_expired) | The caller kept a token past `exp`: renew it before it expires, as `cachedToken` does. |
| 503 | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The callee cannot reach the issuer's JWK Set. |
| 400 | [`ERR_BEARER_MALFORMED`](../errors.md#err_bearer_malformed), [`ERR_BEARER_MULTIPLE`](../errors.md#err_bearer_multiple) | A proxy added a second `Authorization` header, or the caller sent `Bearer` with a broken value. |
