# Exchange a Keycloak access token for a post-quantum token

**Use it when** your users sign in with [Keycloak](https://www.keycloak.org)
and the services behind your API should accept post-quantum tokens only.
Keycloak signs access tokens with the algorithm its realm is set to, a
classical one such as RS256 or ES256 in this preset. Verify the Keycloak
access token once, at your
edge, with `createTokenExchange` and the `keycloak` preset, and exchange it
for a short-lived ML-DSA access token for one service (RFC 8693 token
exchange). The services use `requireAuth` as in
[Protect an API](protect-an-api.md).

> **What stays classical.** Keycloak's sign-in and its access tokens stay
> classical (RS256, ES256 or EdDSA here). Anyone who can forge the realm's
> signature (with a large quantum computer, or with its private key) gets a
> token the exchange will exchange. The exchange moves every hop behind it to
> ML-DSA today. Each minted token records `latticegate_upstream`:
> `{"iss": "https://<host>/realms/<realm>", "alg": "ES256"}`.

What the `keycloak` preset accepts, from Keycloak's
[Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/index.html)
(Keycloak 26.8, checked 2026-12-08): access tokens of one realm, `iss`
`<url>/realms/<realm>`, signed with a key from
`<url>/realms/<realm>/protocol/openid-connect/certs`
([OIDC URI endpoints](https://www.keycloak.org/docs/latest/server_admin/index.html#con-server-oidc-uri-endpoints_server_administration_guide))
with one of `algorithms`, `aud` containing `audience`, the client ID of your
service. Refused: other realms, tokens without your service in `aud`, and
the configuration `audience: "account"`.

**Keycloak's quirks, and what the preset does about them:**

- *`aud` is often just `account`; the app is in `azp`.* Keycloak adds
  services to `aud` through the Audience Resolve mapper (every client the
  user has a client role of, such as the `account` client's
  `manage-account`) and the Audience mapper; "the frontend client itself is
  not automatically added to the access token audience"
  ([audience support](https://www.keycloak.org/docs/latest/server_admin/index.html#audience-support),
  [role protocol mappers](https://www.keycloak.org/docs/latest/server_admin/index.html#role-protocol-mappers)).
  So the preset checks `aud` for your service's client ID, which you add with
  an Audience mapper on the client scopes of the app users sign in to, and it
  refuses `audience: "account"` at start-up: that would accept tokens meant
  for any app of the realm. The refusal messages say to add the mapper.
- *Lightweight access tokens* may carry no `aud` ("the audience claim may
  only be present in the introspection response",
  [upgrading guide](https://www.keycloak.org/docs/latest/upgrading/index.html));
  they are refused, with a message that says so.
- *The algorithm is a realm setting* ("Default Signature Algorithm", Realm
  settings, Tokens), so `algorithms` is required. HMAC is refused with a
  message that says to set an asymmetric one.
- *A server under a path.* Keycloak's URLs are relative to a root that
  "consists of the HTTP(S) protocol, hostname, and optionally the path", so
  `url` may have one, such as `https://example.com/auth`.
- *Encryption keys in the set.* A realm's key set also lists its encryption
  key (`use: "enc"`, `RSA-OAEP`); the exchange skips it and never verifies a
  signature with it.

The block below runs as written in this project's checks, against a fake
Keycloak server at `https://keycloak.example.com` whose realm `myrealm` signs
with ES256, and whose user's access token for the service `orders-service` is
in `KEYCLOAK_ACCESS_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { createTokenExchange, keycloak } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: keycloak({
    url: "https://keycloak.example.com", // with its path if it has one, such as https://example.com/auth
    realm: "myrealm",
    audience: "orders-service", // your service's client ID, added to aud by an Audience mapper
    algorithms: ["ES256"], // the realm's Default Signature Algorithm
  }),
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // Carry the realm roles along; nothing else of Keycloak's claims is copied.
  mapClaims: (claims) => {
    const access = claims.realm_access as { roles?: unknown } | undefined;
    return Array.isArray(access?.roles) ? { roles: access.roles.filter((r) => typeof r === "string") } : {};
  },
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
    return c.json({ user: claims.sub, roles: claims.roles, orders: [] });
  });

// Your backend receives the user's Keycloak access token.
const keycloakToken = process.env.KEYCLOAK_ACCESS_TOKEN ?? "";
const { accessToken } = await tokens.exchange(keycloakToken, { audience: "orders-api" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "f1e2d3c4-…", roles: ["orders-reader"], orders: [] }

// The Keycloak token itself is never accepted behind the edge.
const classical = await orders.request("/api/orders", { headers: { authorization: `Bearer ${keycloakToken}` } });
console.log(classical.status); // 401
```

In Rust, the same preset is `Upstream::preset("keycloak")` with the same
option names (`latticegate-tower`, feature `exchange`; see its
[README](../../crates/tower/README.md)). The token endpoint, for an edge in
its own process, is `tokens.handler(request)`: see
[Exchange a Clerk session token](exchange-clerk-token.md#as-an-rfc-8693-token-endpoint).

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused, the message names the Audience mapper | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch), [`ERR_JWT_MISSING_CLAIM`](../errors.md#err_jwt_missing_claim) | The tokens do not name your service in `aud`: add an Audience mapper for its client to the client scopes of the app users sign in to (Client scopes, Mappers, Audience). |
| Start-up fails naming the Account Console | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | `audience` must be your service's client ID, never `account`. |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `url` or `realm` is not the one the tokens come from; a server under a path (such as `/auth`) needs it in `url`. |
| Every token is refused | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | `algorithms` does not name the realm's (or the client's) access token signature algorithm, or it is HMAC: set an asymmetric one in Realm settings, Tokens. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable), [`ERR_JWKS_INVALID`](../errors.md#err_jwks_invalid) | The exchange cannot use `<url>/realms/<realm>/protocol/openid-connect/certs`, or it has no key of `algorithms`. |
