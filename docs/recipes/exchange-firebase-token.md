# Exchange a Firebase ID token for a post-quantum token

**Use it when** your users sign in with
[Firebase Authentication](https://firebase.google.com/docs/auth) and your
own backend services should accept post-quantum tokens only. Firebase signs
its ID tokens with RS256, and you cannot change that. Verify the Firebase ID
token once, at your edge, with `createTokenExchange` and the `firebase`
preset, and exchange it for a short-lived ML-DSA access token for one
service (RFC 8693 token exchange). The services use `requireAuth` as in
[Protect an API](protect-an-api.md).

> **What stays classical.** Firebase's sign-in and its ID tokens are still
> RS256. Anyone who can forge Google's signature (with a large quantum
> computer, or with the private key) gets a token the exchange will
> exchange. The exchange moves every hop behind it to ML-DSA today and is the
> one place to change when Firebase signs with a post-quantum algorithm.
> Each minted token records `latticegate_upstream`:
> `{"iss": "https://securetoken.google.com/<projectId>", "alg": "RS256"}`.

What the `firebase` preset accepts, from Firebase's documentation
([verify ID tokens](https://firebase.google.com/docs/auth/admin/verify-id-tokens),
checked 2026-12-08): ID tokens signed RS256, `iss`
`https://securetoken.google.com/<projectId>`, `aud` your project ID, with a
non-empty `sub` (the user's UID) and an `auth_time` in the past. Refused: tokens of another project, session
cookies, custom tokens, users of Identity Platform tenants, and anonymous
users unless you set `allowAnonymous: true`.

**Firebase's quirks, and what the preset does about them:**

- *It is an ID token, and that is right here.* Firebase tells you to "send
  the user's ID token to your server" and to verify it there
  ([verify ID tokens](https://firebase.google.com/docs/auth/admin/verify-id-tokens));
  its `aud` is your project, not a client. So the `firebase` preset is the one
  preset that accepts ID tokens: the other presets refuse ID tokens, whose
  `aud` names a client. Send it to the token endpoint with
  `subject_token_type=urn:ietf:params:oauth:token-type:jwt` (or
  `…:access_token`; `…:id_token` is refused for every preset).
- *The keys.* Firebase names the keys of the service account
  `securetoken@system.gserviceaccount.com`, published as X.509 certificates;
  Google publishes every service account's public keys as a JWK Set too, at
  `https://www.googleapis.com/service_accounts/v1/jwk/<email>`
  ([service account credentials](https://docs.cloud.google.com/iam/docs/service-account-creds)).
  The preset fetches
  `https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com`.
- *`auth_time` "must be in the past"* ([verify ID tokens](https://firebase.google.com/docs/auth/admin/verify-id-tokens)):
  the time the user signed in. The preset requires it, a number, and not
  later than now plus the exchange's clock tolerance (`clockTolerance`, 60
  seconds by default), checked right after `iat`; a token without it is not
  a Firebase ID token.
- *Keys rotate, and `Cache-Control` says when.* Firebase says to refresh the
  keys by the `max-age` of the response. The exchange does not read
  `Cache-Control`: it uses a fetched set for five minutes at most, and
  refetches it at once (once per 30-second cool-down) when a token names a
  key it does not have, so a rotation is picked up without a restart.
- *Session cookies* (`iss` `https://session.firebase.google.com/<projectId>`,
  up to two weeks long, [manage cookies](https://firebase.google.com/docs/auth/admin/manage-cookies))
  and *custom tokens* (their `iss` is a service account) are refused by
  issuer, the session cookie with a message that says to send the user's
  current ID token instead.
- *Anonymous users* (`firebase.sign_in_provider` `"anonymous"`) are refused
  unless `allowAnonymous: true`: anyone can start an anonymous session where
  the project allows them.
- *Identity Platform tenants.* A tenant user's token carries
  `firebase.tenant` and the project's own issuer
  ([Security Rules and Firebase Authentication](https://firebase.google.com/docs/rules/rules-and-auth)).
  The preset cannot tell one tenant's users from another's, so it refuses
  every token with `firebase.tenant`.

The block below runs as written in this project's checks, against a fake
Firebase project `my-project-1234` whose user's ID token is in
`FIREBASE_ID_TOKEN`.

## TypeScript

```ts
import { Hono } from "hono";
import { createTokenExchange, firebase } from "latticegate/exchange";
import { requireAuth } from "latticegate/hono";

const tokens = createTokenExchange({
  upstream: firebase({ projectId: "my-project-1234" }), // Firebase console, Project settings
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audiences: ["orders-api"],
  // The services may want to know whether the email address is verified.
  mapClaims: (claims) => ({ email_verified: claims.email_verified === true }),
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
    return c.json({ user: claims.sub, verified: claims.email_verified, orders: [] });
  });

// Your backend receives the user's ID token (await user.getIdToken() in the Firebase client SDK).
const idToken = process.env.FIREBASE_ID_TOKEN ?? "";
const { accessToken } = await tokens.exchange(idToken, { audience: "orders-api" });
const ok = await orders.request("/api/orders", { headers: { authorization: `Bearer ${accessToken}` } });
console.log(ok.status, await ok.json()); // 200 { user: "Kq9T2bV8yXcQ1fW3", verified: true, orders: [] }

// The Firebase token itself is never accepted behind the edge.
const classical = await orders.request("/api/orders", { headers: { authorization: `Bearer ${idToken}` } });
console.log(classical.status); // 401
```

In Rust, the same preset is `Upstream::preset("firebase")` with the same
option names (`latticegate-tower`, feature `exchange`; see its
[README](../../crates/tower/README.md)). The token endpoint, for an edge in
its own process, is `tokens.handler(request)`: see
[Exchange a Clerk session token](exchange-clerk-token.md#as-an-rfc-8693-token-endpoint).

## What can go wrong

| Symptom | Code in `onError` | Fix |
| --- | --- | --- |
| Every token is refused | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | `projectId` is another project's: it is the ID in the Firebase console's URL and Project settings, not the project's name or number. |
| A token is refused, the message names session cookies | [`ERR_JWT_UNKNOWN_ISSUER`](../errors.md#err_jwt_unknown_issuer) | A session cookie was sent: send the user's current ID token instead. |
| An anonymous user's token is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Refused by default. If your services may receive anonymous subjects, set `firebase({ projectId, allowAnonymous: true })` and map `firebase.sign_in_provider` with `mapClaims` so they can tell them apart. |
| A tenant user's token is refused | [`ERR_EXCHANGE_TOKEN_KIND`](../errors.md#err_exchange_token_kind) | Identity Platform tenants are not supported by this preset. |
| A token is refused naming `auth_time` | [`ERR_JWT_ISSUED_IN_FUTURE`](../errors.md#err_jwt_issued_in_future), [`ERR_JWT_MISSING_CLAIM`](../errors.md#err_jwt_missing_claim) | In the future: the clocks of Google and of the exchange disagree by more than `clockTolerance`; synchronize the exchange's clock. Missing: it is not a Firebase ID token; send the user's ID token. |
| Refused once the token is old | [`ERR_JWT_EXPIRED`](../errors.md#err_jwt_expired) | Firebase ID tokens are short-lived: get a current one with `getIdToken()` (it refreshes an expired one) before exchanging. |
| `invalid_request` from the token endpoint at once | [`ERR_EXCHANGE_REQUEST`](../errors.md#err_exchange_request) | `subject_token_type` was `…:id_token`: send `urn:ietf:params:oauth:token-type:jwt`. |
| 503 for every exchange | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The exchange cannot reach `https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com`. |
