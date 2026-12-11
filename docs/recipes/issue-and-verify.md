# Issue and verify a token

**Use it when** your auth server issues access tokens and your APIs accept
them, and the signature must be post-quantum: ML-DSA-65, as standardized
for JOSE in RFC 9964. `createIssuer` from `latticegate/issuer` signs access
tokens typed as RFC 9068 defines (`typ: "at+jwt"`, `iss`, `aud`, `iat`,
`exp` five minutes later, a random `jti`; you supply `sub`, and `client_id`
if the token is for an OAuth client) and publishes its public keys; the
APIs verify with the middleware ([Protect an API](protect-an-api.md)). For a
single token outside HTTP (a script, a test, a message on a queue) see
[Sign and verify one token](single-token.md).

## TypeScript

Once, make the issuer's key and keep the output in your secret manager as
`ISSUER_PRIVATE_JWK`:

```sh
node -e "import('latticegate').then(async ({ jwk }) => console.log(JSON.stringify(await jwk.generate())))"
```

The auth server, and an API that accepts its tokens:

```ts
import { createIssuer } from "latticegate/issuer";
import { createAuthenticator } from "latticegate/auth";

// Auth server. createIssuer checks the key at start-up (a wrong secret stops the server here).
export const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK, // the private JWK's JSON, from your secret manager
  audience: "orders-api", // required: the aud of every token of this issuer
});

// After your login succeeded: a five-minute ML-DSA-65 access token.
export const tokenFor = (userId: string) => issuer.sign({ sub: userId, scope: "orders:read" });

// GET /.well-known/jwks.json: the public keys the APIs fetch.
export const jwksRoute = () => issuer.jwksResponse();

// API (any framework; Hono, Express, Fastify, TanStack Start, Koa, Elysia, NestJS and, from 0.2.0, SvelteKit, H3, Astro and React Router have requireAuth).
const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

const token = await tokenFor("user-123");
const verified = await auth.authenticate(new Request("https://api.example.com/orders", { headers: { authorization: `Bearer ${token}` } }));
console.log(verified.claims.sub, verified.algorithm, verified.header.typ, verified.scopes); // user-123 ML-DSA-65 at+jwt [ 'orders:read' ]
console.log(`${token.length} bytes`); // about 4.7 KB: never put it in a cookie
```

`issuer.sign(claims, { expiresIn? })` takes `sub` (required: a non-empty
string, RFC 9068, Section 2.2), `scope` if any (scope names separated by
single spaces, RFC 6749, Section 3.3) and your own claims, and adds `iss`
and `aud` (this issuer's and its `audience`), `iat`, `exp` (`iat` plus
`expiresIn`) and a random `jti`. The issuer sets those itself: `iss`, `aud`,
`exp`, `iat`, `nbf` and `jti` in the claims are refused, even with the value
it would set, so set the lifetime with `expiresIn` (seconds, default 300, at
most 86,400) on the issuer or the call. An issuer is made for one audience (or one list of
audiences); for another API create another issuer, which may share the key.
Tokens are always typed `at+jwt`; other options of `createIssuer`:
`previousKeys` / `nextKeys` for rotation
([Rotate a signing key](rotate-signing-key.md)). `createIssuer` returns a
Promise: `await` it.

Rules that keep this safe:

- The private JWK (the one with `priv`) stays in the secret manager and the
  auth server's memory. Never in the repository, client-side code, logs or
  chat. APIs get the public keys only, through the JWK Set.
- APIs take `issuer`, `audience`, the JWK Set URL and the algorithms from
  their own configuration, never from the token.
- Times are seconds. Keep tokens short-lived; for long sessions keep a
  server-side session and issue a new token when the old one expires
  ([Keep the token on the server](server-side-session.md)).
- The token is about 4.7 KB with ML-DSA-65. Send it in
  `Authorization: Bearer`; never in a cookie.

## Rust

An issuer built on `latticegate-jose` issues the same access tokens with
`AccessTokenIssuer` (it sets `iss`, `aud`, `iat`, `exp` and `jti` itself);
a service verifies with a `Verifier` (or, for an HTTP service, `AuthLayer`:
[Protect an axum API](protect-an-axum-api.md)):

```rust
use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Issuer, SigningKey, Verifier, profile,
};

fn main() -> Result<(), latticegate_jose::Error> {
    // Issuer: make a key once and keep its private JWK (key.to_jwk()) in your secret store.
    let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk();
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::from_jwk(&private_jwk)?)
        .build()?;
    let token = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;

    // Service: trust the issuer's published keys, name the allowed algorithms, say who you are.
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB) // ML-DSA-65 and ML-DSA-44
        .issuer(Issuer::new("https://id.example.com").key_set(issuer.jwk_set()))
        .audience("orders-api")
        .require_type("at+jwt") // only access tokens
        .build()?;

    let verified = verifier.verify(&token)?;
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    assert!(verified.post_quantum);
    println!("verified {} with {}", verified.issuer, verified.algorithm);
    Ok(())
}
```

`Cargo.toml`:

```toml
latticegate-jose = "0.2"
```

## Command line

For trying tokens by hand; `--type at+jwt` makes an access token that the
middleware accepts:

```console
$ latticegate keygen --out issuer.jwk
Generated an ML-DSA-65 key pair (jwk format).
  private key: issuer.jwk (owner-only, mode 0600)   keep it secret
  public key:  issuer.pub.jwk
  key ID:      u4Wi3A2Vsi95z2eb5bBamrC2s6KDnykwCIMp_1nBNa8   (RFC 7638 thumbprint)
Next: latticegate jwt sign --key issuer.jwk --claims claims.json
$ echo '{"iss":"https://id.example.com","sub":"user-123","aud":"orders-api","scope":"orders:read"}' > claims.json
$ latticegate jwt sign --key issuer.jwk --claims claims.json --type at+jwt --out token.jwt
warning: this token is 4695 bytes, more than the 4096 bytes browsers must support per cookie (RFC 6265, Section 6.1); keep it out of cookies, and run `latticegate doctor` for the full check
Issued a 4695-byte ML-DSA-65 token, written to token.jwt (owner-only, mode 0600). Key ID: u4Wi3A2Vsi95z2eb5bBamrC2s6KDnykwCIMp_1nBNa8.
$ latticegate jwt verify --key issuer.pub.jwk --issuer https://id.example.com --audience orders-api --require-type at+jwt token.jwt
Valid token.
  algorithm:  ML-DSA-65 (post-quantum)
  issuer:     https://id.example.com
  key:        ML-DSA-65 key u4Wi3A2Vsi95z2eb5bBamrC2s6KDnykwCIMp_1nBNa8
  subject:    user-123
  allow-list: ML-DSA-65, ML-DSA-44 (from profile pq-web)
  issued:     2026-12-05T17:11:56Z (now)
  expires:    2026-12-05T17:16:56Z (in 5m 0s)
claims:
{
  "aud": "orders-api",
  "exp": 1796491016,
  "iat": 1796490716,
  "iss": "https://id.example.com",
  "scope": "orders:read",
  "sub": "user-123"
}
```

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| The auth server does not start: the key or `audience` is missing, or the key is invalid | [`ERR_CONFIGURATION`](../errors.md#err_configuration), [`ERR_JWK_INVALID`](../errors.md#err_jwk_invalid) | Set `ISSUER_PRIVATE_JWK` to the JSON of `jwk.generate()` (the message gives the command) and pass `audience`. |
| `issuer.sign` refuses the claims | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | `sub` is missing or empty; `scope` is not names separated by single spaces; or the claims set `iss`, `aud`, `exp`, `iat`, `nbf` or `jti`, which the issuer sets (use `expiresIn` for the lifetime, and another issuer for another API). |
| APIs answer 401 to tokens made with `jwt.sign` | [`ERR_JWT_TYPE_MISMATCH`](../errors.md#err_jwt_type_mismatch) | Issue with `createIssuer`, or `jwt.sign(claims, key, { type: "at+jwt" })`. |
| APIs answer 401 right after the key changed | [`ERR_JWT_KEY_NOT_FOUND`](../errors.md#err_jwt_key_not_found) | Publish the next key before signing with it: [Rotate a signing key](rotate-signing-key.md). |
| APIs answer 403 | [`ERR_INSUFFICIENT_SCOPE`](../errors.md#err_insufficient_scope) | Put the scope the API requires in the token's `scope` claim. |
