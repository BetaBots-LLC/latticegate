# Publish a JWK Set

**Use it when** more than one service verifies your tokens. The issuer
publishes its public keys as a JWK Set (RFC 7517, Section 5) at
`https://id.example.com/.well-known/jwks.json`; every API fetches the set
from that URL, set in its own configuration, and caches it. The keys are
RFC 9964 `AKP` keys: `{ "kty": "AKP", "alg": "ML-DSA-65", "kid", "pub" }`.
`createIssuer` serves the set, and the middleware's `jwksUri` (or
`createRemoteJwkSet`) fetches it safely; you write neither the endpoint
nor the cache.

## TypeScript

The issuer serves `issuer.jwksResponse()`; an API names the URL:

```ts
import { Hono } from "hono";
import { jwt } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { createRemoteJwkSet } from "latticegate/jwks";

// Auth server: the JWK Set route (any framework: jwksResponse() is a standard Response).
const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK,
  audience: "orders-api",
});
export const issuerApp = new Hono().get("/.well-known/jwks.json", () => issuer.jwksResponse());

const served = await issuerApp.request("/.well-known/jwks.json");
console.log(served.status, served.headers.get("cache-control"), (await issuer.jwks()).keys.map((key) => key.kid));
// 200 public, max-age=300 [ the signing key's kid ]

// An API with the middleware just names the URL: requireAuth({ ..., jwksUri: "https://id.example.com/.well-known/jwks.json" }).
// Code that calls jwt.verify itself uses the same cache through createRemoteJwkSet:
const keys = createRemoteJwkSet("https://id.example.com/.well-known/jwks.json");
const token = await issuer.sign({ sub: "user-123" });
const { keyId } = await jwt.verify(token, keys, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "orders-api",
  typ: "at+jwt",
});
console.log(keyId === issuer.keyId); // true
```

`issuer.jwks()` lists the signing key, then `nextKeys`, then `previousKeys`
([Rotate a signing key](rotate-signing-key.md)); private keys are refused at
start-up, so a secret cannot be published by mistake. `jwksResponse()` sets
`Content-Type: application/json`, `Cache-Control: public, max-age=300` and
`X-Content-Type-Options: nosniff`. A set of three ML-DSA-65 keys is about
8 KB.

What the remote set does for you (`createRemoteJwkSet(url, options?)`, and
`jwksUri`, which is that with the defaults):

- **https only**; plain http only for exactly `localhost`, `127.0.0.0/8`
  and `[::1]`, or with `dangerouslyAllowHttp: true`. No redirects unless
  `allowRedirects: true`, and then only on the same origin.
- **One fetch at a time**, shared by every waiting request. Creating the set
  fetches nothing; the first verification does.
- **A cache of `maxAge` seconds** (default 300, at most a day), refreshed
  near its end by one request while the others keep using it; never used
  past `maxAge`.
- **Rotation**: a token whose key is not in the set makes the set be
  fetched again, at most once per `cooldown` (default 30 s, failed fetches
  included), so tokens with invented key IDs cannot make you fetch in a
  loop.
- **Fail closed**: a fetch that fails, takes longer than `timeout` (default
  5 s), is over 128 KiB or 32 keys, contains private key material or two
  keys with one `kid`, or has no ML-DSA key is refused. With no current set,
  verification rejects with `ERR_JWKS_UNAVAILABLE` or `ERR_JWKS_INVALID`,
  which the middleware answers with 503 and `Retry-After`.

The URL is configuration. Deriving it from the token (`jku`, `x5u`, the
`iss` claim) or from the request's `Host` header would let anyone point you
at their own keys; latticegate never uses keys named or embedded in a token.

## Rust

```rust
use latticegate_tower::jose::{Algorithm, JwkSet, SigningKey};
use latticegate_tower::{AuthLayer, RemoteJwks};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Issuer: the JSON to serve at /.well-known/jwks.json.
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let jwks_json = JwkSet::new().with_key(key.verifying_key()).to_json();

    // Service: the layer fetches, caches and refreshes the set (feature `fetch`),
    // with the same rules as the TypeScript kit.
    let _auth = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        .build()?;

    // Code that verifies with latticegate-jose alone parses a set it fetched itself.
    let set = JwkSet::from_json(&jwks_json)?;
    for skipped in set.skipped() {
        eprintln!("skipped key: {skipped:?}"); // keys it cannot use, such as RSA keys or private keys
    }
    println!("{} usable key(s)", set.len());
    Ok(())
}
```

## Command line

```console
$ latticegate jwk public --set issuer.jwk > jwks.json
$ head -c 120 jwks.json
{"keys":[{"alg":"ML-DSA-65","kid":"u4Wi3A2Vsi95z2eb5bBamrC2s6KDnykwCIMp_1nBNa8","kty":"AKP","pub":"TVlx3KLnNfIzz1agzWdwC
```

`latticegate jwt verify --key jwks.json ...` verifies a token against such a
file.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| The issuer does not start: a private key in `previousKeys` or `nextKeys` | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Pass public JWKs there: `await jwk.toPublic(privateKey)`. |
| APIs answer 503 | [`ERR_JWKS_UNAVAILABLE`](../errors.md#err_jwks_unavailable) | The URL is wrong or the issuer unreachable; the middleware retries after the cool-down. |
| APIs answer 503 and the log says the set is not acceptable | [`ERR_JWKS_INVALID`](../errors.md#err_jwks_invalid) | The URL serves something else (an HTML page, an OpenID configuration) or only classical keys. |
| `createRemoteJwkSet("http://keys.internal/...")` throws | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Use https; `dangerouslyAllowHttp: true` only on a network you trust completely. |
| Tokens fail right after the issuer changed keys | [`ERR_JWT_KEY_NOT_FOUND`](../errors.md#err_jwt_key_not_found) | Publish the next key before signing with it: [Rotate a signing key](rotate-signing-key.md). |
