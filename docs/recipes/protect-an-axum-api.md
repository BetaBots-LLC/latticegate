# Protect an axum API

**Use it when** a Rust service (axum, or any Tower stack: hyper, tonic)
must accept only post-quantum access tokens. The crate `latticegate-tower`
gives you one layer, `AuthLayer`, that reads `Authorization: Bearer
<token>`, verifies the ML-DSA token (RFC 9964) against the issuer's
published keys (`RemoteJwks`: fetched, cached and refreshed), requires
`typ: "at+jwt"`, issuer, audience, expiry and your scopes, and answers every
refused request itself, before your handler runs. It answers exactly as the
TypeScript middleware does ([Protect an API](protect-an-api.md)): 400 for a
malformed `Authorization` header, 401 for a missing or invalid token, 403
for a missing scope, 503 when the keys cannot be fetched, always with the
same JSON body (`{"error": …, "message": …}`, a fixed text per kind of
refusal that never says why) and `Cache-Control: no-store`; the reason goes
to `on_reject`.
For actix-web, see [Protect an actix-web API](protect-an-actix-web-api.md);
for gRPC answers in a tonic server, [Protect a gRPC service](protect-a-grpc-service.md).

`Cargo.toml` (`fetch` is the built-in HTTPS client for `RemoteJwks`;
`axum` is the `Auth` extractor):

```toml
latticegate-tower = { version = "0.2", features = ["axum", "fetch"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## The API

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Router, routing::get};
use latticegate_tower::jose::{AccessClaims, AccessTokenIssuer, Algorithm, Claims, SigningKey};
use latticegate_tower::{Auth, AuthLayer, RemoteJwks};
use tower::ServiceExt as _;

/// What a production service builds: the issuer's keys from its JWK Set URL.
fn auth_layer() -> Result<AuthLayer, Box<dyn std::error::Error>> {
    Ok(AuthLayer::builder()
        .issuer("https://id.example.com") // the exact `iss` of the tokens
        .audience("orders-api") // this service; tokens for others are refused
        .require_scopes(["orders:read"]) // otherwise 403
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        .on_reject(|rejection| eprintln!("refused: {rejection}")) // the reason, for your log only
        .build()?)
}

fn app(auth: AuthLayer) -> Router {
    Router::new().route("/orders", get(orders)).layer(auth)
}

/// Runs only for a valid token.
async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Building the production layer fetches nothing; the first request does.
    let _production = app(auth_layer()?);

    // Try it without a network: an issuer, and the layer given its public key directly.
    let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk(); // from your secret store
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::from_jwk(&private_jwk)?)
        .build()?;
    let test_layer = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .require_scopes(["orders:read"])
        .key(issuer.verifying_key())
        .build()?;
    let app = app(test_layer);

    let good = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;
    let no_scope = issuer.sign(&AccessClaims::new("user-123").scope("orders:write"))?;
    // The same key signing a plain JWT (typ "JWT", like an ID token): not an access token.
    let id_token = SigningKey::from_jwk(&private_jwk)?
        .sign_jwt(&Claims::new("https://id.example.com", "user-123", "orders-api"))?;
    let cases = [
        (Some(format!("Bearer {good}")), StatusCode::OK),
        (None, StatusCode::UNAUTHORIZED),
        (Some(format!("Bearer {good} extra")), StatusCode::BAD_REQUEST),
        (Some(format!("Bearer {id_token}")), StatusCode::UNAUTHORIZED),
        (Some(format!("Bearer {no_scope}")), StatusCode::FORBIDDEN),
    ];
    for (authorization, expected) in cases {
        let mut request = Request::builder().uri("/orders");
        if let Some(value) = authorization {
            request = request.header("authorization", value);
        }
        let response = app.clone().oneshot(request.body(Body::empty())?).await?;
        assert_eq!(response.status(), expected);
        println!("{} {:?}", response.status(), response.headers().get("www-authenticate"));
    }
    Ok(())
}
```

Serve it as usual:
`axum::serve(tokio::net::TcpListener::bind("0.0.0.0:3000").await?, app).await?`.
The crate's runnable example is
[`examples/axum_api.rs`](../../crates/tower/examples/axum_api.rs), wired to
the [TanStack Start example](../../examples/tanstack-start-auth/README.md)
as its issuer.

For your own tests, the `testing` feature of `latticegate-tower` gives a
`TestIssuer`: valid, expired, wrong-audience, wrong-issuer, tampered and
scope-less tokens, and a layer that trusts them
([Test your routes](../../crates/tower/README.md#test-your-routes-feature-testing)).

## Add the layer last

`.layer(auth)` covers what the router has at that moment. Routes, merged or
nested routers and a fallback added after it are open to anyone, and
`.route_layer(auth)` never covers the fallback:

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Router, routing::get};
use latticegate_tower::AuthLayer;
use latticegate_tower::jose::{Algorithm, SigningKey};
use tower::ServiceExt as _;

async fn report() -> &'static str {
    "the report"
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::generate(Algorithm::MlDsa65)?.verifying_key())
        .build()?;
    let anonymous = || Request::get("/report").body(Body::empty());

    // WRONG: the route comes after the layer. The same holds for .merge, .nest and .fallback.
    let wrong = Router::new().layer(auth.clone()).route("/report", get(report));
    assert_eq!(wrong.oneshot(anonymous()?).await?.status(), StatusCode::OK);

    // RIGHT: everything first, the layer last.
    let right = Router::new().route("/report", get(report)).layer(auth);
    assert_eq!(right.oneshot(anonymous()?).await?.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}
```

Take `Auth` in every protected handler, also in one that does not use the
token (`_: Auth`). Without the layer in front of it, such a handler answers
500 instead of serving the request. Put public routes into a router of their
own and merge it after the layer. The
[crate README](../../crates/tower/README.md#add-the-layer-last) shows every
case.

## Issuing the tokens

The layer accepts OAuth access tokens only: header `typ: "at+jwt"`
(RFC 9068), so an ID token or another JWT of the same issuer is not taken
for one. Issue them:

- in Rust, with `AccessTokenIssuer` as above: it sets `iss`, `aud`, `iat`,
  `exp` (five minutes by default, at most a day) and a random `jti` itself,
  and refuses claims that try to set them. `ServeJwks` serves its public
  keys where `RemoteJwks` fetches them, with the cache headers of the
  TypeScript kit. Plain `sign_jwt` writes `typ: "JWT"`, which the layer
  refuses.
- in TypeScript, with `createIssuer` from `latticegate/issuer`, which issues
  that type by default ([Issue and verify a token](issue-and-verify.md)) and
  serves the JWK Set the layer fetches ([Publish a JWK Set](publish-jwks.md)).

The issuer's side in Rust, with its JWK Set route:

```rust
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::Router;
use latticegate_tower::ServeJwks;
use latticegate_tower::jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};
use tower::ServiceExt as _;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk(); // from your secret store
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::from_jwk(&private_jwk)?)
        .build()?;
    let routes = Router::new()
        .route_service("/.well-known/jwks.json", ServeJwks::new(&issuer.jwk_set())?);

    // After your sign-in check: an access token for orders-api.
    let token = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;
    println!("{} bytes, key {}", token.len(), issuer.key_id());

    // What a verifier's RemoteJwks gets from the route.
    let request = Request::get("/.well-known/jwks.json").body(Body::empty())?;
    let response = routes.oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "public, max-age=300");
    let body = to_bytes(response.into_body(), 64 * 1024).await?;
    assert!(!String::from_utf8(body.to_vec())?.contains("priv")); // public keys only
    Ok(())
}
```

To rotate the key, publish the next one first with `.next_key(..)`, then
switch and keep the old one with `.previous_key(..)` until its tokens have
expired ([Rotate a signing key](rotate-signing-key.md) explains the timing;
the [`latticegate-jose` README](../../crates/jose/README.md#issue-access-tokens)
has the Rust steps).

## Settings you may need

- `.allow(latticegate_tower::jose::profile::CNSA2)`: ML-DSA-87 only. The
  default is `profile::PQ_WEB` (ML-DSA-65 and ML-DSA-44). A classical
  algorithm in the allow-list does not build.
- `.claims::<MyClaims>()` and `Auth<MyClaims>`: your own claims type.
- `token.has_scope("orders:write")` in a handler, for scopes only some
  routes need.
- `auth.authenticate(&headers).await` and `rejection.response()`: the same
  checks outside a Tower stack (an Envoy `ext_authz` or nginx
  `auth_request` service).

Every setting that weakens a default says so in its name: `any_audience()`,
`any_type()`, `danger_allow_http()`, `allow_redirects()`. The
[crate README](../../crates/tower/README.md) lists the key cache's rules
(cache lifetime, cool-down, timeout, limits), which match
`latticegate/jwks`.

## What can go wrong

| Symptom | `Rejection` (in `on_reject`) | Fix |
| --- | --- | --- |
| 401 for every token from your issuer | `InvalidToken(TypeMismatch)` | Issue with `AccessTokenIssuer`: `typ: "at+jwt"`. |
| 401, and the log says a test token reached the service | `TestToken` | A `TestIssuer`, or its key, is wired into this service: remove it. |
| 401 for tokens of a new key, right after a rotation | `InvalidToken(KeyNotFound)` | The issuer must publish the next key before signing with it: [Rotate a signing key](rotate-signing-key.md). |
| 503 with `Retry-After` | `KeysUnavailable` | The service cannot fetch the JWK Set: check the URL (https) and the network path. |
| 403 | `InsufficientScope` | The token's `scope` claim lacks a required scope. |
| `build()` fails at start-up | `ConfigError` | The message names the contradiction (no audience, a classical algorithm, an http URL to a remote host). |
| 500 with `{"error":"server_error"}` | `MissingAuthLayer` | A route uses `Auth` without the layer in front of it. |
