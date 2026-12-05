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
for a missing scope, 503 when the keys cannot be fetched, always with an
empty body and `Cache-Control: no-store`; the reason goes to `on_reject`.

`Cargo.toml`, until the crate is on crates.io (`fetch` is the built-in
HTTPS client for `RemoteJwks`; `axum` is the `Auth` extractor):

```toml
latticegate-tower = { git = "https://github.com/BetaBots-LLC/latticegate", features = ["axum", "fetch"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## The API

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Router, routing::get};
use latticegate_tower::jose::jws::Header;
use latticegate_tower::jose::{Algorithm, Claims, SigningKey};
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

/// How an issuer built on latticegate-jose signs an access token: ML-DSA, `typ: "at+jwt"`.
fn access_token(key: &SigningKey, scope: &str) -> Result<String, latticegate_tower::jose::Error> {
    let claims = Claims::new("https://id.example.com", "user-123", "orders-api").with("scope", scope);
    key.sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Building the production layer fetches nothing; the first request does.
    let _production = app(auth_layer()?);

    // Try it without a network: the issuer's public key given directly.
    let issuer = SigningKey::generate(Algorithm::MlDsa65)?;
    let test_layer = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .require_scopes(["orders:read"])
        .key(issuer.verifying_key())
        .build()?;
    let app = app(test_layer);

    let good = access_token(&issuer, "orders:read")?;
    let no_scope = access_token(&issuer, "orders:write")?;
    let not_access_token = issuer.sign_jwt(&Claims::new("https://id.example.com", "user-123", "orders-api"))?;
    let cases = [
        (Some(format!("Bearer {good}")), StatusCode::OK),
        (None, StatusCode::UNAUTHORIZED),
        (Some(format!("Bearer {good} extra")), StatusCode::BAD_REQUEST),
        (Some(format!("Bearer {not_access_token}")), StatusCode::UNAUTHORIZED), // typ "JWT", not "at+jwt"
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

## Issuing the tokens

The layer accepts OAuth access tokens only: header `typ: "at+jwt"`
(RFC 9068), so an ID token or another JWT of the same issuer is not taken
for one. Issue them:

- in Rust, with `sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)`
  as above (plain `sign_jwt` writes `typ: "JWT"`, which the layer refuses);
- in TypeScript, with `createIssuer` from `latticegate/issuer`, which issues
  that type by default ([Issue and verify a token](issue-and-verify.md)) and
  serves the JWK Set the layer fetches ([Publish a JWK Set](publish-jwks.md)).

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
| 401 for every token from your issuer | `InvalidToken(TypeMismatch)` | Sign with `typ: "at+jwt"`, as above. |
| 401 for tokens of a new key, right after a rotation | `InvalidToken(KeyNotFound)` | The issuer must publish the next key before signing with it: [Rotate a signing key](rotate-signing-key.md). |
| 503 with `Retry-After` | `KeysUnavailable` | The service cannot fetch the JWK Set: check the URL (https) and the network path. |
| 403 | `InsufficientScope` | The token's `scope` claim lacks a required scope. |
| `build()` fails at start-up | `ConfigError` | The message names the contradiction (no audience, a classical algorithm, an http URL to a remote host). |
| 500 with an empty body | `MissingAuthLayer` | A route uses `Auth` without the layer in front of it. |
