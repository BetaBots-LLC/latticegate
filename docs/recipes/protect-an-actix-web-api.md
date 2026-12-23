# Protect an actix-web API

**Use it when** an [actix-web](https://actix.rs) service must accept only
post-quantum access tokens. The crate `latticegate-actix` gives you
middleware, `AuthMiddleware`, that reads `Authorization: Bearer <token>`,
verifies the ML-DSA token (RFC 9964) against the issuer's published keys
(`RemoteJwks`: fetched, cached and refreshed), requires `typ: "at+jwt"`,
issuer, audience, expiry and your scopes, and answers every refused request
itself, before your handler runs and before the body is read; and an
extractor, `Auth`, that hands the verified token to the handler. It is an
adapter over `latticegate-tower`'s `AuthLayer`: the same checks, the same
answers and the same error codes as the axum layer
([Protect an axum API](protect-an-axum-api.md)) and the TypeScript
middleware ([Protect an API](protect-an-api.md)): 400 for a malformed
`Authorization` header, 401 for a missing or invalid token, 403 for a
missing scope, 503 when the keys cannot be fetched, always with
`Cache-Control: no-store` and the JSON body every latticegate middleware sends (`{"error": …,
"message": …}`, a fixed text per kind of refusal that never says why); the reason goes to `on_reject`.

`latticegate-actix` is new in 0.2.0.

`Cargo.toml` (`fetch` is the built-in HTTPS client for `RemoteJwks`; the
crate needs Rust 1.89, because every actix-web release for older compilers
has open security advisories):

```toml
latticegate-actix = { version = "0.2", features = ["fetch"] }
actix-web = "4.21"
```

## The API

```rust
use actix_web::http::StatusCode;
use actix_web::test::{TestRequest, call_service, init_service};
use actix_web::{App, HttpResponse, web};
use latticegate_actix::jose::{AccessClaims, AccessTokenIssuer, Algorithm, Claims, SigningKey};
use latticegate_actix::{Auth, AuthMiddleware, RemoteJwks};

/// What a production service builds: the issuer's keys from its JWK Set URL.
fn auth_middleware() -> Result<AuthMiddleware, Box<dyn std::error::Error>> {
    Ok(AuthMiddleware::builder()
        .issuer("https://id.example.com") // the exact `iss` of the tokens
        .audience("orders-api") // this service; tokens for others are refused
        .require_scopes(["orders:read"]) // otherwise 403
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        // The reason and its stable code, for your log only.
        .on_reject(|rejection| eprintln!("refused: {} ({rejection})", rejection.code()))
        .build()?)
}

/// The routes, behind the middleware they are given.
fn api(auth: AuthMiddleware) -> impl FnOnce(&mut web::ServiceConfig) {
    move |config| {
        config.service(
            web::scope("/api")
                .wrap(auth)
                .route("/orders", web::get().to(orders))
                .route("/orders", web::post().to(create)),
        );
    }
}

/// Runs only for a valid token.
async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}

async fn create(Auth(token): Auth, order: web::Json<serde_json::Value>) -> HttpResponse {
    let user = token.claims.sub.unwrap_or_default();
    HttpResponse::Created().json(serde_json::json!({ "user": user, "order": order.into_inner() }))
}

#[actix_web::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Building the production middleware fetches nothing; the first request does.
    let _production = App::new().configure(api(auth_middleware()?));

    // Try it without a network: an issuer, and the middleware given its public key directly.
    let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk(); // from your secret store
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::from_jwk(&private_jwk)?)
        .build()?;
    let test_auth = AuthMiddleware::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .require_scopes(["orders:read"])
        .key(issuer.verifying_key())
        .build()?;
    let app = init_service(App::new().configure(api(test_auth))).await;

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
        let mut request = TestRequest::get().uri("/api/orders");
        if let Some(value) = authorization {
            request = request.insert_header(("authorization", value));
        }
        let response = call_service(&app, request.to_request()).await;
        assert_eq!(response.status(), expected);
        println!("{} {:?}", response.status(), response.headers().get("www-authenticate"));
    }

    // A POST without a token is refused before its body is read: 401, not the 400 of `Json`.
    let unread = TestRequest::post()
        .uri("/api/orders")
        .insert_header(("content-type", "application/json"))
        .set_payload("{ not json")
        .to_request();
    assert_eq!(call_service(&app, unread).await.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}
```

Serve it with `HttpServer::new(move || App::new().configure(api(auth.clone())))`,
with `auth` built once before it: every worker then shares one key cache
and one fetch. The [crate README](../../crates/actix/README.md) has the
table of answers and the five-minute start.

## The extractor without the middleware

`Auth` behind `AuthMiddleware` takes the token the middleware verified.
Without the middleware, register it as app data and `Auth` verifies the
request itself, with the same answers:
`App::new().app_data(auth.clone()).route("/orders", web::get().to(orders))`.
Put `Auth` first among the handler's arguments, so that a refused request is
answered before a body extractor reads the body.

With both on one route, the nearest app data always decides: if it holds
another `AuthMiddleware` than the one in front of the route (not a clone of
it), `Auth` verifies the request again with that one, and the request must
pass both. A stricter scope therefore keeps its rules under an
application-wide `.wrap(..)`, as long as both have the claims type the handler
asks for.

Neither form takes a
`VerifiedToken` that other middleware put into the request extensions for a
verified token.

## Testing

The `testing` feature (in `[dev-dependencies]` only) gives `TestIssuer`:
valid, expired, wrong-audience, wrong-issuer, tampered and scope-less tokens,
and a layer that trusts them, which becomes middleware with
`AuthMiddleware::from(issuer.layer())`
([Test your routes](../../crates/actix/README.md#test-your-routes-feature-testing)).

## What can go wrong

| Symptom | `Rejection` (in `on_reject`) | Fix |
| --- | --- | --- |
| 401 for every token from your issuer | `InvalidToken(TypeMismatch)`, `ERR_JWT_TYPE_MISMATCH` | Issue access tokens: `typ: "at+jwt"` (`AccessTokenIssuer`, `createIssuer`). |
| 503 with `Retry-After` | `KeysUnavailable`, `ERR_JWKS_UNAVAILABLE` | The service cannot fetch the JWK Set: check the URL (https) and the network path. |
| 403 | `InsufficientScope`, `ERR_INSUFFICIENT_SCOPE` | The token's `scope` claim lacks a required scope. |
| 500 with `{"error":"server_error"}` | none: `MissingAuthMiddleware` in the response extensions | A route uses `Auth` with neither the middleware in front of it nor `.app_data(auth)`, or with another claims type than the middleware's. |
| `cargo` refuses to build the crate | — | It needs Rust 1.89 or later. |
| `build()` fails at start-up | `ConfigError` | The message names the contradiction (no audience, a classical algorithm, an http URL to a remote host). |
