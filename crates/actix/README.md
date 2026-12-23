# latticegate-actix

Protect an [actix-web](https://actix.rs) service with post-quantum bearer
tokens: middleware that reads `Authorization: Bearer <token>`, verifies the
token as an ML-DSA JWT ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964))
against the issuer's published keys, and lets the request through only if
every check passes, and an extractor, `Auth`, that hands the verified token
to your handler.

It is an adapter over [`latticegate-tower`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/tower),
the crate of `AuthLayer` (Tower and axum). The reading of the header, the
checks and their order, the answers, the error codes, the JWK Set cache and
the telemetry are that crate's, not a copy: a request gets the same answer
from either, and both pass the same test cases.

> [!warning] Status: experimental and unaudited
> Token verification is done by [`latticegate-jose`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose) on top of
> [`latticegate-mldsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa) (FIPS 204, tested against the NIST ACVP,
> Wycheproof and CCTV vectors). None of it has been reviewed by a third
> party, and none of it is FIPS 140-3 validated. See
> [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

## Five-minute start

```toml
[dependencies]
latticegate-actix = { version = "0.2", features = ["fetch"] }
actix-web = "4.21"
```

Or run `cargo add latticegate-actix --features fetch`. The API documentation
is on [docs.rs](https://docs.rs/latticegate-actix). Rust 1.89 or later
([why](#minimum-rust-version)).

```rust,no_run
use actix_web::{App, HttpServer, web};
use latticegate_actix::{Auth, AuthMiddleware, RemoteJwks};

#[actix_web::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Whose tokens you accept, and who you are.
    let auth = AuthMiddleware::builder()
        .issuer("https://id.example.com") // the exact `iss` of the tokens
        .audience("orders-api") // this service; tokens for others are refused
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        // Why a request was refused: for your log, never sent to the client.
        .on_reject(|rejection| eprintln!("refused: {} ({rejection})", rejection.code()))
        .build()?;

    // 2. Put the middleware in front of your routes. Every worker shares its key set.
    HttpServer::new(move || {
        App::new().service(
            web::scope("/api")
                .wrap(auth.clone())
                .route("/orders", web::get().to(orders)),
        )
    })
    .bind(("0.0.0.0", 3000))?
    .run()
    .await?;
    Ok(())
}

// 3. Read the verified token. The handler only runs for valid tokens.
async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}
```

That is the whole configuration. `AuthMiddleware::builder()` has the
options of `AuthLayerBuilder`, under the same names and with the same
defaults: `require_scopes([..])`, `claims::<MyClaims>()`, `require_type(..)`,
`allow(..)`, `leeway(..)`, `key(..)` or `key_set(..)` for static keys,
`verifier(..)`, `on_reject(..)`, and the options that weaken a default by
name (`any_audience()`, `any_type()`). An `AuthLayer` you already have
becomes middleware with `AuthMiddleware::from(layer)`. The tokens must be
OAuth access tokens (`typ` header `at+jwt`, RFC 9068) signed by the issuer
with ML-DSA: `AccessTokenIssuer` of `latticegate-jose` (re-exported as
`latticegate_actix::jose`) or `createIssuer` of the npm package issue them.

## What the client sees

The middleware answers by itself, before your handler runs and before
anything reads the request body, in every case but success, with
`Cache-Control: no-store` and the JSON body every latticegate middleware sends (`{"error": …,
"message": …}`, a fixed text per kind of refusal that never says why). The reason goes to
`on_reject`, with its stable error code (`rejection.code()`, the codes of
the [error reference](https://latticegate.dev/docs/reference/errors)).

| Situation | Status | Headers | `rejection.code()` |
| --- | --- | --- | --- |
| No `Authorization` header, or another scheme (`Basic` …) | 401 | `WWW-Authenticate: Bearer` | `ERR_BEARER_MISSING` |
| Two `Authorization` headers, or two credentials in one (a comma, then `Bearer` again) | 400 | `WWW-Authenticate: Bearer error="invalid_request"` | `ERR_BEARER_MULTIPLE` |
| An empty token, whitespace or a character outside `b64token` in it, non-ASCII bytes | 400 | `WWW-Authenticate: Bearer error="invalid_request"` | `ERR_BEARER_MALFORMED` |
| A malformed or forged token, an unknown key, another issuer, audience or `typ`, expired, a classical algorithm or `none`; an `Authorization` value over 16,448 bytes, refused before it is read | 401 | `WWW-Authenticate: Bearer error="invalid_token"` | `ERR_JWT_*` (`ERR_JWT_TOO_LARGE` for the last) |
| A valid token without a required scope | 403 | `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"` | `ERR_INSUFFICIENT_SCOPE` |
| The issuer's keys cannot be fetched or used | 503 | `Retry-After: <seconds>` | `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` |
| `Auth` in a route with neither the middleware nor its app data | 500, `{"error":"server_error","message":"Internal error."}` | `Cache-Control: no-store` | `MissingAuthMiddleware` in the response extensions, for your logs |

These are the answers of `AuthLayer`, made by the same function. A token in
the query string or the body is never read. A refused `POST` gets 401 even
with a content type or a body that the handler's `Json` extractor would
refuse with 400 or 415: the body is not read at all.

## The extractor without the middleware

`Auth` behind the middleware takes the token the middleware verified.
Without it, `Auth` verifies the request itself, with the middleware
registered as app data, and answers a refusal exactly as the middleware
does:

```rust
use actix_web::http::StatusCode;
use actix_web::test::{TestRequest, call_service, init_service};
use actix_web::{App, web};
use latticegate_actix::jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};
use latticegate_actix::{Auth, AuthMiddleware};

async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}

#[actix_web::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The issuer; the middleware usually has .jwks(RemoteJwks::new(url)?) instead of .key(..).
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::generate(Algorithm::MlDsa65)?)
        .build()?;
    let auth = AuthMiddleware::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(issuer.verifying_key())
        .build()?;

    // No .wrap(..): the handler's `Auth` finds the configuration in the app data.
    let app = init_service(App::new().app_data(auth).route("/orders", web::get().to(orders))).await;

    let token = issuer.sign(&AccessClaims::new("user-123"))?;
    let request = TestRequest::get()
        .uri("/orders")
        .insert_header(("authorization", format!("Bearer {token}")))
        .to_request();
    assert_eq!(call_service(&app, request).await.status(), StatusCode::OK);
    let anonymous = TestRequest::get().uri("/orders").to_request();
    let refused = call_service(&app, anonymous).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let challenge = refused.headers().get("www-authenticate").map(|value| value.as_bytes());
    assert_eq!(challenge, Some(&b"Bearer"[..]));
    Ok(())
}
```

The extractor runs among the handler's extractors, after routing: put `Auth`
first in the handler's arguments, so that a refused request is answered
before a body extractor reads the body. The middleware refuses before all
of that, which is why it is the form to use for a scope of routes.

With both forms on one route, the nearest app data always decides. If it
holds another `AuthMiddleware` than the one in front of the route, `Auth`
verifies the request again with it and answers with its refusal, so the
request has passed both: a scope that registers a stricter middleware as app
data keeps its own audience, keys and scopes under an application-wide
`.wrap(..)`. The same value, or a clone of it, is not checked twice; a second
one built from equal settings is another one. The comparison is between
middleware of the claims type the handler asks for (`Auth<T>`): app data built
with another claims type is not consulted.

> [!note] Not in 0.2.0
> This is on `main` and comes in 0.2.1. In 0.2.0, `Auth` takes the token that
> the middleware in front of the route verified and does not look at the app
> data: put the stricter middleware in front of its scope with `.wrap(..)`
> as well.

Neither form takes as verified a `VerifiedToken` that other middleware put
into the request extensions: `Auth` reads a value only this crate can make.
The middleware also inserts the `VerifiedToken` itself into the extensions,
as `AuthLayer` does, replacing any value planted before it.

Your own claims type: build the middleware with `.claims::<MyClaims>()` and
extract `Auth<MyClaims>`; a token whose claims do not fit is refused like
any invalid token. A per-handler scope check is
`token.has_scope("orders:write")`.

## Test your routes (feature `testing`)

`TestIssuer` tests protected routes without an identity provider or a
network: a fresh ML-DSA key held in memory, valid tokens, the failure cases
worth testing, and a layer that trusts that key and nothing else
(`AuthMiddleware::from(issuer.layer())`). Every token it signs carries the
claim `latticegate_test_token: true`, and every middleware not built from a
`TestIssuer` refuses it. Enable the feature in `[dev-dependencies]` only.

```toml
[dev-dependencies]
latticegate-actix = { version = "0.2", features = ["testing"] }
```

A test file, `tests/orders.rs` (it runs as `tests/example_testing.rs` in
this crate):

<!-- tested: tests/example_testing.rs -->
```rust,ignore
//! The protected routes, tested with tokens from a TestIssuer.

use actix_web::http::StatusCode;
use actix_web::test::{TestRequest, call_service, init_service};
use actix_web::{App, web};
use latticegate_actix::jose::AccessClaims;
use latticegate_actix::{Auth, AuthMiddleware, TestIssuer};

// The application: its routes behind the middleware it is given. In production,
// the middleware has `.jwks(RemoteJwks::new(..)?)`; in tests, the TestIssuer's key.
fn api(auth: AuthMiddleware) -> impl FnOnce(&mut web::ServiceConfig) {
    move |config| {
        config.service(
            web::scope("/api")
                .wrap(auth)
                .route("/orders", web::get().to(orders)),
        );
    }
}

async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}

#[actix_web::test]
async fn orders_need_a_valid_token_with_the_scope() {
    let issuer = TestIssuer::new("https://id.example.com", "orders-api");
    let layer = issuer.layer_builder().require_scopes(["orders:read"]);
    let auth = AuthMiddleware::from(layer.build().expect("a valid layer"));
    let app = init_service(App::new().configure(api(auth))).await;
    let claims = AccessClaims::new("user-123").scope("orders:read");
    let get = |token: &str| {
        TestRequest::get()
            .uri("/api/orders")
            .insert_header(("authorization", format!("Bearer {token}")))
            .to_request()
    };

    let response = call_service(&app, get(&issuer.token(&claims))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let refused = [
        issuer.expired_token(&claims),
        issuer.wrong_audience_token(&claims),
        issuer.wrong_issuer_token(&claims),
        issuer.tampered_token(&claims),
    ];
    for token in refused {
        let response = call_service(&app, get(&token)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let without_scope = issuer.token_without_scope(&claims, "orders:read");
    let response = call_service(&app, get(&without_scope)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
```

## The JWK Set and the runtime

`RemoteJwks` is `latticegate-tower`'s, with its rules: https only, one
fetch shared by every waiting request, a 5-minute cache with an early
refresh, at most one refetch per 30 seconds for an unknown key ID, a
5-second timeout, size and key-count limits, and 503 for every request when
the keys cannot be had
([Key rotation](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/tower#key-rotation-and-what-happens-during-it)).
actix-web runs each worker on a Tokio runtime, so the default timer and the
built-in client (feature `fetch`) work as they are; a fetch runs on the
worker that needed it and completes even if the request that started it
goes away. Build the middleware once, before `HttpServer::new`, and clone it
into the closure: the workers then share one cache and one fetch.

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `fetch` | off | `RemoteJwks::new` and `HttpsFetcher`: `latticegate-tower`'s built-in HTTPS client (hyper 1 as an HTTP/1.1 client, rustls 0.23 with aws-lc-rs, TLS 1.3 only, X25519MLKEM768 offered first). Without it this crate pulls in no HTTP client and no TLS library; give `RemoteJwks` a `JwksFetcher`, or use static keys. |
| `testing` | off | `TestIssuer`, for testing protected routes. No dependency; for `[dev-dependencies]` only. |
| `telemetry` | off | Metrics and spans of every verification and JWK Set fetch, the same as `AuthLayer` records ([telemetry reference](https://latticegate.dev/docs/reference/telemetry)). |
| `dit` | off | Data-independent timing on AArch64 around signing (`latticegate-jose`'s `dit`). |
| `aws-lc` | off | Verification (and the signing of `testing`) in AWS-LC, through the `aws-lc` backend of `latticegate` ([ADR 0016](https://latticegate.dev/docs/project/decisions/0016-a-second-backend-aws-lc)); needs a C compiler. A shortcut for `latticegate/aws-lc`, which has the same effect wherever in the build it is enabled. |

Always present: `latticegate-tower` without its features (its core:
`latticegate-jose`, `http` 1, `tower-layer` and `tower-service`, which are
trait definitions without dependencies, `futures-util`, `arc-swap`, `tokio`
with `time` and `rt`), and `actix-web` 4 without its default features. No
hyper, h2, rustls or axum unless `fetch` asks for the client.

## Minimum Rust version

1.89, above the 1.85 of the other latticegate crates: every actix-web
release that builds with an older compiler has open security advisories
(actix-web before 4.18.2, actix-http before 3.21.3, and `time` before
0.3.47, which actix-web depends on), and their fixed releases need Rust 1.88
or 1.89. The crate requires actix-web 4.21 or later and `time` 0.3.47 or
later, so that no resolution can pick an affected release. The decision is
[ADR 0013](https://latticegate.dev/docs/project/decisions/0013-actix-web-and-tonic).

## Testing

| Suite | What it checks |
| --- | --- |
| `tests/adapters.rs` | Every case of the adapter kit (`vectors/adapter-cases/cases.json`, the npm package's cases as data, read by latticegate-tower's `tests/adapter_cases/`, which the axum and tonic tests use too), through an actix-web `HttpServer` on a loopback socket, with the middleware and with the extractor alone: status, `WWW-Authenticate`, `Retry-After`, `Cache-Control`, the JSON body, the handler not called on a refusal, the code reported to `on_reject` once. Then a refused `POST` with an unknown content type or malformed JSON (401, not the body extractor's answer), a body announced and never sent (answered without waiting for it), typed claims, and the extractor without any configuration (500 with the `server_error` body); and the nearest app data policy never skipped behind another middleware, in either nesting |
| `tests/example_testing.rs`, `tests/readme.rs` | The README's `TestIssuer` example runs, and its copy above matches the file |
| README | The other Rust blocks compile and run as doctests |

```sh
cargo test -p latticegate-actix --all-features
```

## Licence

Apache-2.0 OR MIT.
