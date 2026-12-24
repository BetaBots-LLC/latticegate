# latticegate-tower

Protect an HTTP service with post-quantum bearer tokens: one Tower layer
that reads `Authorization: Bearer <token>`, verifies the token as an ML-DSA
JWT ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) against the
issuer's published keys, and lets the request through only if every check
passes. For axum, tonic (gRPC, feature `tonic`) and plain hyper services;
for actix-web, the crate
[`latticegate-actix`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/actix)
is an adapter over this one. The token
checks are those of [`latticegate-jose`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose); this crate adds the HTTP
side and a remote JWK Set cache, and (feature `exchange`) the RFC 8693 token
exchange: it verifies an identity provider's classical (quantum-vulnerable)
token and mints a new, short-lived ML-DSA token in exchange; the provider's
sign-in stays classical.

> [!warning] Status: experimental and unaudited
> Token verification is done by [`latticegate-jose`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose) on top of
> [`latticegate-mldsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa) (FIPS 204, tested against the NIST ACVP,
> Wycheproof and CCTV vectors). None of it has been reviewed by a third
> party, and none of it is FIPS 140-3 validated. See
> [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

## Five-minute start

```toml
[dependencies]
latticegate-tower = { version = "0.2", features = ["axum", "fetch"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Or run `cargo add latticegate-tower --features axum,fetch`. The API
documentation is on [docs.rs](https://docs.rs/latticegate-tower).

```rust,no_run
use axum::{Router, routing::get};
use latticegate_tower::{Auth, AuthLayer, RemoteJwks};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Whose tokens you accept, and who you are.
    let auth = AuthLayer::builder()
        .issuer("https://id.example.com") // the exact `iss` of the tokens
        .audience("orders-api") // this service; tokens for others are refused
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        // Why a request was refused: for your log, never sent to the client.
        .on_reject(|rejection| eprintln!("refused: {rejection}"))
        .build()?;

    // 2. Put the layer in front of your routes.
    let app = Router::new().route("/orders", get(orders)).layer(auth);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

// 3. Read the verified token. The handler only runs for valid tokens.
async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}
```

That is the whole configuration. Every refused request is answered by the
layer (401, 403, 503 …) with a short JSON body that never says why, the one
every latticegate middleware sends; the line `on_reject` prints says why and
what to do. To see the API answer 200 without an identity provider,
test it with a `TestIssuer` ([Test your routes](#test-your-routes-feature-testing)).

The tokens must be OAuth access tokens (`typ` header `at+jwt`, RFC 9068)
signed by the issuer with ML-DSA. An issuer written in Rust (your
authorization server: another program, such as `src/bin/issuer.rs`) issues
them with `AccessTokenIssuer` and publishes its keys with `ServeJwks`
(feature `axum`; [Issue tokens](#issue-tokens) has the details);
`createIssuer` of the npm package issues the same tokens.

```rust
use axum::Router;
use latticegate_tower::ServeJwks;
use latticegate_tower::jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // In production the private JWK comes from your secret store.
    let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk();
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::from_jwk(&private_jwk)?)
        .build()?;

    // The issuer's routes include its public keys, where the API above fetches them.
    // ServeJwks::new refuses a set its verifiers would refuse (duplicate key IDs …).
    let routes: Router = Router::new()
        .route_service("/.well-known/jwks.json", ServeJwks::new(&issuer.jwk_set())?);

    // After sign-in: an access token for orders-api, valid for five minutes.
    let token = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;

    // Serve `routes` with axum::serve, and give `token` to the client.
    let _ = (routes, token);
    Ok(())
}
```

What you did not have to set:

- **Algorithms**: `profile::PQ_WEB` (ML-DSA-65 and ML-DSA-44). Classical
  algorithms (`ES256`, `RS256` …) and `none` are refused, and a
  configuration that allows one does not build. `.allow(jose::profile::CNSA2)`
  switches to ML-DSA-87 only.
- **Token type**: `typ` must be `at+jwt` (`DEFAULT_TYPE`), so an ID token
  or any other JWT the issuer signs for this audience is not accepted as an
  access token (RFC 8725, Section 3.11). `.require_type("...")` names
  another type; `.any_type()` switches the check off.
- **Claims**: issuer and audience are checked against your configuration,
  never taken from the token; `exp` is required; 60 seconds of clock-skew
  leeway (at most 600).
- **Header**: only the `Authorization` header is read, never a query
  parameter or a form field (RFC 6750, Sections 2.2 and 2.3 are not
  implemented on purpose).
- **Keys**: fetched over https from the issuer, cached, refreshed and rate
  limited as described under [Key rotation](#key-rotation-and-what-happens-during-it).
- **Contradictions do not build**: no issuer, no audience (or both an
  audience and `any_audience()`), two key sources, a leeway in milliseconds,
  a malformed scope, an http JWK Set URL to a remote host, a cache lifetime
  over one day, a cool-down under one second, over five minutes or over
  the cache lifetime, a timeout over the cool-down, `require_type` with
  `any_type`.

These options weaken a default, each on purpose and by name:
`any_audience()` (accepts tokens issued for other services of the same
issuer), `any_type()` (accepts ID tokens and any other JWT of the issuer as
access tokens), `leeway(..)` above 60 (up to 600 seconds), `danger_allow_http()`
(anyone on the network path can replace the keys), `allow_redirects()`
(same origin only), a longer `cache_lifetime(..)` (a withdrawn key stays
trusted longer, at most one day), larger `max_body_len(..)` or
`max_keys(..)`, and `.verifier(..)`, which uses a `jose::Verifier` you
configured yourself (it must still be post-quantum only).

`examples/axum_api.rs` is the same API as a runnable program, wired to the
TanStack Start example of this repository as its issuer; `tests/axum.rs`
runs it. The repository's [`examples/axum`](https://github.com/BetaBots-LLC/latticegate/tree/main/examples/axum)
is a whole program with its own issuer, a test and a README: the
[axum quick start](https://latticegate.dev/docs/start/axum).

### Add the layer last

axum's `.layer(..)` covers what the router has **at that moment**. A route, a
merged or nested router or a fallback added after it is not behind the layer,
and answers anyone:

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Router, routing::get};
use latticegate_tower::jose::{Algorithm, SigningKey};
use latticegate_tower::{Auth, AuthLayer};
use tower::ServiceExt as _;

async fn open() -> &'static str {
    "anyone can read this"
}

async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}

/// The status of a request without a token.
async fn anonymous(app: &Router, path: &str) -> Result<StatusCode, Box<dyn std::error::Error>> {
    let request = Request::get(path).body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?.status())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::generate(Algorithm::MlDsa65)?.verifying_key())
        .build()?;
    let more = || Router::new().route("/more", get(open));

    // WRONG: everything added after .layer(..) is open.
    let wrong = Router::new()
        .layer(auth.clone())
        .route("/route", get(open))
        .merge(more())
        .nest("/nested", more())
        .fallback(open);
    for path in ["/route", "/more", "/nested/more", "/anything"] {
        assert_eq!(anonymous(&wrong, path).await?, StatusCode::OK);
    }
    // WRONG if there is a fallback: .route_layer(..) covers routes only.
    let wrong = Router::new().route("/route", get(open)).fallback(open).route_layer(auth.clone());
    assert_eq!(anonymous(&wrong, "/route").await?, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous(&wrong, "/anything").await?, StatusCode::OK);

    // RIGHT: routes, merged and nested routers and the fallback first, .layer(..) last.
    let right = Router::new()
        .route("/route", get(open))
        .merge(more())
        .nest("/nested", more())
        .fallback(open)
        .layer(auth.clone());
    for path in ["/route", "/more", "/nested/more", "/anything"] {
        assert_eq!(anonymous(&right, path).await?, StatusCode::UNAUTHORIZED);
    }

    // The safety net: a handler that takes `Auth` never runs without the layer.
    let forgotten = Router::new().layer(auth).route("/orders", get(orders));
    assert_eq!(anonymous(&forgotten, "/orders").await?, StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}
```

Take `Auth` in every protected handler, also in one that does not use the
token (`_: Auth`): in the wrong place it then answers 500, with
`MissingAuthLayer` saying what to change, instead of serving the request. Put
public routes into a router of their own and merge it after `.layer(..)`.

### Common additions

```rust
use latticegate_tower::{AuthLayer, ConfigError, RemoteJwks};

fn auth() -> Result<AuthLayer, ConfigError> {
    AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        // Only OAuth access tokens, not ID tokens (RFC 9068; RFC 8725, Section 3.11).
        .require_type("at+jwt")
        // Every token must grant these scopes; otherwise 403.
        .require_scopes(["orders:read"])
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        // The precise reason for every refusal, for your logs and metrics.
        .on_reject(|rejection| eprintln!("refused: {rejection}"))
        .build()
}
```

Your own claims type: build the layer with `.claims::<MyClaims>()` and
extract `Auth<MyClaims>`. The claims are deserialized by
`Verifier::verify_as` after the registered claims were checked; a token
whose claims do not fit is refused like any invalid token. A per-handler
scope check is `token.has_scope("orders:write")`.

## What the client sees

The layer answers by itself, without calling your service, in every case
but success, with `Cache-Control: no-store`, `Content-Type:
application/json; charset=utf-8` and the JSON body of the npm package's, the Go and the
Python middleware: `{"error":"unauthorized","message":"Authentication
required."}` (401 without a bearer credential), `invalid_request` (400),
`invalid_token` (401), `insufficient_scope` (403) or
`temporarily_unavailable` (503), each with a fixed message
(`Rejection::body`). It never says why; the reason goes to `on_reject`.

| Situation | Status | Headers | `Rejection` |
| --- | --- | --- | --- |
| No `Authorization` header | 401 | `WWW-Authenticate: Bearer` | `MissingCredentials` |
| Another scheme (`Basic`, `DPoP` …) | 401 | `WWW-Authenticate: Bearer` | `OtherScheme` |
| Two `Authorization` headers, or two credentials in one (a comma, then `Bearer` again: `Basic x, Bearer y`, `Bearer a,Bearer b`, as two headers joined by a proxy) | 400 | `WWW-Authenticate: Bearer error="invalid_request"` | `MalformedCredentials(..)`, code `ERR_BEARER_MULTIPLE` |
| An empty token, whitespace or a character outside `b64token` in the token, non-ASCII bytes | 400 | `WWW-Authenticate: Bearer error="invalid_request"` | `MalformedCredentials(..)` |
| An `Authorization` value longer than the verifier's token limit and 64 bytes (16,448 bytes by default), refused before it is read | 401 | `WWW-Authenticate: Bearer error="invalid_token"` | `InvalidToken(TokenTooLarge { .. })` |
| Malformed or oversized token, bad signature, unknown key, wrong issuer, audience or `typ`, expired, not yet valid, classical algorithm or `none`, claims that do not fit your type | 401 | `WWW-Authenticate: Bearer error="invalid_token"` | `InvalidToken(jose::Error)` |
| Valid token without a required scope | 403 | `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"` | `InsufficientScope { missing, .. }` |
| The issuer's keys cannot be fetched or used, or the cached copy expired and cannot be refreshed | 503 | `Retry-After: <seconds>` (see below) | `KeysUnavailable { error, .. }` |
| `Auth` extractor in a route without the layer | 500, `{"error":"server_error","message":"Internal error."}` | `Cache-Control: no-store` | `MissingAuthLayer` in the response extensions, for your logs; a server bug, never a client's |

The codes follow RFC 6750, Section 3.1: no error code when no credentials
were sent, `invalid_request` (400) for a malformed request,
`invalid_token` (401) and `insufficient_scope` (403). The `scope`
attribute is sent only when every required scope is a valid scope-token
(RFC 6749, Section 3.3), so it cannot carry anything else into the header.

`Retry-After` is the number of seconds (rounded up, at least 1) until this
service may next try to fetch the issuer's keys: the rest of the
cool-down after a failed or refused fetch. For a layer built after its
shared `RemoteJwks` fetched a set it cannot use, it is the time until that
set expires. A retry earlier than that gets the same answer.

## Plain Tower, hyper and tonic

`AuthLayer` is a `tower::Layer` over `http::Request<B>` for any request
body, and any response body that can be made from a `&'static str`, which a
refusal's JSON body is written into (`axum::body::Body`,
`http_body_util::Full<Bytes>`, `String`, `Bytes`, `Vec<u8>`; not `Empty`).
In front of a tonic server, use `auth.grpc()` ([gRPC](#grpc-with-tonic-feature-tonic)),
which answers with gRPC statuses. Behind it, the verified token is in the
request extensions:

```rust
use std::convert::Infallible;

use http::{Request, Response};
use latticegate_tower::jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};
use latticegate_tower::{AuthLayer, VerifiedToken};
use tower::{ServiceBuilder, ServiceExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The issuer; the layer usually has .jwks(RemoteJwks::new(url)?) instead of .key(..).
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(SigningKey::generate(Algorithm::MlDsa65)?)
        .build()?;
    let auth = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(issuer.verifying_key())
        .build()?;

    let service = ServiceBuilder::new()
        .layer(auth)
        .service_fn(|request: Request<String>| async move {
            let token = request.extensions().get::<VerifiedToken>().expect("behind AuthLayer");
            let subject = token.claims.sub.clone().unwrap_or_default();
            Ok::<_, Infallible>(Response::new(format!("hello {subject}")))
        });

    let token = issuer.sign(&AccessClaims::new("user-123"))?; // typ "at+jwt"
    let request = Request::builder()
        .header("authorization", format!("Bearer {token}"))
        .body(String::new())?;
    let response = service.oneshot(request).await?;
    assert_eq!(response.body(), "hello user-123");
    Ok(())
}
```

`poll_ready` is forwarded to your service, and a request that is refused
never reaches it. Requests are verified inside `call`, without boxing a
future and with no allocation beyond verification and the token inserted
into the extensions; only a request that has to wait for the JWK Set is
boxed.

### Outside a Tower stack

For a server that answers authorization questions for a proxy (an Envoy
`ext_authz` service, an nginx `auth_request` target), call the same checks
directly and answer with the same response:

```rust
use http::{HeaderMap, Response};
use latticegate_tower::AuthLayer;

async fn check(auth: &AuthLayer, headers: &HeaderMap) -> Response<String> {
    match auth.authenticate(headers).await {
        Ok(token) => Response::new(token.claims.sub.unwrap_or_default()),
        Err(rejection) => rejection.response(),
    }
}
```

For a framework with its own request types, `auth.authenticate_values(lines)`
takes the values of the request's `Authorization` header lines as bytes, in
the order they arrived, and returns the `VerifiedToken` or the `Rejection`:
the same reading of the header, the same checks, hook and telemetry. Answer
with `rejection.response()` (its status, headers and JSON body);
`rejection.code()` is the stable error code. `latticegate-actix` is that
adapter for actix-web, and the Python package's adapters use it too.

## gRPC with tonic (feature `tonic`)

The `tonic` feature, `authenticate_values` and `Rejection::code` are new in
0.2.0.

```toml
[dependencies]
latticegate-tower = { version = "0.2", features = ["tonic", "fetch"] }
tonic = "0.14"
```

The same checks, with every refusal answered as a gRPC status, in two
forms. `auth.grpc()` is a Tower layer for a tonic server; it waits for the
issuer's JWK Set without blocking, so it is the form to use with
`RemoteJwks`, and it works with every key source:

```rust,no_run
use latticegate_tower::{AuthLayer, RemoteJwks, VerifiedToken};
use tonic::transport::Server;
use tonic::{Request, Status};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .require_scopes(["orders:read"])
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        .on_reject(|rejection| eprintln!("refused: {} ({rejection})", rejection.code()))
        .build()?;
    let (_, health) = tonic_health::server::health_reporter(); // your services
    Server::builder()
        .layer(auth.grpc()) // in front of every service of the server
        .add_service(health)
        .serve("0.0.0.0:50051".parse()?)
        .await?;
    Ok(())
}

// In your service's methods: the token the layer verified.
fn subject<T>(request: &Request<T>) -> Result<String, Status> {
    let token = request
        .extensions()
        .get::<VerifiedToken>()
        .ok_or_else(|| Status::internal("server misconfiguration"))?;
    Ok(token.claims.sub.clone().unwrap_or_default())
}
```

`auth.interceptor()?` is a tonic interceptor, for one service, and only for
keys held in memory (`.key(..)`, `.key_set(..)`, `.verifier(..)`):

```rust
use latticegate_tower::AuthLayer;
use latticegate_tower::jose::{Algorithm, SigningKey};
use tonic::service::interceptor::InterceptedService;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer_key = SigningKey::generate(Algorithm::MlDsa65)?; // your issuer's public key, from configuration
    let auth = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(issuer_key.verifying_key())
        .build()?;
    let (_, health) = tonic_health::server::health_reporter(); // your service
    let protected = InterceptedService::new(health, auth.interceptor()?);
    // Server::builder().add_service(protected).serve(addr)
    let _ = protected;
    Ok(())
}
```

**Why the interceptor is for keys held in memory.** tonic calls an
interceptor as a synchronous function: it cannot await, so it cannot fetch
the JWK Set, wait for a fetch in progress, refresh a set about to expire, or
refetch when a token names a new key. Answering from a cached set and
refusing whenever a fetch is needed would refuse valid tokens at start-up,
at every expiry and at every key rotation. So `interceptor()` refuses a
layer with a `RemoteJwks` (a `ConfigError` at start-up, saying to use
`auth.grpc()`), and `auth.grpc()`, whose future can wait, is the form for a
remote set.

Both read the token from the ASCII `authorization` metadata exactly as the
layer reads the `Authorization` header; binary `authorization-bin` metadata,
alone or next to an ASCII entry, is refused as malformed
(`ERR_BEARER_MALFORMED`, a credential in a form the layer never reads). The
verified token is in the request's
extensions; a refused call never reaches the service:

| Situation | gRPC status | Metadata |
| --- | --- | --- |
| No token, another scheme, a malformed or binary credential, an invalid token | `UNAUTHENTICATED` | `latticegate-error-code: ERR_BEARER_*` or `ERR_JWT_*` |
| A valid token without a required scope | `PERMISSION_DENIED` | `latticegate-error-code: ERR_INSUFFICIENT_SCOPE` |
| The issuer's keys cannot be fetched or used | `UNAVAILABLE` | `latticegate-error-code: ERR_JWKS_*`, `retry-after: <seconds>` |

The status message is a fixed sentence per row that says what the client
should do; it never contains the token, a claim or a key ID
(`rejection.grpc_status()` builds it, `ERROR_CODE_METADATA` names the
entry). The plain `AuthLayer` also works in front of a tonic server
(`Server::builder().layer(auth)`), but it answers with HTTP statuses, which
the tonic client maps (401 to `UNAUTHENTICATED`, 403 to `PERMISSION_DENIED`,
503 to `UNAVAILABLE`, but 400, a malformed header, to `INTERNAL`), without
the error code, and it does not look at `authorization-bin`: use
`auth.grpc()`.

## Issue tokens

`AccessTokenIssuer` (from `latticegate-jose`, re-exported as
`latticegate_tower::jose`) signs the tokens this layer accepts with its
default settings: `typ: "at+jwt"`, its own `iss` and `aud`, `iat`, `exp`
(300 s by default, at most one day) and a random `jti`. The caller chooses
`sub`, and `client_id` if the token is for an OAuth client (RFC 9068 asks
for both), `scope` and claims of its own (`AccessClaims`); a claims set that
names `iss`, `aud`, `iat`, `exp`, `nbf` or `jti` is refused, never merged.
A token longer than a verifier accepts by default (16 KiB) is not signed:
the error names its largest claim. An issuer may serve several APIs (call
`.audience(..)` once for each); every token then names the one it is for
with `sign_with(&claims, &IssueOptions::new().audience(..))`, and carries
exactly that one.

`ServeJwks::new(&issuer.jwk_set())?` is the route for its public keys, with
the headers of the npm package's `jwksResponse()`: `Content-Type:
application/json; charset=utf-8`, `Cache-Control: public, max-age=300`
(`JWKS_CACHE_CONTROL`) and `X-Content-Type-Options: nosniff`. It answers
`GET` and `HEAD`, and 405 to other methods. A `JwkSet` holds public keys
only, so private key material cannot end up in it, and `new` refuses a set
that `RemoteJwks` would refuse (no ML-DSA key, two keys with one key ID,
more than 32 keys), so a publisher cannot take its own verifiers down.

To rotate the signing key, publish the next key with `.next_key(..)` before
signing with it, switch with `.previous_key(..)` for the old one, and drop
the old one once its last token has expired; each step is a new issuer and
a new `ServeJwks`. The
[`latticegate-jose` README](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose#issue-access-tokens)
has the three steps as code, and [the next section](#key-rotation-and-what-happens-during-it)
what this layer does meanwhile.

## Exchange a provider's token (feature `exchange`)

Hosted identity providers (Clerk, Auth0, Supabase Auth, Okta, Entra) sign
their tokens with the classical, quantum-vulnerable algorithms RS256 or
ES256, and their customers cannot change that. `TokenExchange` verifies the
provider's classical token once, at your edge, and mints a new, short-lived
ML-DSA access token for one of your services in exchange (an OAuth 2.0 token
exchange, RFC 8693); every service behind it then uses an `AuthLayer` and
accepts ML-DSA tokens only. The provider's sign-in and its token stay
classical. It is the Rust counterpart of the npm
package's `latticegate/exchange`, built from the same preset data
(`src/exchange/presets.json`), with the same checks in the same order, the
same error codes (`ErrorCode::as_str` is the npm code) and the same HTTP
answers; both pass the same shared cases, and a differential test sends the
same requests to both
([Rust and TypeScript: the same behaviour](https://latticegate.dev/docs/concepts/parity)).

```toml
[dependencies]
latticegate-tower = { version = "0.2", features = ["exchange", "fetch", "axum"] }
```

```rust
use axum::Router;
use latticegate_tower::ServeJwks;
use latticegate_tower::exchange::{ExchangeOptions, TokenExchange, Upstream};
use latticegate_tower::jose::{Algorithm, SigningKey};

# async fn edge(clerk_session_token: &str) -> Result<(), Box<dyn std::error::Error>> {
let exchange = TokenExchange::builder()
    .upstream(
        Upstream::preset("clerk") // or "auth0", "supabase", "workos", "firebase", "cognito", "entra", "okta", "keycloak", "oidc"
            .option("frontendApi", "https://clerk.example.com")
            .option("authorizedParties", ["https://app.example.com"])
            .build()?,
    )
    .issuer("https://edge.example.com") // what your services trust
    .key(SigningKey::generate(Algorithm::MlDsa65)?) // SigningKey::from_jwk(..) from your secret store
    .audience("orders-api")
    .on_error(|error, _request| eprintln!("exchange refused: {}", error.code())) // your log only
    .build()?;

// In-process: verify the provider's token and mint one for a service.
let minted = exchange
    .exchange(clerk_session_token, &ExchangeOptions::new().audience("orders-api"))
    .await?;
# let _ = minted;

// Or as the RFC 8693 token endpoint, with the minted tokens' keys next to it.
let keys = ServeJwks::new(&exchange.jwk_set())?;
let app: Router = Router::new()
    .route_service("/oauth/token", exchange.into_endpoint())
    .route_service("/.well-known/jwks.json", keys);
# let _ = app;
# Ok(())
# }
```

**What stays classical.** The provider's login and its token are still
signed with a classical, quantum-vulnerable algorithm (RS256, ES256 or
EdDSA): whoever can forge the provider's signature, with a quantum computer
or the provider's key, gets a token the exchange will exchange. Every minted token says where it came from
in its `latticegate_upstream` claim (`{"iss": <provider>, "alg": "RS256"}`).
This feature is the one place in the crate where a classical signature is
accepted ([ADR 0006](https://latticegate.dev/docs/project/decisions/0006-token-exchange-accepts-classical-signatures)),
through the verification-only `classical` feature of `latticegate-jose`;
nothing signs with one, and the provider's keys never reach an `AuthLayer`
or a `Verifier`.

| Preset | Options (as the npm package names them) | Accepts |
| --- | --- | --- |
| `clerk` | `frontendApi`, `authorizedParties` | Clerk session tokens (RS256, classical) with an active session, `azp` one of `authorizedParties` |
| `auth0` | `domain`, `audience`, `allowClientCredentials` | Auth0 access tokens of signed-in users for your API (RS256, classical; `typ` `JWT` or `at+jwt`) |
| `supabase` | `projectUrl`, `allowAnonymous` | Supabase Auth access tokens of signed-in users (ES256 or RS256, classical) |
| `workos` | `clientId`, `issuer`, `algorithms` | WorkOS AuthKit session access tokens (classical; `algorithms` required, WorkOS does not document it), `client_id` equal to `clientId`, a session (`sid`) |
| `firebase` | `projectId`, `allowAnonymous` | Firebase Authentication ID tokens of the project's users (RS256, classical; `auth_time` present and not in the future); not session cookies, tenant users or, by default, anonymous users |
| `cognito` | `region`, `userPoolId`, `clientId`, `updatedIssuer`, `allowClientCredentials` | Amazon Cognito access tokens of signed-in users (RS256, classical; `token_use` `access`, `client_id` one of `clientId`) |
| `entra` | `tenantId`, `audience`, `allowClientCredentials` | Microsoft Entra ID v2.0 access tokens of signed-in users for your API, one tenant (RS256, classical) |
| `okta` | `domain`, `authorizationServerId`, `audience`, `allowClientCredentials` | Okta access tokens of signed-in users from a custom authorization server (RS256, classical) |
| `keycloak` | `url`, `realm`, `audience`, `algorithms` | Keycloak access tokens of one realm with your service in `aud` (RS256, ES256 or EdDSA, all classical) |
| `oidc` | `issuer`, `jwksUri`, `algorithms`, `audience`, `typ`, `allowUntypedTokens` | JWT access tokens of any other provider (RS256, ES256 or EdDSA, all classical) |

Every algorithm in this table is classical and quantum-vulnerable; the
exchange only verifies them, and only here.

The builder takes what `createTokenExchange` takes: `expires_in` (300 s by
default, never past the provider token's `exp`), `scopes` or `scopes_with`,
`map_claims`, `clock_tolerance`, `actors` (`Actors::Carry` or `Refuse`),
`on_exchange` (an async hook with a stable identifier of the provider's
token, for a replay check), `on_error`, `previous_key`/`next_key`, and for
tests `fetcher`, `timer` and `clock`. Every mistake fails at `build()`. The
token endpoint (`TokenExchange::handle`, or `into_endpoint()` as a Tower
service) answers as the npm package's `handler`: `POST`,
`application/x-www-form-urlencoded`, at most 32 KiB arriving within 10 s,
RFC 6749 errors with a generic description and `Cache-Control: no-store`,
503 with `Retry-After` when the provider's keys cannot be had; the reason
goes to `on_error`, never to the client. The tables of checks, of the
claims that restrict a token and of the HTTP answers are in the
[npm package README](https://github.com/BetaBots-LLC/latticegate/tree/main/packages/latticegate#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens);
they apply here unchanged.

## Telemetry (feature `telemetry`)

With the feature on, every `AuthLayer` and `RemoteJwks` records what it
does through the [`metrics`](https://docs.rs/metrics) and
[`tracing`](https://docs.rs/tracing) facades, under the OpenTelemetry names
the npm package's `telemetry` option uses:

- `latticegate.verifications`, a counter of requests by
  `latticegate.verification.outcome` (`accepted`, `refused`, `unavailable`),
  `latticegate.algorithm.name` (`ML-DSA-65`, `ES256`, ... or `other`),
  `latticegate.algorithm.class` (`post-quantum`, `classical`, `symmetric`,
  `none`, `unknown`) and, for a refusal, `error.type` (the npm package's
  error code, such as `ERR_JWT_EXPIRED`);
- `latticegate.verification.duration`, a histogram (recorded as a
  `Duration`; the facade converts it to seconds);
- `latticegate.jwks.fetches`, a counter of JWK Set fetches by outcome
  (`fetched`, `failed`, `refused`) and cause (`load`, `refresh`,
  `unknown_kid`);
- the `tracing` spans `latticegate.verify` and `latticegate.jwks.fetch`
  (level INFO, target `latticegate_tower::telemetry`), with the same fields
  and `otel.status_code = "error"` unless accepted or fetched, which
  `tracing-opentelemetry` exports as OpenTelemetry spans.

```toml
[dependencies]
latticegate-tower = { version = "0.2", features = ["fetch", "telemetry"] }
```

```rust
use latticegate_tower::{AuthLayer, ConfigError, RemoteJwks, telemetry};

// Install a `metrics` recorder (a Prometheus or OpenTelemetry exporter) and a
// `tracing` subscriber first; building the layer then describes the
// instruments, and every request is recorded.
fn auth() -> Result<AuthLayer, ConfigError> {
    AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
        .build()
}

// The names are constants, for dashboards and alerts built in code.
assert_eq!(telemetry::VERIFICATIONS, "latticegate.verifications");
# let _ = auth;
```

Every attribute value comes from a closed set (the constants of the
`telemetry` module): never the token, a claim, a key ID, a key, the JWK Set
URL or an error message, and an `alg` this project does not name is
`other`, so a client cannot create a time series. A recorder or subscriber
that panics changes no answer. Nothing is recorded until the application
installs a recorder or a subscriber; without the feature, nothing is added.
For `latticegate-jose`'s migration verifier, which a layer never uses,
`telemetry::verify(&verifier, token)` records the same signals, classical
tokens as `accepted` and `classical`: the share of classical tokens is one
query ([Watch a migration](https://latticegate.dev/docs/recipes/watch-a-migration)).
Every name, unit and value, and the cardinality bound, are in the
[telemetry reference](https://latticegate.dev/docs/reference/telemetry).

## Test your routes (feature `testing`)

`TestIssuer` tests protected routes without an identity provider or a
network: a fresh ML-DSA key held in memory, valid tokens, the failure cases
worth testing, and an `AuthLayer` that trusts that key and nothing else.
Every token it signs carries the claim `latticegate_test_token: true`
(`TEST_TOKEN_CLAIM`), and every `AuthLayer` not built by a `TestIssuer`
refuses a token with that claim (401, `Rejection::TestToken`), even one that
trusts the test key, so a test issuer wired into a real service fails
loudly. It is for tests only: enable the feature in `[dev-dependencies]`,
never in `[dependencies]`.

```toml
[dev-dependencies]
latticegate-tower = { version = "0.2", features = ["axum", "testing"] }
tokio = { version = "1", features = ["macros", "rt"] }
tower = { version = "0.5", features = ["util"] }
```

A test file, `tests/orders.rs` (it runs as `tests/example_testing.rs` in
this crate):

<!-- tested: tests/example_testing.rs -->
```rust,ignore
//! The protected routes, tested with tokens from a TestIssuer.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Router, routing::get};
use latticegate_tower::jose::AccessClaims;
use latticegate_tower::{Auth, AuthLayer, TestIssuer};
use tower::ServiceExt as _;

// The application: its routes behind the layer it is given. In production,
// the layer has `.jwks(RemoteJwks::new(..)?)`; in tests, the TestIssuer's key.
fn app(auth: AuthLayer) -> Router {
    Router::new().route("/orders", get(orders)).layer(auth)
}

async fn orders(Auth(token): Auth) -> String {
    format!("orders of {}", token.claims.sub.unwrap_or_default())
}

async fn status(app: &Router, token: &str) -> StatusCode {
    let request = Request::builder()
        .uri("/orders")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("a valid request");
    let response = app.clone().oneshot(request).await.expect("infallible");
    response.status()
}

#[tokio::test]
async fn orders_need_a_valid_token_with_the_scope() {
    let issuer = TestIssuer::new("https://id.example.com", "orders-api");
    let layer = issuer.layer_builder().require_scopes(["orders:read"]);
    let app = app(layer.build().expect("a valid layer"));
    let claims = AccessClaims::new("user-123").scope("orders:read");

    assert_eq!(status(&app, &issuer.token(&claims)).await, StatusCode::OK);
    let refused = [
        issuer.expired_token(&claims),
        issuer.wrong_audience_token(&claims),
        issuer.wrong_issuer_token(&claims),
        issuer.tampered_token(&claims),
    ];
    for token in refused {
        assert_eq!(status(&app, &token).await, StatusCode::UNAUTHORIZED);
    }
    let without_scope = issuer.token_without_scope(&claims, "orders:read");
    assert_eq!(status(&app, &without_scope).await, StatusCode::FORBIDDEN);
}
```

`issuer.layer()` is the layer with the default settings;
`issuer.layer_builder()` starts from the issuer, audience and key so that you
can add what your production layer adds (`require_scopes`, `claims::<T>()`,
`on_reject`). A layer from another `TestIssuer` refuses these tokens: each
has its own key.

## Key rotation and what happens during it

`RemoteJwks` behaves like `createRemoteJwkSet` of the JavaScript kit
([`latticegate/jwks`](https://latticegate.dev/docs/guides/javascript#auth-kit-reference)),
with the same rules, defaults and limits. An automated adversarial review
of this crate was run and its findings fixed; no human has reviewed it.

| Rule | Default | Why |
| --- | --- | --- |
| The first request fetches the set; concurrent requests wait for that one fetch, which completes even if they all go away | — | 20 requests at a cold start make 1 fetch. The number of waiting requests is not limited, but each waits at most the timeout |
| A fetched set is installed only if every layer using it can build its verifier from it (no duplicate key IDs, a key for an allowed algorithm) | otherwise the previous set stays and the attempt counts as failed | a broken publication by the issuer, or a refetch anyone can trigger with a made-up key ID, cannot replace working keys |
| A fetched set is used for (counted from when its fetch started), and never longer | less than 5 minutes (at most 1 day) | the issuer can withdraw a key |
| Early refresh: in the last min(2 × cool-down, lifetime / 2) of that time, one request refreshes the set and waits for it; the others keep using the set | from 240 s | a short outage of the issuer is retried before the set expires; a failed early refresh keeps the set until it expires and is retried after the cool-down |
| A token whose key ID is not in the set triggers a refetch, then a cool-down | at most 1 such fetch per 30 s (1 s to 5 min, at most the lifetime) | made-up key IDs cannot make this service fetch in a loop |
| A failed, refused or panicked fetch starts the cool-down too; a successful routine fetch (first load, expiry, early refresh) does not | — | an issuer that is down is not hammered, and a rotation right after a routine fetch is picked up at once. At most one routine fetch per lifetime (two tries in the early-refresh window) plus one per cool-down for unknown key IDs |
| One fetch, redirects included, may take | 5 s, at most the cool-down | a hanging issuer cannot hang requests |
| When the cached set has expired and cannot be refreshed | every request gets 503 | a set the issuer may have changed is not trusted |
| A `Timer` that goes back in time | the cached set is not trusted until the clock passes its fetch time again; a cool-down in progress still holds | a broken clock cannot extend trust or open the way to a burst of fetches (the JavaScript kit, on the wall clock, fetches the set again and ends a cool-down within one cool-down of the step) |
| URL | https only; http only to `localhost`, `127.0.0.0/8` or `::1`, or with `danger_allow_http()`; no user name or password, and a port, if there is one, from 0 to 65535 | anyone on the path could replace the keys; a mistyped port would silently mean the default one |
| Redirects | refused, unless `allow_redirects()`: then at most 5 hops, on the same origin (scheme, host and port), so never to http and never to another host | configure the final URL |
| Document | at most 128 KiB and 32 keys (an ML-DSA-87 key is about 3.6 KB); with the built-in client, a response head of at most 16 KiB | |
| Private (`priv`, `d` …) or symmetric (`k`) key material in the set | the whole set is refused | such a key is compromised |
| Keys of other algorithms (EC, RSA …) | skipped | |
| No ML-DSA key in the set | refused | |

What a rotation looks like from this service, with the defaults:

1. The issuer publishes its new key next to the old one, then starts
   signing with the new key.
2. The first token with the new key ID triggers a refetch and is verified
   with the new set, unless another unknown key ID made this service fetch
   in the last 30 seconds (or a fetch failed then); in that case such tokens
   get 401 until the cool-down ends. Tokens signed with the old key keep
   verifying.
3. When the issuer removes the old key, tokens signed with it are refused
   once this service's copy is refreshed: within 5 minutes, or sooner when
   another unknown key ID triggers a refetch.

So an issuer should publish a new key at least 30 seconds (better: one
cache lifetime, 5 minutes) before signing with it, and keep the old key
published for the lifetime of the last token signed with it. While a
refetch triggered by an unknown key ID is in flight, tokens with known keys
are verified with the cached set and do not wait.

`RemoteJwks` is cheap to clone, and layers that trust the same issuer can
share one (one cache, one fetch); a set is then installed only if all of
them can use it, so build every layer before the first fetch.
`jwks.preload().await` fetches at start-up, so that a wrong URL shows in a
readiness check rather than in the first request. A request waiting for
keys holds no capacity of your service (`ConcurrencyLimit`, `Buffer` …):
the service is made ready for it only once its token has verified.

Time and the HTTP client are injectable (`Timer`, `JwksFetcher`), which is
how `tests/remote.rs` checks all of the above without network or sleeping,
and how a `RemoteJwks` runs on an executor other than Tokio: give it a
`Timer` and a `JwksFetcher` for that executor. With the default
`TokioTimer` and no Tokio runtime, it fetches nothing and answers 503 with
`KeySetError::NoRuntime`.

## TLS of the built-in client (feature `fetch`)

`HttpsFetcher` is one HTTP/1.1 `GET` with hyper 1 over rustls 0.23.49 with
its aws-lc-rs provider (aws-lc-rs 1.20.0, aws-lc-sys 0.48.0), TLS 1.3 only,
with the operating system's root certificates (`rustls-native-certs`), or
only the roots you pass to `HttpsFetcher::with_root_certificates_pem`.

Its ClientHello lists the groups X25519MLKEM768, P-384, X25519, P-256 in
that order and sends key shares for X25519MLKEM768 and X25519: the fetcher
chooses the two itself, since rustls 0.23.49 would send one for P-384 in
place of X25519. Checked by `tests/fetch.rs`, which reads the ClientHello
off the wire and runs against rustls servers, and against OpenSSL `s_server`
(3.6.5 on 2026-12-05 and 2026-12-22) by a test that needs `openssl` on the
PATH:
`cargo test -p latticegate-tower --features fetch --test fetch -- --ignored openssl`.

| Server offers | Negotiated |
| --- | --- |
| X25519MLKEM768 among others (rustls default, OpenSSL 3.5+ default) | X25519MLKEM768 |
| X25519MLKEM768 only | X25519MLKEM768 |
| X25519 only | X25519 (classical fallback) |
| P-256 only | P-256 (classical fallback) |
| TLS 1.2 only | no connection (503) |

The hybrid is offered first, not required: an issuer without it is still
reachable over a classical key exchange. The JWK Set is public data, so
what TLS protects here is its integrity, which rests on the server's
certificate. To change any of this, implement `JwksFetcher` with your own
client:

```rust
use http::{Response, Uri};
use latticegate_tower::{BoxFuture, ConfigError, FetchError, JwksFetcher, RemoteJwks};

struct MyClient;

impl JwksFetcher for MyClient {
    fn fetch(&self, uri: &Uri, max_body_len: usize) -> BoxFuture<Result<Response<Vec<u8>>, FetchError>> {
        let uri = uri.clone();
        Box::pin(async move {
            // One GET of `uri` with your client: do not follow redirects,
            // stop reading after `max_body_len` bytes (FetchError::body_too_large).
            let _ = (uri, max_body_len);
            Err(FetchError::new("not implemented in this example"))
        })
    }
}

fn jwks() -> Result<RemoteJwks, ConfigError> {
    RemoteJwks::builder("https://id.example.com/.well-known/jwks.json")
        .fetcher(MyClient)
        .build()
}
```

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `fetch` | off | `HttpsFetcher` and `RemoteJwks::new`: hyper 1 (HTTP/1.1 client), rustls 0.23.49 with aws-lc-rs, tokio-rustls, rustls-native-certs. Without it the crate pulls in no HTTP client and no TLS library; give `RemoteJwks` a `JwksFetcher`, or use static keys. |
| `axum` | off | The `Auth` extractor and the `ServeJwks` route, through axum-core 0.5 (axum 0.8). |
| `testing` | off | `TestIssuer`, for testing protected routes. No dependency; for `[dev-dependencies]` only. |
| `aws-lc` | off | Verification (and the signing of `AccessTokenIssuer` and `TestIssuer`) in AWS-LC, through the `aws-lc` backend of `latticegate` ([ADR 0016](https://latticegate.dev/docs/project/decisions/0016-a-second-backend-aws-lc)); needs a C compiler. A shortcut for `latticegate/aws-lc`, which has the same effect wherever in the build it is enabled. With `fetch`, rustls and the backend share one `aws-lc-rs`. The API and the tokens are the same as without it. |
| `telemetry` | off | Metrics and spans of every verification and JWK Set fetch ([Telemetry](#telemetry-feature-telemetry)): `metrics` 0.25 and `tracing` 0.1 (without default features), facades only. |
| `exchange` | off | The RFC 8693 token exchange (module `exchange`): `latticegate-jose`'s verification-only `classical` feature (RustCrypto `rsa` and `p256`, `ed25519-dalek`), `sha2` (the identifier `on_exchange` receives) and `http-body` (the endpoint's bounded body read), all already in the tree. Needs Rust 1.87. |
| `tonic` | off | `GrpcAuthLayer` (`auth.grpc()`), `AuthInterceptor` (`auth.interceptor()`) and `Rejection::grpc_status`, through tonic 0.14 without its default features: its `Request`, `Status` and metadata types, with no transport (no hyper server, h2 or axum); it adds `base64`, `http-body`, `http-body-util`, `percent-encoding`, `pin-project`, `sync_wrapper`, `tokio-stream` and `tracing`. Tested with tonic 0.14.5, the newest that builds with Rust 1.85; later 0.14 releases work too. |

Always present: `latticegate-jose`, `http`, `tower-layer`/`tower-service`,
`serde_json`, `futures-util` (one shared fetch), `arc-swap` (the current
verifier, swapped atomically), `pin-project-lite`, and `tokio` with the
`time` and `rt` features only (the default fetch timeout timer, and running
a JWK Set fetch on the current runtime so that it completes even when every
request waiting for it is dropped; on another executor, with your own
`Timer` and `JwksFetcher`, the waiting requests drive the fetch instead).

## Minimum Rust version

1.85, with every feature but `exchange` (`cargo +1.85.0 check -p
latticegate-tower --lib` with no feature, `fetch`, `axum`, `testing`,
`telemetry`, `tonic`, and all of these; `metrics` 0.25 itself needs 1.85); 1.87 with `exchange`, as with `latticegate-jose`'s
`classical` feature it enables. The default `Timer`
needs a Tokio runtime with its timer enabled, as `#[tokio::main]` sets up;
without one, see [Key rotation](#key-rotation-and-what-happens-during-it).

## Testing

| Suite | What it checks |
| --- | --- |
| `tests/header.rs` | No header, other schemes, `bearer`/`BEARER`, extra spaces, two headers, empty tokens, whitespace and non-`b64token` characters, non-ASCII and non-UTF-8 bytes, a token in the query string, 100 KB values and every value over the limit refused before it is read, the limit following a caller-built verifier's `max_token_len`; the JSON bodies; the service is never called |
| `tests/verify.rs` | Tampered tokens, wrong audience and issuer, expiry, `typ` `at+jwt` by default (ID-token-like and untyped JWTs refused, with a reason that says what to do), `require_type`, `any_type`, classical algorithms and `none`, the default and CNSA2 allow-lists, scopes (403, and a non-string `scope`), typed claims, a caller-built verifier, static JWK Sets, every configuration that must not build, `poll_ready` forwarding with a service whose readiness belongs to the instance, other body types, a `VerifiedToken` planted by an outer layer |
| `tests/remote.rs` | With a fake client and clock: 20 concurrent cold requests make 1 fetch; forged key-ID floods right after a routine fetch, inside and after the cool-down; a rotation right after a routine fetch picked up at once, a second one within the cool-down picked up after it; early refresh (one request waits, the others do not; a failed one keeps the set and is retried after the cool-down); the cache lifetime to the nanosecond; failing fetches rate-limited with `Retry-After` and no detail in the body; a hanging fetch timed out and cancelled; a panicking fetcher or timer; a fetch that outlives the request that started it; valid tokens not waiting for a refetch, and holding no capacity of a `ConcurrencyLimit(1)` service; a set the verifier refuses (duplicate key ID) neither installed nor blocking recovery; an expired cache that cannot be refreshed fails closed; a timer that goes back; no Tokio runtime, and another executor; oversized, malformed, duplicate-member, private-key, symmetric-key, too-many-keys and classical-only documents; non-200 answers; same-origin redirects; URL, limit and cap checks; URLs redacted in `Debug` and errors |
| `tests/random.rs` | 6000 seeded random `Authorization` values and token mutations: no panic, no success, the service never called |
| `tests/fetch.rs` (feature `fetch`) | The built-in client against in-process HTTP and TLS servers: caching; the body limit enforced while the body streams (an endless body stops near the limit, long before the timeout); an oversized response head; redirects; a server that never answers; the negotiated key exchange (table above); TLS 1.2 refused; certificates checked against the trust roots and against the host name (a certificate for `localhost` refused at `127.0.0.1`). An ignored test repeats the OpenSSL handshake |
| `tests/issuer.rs` | Tokens of `AccessTokenIssuer` through a layer with the default settings, and plain JWTs refused; a rotation end to end with `RemoteJwks` (the next key published before use needs no refetch, old tokens verify until they expire, the retired key is refused after one refetch); `ServeJwks` (feature `axum`): headers, body, `HEAD`, 405, sets it refuses to serve (no ML-DSA key, duplicate key IDs, 33 keys), every set it serves accepted by `RemoteJwks`, and a real connection with a query string |
| `tests/messages.rs` | Every rejection, key-set error and configuration error names the safe fix first; a setting that weakens a check appears only in a sentence that says "only"; an answer to a request never mentions switching a check off |
| `tests/testing.rs`, `tests/example_testing.rs` (features `testing`, `axum`) | Every `TestIssuer` helper gets the status and rejection it documents; every token is marked; expired tokens stay expired at the largest leeway; tokens of another `TestIssuer` are refused; the README example runs, and its copy above matches the file |
| `tests/axum.rs` (features `axum`, `fetch`) | `examples/axum_api.rs` through its router, with the JSON bodies of its refusals; the extractor without the layer (500 with the `server_error` body, the explanation in the response extensions); typed claims; nested layers, which must all accept |
| `tests/adapter_cases/` | No list of cases: the runner of the adapter kit's cases, read from `vectors/adapter-cases/cases.json` (the npm package's `adapterCases` as data, which the Go and Python middleware run too), with the keys made and the tokens signed when the tests run; each answer checked as the kit's `checkAdapter` checks it: status, `WWW-Authenticate`, `Retry-After`, `Cache-Control`, the JSON body, a refusal that says nothing about why and repeats nothing of the request, the code reported to `on_reject` once, the route run only with this request's token. `tests/adapters.rs`, `tests/grpc.rs` and `latticegate-actix`'s `tests/adapters.rs` run it |
| `tests/adapters.rs` (features `axum`, `testing`) | Every case of the kit through axum, served by `axum::serve` on a loopback socket and sent byte for byte by an HTTP/1.1 client, and the 36 that are header lines alone through `authenticate_values` |
| `tests/grpc.rs` (features `tonic`, `testing`) | The kit's 38 cases a gRPC client can send, through a real tonic server and client over a loopback socket, with `auth.grpc()` and with the interceptor (37: not the outage); binary `authorization-bin` metadata refused alone and next to a valid token; the interceptor refusing a `RemoteJwks`; the gRPC answer of each kind of refusal |
| Unit tests | Header syntax, URL rules and redaction, same-origin redirects, the locked cache decision against a fetch that completes in between, scope challenges that cannot be injected |
| `tests/exchange_cases.rs` (feature `exchange`) | The token-exchange cases shared with the npm package, `tests/exchange-cases/cases.json` (145 cases, 1,222 steps of which 1,220 are requests, the preset descriptions, 74 configuration mistakes and the table of restricting claims), made by `tests/exchange-cases/generate.mjs` from the TypeScript tests. The file holds no compact JWS: secret scanners, GitHub's and those of anyone who vendors this crate, would read a token whose `iss` is a real provider's as a leaked credential, so each token is stored in parts (its header and payload JSON texts and its signature, in the table `tokens`) and put back by the tests before a case runs. The cases cover algorithm confusion (HMAC keyed with the provider's public key in every encoding, `none`, other algorithms), the JOSE envelope, every provider's token kinds, claims and times, the exp cap, scopes, audiences, `map_claims` limits, restricting claims, actors, replay identifiers, key-set rules (weak, lying, private, small-order and off-curve keys), outages, and every way an HTTP request can be wrong |
| `tests/exchange.rs` (features `exchange`, `axum`) | The endpoint and `ServeJwks` mounted in axum, with an `AuthLayer` behind them; an endless body stopped near the limit; a body that never arrives; hooks that read the provider's claims; `on_error` with the request head; the provider's keys usable by no post-quantum verifier; seeded mutations of provider tokens |
| `tests/exchange_differential.rs` (feature `exchange`) | The shared cases plus seeded mutations (about 3,300 requests) answered by this crate and by the built npm package (`packages/latticegate/test/exchange-cases.ts`, run with Node.js): the outcomes must be equal. Skipped, with a note, without Node.js 23.6+ or the build, unless `LATTICEGATE_EXCHANGE_DIFFERENTIAL=require` (CI) |
| `tests/telemetry.rs` (feature `telemetry`) | Against a recording `metrics` recorder and `tracing` subscriber: the exact instruments, units, descriptions, spans, attribute keys and values, compared with `docs/telemetry.json` (the list the npm package's test reads); planted values (the token and its parts, every claim, the key ID, the key, a JWK Set URL with a query, the `Authorization` header, every error message) recorded nowhere; 10,000 made-up `alg` values all `other`; a recorder and a subscriber that panic change no answer; the migration verifier's classical token counted as accepted and classical |
| README | Every Rust block above is compiled as a doctest (with every feature), except the `TestIssuer` example, which runs as `tests/example_testing.rs` |

```sh
cargo test -p latticegate-tower --all-features
cargo test -p latticegate-tower
```

## Differences from the JavaScript kit

Every shared behaviour and every remaining difference is listed in
[Rust and TypeScript: the same behaviour](https://latticegate.dev/docs/concepts/parity).
For this crate:

- A `Timer` that goes back makes a cached set untrusted here and keeps a
  cool-down in progress; the kit, on the wall clock, fetches the set again
  and ends the cool-down within one cool-down of the step.
- A refetch that fails while the cached set is still current is not
  reported here (the kit calls `onError`); the requests it affects reach
  `on_reject` as usual.
- The token exchange: the differences are listed in the parity page (hooks
  `scopes_with` and `map_claims` are synchronous here, the HTTP endpoint is a
  Tower service rather than Fetch and Node.js handlers, and a few inputs that
  JavaScript and Rust read differently).
- `ServeJwks` answers 405 to methods other than `GET` and `HEAD`; the kit's
  `jwksResponse()` is a `Response` you return from the route you choose.
  The issuer's own differences from `createIssuer` are listed in the
  [`latticegate-jose` README](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose#issue-access-tokens).

## Not implemented

- Several issuers in one layer with remote keys (a caller-built
  `jose::Verifier` with several issuers works with `.verifier(..)`).
- DPoP (RFC 9449) sender-constrained tokens, mutual-TLS-bound tokens
  (RFC 8705), token introspection (RFC 7662).
- `Cache-Control` from the JWK Set response; the cache lifetime is fixed.
- Classical tokens in `AuthLayer`, even during a migration: use
  `latticegate-jose`'s migration verifier directly for that. (The token
  exchange accepts a provider's classical token only to mint a new ML-DSA
  token in exchange.)

## Licence

Apache-2.0 OR MIT.
