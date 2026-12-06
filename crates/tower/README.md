# latticegate-tower

Protect an HTTP service with post-quantum bearer tokens: one Tower layer
that reads `Authorization: Bearer <token>`, verifies the token as an ML-DSA
JWT ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) against the
issuer's published keys, and lets the request through only if every check
passes. For axum, tonic-style stacks and plain hyper services. The token
checks are those of [`latticegate-jose`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose); this crate adds the HTTP
side and a remote JWK Set cache.

> [!warning] Status: experimental and unaudited
> Token verification is done by [`latticegate-jose`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose) on top of
> [`latticegate-mldsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa) (FIPS 204, tested against the NIST ACVP,
> Wycheproof and CCTV vectors). None of it has been reviewed by a third
> party, and none of it is FIPS 140-3 validated. See
> [docs/compliance.md](https://github.com/BetaBots-LLC/latticegate/blob/main/docs/compliance.md).

## Five-minute start

```toml
[dependencies]
latticegate-tower = { version = "0.1", features = ["axum", "fetch"] }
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

That is the whole configuration. The tokens must be OAuth access tokens
(`typ` header `at+jwt`, RFC 9068) signed by the issuer with ML-DSA. An
issuer built on `latticegate-jose` signs one with:

```rust
use latticegate_tower::jose::jws::Header;
use latticegate_tower::jose::{Algorithm, Claims, SigningKey};

fn access_token(key: &SigningKey) -> Result<String, latticegate_tower::jose::Error> {
    let claims = Claims::new("https://id.example.com", "user-123", "orders-api");
    key.sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)
}
# let key = SigningKey::generate(Algorithm::MlDsa65).expect("key");
# assert!(access_token(&key).is_ok());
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
runs it.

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
but success, with `Cache-Control: no-store`. The body is always empty; the
reason goes to `on_reject`.

| Situation | Status | Headers | `Rejection` |
| --- | --- | --- | --- |
| No `Authorization` header | 401 | `WWW-Authenticate: Bearer` | `MissingCredentials` |
| Another scheme (`Basic`, `DPoP` …) | 401 | `WWW-Authenticate: Bearer` | `OtherScheme` |
| Two `Authorization` headers, an empty token, whitespace or a character outside `b64token` in the token, non-ASCII bytes | 400 | `WWW-Authenticate: Bearer error="invalid_request"` | `MalformedCredentials(..)` |
| Malformed or oversized token, bad signature, unknown key, wrong issuer, audience or `typ`, expired, not yet valid, classical algorithm or `none`, claims that do not fit your type | 401 | `WWW-Authenticate: Bearer error="invalid_token"` | `InvalidToken(jose::Error)` |
| Valid token without a required scope | 403 | `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"` | `InsufficientScope { missing, .. }` |
| The issuer's keys cannot be fetched or used, or the cached copy expired and cannot be refreshed | 503 | `Retry-After: <seconds>` (see below) | `KeysUnavailable { error, .. }` |
| `Auth` extractor in a route without the layer | 500, empty body | — | `MissingAuthLayer` in the response extensions, for your logs; a server bug, never a client's |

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
and response body (the response body must implement `Default`, as
`axum::body::Body`, `http_body_util::Full` and `Empty` do). Behind it, the
verified token is in the request extensions:

```rust
use std::convert::Infallible;

use http::{Request, Response};
use latticegate_tower::jose::jws::Header;
use latticegate_tower::jose::{Algorithm, Claims, SigningKey};
use latticegate_tower::{AuthLayer, VerifiedToken};
use tower::{ServiceBuilder, ServiceExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The issuer's key; usually .jwks(RemoteJwks::new(url)?) instead of .key(..).
    let issuer = SigningKey::generate(Algorithm::MlDsa65)?;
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

    let claims = Claims::new("https://id.example.com", "user-123", "orders-api");
    let token = issuer.sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)?;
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

## Key rotation and what happens during it

`RemoteJwks` behaves like `createRemoteJwkSet` of the JavaScript kit
([`latticegate/jwks`](https://github.com/BetaBots-LLC/latticegate/blob/main/packages/latticegate/README.md#auth-kit-reference)),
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
| A `Timer` that goes back in time | the cached set is not trusted until the clock passes its fetch time again; a cool-down in progress still holds | a broken clock cannot extend trust or open the way to a burst of fetches (the JavaScript kit, on the wall clock, keeps using the set) |
| URL | https only; http only to `localhost`, `127.0.0.0/8` or `::1`, or with `danger_allow_http()` | anyone on the path could replace the keys |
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

`HttpsFetcher` is one HTTP/1.1 `GET` with hyper 1 over rustls 0.23.48 with
its aws-lc-rs provider (aws-lc-rs 1.19.0, aws-lc-sys 0.47.0), TLS 1.3 only,
with the operating system's root certificates (`rustls-native-certs`), or
only the roots you pass to `HttpsFetcher::with_root_certificates_pem`.

Its ClientHello lists the groups X25519MLKEM768, P-384, X25519, P-256 in
that order and sends key shares for X25519MLKEM768 and X25519. Checked by
`tests/fetch.rs` against rustls servers, and against OpenSSL `s_server`
(3.6.5 on 2026-12-05) by a test that needs `openssl` on the PATH:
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
| `fetch` | off | `HttpsFetcher` and `RemoteJwks::new`: hyper 1 (HTTP/1.1 client), rustls 0.23.48 with aws-lc-rs, tokio-rustls, rustls-native-certs. Without it the crate pulls in no HTTP client and no TLS library; give `RemoteJwks` a `JwksFetcher`, or use static keys. |
| `axum` | off | The `Auth` extractor, through axum-core 0.5 (axum 0.8). |

Always present: `latticegate-jose`, `http`, `tower-layer`/`tower-service`,
`serde_json`, `futures-util` (one shared fetch), `arc-swap` (the current
verifier, swapped atomically), `pin-project-lite`, and `tokio` with the
`time` and `rt` features only (the default fetch timeout timer, and running
a JWK Set fetch on the current runtime so that it completes even when every
request waiting for it is dropped; on another executor, with your own
`Timer` and `JwksFetcher`, the waiting requests drive the fetch instead).

## Minimum Rust version

1.85, with every feature (`cargo +1.85.0 check -p latticegate-tower --lib`
with no feature, `fetch`, `axum`, and all of them). The default `Timer`
needs a Tokio runtime with its timer enabled, as `#[tokio::main]` sets up;
without one, see [Key rotation](#key-rotation-and-what-happens-during-it).

## Testing

| Suite | What it checks |
| --- | --- |
| `tests/header.rs` | No header, other schemes, `bearer`/`BEARER`, extra spaces, two headers, empty tokens, whitespace and non-`b64token` characters, non-ASCII and non-UTF-8 bytes, a token in the query string, 100 KB values; the service is never called |
| `tests/verify.rs` | Tampered tokens, wrong audience and issuer, expiry, `typ` `at+jwt` by default (ID-token-like and untyped JWTs refused, with a reason that says what to do), `require_type`, `any_type`, classical algorithms and `none`, the default and CNSA2 allow-lists, scopes (403, and a non-string `scope`), typed claims, a caller-built verifier, static JWK Sets, every configuration that must not build, `poll_ready` forwarding with a service whose readiness belongs to the instance, other body types, a `VerifiedToken` planted by an outer layer |
| `tests/remote.rs` | With a fake client and clock: 20 concurrent cold requests make 1 fetch; forged key-ID floods right after a routine fetch, inside and after the cool-down; a rotation right after a routine fetch picked up at once, a second one within the cool-down picked up after it; early refresh (one request waits, the others do not; a failed one keeps the set and is retried after the cool-down); the cache lifetime to the nanosecond; failing fetches rate-limited with `Retry-After` and no detail in the body; a hanging fetch timed out and cancelled; a panicking fetcher or timer; a fetch that outlives the request that started it; valid tokens not waiting for a refetch, and holding no capacity of a `ConcurrencyLimit(1)` service; a set the verifier refuses (duplicate key ID) neither installed nor blocking recovery; an expired cache that cannot be refreshed fails closed; a timer that goes back; no Tokio runtime, and another executor; oversized, malformed, duplicate-member, private-key, symmetric-key, too-many-keys and classical-only documents; non-200 answers; same-origin redirects; URL, limit and cap checks; URLs redacted in `Debug` and errors |
| `tests/random.rs` | 6000 seeded random `Authorization` values and token mutations: no panic, no success, the service never called |
| `tests/fetch.rs` (feature `fetch`) | The built-in client against in-process HTTP and TLS servers: caching; the body limit enforced while the body streams (an endless body stops near the limit, long before the timeout); an oversized response head; redirects; a server that never answers; the negotiated key exchange (table above); TLS 1.2 refused; certificates checked against the trust roots and against the host name (a certificate for `localhost` refused at `127.0.0.1`). An ignored test repeats the OpenSSL handshake |
| `tests/axum.rs` (features `axum`, `fetch`) | `examples/axum_api.rs` through its router; the extractor without the layer (500, empty body, the explanation in the response extensions); typed claims |
| Unit tests | Header syntax, URL rules and redaction, same-origin redirects, the locked cache decision against a fetch that completes in between, scope challenges that cannot be injected |
| README | Every Rust block above is compiled as a doctest |

```sh
cargo test -p latticegate-tower --all-features
cargo test -p latticegate-tower
```

## Differences from the JavaScript kit

- A `Timer` that goes back makes a cached set untrusted here; the kit, on
  the wall clock, keeps using it.
- A refetch that fails while the cached set is still current is not
  reported here (the kit calls `onError`); the requests it affects reach
  `on_reject` as usual.
- Bodies: refusals here have an empty body; the kit's carry a short JSON
  problem.

## Not implemented

- Several issuers in one layer with remote keys (a caller-built
  `jose::Verifier` with several issuers works with `.verifier(..)`).
- DPoP (RFC 9449) sender-constrained tokens, mutual-TLS-bound tokens
  (RFC 8705), token introspection (RFC 7662).
- `Cache-Control` from the JWK Set response; the cache lifetime is fixed.
- Classical tokens, even during a migration: use `latticegate-jose`'s
  migration verifier directly for that.

## Licence

Apache-2.0 OR MIT.
