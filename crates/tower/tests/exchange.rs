//! The token exchange where a case needs code rather than data (the data
//! cases are `exchange_cases.rs`, shared with the npm package): the endpoint
//! mounted in axum, request bodies that never end or never arrive, hooks
//! that read the provider's claims, the request head given to `on_error`,
//! the isolation of the provider's classical keys from every post-quantum
//! verifier, and seeded mutations of provider tokens.

mod exchange_support;

use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use bytes::Bytes;
use exchange_support::{build, builder, file};
use http::{Request, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt as _, Full};
use latticegate_tower::exchange::{
    ErrorCode, ExchangeOptions, MAX_EXCHANGE_BODY, TokenEndpoint, UPSTREAM_CLAIM,
};
use latticegate_tower::jose::{FixedClock, Issuer, JwkSet, Verifier, profile};
use latticegate_tower::{AuthLayer, ServeJwks, TokioTimer};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

/// The case named `name` of the shared file.
fn case(file: &Value, name: &str) -> Value {
    file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .clone()
}

const VALID_HTTP: &str = "HTTP: a valid request is answered as RFC 8693, Section 2.2.1 says";

fn form_body(file: &Value) -> String {
    case(file, VALID_HTTP)["steps"][1]["http"]["body"]
        .as_str()
        .expect("body")
        .to_owned()
}

#[tokio::test]
async fn the_endpoint_and_the_jwk_set_mounted_in_axum() {
    let file = file();
    let setup = case(&file, VALID_HTTP)["setup"].clone();
    let built = build(&file, &setup);
    let jwks = ServeJwks::new(&built.exchange.jwk_set()).expect("jwks");
    let edge = built.edge.clone();
    let exchange = Arc::new(built.exchange);
    let app: Router = Router::new()
        .route_service("/oauth/token", TokenEndpoint::new(Arc::clone(&exchange)))
        .route_service("/.well-known/jwks.json", jwks);
    let request = Request::post("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(form_body(&file)))
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("JSON");
    assert_eq!(body["token_type"], "Bearer");
    let token = body["access_token"].as_str().expect("token").to_owned();

    // A service behind the edge accepts the minted token with the default
    // settings of AuthLayer, and never the provider's.
    // The file's clock is in the past: the service verifies at that time.
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(edge).key_set(exchange.jwk_set()))
        .audience("orders-api")
        .require_type("at+jwt")
        .clock(FixedClock(file["now"].as_i64().expect("now")))
        .build()
        .expect("verifier");
    let layer = AuthLayer::builder()
        .verifier(verifier)
        .build()
        .expect("layer");
    let service = Router::new()
        .route("/orders", axum::routing::get(|| async { "orders" }))
        .layer(layer);
    let provider_token = form_body(&file)
        .split('&')
        .find_map(|pair| pair.strip_prefix("subject_token="))
        .expect("subject token")
        .to_owned();
    for (bearer, status) in [
        (token, StatusCode::OK),
        (provider_token, StatusCode::UNAUTHORIZED),
    ] {
        let request = Request::get("/orders")
            .header("authorization", format!("Bearer {bearer}"))
            .body(axum::body::Body::empty())
            .expect("request");
        let response = service.clone().oneshot(request).await.expect("infallible");
        assert_eq!(response.status(), status);
    }

    let get = Request::get("/oauth/token")
        .body(axum::body::Body::empty())
        .expect("request");
    let response = app.clone().oneshot(get).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers()["allow"], "POST");
    let keys = Request::get("/.well-known/jwks.json")
        .body(axum::body::Body::empty())
        .expect("request");
    let response = app.oneshot(keys).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
}

/// A body that sends 4096-byte frames without end, counting them.
struct Endless(Arc<AtomicUsize>);

impl Body for Endless {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.0.fetch_add(4096, Ordering::SeqCst);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'a'; 4096])))))
    }
}

/// A body that sends a few bytes, then nothing, ever.
struct Stalled(bool);

impl Body for Stalled {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.0 {
            Poll::Pending
        } else {
            self.0 = true;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"grant_type=")))))
        }
    }
}

#[tokio::test]
async fn a_body_over_the_limit_is_refused_without_reading_it_all() {
    let file = file();
    let built = build(&file, &case(&file, VALID_HTTP)["setup"]);
    let pulled = Arc::new(AtomicUsize::new(0));
    let request = Request::post("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Endless(Arc::clone(&pulled)))
        .expect("request");
    let response = built.exchange.handle(request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.body().contains("invalid_request"));
    assert!(pulled.load(Ordering::SeqCst) <= MAX_EXCHANGE_BODY + 3 * 4096);
}

#[tokio::test(start_paused = true)]
async fn a_body_that_never_arrives_is_refused_after_the_timeout() {
    let file = file();
    let (configured, ..) = builder(&file, &case(&file, VALID_HTTP)["setup"]);
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&reasons);
    let exchange = configured
        .timer(TokioTimer::new())
        .on_error(move |error, request| {
            assert_eq!(request.map(|parts| parts.uri.path()), Some("/oauth/token"));
            seen.lock().expect("lock").push(error.message().to_owned());
        })
        .build()
        .expect("exchange");
    let request = Request::post("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Stalled(false))
        .expect("request");
    let response = exchange.handle(request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(reasons.lock().expect("lock")[0].contains("did not arrive"));
}

#[tokio::test]
async fn hooks_read_the_provider_tokens_claims() {
    let file = file();
    // map_claims as a function of the claims (exchange.test.ts: "mapClaims adds claims").
    let source = case(&file, "mapClaims adds claims");
    let token = source["steps"][0]["exchange"]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let mut setup = source["setup"].clone();
    setup.as_object_mut().expect("setup").remove("mapClaims");
    let (first, ..) = builder(&file, &setup);
    let exchange = first
        .map_claims(|claims| {
            let org = claims
                .get("org_id")
                .cloned()
                .unwrap_or_else(|| json!("none"));
            let mut mapped = Map::new();
            mapped.insert("org".into(), org);
            mapped.insert("permissions".into(), json!(["read:orders"]));
            Ok::<_, String>(mapped)
        })
        .build()
        .expect("exchange");
    let minted = exchange
        .exchange(&token, &ExchangeOptions::new().audience("orders-api"))
        .await
        .expect("minted");
    let payload: Value = serde_json::from_slice(&exchange_support::unb64(
        minted.access_token.split('.').nth(1).expect("payload"),
    ))
    .expect("JSON");
    assert_eq!(payload["org"], "org_9");
    assert_eq!(payload["permissions"], json!(["read:orders"]));
    assert_eq!(payload[UPSTREAM_CLAIM]["alg"], "RS256");

    // map_claims sees act; the minted token carries only act.sub
    // (exchange-restrictions.test.ts: F2).
    let source = case(
        &file,
        "F2: a malformed act is refused; prior actors and may_act are not copied",
    );
    let nested = source["steps"][6]["exchange"]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let (second, ..) = builder(&file, &source["setup"]);
    let exchange = second
        .map_claims(|claims| {
            let mut mapped = Map::new();
            mapped.insert(
                "actorSeen".into(),
                claims
                    .get("act")
                    .and_then(|act| act.get("sub"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            Ok::<_, String>(mapped)
        })
        .build()
        .expect("exchange");
    let minted = exchange
        .exchange(&nested, &ExchangeOptions::new())
        .await
        .expect("minted");
    let payload: Value = serde_json::from_slice(&exchange_support::unb64(
        minted.access_token.split('.').nth(1).expect("payload"),
    ))
    .expect("JSON");
    assert_eq!(payload["act"], json!({ "sub": "agent_1" }));
    assert_eq!(payload["actorSeen"], "agent_1");
}

#[test]
fn the_providers_classical_keys_verify_nothing_post_quantum() {
    let file = file();
    // The provider's JWK Set holds no ML-DSA key, so a RemoteJwks of an
    // AuthLayer refuses it, and a JwkSet of it gives no key to a Verifier.
    let document = json!({ "keys": [file["keys"]["rsa"], file["keys"]["ec"]] }).to_string();
    let set = JwkSet::from_json(&document).expect("parsed, classical keys skipped");
    assert_eq!(set.post_quantum_keys().count(), 0);
    let layer = AuthLayer::builder()
        .issuer("https://clerk.example.com")
        .audience("orders-api")
        .key_set(set)
        .build();
    assert!(layer.is_err(), "a layer cannot be built on classical keys");
}

#[test]
fn debug_prints_no_key() {
    let file = file();
    let built = build(&file, &case(&file, VALID_HTTP)["setup"]);
    let shown = format!("{:?}", built.exchange);
    assert!(
        shown.contains("TokenExchange") && !shown.contains("priv") && !shown.contains("seed"),
        "{shown}"
    );
}

/// SplitMix64, for replayable mutations.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[tokio::test]
async fn mutated_provider_tokens_are_never_accepted_and_never_an_internal_error() {
    let file = file();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \t\"{}:,";
    let mut state = std::env::var("LATTICEGATE_FUZZ_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(7u64);
    let mut rounds = 0;
    for name in [
        "clerk: a valid token is exchanged for an ML-DSA access token",
        "auth0: a valid token is exchanged for an ML-DSA access token",
        "supabase: a valid token is exchanged for an ML-DSA access token",
    ] {
        let source = case(&file, name);
        let built = build(&file, &source["setup"]);
        let valid = source["steps"][0]["exchange"]["token"]
            .as_str()
            .expect("token")
            .to_owned();
        let signature = valid.rsplit('.').next().expect("signature").to_owned();
        for _ in 0..400 {
            let at = usize::try_from(next(&mut state) % valid.len() as u64).expect("index");
            let mutated = match next(&mut state) % 3 {
                0 => {
                    let mut bytes = valid.clone().into_bytes();
                    bytes[at] = alphabet
                        [usize::try_from(next(&mut state) % alphabet.len() as u64).expect("index")];
                    String::from_utf8(bytes).expect("ASCII")
                }
                1 => valid[..at].to_owned(),
                _ => format!("{valid}.{}", &valid[at..]),
            };
            if mutated == valid {
                continue;
            }
            rounds += 1;
            let error = built
                .exchange
                .exchange(&mutated, &ExchangeOptions::new().audience("orders-api"))
                .await
                .expect_err("a mutated token is refused");
            assert_ne!(error.code(), ErrorCode::Internal, "{mutated}");
            assert!(!error.message().contains(&signature[..40]), "{error}");
        }
    }
    assert!(rounds > 1000, "{rounds}");
}

#[tokio::test]
async fn a_full_body_with_a_query_still_reads_the_body_only() {
    let file = file();
    let built = build(&file, &case(&file, VALID_HTTP)["setup"]);
    let request = Request::post("/oauth/token?audience=admin-api&scope=orders%3Awrite")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from(form_body(&file))))
        .expect("request");
    let response = built.exchange.handle(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.body().contains("\"scope\""));
}

#[tokio::test]
async fn thousands_of_distinct_parameter_names_are_read_in_linear_time() {
    let file = file();
    let built = build(&file, &case(&file, VALID_HTTP)["setup"]);
    let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let names: Vec<String> = (0..6000)
        .map(|index: usize| {
            [index / 3844, (index / 62) % 62, index % 62]
                .iter()
                .map(|&digit| char::from(alphabet[digit]))
                .collect()
        })
        .collect();
    let body = names
        .iter()
        .map(|name| format!("{name}="))
        .collect::<Vec<_>>()
        .join("&");
    assert!(body.len() <= MAX_EXCHANGE_BODY, "{}", body.len());
    let request = Request::post("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from(body)))
        .expect("request");
    let started = std::time::Instant::now();
    let response = built.exchange.handle(request).await;
    let elapsed = started.elapsed();
    // No grant_type among them: refused, after every name was checked once.
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.body().contains("invalid_request"));
    assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
}

#[test]
fn an_exchanged_tokens_debug_does_not_print_the_token() {
    let file = file();
    let source = case(
        &file,
        "clerk: a valid token is exchanged for an ML-DSA access token",
    );
    let built = build(&file, &source["setup"]);
    let token = source["steps"][0]["exchange"]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let minted = runtime
        .block_on(
            built
                .exchange
                .exchange(&token, &ExchangeOptions::new().audience("orders-api")),
        )
        .expect("minted");
    let shown = format!("{minted:?}");
    assert!(!shown.contains(&minted.access_token), "{shown}");
    assert!(!shown.contains(minted.access_token.split('.').nth(2).expect("signature")));
    assert!(
        shown.contains("redacted") && shown.contains(&minted.subject),
        "{shown}"
    );
}

/// No floating point in the exchange: every number of a provider token is
/// read as decimal text and computed with integers.
#[test]
fn the_exchange_module_uses_no_floating_point_type() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/exchange");
    let mut checked = 0;
    for entry in std::fs::read_dir(&directory).expect("src/exchange") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|extension| extension == "rs") {
            let text = std::fs::read_to_string(&path).expect("source");
            let words = text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            let floats: Vec<&str> = words
                .filter(|word| {
                    matches!(*word, "f32" | "f64")
                        || word.contains("as_f64")
                        || word.contains("from_f64")
                })
                .collect();
            assert!(floats.is_empty(), "{}: {floats:?}", path.display());
            checked += 1;
        }
    }
    assert!(checked >= 7, "{checked}");
}
