//! `TestIssuer` (feature `testing`): each helper gets the answer and the
//! rejection it documents, through an axum router as an application test
//! would send it, and every token is marked as a test token.

#![cfg(all(feature = "testing", feature = "axum"))]

mod common;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::routing::get;
use common::Rejections;
use http::{Request, StatusCode};
use latticegate_tower::jose::jws::Header;
use latticegate_tower::jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Clock as _, Error as JoseError, Issuer,
    MAX_LEEWAY_SECS, SigningKey, SystemClock, Verifier, profile,
};
use latticegate_tower::{Auth, AuthLayer, Rejection, TEST_TOKEN_CLAIM, TestIssuer};
use tower::ServiceExt as _;

const ISSUER: &str = "https://id.example.com";
const AUDIENCE: &str = "orders-api";

async fn orders(Auth(token): Auth) -> String {
    let marked = token.claims.extra.get(TEST_TOKEN_CLAIM) == Some(&true.into());
    format!("{} {marked}", token.claims.sub.unwrap_or_default())
}

fn app(layer: AuthLayer) -> Router {
    Router::new().route("/orders", get(orders)).layer(layer)
}

async fn call(app: &Router, token: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri("/orders")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("UTF-8"))
}

fn claims() -> AccessClaims {
    AccessClaims::new("user-123").scope("orders:read orders:write")
}

/// The JSON claims of a token, decoded without verifying anything.
fn payload(token: &str) -> serde_json::Value {
    let part = token.split('.').nth(1).expect("three parts");
    let mut bits: u32 = 0;
    let mut count = 0;
    let mut bytes = Vec::new();
    for c in part.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("not base64url"),
        };
        bits = ((bits << 6) | u32::from(value)) & 0xffff;
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from((bits >> count) & 0xff).expect("a byte"));
        }
    }
    serde_json::from_slice(&bytes).expect("JSON")
}

#[tokio::test]
async fn each_helper_gets_the_answer_it_documents() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    let rejections = Rejections::default();
    let app = app(issuer
        .layer_builder()
        .require_scopes(["orders:read"])
        .on_reject(rejections.hook())
        .build()
        .expect("layer"));

    assert_eq!(
        call(&app, &issuer.token(&claims())).await,
        (StatusCode::OK, "user-123 true".to_owned())
    );

    let refused = [
        (issuer.expired_token(&claims()), StatusCode::UNAUTHORIZED),
        (
            issuer.wrong_audience_token(&claims()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            issuer.wrong_issuer_token(&claims()),
            StatusCode::UNAUTHORIZED,
        ),
        (issuer.tampered_token(&claims()), StatusCode::UNAUTHORIZED),
        (
            issuer.token_without_scope(&claims(), "orders:read"),
            StatusCode::FORBIDDEN,
        ),
    ];
    let mut reasons = Vec::new();
    for (token, status) in refused {
        let (got, body) = call(&app, &token).await;
        assert_eq!(got, status);
        // The refusal's fixed JSON body: it never says why.
        assert_eq!(body, rejections.last().body());
        reasons.push(rejections.last());
    }
    assert!(matches!(
        reasons[0],
        Rejection::InvalidToken(JoseError::Expired { .. })
    ));
    assert!(matches!(
        reasons[1],
        Rejection::InvalidToken(JoseError::AudienceMismatch)
    ));
    assert!(matches!(
        reasons[2],
        Rejection::InvalidToken(JoseError::UnknownIssuer { .. })
    ));
    assert!(matches!(
        reasons[3],
        Rejection::InvalidToken(JoseError::InvalidSignature)
    ));
    match &reasons[4] {
        Rejection::InsufficientScope { missing, .. } => assert_eq!(missing, &["orders:read"]),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_default_layer_accepts_its_own_tokens_only() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    let app = app(issuer.layer());
    assert_eq!(call(&app, &issuer.token(&claims())).await.0, StatusCode::OK);
    // Without required scopes, a token without the scope is still valid.
    assert_eq!(
        call(&app, &issuer.token_without_scope(&claims(), "orders:read"))
            .await
            .0,
        StatusCode::OK
    );
    // Another test issuer with the same names has another key.
    let other = TestIssuer::new(ISSUER, AUDIENCE);
    assert_eq!(
        call(&app, &other.token(&claims())).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(issuer.verifying_key(), other.verifying_key());
    assert_eq!(issuer.jwk_set().len(), 1);
}

#[tokio::test]
async fn expired_tokens_are_expired_whatever_the_leeway() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    let app = app(issuer
        .layer_builder()
        .leeway(MAX_LEEWAY_SECS)
        .build()
        .expect("layer"));
    assert_eq!(
        call(&app, &issuer.expired_token(&claims())).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn every_token_is_marked_and_carries_the_claims() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    assert_eq!((issuer.issuer(), issuer.audience()), (ISSUER, AUDIENCE));
    let tokens = [
        issuer.token(&claims()),
        issuer.expired_token(&claims()),
        issuer.wrong_audience_token(&claims()),
        issuer.wrong_issuer_token(&claims()),
        issuer.tampered_token(&claims()),
        issuer.token_without_scope(&claims(), "orders:read"),
    ];
    for token in &tokens {
        let claims = payload(token);
        assert_eq!(claims[TEST_TOKEN_CLAIM], true, "{claims}");
        assert!(claims["jti"].is_string(), "{claims}");
    }
    let valid = payload(&tokens[0]);
    assert_eq!(valid["iss"], ISSUER);
    assert_eq!(valid["aud"], AUDIENCE);
    assert_eq!(valid["sub"], "user-123");
    assert_eq!(valid["scope"], "orders:read orders:write");
    assert!(payload(&tokens[2])["aud"] != AUDIENCE);
    assert!(payload(&tokens[3])["iss"] != ISSUER);
    assert_eq!(payload(&tokens[4])["sub"], "admin");
    assert_eq!(payload(&tokens[5])["scope"], "orders:write");
    let only = AccessClaims::new("u").scope("orders:read");
    assert!(
        payload(&issuer.token_without_scope(&only, "orders:read"))
            .get("scope")
            .is_none()
    );
    let expired = payload(&tokens[1]);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("fits");
    assert!(expired["exp"].as_i64().expect("exp") + MAX_LEEWAY_SECS < now);
}

#[test]
fn names_that_collide_with_the_wrong_ones_still_differ() {
    let issuer = TestIssuer::new("https://other-issuer.invalid", "other-api.invalid");
    let claims = AccessClaims::new("admin");
    assert_ne!(
        payload(&issuer.wrong_issuer_token(&claims))["iss"],
        issuer.issuer()
    );
    assert_ne!(
        payload(&issuer.wrong_audience_token(&claims))["aud"],
        issuer.audience()
    );
    // Tampering changes the subject even when it already is "admin".
    assert_eq!(payload(&issuer.tampered_token(&claims))["sub"], "root");
}

#[test]
#[should_panic(expected = "set by the issuer")]
fn claims_the_issuer_owns_panic_with_the_reason() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    let _ = issuer.token(&AccessClaims::new("u").with("exp", 1));
}

#[test]
#[should_panic(expected = "audience is empty")]
fn an_empty_audience_panics_with_the_reason() {
    let _ = TestIssuer::new(ISSUER, "");
}

/// The README shows `tests/example_testing.rs` verbatim, so that what a
/// reader copies is the file that runs.
#[test]
fn the_readme_example_is_the_tested_file() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let readme = std::fs::read_to_string(format!("{dir}/README.md")).expect("README");
    let file = std::fs::read_to_string(format!("{dir}/tests/example_testing.rs")).expect("file");
    let marker = "<!-- tested: tests/example_testing.rs -->\n```rust,ignore\n";
    let start = readme.find(marker).expect("the marker in the README") + marker.len();
    let end = start
        + readme[start..]
            .find("\n```\n")
            .expect("the end of the block")
        + 1;
    assert_eq!(&readme[start..end], file);
}

#[test]
fn token_without_scope_removes_every_named_scope() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    let claims = AccessClaims::new("u").scope("a b c orders:read");
    for (removed, left) in [
        ("a", Some("b c orders:read")),
        ("a b", Some("c orders:read")),
        ("orders:read c", Some("a b")),
        ("a b c orders:read", None),
        ("not-granted", Some("a b c orders:read")),
    ] {
        let scope = payload(&issuer.token_without_scope(&claims, removed))
            .get("scope")
            .cloned();
        assert_eq!(scope, left.map(serde_json::Value::from), "{removed}");
        if let Some(Some(granted)) = scope.as_ref().map(serde_json::Value::as_str) {
            for one in removed.split(' ') {
                assert!(
                    !granted.split(' ').any(|g| g == one),
                    "{removed}: {granted}"
                );
            }
        }
    }
}

#[test]
#[should_panic(expected = "not one or more scopes separated by single spaces")]
fn token_without_scope_refuses_what_is_not_scopes() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    let _ = issuer.token_without_scope(&claims(), "orders:read  orders:write");
}

#[test]
fn token_without_scope_refuses_every_malformed_argument() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    for bad in ["", " ", "a  b", " a", "a ", "a\"b", "a\\b", "caf\u{e9}"] {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            issuer.token_without_scope(&claims(), bad)
        }));
        assert!(outcome.is_err(), "{bad:?}");
    }
}

/// Defence in depth: a layer that was not built by a TestIssuer refuses a
/// marked token, even one signed by a key it trusts.
#[tokio::test]
async fn marked_tokens_are_refused_by_every_other_layer() {
    let issuer = TestIssuer::new(ISSUER, AUDIENCE);
    let token = issuer.token(&claims());
    let rejections = Rejections::default();
    let trusting_by_mistake = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(issuer.verifying_key())
        .on_reject(rejections.hook())
        .build()
        .expect("layer");
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(ISSUER).key(issuer.verifying_key()))
        .audience(AUDIENCE)
        .build()
        .expect("verifier");
    let through_a_verifier = AuthLayer::builder()
        .verifier(verifier)
        .on_reject(rejections.hook())
        .build()
        .expect("layer");
    for layer in [trusting_by_mistake, through_a_verifier] {
        let request = Request::builder()
            .uri("/orders")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        let response = app(layer).oneshot(request).await.expect("infallible");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()["www-authenticate"],
            r#"Bearer error="invalid_token""#
        );
        let rejection = rejections.last();
        assert!(matches!(rejection, Rejection::TestToken), "{rejection:?}");
        let text = rejection.to_string();
        assert!(text.contains("test token"), "{text}");
        assert!(text.contains("remove it"), "{text}");
    }
    // The test issuer's own layers accept it, with any claims type.
    assert_eq!(call(&app(issuer.layer()), &token).await.0, StatusCode::OK);
    let typed = issuer
        .layer_builder()
        .claims::<serde_json::Value>()
        .build()
        .expect("layer");
    let request = Request::builder()
        .uri("/")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let typed_app = Router::new()
        .route("/", get(|Auth(_): Auth<serde_json::Value>| async { "ok" }))
        .layer(typed);
    let response = typed_app.oneshot(request).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
}

/// The rule is the claim's presence, whatever its value and whoever signed.
#[tokio::test]
async fn the_marker_claim_is_refused_whatever_its_value() {
    let key = SigningKey::generate(Algorithm::MlDsa65).expect("key");
    let layer = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(key.verifying_key())
        .build()
        .expect("layer");
    // An issuer refuses to put the marker into a token itself (see
    // latticegate-jose), so these tokens are signed with the low-level call,
    // as an attacker holding a trusted key or a careless caller would.
    let now = SystemClock.now();
    let hand_signed = |marker: Option<serde_json::Value>| {
        let mut claims = serde_json::json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": "u", "iat": now, "exp": now + 300, "jti": "j",
        });
        if let Some(marker) = marker {
            claims[TEST_TOKEN_CLAIM] = marker;
        }
        key.sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)
            .expect("sign")
    };
    let app = app(layer);
    for value in [
        serde_json::json!(true),
        serde_json::json!(false),
        serde_json::json!(null),
        serde_json::json!("no"),
    ] {
        assert_eq!(
            call(&app, &hand_signed(Some(value.clone()))).await.0,
            StatusCode::UNAUTHORIZED,
            "{value}"
        );
    }
    assert_eq!(call(&app, &hand_signed(None)).await.0, StatusCode::OK);

    // And a real issuer cannot be made to mint one.
    let real = AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(SigningKey::generate(Algorithm::MlDsa65).expect("key"))
        .build()
        .expect("issuer");
    assert!(
        real.sign(&AccessClaims::new("u").with(TEST_TOKEN_CLAIM, true))
            .is_err()
    );
}
