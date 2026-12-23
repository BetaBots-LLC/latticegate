//! The axum extractor and the example API (`examples/axum_api.rs`),
//! exercised through `Router` without a socket.

#![cfg(all(feature = "axum", feature = "fetch"))]

mod common;

#[allow(dead_code)]
#[path = "../examples/axum_api.rs"]
mod axum_api;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::routing::get;
use common::{AUDIENCE, ISSUER, issuer_key, sign_typed, valid_token};
use http::{Request, StatusCode};
use latticegate_tower::jose::Claims;
use latticegate_tower::{Auth, AuthLayer, MissingAuthLayer};
use serde::Deserialize;
use tower::ServiceExt as _;

fn get_with(path: &str, token: Option<&str>) -> Request<Body> {
    let mut request = Request::builder().uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    request.body(Body::empty()).expect("request")
}

async fn body(response: axum::response::Response) -> String {
    let bytes = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

/// The example's layer settings, with the issuer's key given directly.
fn example_layer() -> AuthLayer {
    AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(issuer_key().verifying_key())
        .build()
        .expect("build")
}

#[tokio::test]
async fn the_example_api_serves_valid_tokens_only() {
    let app = axum_api::app(example_layer());
    let token = sign_typed(&issuer_key(), "at+jwt", &common::claims());
    let response = app
        .clone()
        .oneshot(get_with("/orders", Some(&token)))
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body(response).await,
        "orders of user-123, verified with ML-DSA-65\n"
    );

    for (token, status, json) in [
        (
            None,
            StatusCode::UNAUTHORIZED,
            r#"{"error":"unauthorized","message":"Authentication required."}"#,
        ),
        (
            Some(sign_typed(&issuer_key(), "JWT", &common::claims())),
            StatusCode::UNAUTHORIZED,
            r#"{"error":"invalid_token","message":"The access token is not valid."}"#,
        ), // an ID-token-like JWT, not an access token
        (
            Some("not a token".to_owned()),
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_request","message":"Bad request."}"#,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(get_with("/orders", token.as_deref()))
            .await
            .expect("infallible");
        assert_eq!(response.status(), status);
        assert!(response.headers().contains_key("www-authenticate"));
        assert_eq!(
            response.headers()["content-type"],
            "application/json; charset=utf-8"
        );
        // The kit's body, which never says why.
        assert_eq!(body(response).await, json);
    }
}

#[tokio::test]
async fn the_extractor_without_the_layer_is_a_500_that_says_what_to_add() {
    async fn handler(Auth(token): Auth) -> String {
        token.claims.sub.unwrap_or_default()
    }
    let app: Router = Router::new().route("/orders", get(handler));
    let response = app
        .oneshot(get_with("/orders", Some(&valid_token())))
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    // The explanation is for the server's logs, not for the client.
    let error = *response
        .extensions()
        .get::<MissingAuthLayer>()
        .expect("the error, for a logging layer");
    assert_eq!(response.headers()["cache-control"], "no-store");
    // The body of every latticegate middleware, which says nothing of it.
    assert_eq!(
        body(response).await,
        r#"{"error":"server_error","message":"Internal error."}"#
    );
    let explanation = error.to_string();
    assert!(explanation.contains("no AuthLayer"), "{explanation}");
    assert!(explanation.contains(".layer("), "{explanation}");
}

#[derive(Clone, Debug, Deserialize)]
struct TenantClaims {
    sub: String,
    tenant: String,
}

#[tokio::test]
async fn typed_claims_reach_the_handler() {
    async fn handler(Auth(token): Auth<TenantClaims>) -> String {
        format!("{}@{}", token.claims.sub, token.claims.tenant)
    }
    async fn plain(Auth(token): Auth) -> String {
        token.claims.sub.unwrap_or_default()
    }
    let layer = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(issuer_key().verifying_key())
        .claims::<TenantClaims>()
        .build()
        .expect("build");
    let app = Router::new()
        .route("/typed", get(handler))
        .route("/plain", get(plain))
        .layer(layer);
    let token = common::sign(&issuer_key(), &common::claims().with("tenant", "acme"));
    let response = app
        .clone()
        .oneshot(get_with("/typed", Some(&token)))
        .await
        .expect("infallible");
    assert_eq!(body(response).await, "user-123@acme");
    // A handler asking for another claims type than the layer's is a
    // configuration error, reported as such.
    let response = app
        .oneshot(get_with("/plain", Some(&token)))
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error = *response
        .extensions()
        .get::<MissingAuthLayer>()
        .expect("the error");
    assert!(error.to_string().contains(std::any::type_name::<Claims>()));
    assert_eq!(
        body(response).await,
        r#"{"error":"server_error","message":"Internal error."}"#
    );
}

#[tokio::test]
async fn deref_gives_the_token() {
    async fn handler(auth: Auth) -> String {
        format!("{} {}", auth.algorithm, auth.post_quantum)
    }
    let app = Router::new()
        .route("/", get(handler))
        .layer(example_layer());
    let token = sign_typed(&issuer_key(), "at+jwt", &common::claims());
    let response = app.oneshot(get_with("/", Some(&token))).await.expect("ok");
    assert_eq!(body(response).await, "ML-DSA-65 true");
}

/// Nested layers: each checks the request, so a stricter one inside or
/// outside is never skipped, and `Auth` hands over the innermost one's
/// token. (The extractor has no configuration of its own to skip, unlike
/// latticegate-actix's, which can also verify by itself.)
#[tokio::test]
async fn nested_layers_must_all_accept() {
    let strict = || {
        AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .require_scopes(["admin"])
            .key(issuer_key().verifying_key())
            .build()
            .expect("build")
    };
    async fn handler(Auth(_): Auth) -> &'static str {
        "reached"
    }
    let route = || Router::new().route("/admin", get(handler));
    for (name, app) in [
        (
            "strict inside",
            Router::new()
                .merge(route().layer(strict()))
                .layer(example_layer()),
        ),
        (
            "strict outside",
            Router::new()
                .merge(route().layer(example_layer()))
                .layer(strict()),
        ),
    ] {
        let token = valid_token();
        let response = app
            .oneshot(get_with("/admin", Some(&token)))
            .await
            .expect("infallible");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
    }
}
