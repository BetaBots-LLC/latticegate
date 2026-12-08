//! The API of src/main.rs, tested with tokens from a `TestIssuer`: no key, no network.

// The server's own file. Its `main` and key handling are not used here.
#[allow(dead_code)]
#[path = "../src/main.rs"]
mod server;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use latticegate_tower::TestIssuer;
use latticegate_tower::jose::AccessClaims;
use tower::ServiceExt as _;

async fn get(app: &axum::Router, token: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri("/api/orders")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("a valid request");
    let response = app.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 16)
        .await
        .expect("the body");
    (status, String::from_utf8(body.to_vec()).expect("UTF-8"))
}

#[tokio::test]
async fn orders_need_a_valid_token_with_the_scope() {
    // The layer of src/main.rs, with the test issuer's key instead of the JWK Set URL.
    let issuer = TestIssuer::new("http://localhost:3000", "orders-api");
    let layer = issuer.layer_builder().require_scopes(["orders:read"]);
    let app = server::api(layer.build().expect("a valid layer"));
    let claims = AccessClaims::new("user-123").scope("orders:read");

    let ok = get(&app, &issuer.token(&claims)).await;
    assert_eq!(ok, (StatusCode::OK, r#"{"user":"user-123"}"#.to_owned()));
    let refused = [
        issuer.expired_token(&claims),
        issuer.wrong_audience_token(&claims),
        issuer.wrong_issuer_token(&claims),
        issuer.tampered_token(&claims),
    ];
    for token in refused {
        assert_eq!(get(&app, &token).await.0, StatusCode::UNAUTHORIZED);
    }
    let without_scope = issuer.token_without_scope(&claims, "orders:read");
    assert_eq!(get(&app, &without_scope).await.0, StatusCode::FORBIDDEN);
}
