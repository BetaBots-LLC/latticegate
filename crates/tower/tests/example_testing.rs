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
