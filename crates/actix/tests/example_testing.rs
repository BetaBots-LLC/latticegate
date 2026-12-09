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
