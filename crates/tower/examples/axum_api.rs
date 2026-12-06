//! A complete protected API: `GET /orders` answers only requests that carry
//! a valid ML-DSA access token from the issuer; everything else gets 400,
//! 401, 403 or 503 from the layer, before the handler runs.
//!
//! The issuer here is the TanStack Start example of this repository
//! (`examples/tanstack-start-auth`, which serves its JWK Set on port 3030
//! and issues `at+jwt` tokens for `orders-api`). Start it, then:
//!
//! ```sh
//! cargo run -p latticegate-tower --example axum_api --features axum,fetch
//! curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:3040/orders
//! ```

use axum::{Router, routing::get};
use latticegate_tower::{Auth, AuthLayer, RemoteJwks};

/// The routes, behind the layer (`tests/axum.rs` calls this with test keys).
pub(crate) fn app(auth: AuthLayer) -> Router {
    Router::new().route("/orders", get(orders)).layer(auth)
}

async fn orders(Auth(token): Auth) -> String {
    let subject = token.claims.sub.as_deref().unwrap_or("unknown");
    format!("orders of {subject}, verified with {}\n", token.algorithm)
}

// The example's log is its standard error.
#[allow(clippy::print_stderr)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = AuthLayer::builder()
        .issuer("http://localhost:3030")
        .audience("orders-api")
        .jwks(RemoteJwks::new(
            "http://localhost:3030/.well-known/jwks.json",
        )?)
        // Why a request was refused, and what to do: for the log only.
        .on_reject(|rejection| eprintln!("refused: {rejection}"))
        .build()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3040").await?;
    axum::serve(listener, app(auth)).await?;
    Ok(())
}
