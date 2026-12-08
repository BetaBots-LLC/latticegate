//! An axum API that accepts only post-quantum access tokens, and its issuer, on one port:
//! `GET /.well-known/jwks.json` publishes the issuer's public key, and `GET /api/orders` answers
//! only a valid ML-DSA token from that issuer with the scope `orders:read`, with its subject.
//! Every other request gets 400, 401, 403 or 503 from the layer, before the handler runs.
//!
//! `cargo run -- keygen` makes the development signing key, `cargo run` serves the API, and
//! `cargo run -q -- token` prints a token to call it with (README.md).

use std::{error::Error, io::Write as _};

use axum::{Json, Router, routing::get};
use latticegate_tower::jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};
use latticegate_tower::{Auth, AuthLayer, RemoteJwks, ServeJwks};
use serde_json::{Value, json};

const URL: &str = "http://localhost:3000";
const KEY_FILE: &str = ".latticegate/issuer.jwk";

/// The API: its routes behind the layer it is given (tests/orders.rs gives it a `TestIssuer`'s).
pub(crate) fn api(auth: AuthLayer) -> Router {
    Router::new().route("/api/orders", get(orders)).layer(auth)
}

async fn orders(Auth(token): Auth) -> Json<Value> {
    Json(json!({ "user": token.claims.sub }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    if std::env::args().nth(1).as_deref() == Some("keygen") {
        // Never overwrites a key; readable only by you. Kept out of git by .gitignore.
        std::fs::create_dir_all(".latticegate")?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(KEY_FILE).map_err(|error| {
            format!("{KEY_FILE}: {error}; it is kept: to make another key, delete it first")
        })?;
        let key = SigningKey::generate(Algorithm::MlDsa65)?;
        file.write_all(key.to_jwk().as_bytes())?;
        eprintln!(
            "wrote {KEY_FILE}: for development only; production keys live in a secret manager"
        );
        return Ok(());
    }
    // In production from your secret manager, as ISSUER_PRIVATE_JWK; in development from KEY_FILE.
    let private_jwk = match std::env::var("ISSUER_PRIVATE_JWK") {
        Ok(jwk) => jwk,
        Err(_) => std::fs::read_to_string(KEY_FILE)
            .map_err(|error| format!("{KEY_FILE}: {error}; make it with `cargo run -- keygen`"))?,
    };
    let issuer = AccessTokenIssuer::builder()
        .issuer(URL)
        .audience("orders-api")
        .key(SigningKey::from_jwk(&private_jwk)?)
        .build()?;
    if std::env::args().nth(1).as_deref() == Some("token") {
        // After a sign-in: a five-minute token for user-123 that grants orders:read.
        let token = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;
        println!("{token}");
        return Ok(());
    }

    let auth = AuthLayer::builder()
        .issuer(URL)
        .audience("orders-api")
        .require_scopes(["orders:read"])
        .jwks(RemoteJwks::new(&format!("{URL}/.well-known/jwks.json"))?)
        // Why a request was refused: for your log, never sent to the client.
        .on_reject(|rejection| eprintln!("refused: {rejection}"))
        .build()?;
    let app = Router::new()
        .route_service("/.well-known/jwks.json", ServeJwks::new(&issuer.jwk_set())?)
        .merge(api(auth));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    eprintln!("Listening on {URL}");
    axum::serve(listener, app).await?;
    Ok(())
}
