//! Post-quantum bearer-token authentication for [actix-web]: middleware,
//! [`AuthMiddleware`], that reads `Authorization: Bearer <token>`, verifies
//! the token as an ML-DSA JWT ([RFC 9964]) and either passes the request on
//! with the verified token or answers 400, 401, 403 or 503 itself, and an
//! extractor, [`Auth`], that hands it to your handler.
//!
//! It is an adapter over [`latticegate-tower`](latticegate_tower), the
//! crate of `AuthLayer`: the header reading, the checks and their order,
//! the answers, the error codes, the JWK Set cache and the telemetry are
//! that crate's, not a copy, so a request gets the same answer from either.
//!
//! **Status: experimental and unaudited.** The token verification is
//! `latticegate-jose`'s; none of these crates has been reviewed by a third
//! party, and none is FIPS 140-3 validated.
//!
//! # Protect a service
//!
//! ```
//! use actix_web::{App, web};
//! use latticegate_actix::jose::{Algorithm, SigningKey};
//! use latticegate_actix::{Auth, AuthMiddleware};
//!
//! async fn orders(Auth(token): Auth) -> String {
//!     format!("orders of {}", token.claims.sub.unwrap_or_default())
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Normally the issuer's JWK Set: .jwks(RemoteJwks::new(url)?) (feature `fetch`).
//! let issuer_key = SigningKey::generate(Algorithm::MlDsa65)?;
//! let auth = AuthMiddleware::builder()
//!     .issuer("https://id.example.com")
//!     .audience("orders-api")
//!     .key(issuer_key.verifying_key())
//!     .build()?;
//!
//! // In HttpServer::new(move || ...): every route of the scope behind it.
//! let app = App::new().service(web::scope("/api").wrap(auth.clone()).route("/orders", web::get().to(orders)));
//! # let _ = app;
//! # Ok(())
//! # }
//! ```
//!
//! The crate README has the five-minute start, the table of answers and the
//! extractor used without the middleware.
//!
//! # Features
//!
//! * `fetch`: `RemoteJwks::new` and `HttpsFetcher`, the built-in HTTPS
//!   client of `latticegate-tower` (hyper as an HTTP/1.1 client over rustls
//!   with aws-lc-rs, TLS 1.3, offering the X25519MLKEM768 hybrid key
//!   exchange first). Without it, bring your own client through
//!   [`JwksFetcher`], or use static keys; the crate then depends on no HTTP
//!   client and no TLS library.
//! * `testing`: `TestIssuer`, tokens and keys for testing protected routes
//!   without an identity provider. For `[dev-dependencies]` only.
//! * `telemetry`: metrics and spans of every verification and every JWK
//!   Set fetch, as `latticegate-tower` records them (module `telemetry`).
//! * `dit`: data-independent timing on AArch64 around signing.
//!
//! [actix-web]: https://docs.rs/actix-web
//! [RFC 9964]: https://www.rfc-editor.org/rfc/rfc9964

#![forbid(unsafe_code)]

mod extract;
mod middleware;

#[cfg(feature = "fetch")]
pub use latticegate_tower::HttpsFetcher;
#[cfg(feature = "testing")]
pub use latticegate_tower::TestIssuer;
pub use latticegate_tower::jose;
/// Metrics and spans (feature `telemetry`): `latticegate-tower`'s module.
#[cfg(feature = "telemetry")]
pub use latticegate_tower::telemetry;
pub use latticegate_tower::{
    AuthLayer, AuthLayerBuilder, BoxFuture, ConfigError, DEFAULT_TYPE, FetchError, JwksFetcher,
    KeySetError, MalformedCredentials, Rejection, RemoteJwks, RemoteJwksBuilder, TEST_TOKEN_CLAIM,
    Timer, TokioTimer, VerifiedToken,
};

pub use crate::extract::{Auth, MissingAuthMiddleware, Refusal};
pub use crate::middleware::{AuthMiddleware, AuthMiddlewareBuilder, AuthMiddlewareService};

/// Compiles the README examples as doctests (they need `fetch`).
#[cfg(all(doctest, feature = "fetch", feature = "testing"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
