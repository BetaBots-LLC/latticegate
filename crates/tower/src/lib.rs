//! Post-quantum bearer-token authentication for [Tower] services and
//! [axum]: one [`AuthLayer`] that reads `Authorization: Bearer <token>`,
//! verifies the token as an ML-DSA JWT ([RFC 9964]) with
//! [`latticegate-jose`](latticegate_jose), and either passes the request on
//! with the verified token in its extensions or answers 400, 401, 403 or
//! 503 itself, with the JSON body every latticegate middleware sends.
//!
//! **Status: experimental and unaudited.** The token verification is
//! `latticegate-jose`'s; neither crate has been reviewed by a third party,
//! and neither is FIPS 140-3 validated.
//!
//! # Protect a service
//!
//! ```
//! use latticegate_tower::jose::{Algorithm, Claims, SigningKey};
//! use latticegate_tower::{AuthLayer, VerifiedToken};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Normally the issuer's JWK Set: .jwks(RemoteJwks::new(url)?) (feature `fetch`).
//! let issuer_key = SigningKey::generate(Algorithm::MlDsa65)?;
//! let auth = AuthLayer::builder()
//!     .issuer("https://id.example.com")
//!     .audience("orders-api")
//!     .key(issuer_key.verifying_key())
//!     .build()?;
//!
//! // `auth` is a tower::Layer: Router::layer(auth), ServiceBuilder::layer(auth) ...
//! // Behind it, the verified token is in the request extensions:
//! fn subject(request: &http::Request<()>) -> Option<&str> {
//!     let token = request.extensions().get::<VerifiedToken>()?;
//!     token.claims.sub.as_deref()
//! }
//! # let _ = (auth, subject);
//! # Ok(())
//! # }
//! ```
//!
//! With the `axum` feature, handlers take [`Auth`] instead of reading the
//! extensions themselves. The crate README has the five-minute start, the
//! table of failures and HTTP answers, and what happens during a key
//! rotation.
//!
//! # Defaults you do not have to set
//!
//! * Algorithms: [`profile::PQ_WEB`](latticegate_jose::profile::PQ_WEB)
//!   (ML-DSA-65 and ML-DSA-44). Classical algorithms cannot be allowed.
//! * Issuer and audience are required (or an explicit
//!   [`any_audience`](AuthLayerBuilder::any_audience)); a configuration
//!   that contradicts itself does not build.
//! * Token type: `typ` must be `at+jwt` ([`DEFAULT_TYPE`], an OAuth access
//!   token, RFC 9068), so an ID token is not an access token.
//! * `exp` is required; 60 seconds of clock-skew leeway, at most 600.
//! * [`RemoteJwks`]: https only, one fetch shared by concurrent requests, a
//!   5-minute cache, at most one refetch every 30 seconds whatever the
//!   tokens say, a 5-second timeout, and size and key-count limits. When
//!   the keys cannot be fetched, every request is refused.
//!
//! # Features
//!
//! * `fetch`: [`HttpsFetcher`], the built-in HTTPS client for
//!   [`RemoteJwks`] (hyper over rustls with aws-lc-rs, TLS 1.3, offering
//!   the X25519MLKEM768 hybrid key exchange first). Without it, bring your
//!   own client through [`JwksFetcher`]; the crate then depends on no HTTP
//!   client and no TLS library.
//! * `axum`: the [`Auth`] extractor, and [`ServeJwks`], the route an
//!   issuer serves its JWK Set with.
//! * `testing`: [`TestIssuer`], tokens and a layer for testing protected
//!   routes without an identity provider. For `[dev-dependencies]` only.
//! * `exchange`: [`exchange`], the RFC 8693 token exchange: it verifies an
//!   identity provider's classical, quantum-vulnerable token (RS256, ES256
//!   or EdDSA, from Clerk, Auth0, Supabase Auth or any OpenID Connect
//!   provider) and mints a new, short-lived ML-DSA access token in exchange,
//!   with an endpoint for axum or any Tower stack. The provider's sign-in
//!   stays classical. The
//!   one place in this crate where a classical, quantum-vulnerable
//!   signature is accepted (ADR 0006); nothing signs with one. Needs Rust
//!   1.87.
//! * `telemetry`: metrics and spans for every verification and every JWK
//!   Set fetch, through the [`metrics`](https://docs.rs/metrics) and
//!   [`tracing`](https://docs.rs/tracing) facades ([`telemetry`]): a counter
//!   of verifications by outcome, algorithm, algorithm class and error code,
//!   a histogram of verification time, a counter of fetches, and a span for
//!   each, with the OpenTelemetry names the npm package uses. Attribute
//!   values come from closed sets only: never the token, a claim, a key or a
//!   message.
//! * `tonic`: gRPC with tonic 0.14 ([`GrpcAuthLayer`], [`AuthInterceptor`]):
//!   the same checks, with refusals answered as `UNAUTHENTICATED`,
//!   `PERMISSION_DENIED` or `UNAVAILABLE` and the stable error code in the
//!   metadata entry [`ERROR_CODE_METADATA`]. tonic without default features
//!   (no transport). The interceptor is for keys held in memory; with a
//!   remote JWK Set, use the layer ([`AuthLayer::grpc`]).
//!
//! # Other frameworks
//!
//! [`AuthLayer::authenticate_values`] is the framework-neutral form of the
//! layer: the `Authorization` header lines in, the [`VerifiedToken`] or the
//! [`Rejection`] (with [`Rejection::response`], [`Rejection::code`] and,
//! with `tonic`, [`Rejection::grpc_status`]) out. The actix-web adapter,
//! the crate `latticegate-actix`, is built on it.
//!
//! [Tower]: https://docs.rs/tower
//! [axum]: https://docs.rs/axum
//! [RFC 9964]: https://www.rfc-editor.org/rfc/rfc9964

#![forbid(unsafe_code)]

#[cfg(feature = "axum")]
mod axum;
mod bearer;
#[cfg(test)]
mod bearer_values;
mod error;
#[cfg(feature = "exchange")]
pub mod exchange;
#[cfg(feature = "fetch")]
mod fetch;
#[cfg(feature = "tonic")]
mod grpc;
#[cfg(feature = "axum")]
mod jwks;
mod layer;
mod observe;
mod rejection;
mod remote;
#[cfg(feature = "telemetry")]
pub mod telemetry;
#[cfg(feature = "testing")]
mod testing;
mod token;

/// The token library this crate builds on, re-exported so that one
/// dependency is enough: [`jose::profile`], [`jose::Claims`],
/// [`jose::Verifier`] and the rest.
pub use latticegate_jose as jose;

#[cfg(feature = "axum")]
pub use crate::axum::{Auth, MissingAuthLayer};
pub use crate::error::ConfigError;
#[cfg(feature = "fetch")]
pub use crate::fetch::{HttpsFetcher, MAX_RESPONSE_HEAD_LEN};
#[cfg(feature = "tonic")]
pub use crate::grpc::{AuthInterceptor, ERROR_CODE_METADATA, GrpcAuthLayer, GrpcAuthService};
#[cfg(feature = "axum")]
pub use crate::jwks::{JWKS_CACHE_CONTROL, JWKS_CONTENT_TYPE, ServeJwks};
pub use crate::layer::{AuthLayer, AuthLayerBuilder, AuthService, DEFAULT_TYPE, ResponseFuture};
pub use crate::rejection::{MalformedCredentials, Rejection, server_error_response};
pub use crate::remote::{
    BoxFuture, DEFAULT_CACHE_LIFETIME, DEFAULT_COOLDOWN, DEFAULT_MAX_BODY_LEN, DEFAULT_MAX_KEYS,
    DEFAULT_TIMEOUT, FetchError, JwksFetcher, KeySetError, MAX_CACHE_LIFETIME, MAX_COOLDOWN,
    MAX_REDIRECTS, MIN_COOLDOWN, RemoteJwks, RemoteJwksBuilder, Timer, TokioTimer,
};
#[cfg(feature = "testing")]
pub use crate::testing::TestIssuer;
pub use crate::token::{TEST_TOKEN_CLAIM, VerifiedToken};

/// Compiles the README examples as doctests (they need every feature).
#[cfg(all(
    doctest,
    feature = "axum",
    feature = "fetch",
    feature = "testing",
    feature = "exchange",
    feature = "telemetry",
    feature = "tonic"
))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
