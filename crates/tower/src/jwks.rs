//! Serving an issuer's JWK Set at `/.well-known/jwks.json` (feature
//! `axum`).

use core::convert::Infallible;
use core::fmt;
use core::future::{Ready, ready};
use core::task::{Context, Poll};

use axum_core::body::Body;
use axum_core::response::Response;
use bytes::Bytes;
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Method, Request, StatusCode};
use latticegate_jose::JwkSet;
use tower_service::Service;

use crate::error::{invalid, sanitize};
use crate::{ConfigError, DEFAULT_MAX_BODY_LEN, DEFAULT_MAX_KEYS};

/// The `Cache-Control` of a JWK Set served by [`ServeJwks`]: public, five
/// minutes, the default cache lifetime of [`RemoteJwks`](crate::RemoteJwks)
/// and of the JavaScript kit's `createRemoteJwkSet`. The same value as
/// `jwksHeaders` of the npm module `latticegate/issuer`.
pub const JWKS_CACHE_CONTROL: &str = "public, max-age=300";

/// The `Content-Type` of a JWK Set served by [`ServeJwks`], as the npm
/// module `latticegate/issuer` sends it.
pub const JWKS_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// An axum route (a Tower service) that serves an issuer's public JWK Set,
/// for example the [`jwk_set`](latticegate_jose::AccessTokenIssuer::jwk_set)
/// of an [`AccessTokenIssuer`](latticegate_jose::AccessTokenIssuer), with
/// the headers of the TypeScript `jwksResponse()`:
/// `Content-Type: application/json; charset=utf-8`,
/// `Cache-Control: public, max-age=300` and
/// `X-Content-Type-Options: nosniff`.
///
/// `GET` and `HEAD` get the document (200); any other method gets 405
/// with `Allow: GET, HEAD`. The document is serialized once, when the
/// service is made, and shared by every response. A [`JwkSet`] holds public
/// keys only, so it cannot contain private key material, and
/// [`new`](Self::new) refuses a set that a [`RemoteJwks`](crate::RemoteJwks)
/// with its default limits, or a verifier built on it, would refuse, so
/// that a publisher cannot take its own verifiers down. After a key
/// rotation, build a new `ServeJwks` from the new issuer's set.
///
/// ```
/// use axum::Router;
/// use latticegate_tower::ServeJwks;
/// use latticegate_tower::jose::{AccessTokenIssuer, Algorithm, SigningKey};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let issuer = AccessTokenIssuer::builder()
///     .issuer("https://id.example.com")
///     .audience("orders-api")
///     .key(SigningKey::generate(Algorithm::MlDsa65)?)
///     .build()?;
/// let app: Router = Router::new()
///     .route_service("/.well-known/jwks.json", ServeJwks::new(&issuer.jwk_set())?);
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ServeJwks {
    document: Bytes,
}

impl ServeJwks {
    /// Serves `set` as a JWK Set document ([`JwkSet::to_json`]).
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`], saying what to change, when the set has no
    /// ML-DSA key, more than [`DEFAULT_MAX_KEYS`] keys, two keys with the
    /// same key ID, or a document longer than [`DEFAULT_MAX_BODY_LEN`]:
    /// each of these makes verifiers refuse the whole set. (Private or
    /// symmetric key material cannot be in a [`JwkSet`] at all.)
    pub fn new(set: &JwkSet) -> Result<Self, ConfigError> {
        let mut kids: Vec<&str> = Vec::new();
        for key in set.post_quantum_keys() {
            if kids.contains(&key.kid()) {
                return invalid(format!(
                    "two keys of the JWK Set have the key ID \"{}\", so verifiers would refuse \
                     the whole set; publish each key once, under its own key ID \
                     (AccessTokenIssuer::jwk_set does)",
                    sanitize(key.kid())
                ));
            }
            kids.push(key.kid());
        }
        if kids.is_empty() {
            return invalid(
                "the JWK Set has no ML-DSA key, so verifiers would refuse it; serve the issuer's \
                 set (AccessTokenIssuer::jwk_set), which always holds its signing key",
            );
        }
        if kids.len() > DEFAULT_MAX_KEYS {
            return invalid(format!(
                "the JWK Set has {} keys, more than the {DEFAULT_MAX_KEYS} a RemoteJwks accepts by \
                 default; publish only the current, next and recent previous keys, and drop keys \
                 whose tokens have expired",
                kids.len()
            ));
        }
        let document = set.to_json();
        if document.len() > DEFAULT_MAX_BODY_LEN {
            return invalid(format!(
                "the JWK Set document is {} bytes, more than the {DEFAULT_MAX_BODY_LEN} a \
                 RemoteJwks accepts by default; publish fewer keys",
                document.len()
            ));
        }
        Ok(Self {
            document: Bytes::from(document),
        })
    }

    /// The document this service answers `GET` with.
    #[must_use]
    pub fn document(&self) -> &str {
        // Built from a `String` in `new`, so always UTF-8.
        core::str::from_utf8(&self.document).unwrap_or_default()
    }

    fn respond(&self, method: &Method) -> Response {
        if method == Method::GET || method == Method::HEAD {
            // The whole body also for HEAD: the server sends only the
            // head, and its Content-Length is then the one GET would get.
            // A reference count, not a copy of the document.
            let mut response = Response::new(Body::from(self.document.clone()));
            let headers = response.headers_mut();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(JWKS_CONTENT_TYPE));
            headers.insert(CACHE_CONTROL, HeaderValue::from_static(JWKS_CACHE_CONTROL));
            headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            response
        } else {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            response
        }
    }
}

impl fmt::Debug for ServeJwks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServeJwks")
            .field("document_len", &self.document.len())
            .finish_non_exhaustive()
    }
}

impl<B> Service<Request<B>> for ServeJwks {
    type Response = Response;
    type Error = Infallible;
    type Future = Ready<Result<Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        ready(Ok(self.respond(request.method())))
    }
}
