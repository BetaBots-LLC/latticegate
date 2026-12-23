//! The middleware, its builder and its service.

use core::fmt;
use core::future::{Future, Ready, ready};
use core::pin::Pin;
use std::rc::Rc;

use actix_web::body::{BoxBody, EitherBody, MessageBody};
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready};
use actix_web::http::StatusCode;
use actix_web::http::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use actix_web::{Error, HttpMessage as _, HttpResponse};
use latticegate_tower::jose::{Algorithm, Claims, JwkSet, Verifier, VerifyingKey};
use latticegate_tower::{
    AuthLayer, AuthLayerBuilder, ConfigError, Rejection, RemoteJwks, VerifiedToken,
};
use serde::de::DeserializeOwned;

use crate::extract::Verified;

type LocalBoxFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// actix-web middleware that admits only requests with a valid post-quantum
/// bearer token: the checks and answers of
/// [`AuthLayer`](latticegate_tower::AuthLayer), as an actix
/// [`Transform`].
///
/// For each request it reads `Authorization: Bearer <token>`, verifies the
/// token (signature, algorithm allow-list, issuer, audience, expiry, `typ`
/// `at+jwt`), checks the required scopes, then either puts the verified
/// token into the request extensions, where the [`Auth`](crate::Auth)
/// extractor finds it, and calls the next service, or answers itself
/// without calling it, before anything reads the request body:
///
/// | Situation | Status | Headers |
/// | --- | --- | --- |
/// | No `Authorization` header, or another scheme | 401 | `WWW-Authenticate: Bearer` |
/// | A malformed header, or two of them | 400 | `WWW-Authenticate: Bearer error="invalid_request"` |
/// | An invalid token (forged, expired, another issuer, audience or `typ` …) | 401 | `WWW-Authenticate: Bearer error="invalid_token"` |
/// | A valid token without a required scope | 403 | `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"` |
/// | The issuer's keys cannot be fetched or used | 503 | `Retry-After: <seconds>` |
///
/// Every refusal has `Cache-Control: no-store` and the JSON body of every
/// latticegate middleware (`{"error": …, "message": …}`, which never says
/// why; `Content-Type: application/json; charset=utf-8`); the reason goes to
/// [`on_reject`](AuthMiddlewareBuilder::on_reject). These are exactly the
/// answers of `AuthLayer`, made by
/// [`Rejection::response`](latticegate_tower::Rejection::response).
///
/// Build one with [`AuthMiddleware::builder`] (the options of
/// [`AuthLayerBuilder`], under the same names), or from an `AuthLayer` with
/// `From`. Cloning is cheap (one reference count): clone it into the
/// closure of `HttpServer::new`, and every worker shares the same key set.
pub struct AuthMiddleware<C = Claims> {
    layer: AuthLayer<C>,
}

impl<C> Clone for AuthMiddleware<C> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
        }
    }
}

impl<C> fmt::Debug for AuthMiddleware<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthMiddleware")
            .field("layer", &self.layer)
            .finish()
    }
}

impl<C> From<AuthLayer<C>> for AuthMiddleware<C> {
    /// The middleware with the checks of this layer, its key set and its
    /// `on_reject` hook (for example `TestIssuer::layer()`, feature
    /// `testing`).
    fn from(layer: AuthLayer<C>) -> Self {
        Self { layer }
    }
}

impl AuthMiddleware {
    /// Starts building the middleware. Required: the
    /// [`issuer`](AuthMiddlewareBuilder::issuer), the
    /// [`audience`](AuthMiddlewareBuilder::audience) (or an explicit
    /// [`any_audience`](AuthMiddlewareBuilder::any_audience)), and one key
    /// source: [`jwks`](AuthMiddlewareBuilder::jwks),
    /// [`key`](AuthMiddlewareBuilder::key)/[`key_set`](AuthMiddlewareBuilder::key_set)
    /// or [`verifier`](AuthMiddlewareBuilder::verifier).
    #[must_use]
    pub fn builder() -> AuthMiddlewareBuilder {
        AuthMiddlewareBuilder {
            inner: AuthLayer::builder(),
        }
    }
}

impl<C> AuthMiddleware<C> {
    /// The `AuthLayer` behind this middleware: the same checks for a Tower
    /// stack, or [`AuthLayer::authenticate_values`] for headers you hold.
    #[must_use]
    pub fn layer(&self) -> &AuthLayer<C> {
        &self.layer
    }
}

/// Verifies the `Authorization` lines of an actix request with the core.
pub(crate) async fn authenticate<C>(
    layer: &AuthLayer<C>,
    headers: &HeaderMap,
) -> Result<VerifiedToken<C>, Rejection>
where
    C: DeserializeOwned + Send,
{
    layer
        .authenticate_values(headers.get_all(AUTHORIZATION).map(HeaderValue::as_bytes))
        .await
}

/// The answer to a refusal: [`Rejection::response`] (its status, headers
/// and JSON body), as actix-web's response type.
pub(crate) fn answer(rejection: &Rejection) -> HttpResponse {
    let (parts, body) = rejection.response::<String>().into_parts();
    build(
        parts.status.as_u16(),
        parts
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
        body,
    )
}

/// The core's answer to a request that cannot be checked because the
/// server is set up wrong
/// ([`server_error_response`](latticegate_tower::server_error_response)),
/// as actix-web's response type.
pub(crate) fn server_error() -> HttpResponse {
    let (parts, body) = latticegate_tower::server_error_response::<String>().into_parts();
    build(
        parts.status.as_u16(),
        parts
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
        body,
    )
}

/// One of the core's answers, as actix-web's response type.
fn build<'a>(
    status: u16,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
    body: String,
) -> HttpResponse {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = HttpResponse::build(status);
    for (name, value) in headers {
        response.insert_header((name, value));
    }
    response.body(body)
}

impl<S, B, C> Transform<S, ServiceRequest> for AuthMiddleware<C>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
    C: DeserializeOwned + Clone + Send + 'static,
{
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Error = Error;
    type Transform = AuthMiddlewareService<S, C>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuthMiddlewareService {
            service: Rc::new(service),
            layer: self.layer.clone(),
        }))
    }
}

/// The service [`AuthMiddleware`] wraps around the next one. See
/// [`AuthMiddleware`].
pub struct AuthMiddlewareService<S, C = Claims> {
    service: Rc<S>,
    layer: AuthLayer<C>,
}

impl<S, C> fmt::Debug for AuthMiddlewareService<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthMiddlewareService")
            .field("layer", &self.layer)
            .finish_non_exhaustive()
    }
}

impl<S, B, C> Service<ServiceRequest> for AuthMiddlewareService<S, C>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
    C: DeserializeOwned + Clone + Send + 'static,
{
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Error = Error;
    type Future = LocalBoxFuture<Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, request: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let layer = self.layer.clone();
        Box::pin(async move {
            match authenticate(&layer, request.headers()).await {
                Ok(token) => {
                    {
                        let mut extensions = request.extensions_mut();
                        // What the `Auth` extractor trusts: a type only this
                        // crate can make, so a value other middleware put
                        // into the extensions is never taken as verified.
                        extensions.insert(Verified::new(token.clone(), layer.clone()));
                        // As `AuthLayer` does, for code that reads the
                        // extensions; it replaces any value planted before.
                        extensions.insert(token);
                    }
                    service
                        .call(request)
                        .await
                        .map(ServiceResponse::map_into_left_body)
                }
                // The next service is not called, and the body is not read.
                Err(rejection) => Ok(request
                    .into_response(answer(&rejection))
                    .map_into_right_body()),
            }
        })
    }
}

/// Configures an [`AuthMiddleware`]: the options of [`AuthLayerBuilder`],
/// under the same names and with the same defaults and checks. Every
/// inconsistency is reported by [`build`](Self::build), with what to
/// change.
pub struct AuthMiddlewareBuilder<C = Claims> {
    inner: AuthLayerBuilder<C>,
}

impl<C> fmt::Debug for AuthMiddlewareBuilder<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthMiddlewareBuilder")
            .field(&self.inner)
            .finish()
    }
}

impl<C> From<AuthLayerBuilder<C>> for AuthMiddlewareBuilder<C> {
    /// Continues from an `AuthLayerBuilder`, such as
    /// `TestIssuer::layer_builder()` (feature `testing`).
    fn from(inner: AuthLayerBuilder<C>) -> Self {
        Self { inner }
    }
}

impl<C> AuthMiddlewareBuilder<C> {
    /// The issuer whose tokens are accepted: the exact `iss` value. As
    /// [`AuthLayerBuilder::issuer`].
    #[must_use]
    pub fn issuer(self, issuer: impl Into<String>) -> Self {
        Self {
            inner: self.inner.issuer(issuer),
        }
    }

    /// Accepts tokens whose `aud` contains `audience`, usually this
    /// service's name. As [`AuthLayerBuilder::audience`].
    #[must_use]
    pub fn audience(self, audience: impl Into<String>) -> Self {
        Self {
            inner: self.inner.audience(audience),
        }
    }

    /// Accepts tokens for any audience; only when the issuer issues tokens
    /// for this service alone. As [`AuthLayerBuilder::any_audience`].
    #[must_use]
    pub fn any_audience(self) -> Self {
        Self {
            inner: self.inner.any_audience(),
        }
    }

    /// The algorithm allow-list, replacing the default `profile::PQ_WEB`
    /// (ML-DSA-65 and ML-DSA-44); post-quantum algorithms only. As
    /// [`AuthLayerBuilder::allow`].
    #[must_use]
    pub fn allow(self, algorithms: &[Algorithm]) -> Self {
        Self {
            inner: self.inner.allow(algorithms),
        }
    }

    /// Requires another `typ` header than the default `"at+jwt"`. As
    /// [`AuthLayerBuilder::require_type`].
    #[must_use]
    pub fn require_type(self, typ: impl Into<String>) -> Self {
        Self {
            inner: self.inner.require_type(typ),
        }
    }

    /// Accepts tokens whatever their `typ` header. **This gives up the
    /// check that keeps an ID token from being accepted as an access
    /// token.** As [`AuthLayerBuilder::any_type`].
    #[must_use]
    pub fn any_type(self) -> Self {
        Self {
            inner: self.inner.any_type(),
        }
    }

    /// Clock-skew allowance in **seconds** (default 60, at most 600). As
    /// [`AuthLayerBuilder::leeway`].
    #[must_use]
    pub fn leeway(self, seconds: i64) -> Self {
        Self {
            inner: self.inner.leeway(seconds),
        }
    }

    /// Requires every token to grant these scopes; a valid token without
    /// them gets 403 `insufficient_scope`. As
    /// [`AuthLayerBuilder::require_scopes`].
    #[must_use]
    pub fn require_scopes<I>(self, scopes: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        Self {
            inner: self.inner.require_scopes(scopes),
        }
    }

    /// Trusts this ML-DSA public key of the issuer (a static key source).
    /// As [`AuthLayerBuilder::key`].
    #[must_use]
    pub fn key(self, key: VerifyingKey) -> Self {
        Self {
            inner: self.inner.key(key),
        }
    }

    /// Trusts the keys of this JWK Set of the issuer (a static key source).
    /// As [`AuthLayerBuilder::key_set`].
    #[must_use]
    pub fn key_set(self, set: JwkSet) -> Self {
        Self {
            inner: self.inner.key_set(set),
        }
    }

    /// Trusts the issuer's published JWK Set, fetched and cached by
    /// [`RemoteJwks`] (the usual key source). As [`AuthLayerBuilder::jwks`].
    #[must_use]
    pub fn jwks(self, jwks: RemoteJwks) -> Self {
        Self {
            inner: self.inner.jwks(jwks),
        }
    }

    /// Uses a verifier you built with [`Verifier::builder`]; it must accept
    /// post-quantum algorithms only. As [`AuthLayerBuilder::verifier`].
    #[must_use]
    pub fn verifier(self, verifier: Verifier) -> Self {
        Self {
            inner: self.inner.verifier(verifier),
        }
    }

    /// Calls `hook` with the precise reason for every refused request, for
    /// logs and metrics (the response never carries it). As
    /// [`AuthLayerBuilder::on_reject`].
    #[must_use]
    pub fn on_reject(self, hook: impl Fn(&Rejection) + Send + Sync + 'static) -> Self {
        Self {
            inner: self.inner.on_reject(hook),
        }
    }

    /// Deserializes the claims into your own type `T`; handlers then
    /// extract [`Auth<T>`](crate::Auth). As [`AuthLayerBuilder::claims`].
    #[must_use]
    pub fn claims<T>(self) -> AuthMiddlewareBuilder<T> {
        AuthMiddlewareBuilder {
            inner: self.inner.claims::<T>(),
        }
    }

    /// Checks the configuration and builds the middleware.
    ///
    /// # Errors
    ///
    /// As [`AuthLayerBuilder::build`]: no key source or more than one, no
    /// issuer, no audience, a classical algorithm, an invalid scope …
    pub fn build(self) -> Result<AuthMiddleware<C>, ConfigError> {
        self.inner.build().map(AuthMiddleware::from)
    }
}
