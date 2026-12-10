//! gRPC with tonic (feature `tonic`): the same checks as [`AuthLayer`], with
//! refusals answered as gRPC statuses.
//!
//! Two forms, over the one core of this crate (the header reading, the
//! verification, the error codes and the telemetry are the layer's):
//!
//! * [`GrpcAuthLayer`], from [`AuthLayer::grpc`]: a Tower layer in front of
//!   a tonic server (`Server::builder().layer(auth.grpc())`). It waits for
//!   the issuer's JWK Set without blocking, so it is **the form to use with
//!   [`RemoteJwks`](crate::RemoteJwks)**, and works with every key source.
//! * [`AuthInterceptor`], from [`AuthLayer::interceptor`]: a tonic
//!   interceptor, for one service (`InterceptedService::new(service,
//!   interceptor)` or the generated `with_interceptor`). A tonic interceptor
//!   is a synchronous function: it cannot wait for a JWK Set to be fetched.
//!   It is therefore only for keys held in memory
//!   ([`key`](crate::AuthLayerBuilder::key),
//!   [`key_set`](crate::AuthLayerBuilder::key_set),
//!   [`verifier`](crate::AuthLayerBuilder::verifier)), and
//!   [`AuthLayer::interceptor`] refuses a layer with a `RemoteJwks`.
//!
//! Both read the bearer token from the ASCII `authorization` metadata,
//! exactly as the layer reads the `Authorization` header (one entry, one
//! credential, `Bearer`, any case, `1*SP b64token`). Binary
//! `authorization-bin` metadata, alone or next to an ASCII entry, is refused
//! as malformed (`ERR_BEARER_MALFORMED`): a credential in a form the layer
//! never reads, not a second one. On success the
//! [`VerifiedToken<C>`] is in the request's extensions
//! (`request.extensions().get::<VerifiedToken>()` in the handler); on a
//! refusal the service is not called and the client gets:
//!
//! | [`Rejection`] | gRPC status |
//! | --- | --- |
//! | `MissingCredentials`, `OtherScheme`, `MalformedCredentials` (two `authorization` entries or two credentials in one, `ERR_BEARER_MULTIPLE`, included), `InvalidToken`, `TestToken` | `UNAUTHENTICATED` |
//! | `InsufficientScope` | `PERMISSION_DENIED` |
//! | `KeysUnavailable` | `UNAVAILABLE`, with `retry-after: <seconds>` metadata |
//!
//! Every refusal carries its stable error code ([`Rejection::code`], such as
//! `ERR_JWT_EXPIRED`) in the metadata entry [`ERROR_CODE_METADATA`]
//! (`latticegate-error-code`). The status message is a fixed sentence per
//! kind of refusal that says what the client should do; it never contains
//! the token, a claim or a key ID. The precise reason goes to
//! [`on_reject`](crate::AuthLayerBuilder::on_reject), as with the layer.

use core::fmt;
use core::marker::PhantomData;
use core::task::{Context, Poll};
use std::sync::Arc;

use http::header::AUTHORIZATION;
use http::{HeaderMap, Request, Response};
use latticegate_jose::Claims;
use serde::de::DeserializeOwned;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::service::Interceptor;
use tonic::{Code, Status};
use tower_layer::Layer;
use tower_service::Service;

use crate::bearer::{self, Credential};
use crate::error::invalid;
use crate::layer::{ResponseFuture, Shared, Step, guard};
use crate::observe::VerificationProbe;
use crate::rejection::is_scope_token;
use crate::{AuthLayer, ConfigError, KeySetError, MalformedCredentials, Rejection};

/// The response metadata entry that carries the stable error code of a
/// refusal ([`Rejection::code`]): `latticegate-error-code: ERR_JWT_EXPIRED`.
/// ASCII metadata, read with `status.metadata().get(ERROR_CODE_METADATA)`.
pub const ERROR_CODE_METADATA: &str = "latticegate-error-code";

/// Binary metadata that would carry a second credential.
const AUTHORIZATION_BIN: &str = "authorization-bin";

impl<C> AuthLayer<C> {
    /// This layer as a Tower layer for a tonic server, answering every
    /// refusal as a gRPC status (see the table in [`GrpcAuthLayer`]). The
    /// recommended form for gRPC: it works with every key source, a remote
    /// JWK Set included. Cheap (one reference count); the checks, the
    /// `on_reject` hook and the key set are this layer's.
    #[must_use]
    pub fn grpc(&self) -> GrpcAuthLayer<C> {
        GrpcAuthLayer {
            shared: Arc::clone(self.shared()),
            claims: PhantomData,
        }
    }

    /// This layer as a tonic interceptor, for a layer whose keys are held in
    /// memory. See [`AuthInterceptor`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] if the layer's keys are a
    /// [`RemoteJwks`](crate::RemoteJwks): a tonic interceptor is a
    /// synchronous function and cannot wait for the set to be fetched; use
    /// [`grpc`](Self::grpc) instead.
    pub fn interceptor(&self) -> Result<AuthInterceptor<C>, ConfigError> {
        if self.shared().has_remote_keys() {
            return invalid(
                "a tonic interceptor is a synchronous function and cannot wait for the issuer's JWK \
                 Set (RemoteJwks) to be fetched: put the layer in front of the server with \
                 Server::builder().layer(auth.grpc()), which waits for the keys without blocking, or \
                 give this layer keys held in memory with .key(..), .key_set(..) or .verifier(..)",
            );
        }
        Ok(AuthInterceptor {
            shared: Arc::clone(self.shared()),
            claims: PhantomData,
        })
    }
}

/// A Tower [`Layer`] for tonic servers: the checks of [`AuthLayer`], with
/// every refusal answered as a gRPC status instead of an HTTP status. Made
/// by [`AuthLayer::grpc`]; put it in front of the server or of one service:
///
/// ```
/// # async fn serve() -> Result<(), Box<dyn std::error::Error>> {
/// use latticegate_tower::{AuthLayer, RemoteJwks};
/// use tonic::transport::Server;
///
/// let auth = AuthLayer::builder()
///     .issuer("https://id.example.com")
///     .audience("orders-api")
///     .jwks(RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?)
///     .build()?;
/// let (_, health) = tonic_health::server::health_reporter(); // your service
/// Server::builder()
///     .layer(auth.grpc())
///     .add_service(health)
///     .serve("127.0.0.1:50051".parse()?)
///     .await?;
/// # Ok(())
/// # }
/// ```
///
/// | [`Rejection`] | gRPC status | metadata |
/// | --- | --- | --- |
/// | `MissingCredentials`, `OtherScheme`, `MalformedCredentials`, `InvalidToken`, `TestToken` | `UNAUTHENTICATED` | [`ERROR_CODE_METADATA`] |
/// | `InsufficientScope` | `PERMISSION_DENIED` | [`ERROR_CODE_METADATA`] |
/// | `KeysUnavailable` | `UNAVAILABLE` | [`ERROR_CODE_METADATA`], `retry-after` (seconds) |
///
/// The answer is a gRPC "trailers-only" response (HTTP 200 with
/// `grpc-status`), as tonic's own refusals are; the service is not called,
/// and the request body is not read. Requests that wait for a JWK Set are
/// handled as with [`AuthLayer`]: no capacity of the service is held while
/// they wait.
pub struct GrpcAuthLayer<C = Claims> {
    shared: Arc<Shared>,
    claims: PhantomData<fn() -> C>,
}

impl<C> Clone for GrpcAuthLayer<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            claims: PhantomData,
        }
    }
}

impl<C> fmt::Debug for GrpcAuthLayer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcAuthLayer")
            .field("shared", &self.shared)
            .finish()
    }
}

impl<S, C> Layer<S> for GrpcAuthLayer<C> {
    type Service = GrpcAuthService<S, C>;

    fn layer(&self, inner: S) -> Self::Service {
        GrpcAuthService {
            inner,
            shared: Arc::clone(&self.shared),
            claims: PhantomData,
        }
    }
}

/// The service [`GrpcAuthLayer`] wraps around yours: the checks of
/// [`AuthService`](crate::AuthService), every refusal answered as a gRPC
/// status (a trailers-only response, with an empty body of the service's
/// own type). See [`GrpcAuthLayer`].
pub struct GrpcAuthService<S, C = Claims> {
    inner: S,
    shared: Arc<Shared>,
    claims: PhantomData<fn() -> C>,
}

impl<S: Clone, C> Clone for GrpcAuthService<S, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            shared: Arc::clone(&self.shared),
            claims: PhantomData,
        }
    }
}

impl<S: fmt::Debug, C> fmt::Debug for GrpcAuthService<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcAuthService")
            .field("inner", &self.inner)
            .field("shared", &self.shared)
            .finish()
    }
}

impl<S, C, ReqBody, ResBody> Service<Request<ReqBody>> for GrpcAuthService<S, C>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: 'static,
    ReqBody: Send + 'static,
    ResBody: Default + 'static,
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = ResponseFuture<S::Future, ResBody, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        guard::<S, C, ReqBody, ResBody>(
            &self.shared,
            &mut self.inner,
            request,
            credential,
            |rejection| status(rejection).into_http(),
        )
    }
}

/// A tonic [`Interceptor`] with the checks of [`AuthLayer`], for layers
/// whose keys are held in memory. Made by [`AuthLayer::interceptor`].
///
/// ```
/// use latticegate_tower::jose::{Algorithm, SigningKey};
/// use latticegate_tower::AuthLayer;
/// use tonic::service::interceptor::InterceptedService;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let issuer_key = SigningKey::generate(Algorithm::MlDsa65)?;
/// let auth = AuthLayer::builder()
///     .issuer("https://id.example.com")
///     .audience("orders-api")
///     .key(issuer_key.verifying_key()) // keys held in memory
///     .build()?;
/// let (_, health) = tonic_health::server::health_reporter(); // your service
/// let protected = InterceptedService::new(health, auth.interceptor()?);
/// // tonic::transport::Server::builder().add_service(protected).serve(addr)
/// # let _ = protected;
/// # Ok(())
/// # }
/// ```
///
/// **Why only keys held in memory.** tonic calls an interceptor as a
/// synchronous function (`FnMut(Request<()>) -> Result<Request<()>,
/// Status>`): it cannot await anything, so it cannot fetch the issuer's
/// JWK Set, wait for a fetch in progress, refresh a set about to expire or
/// refetch for a new key ID. Answering from a cached set and refusing
/// whenever a fetch would be needed would refuse valid tokens at start-up,
/// at every expiry and at every key rotation. So [`AuthLayer::interceptor`]
/// refuses a layer with a [`RemoteJwks`](crate::RemoteJwks), and
/// [`GrpcAuthLayer`] is the form for a remote set: it is a Tower layer,
/// whose future can wait.
///
/// The answers are those of [`GrpcAuthLayer`]. A [`VerifiedToken`](crate::VerifiedToken)
/// that another layer put into the request's extensions is replaced by the
/// one this interceptor verified, or the request is refused: it is never
/// taken as verified.
pub struct AuthInterceptor<C = Claims> {
    shared: Arc<Shared>,
    claims: PhantomData<fn() -> C>,
}

impl<C> Clone for AuthInterceptor<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            claims: PhantomData,
        }
    }
}

impl<C> fmt::Debug for AuthInterceptor<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthInterceptor")
            .field("shared", &self.shared)
            .finish()
    }
}

impl<C> Interceptor for AuthInterceptor<C>
where
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    fn call(&mut self, mut request: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        let probe = VerificationProbe::start();
        let metadata = request.metadata();
        let credential = read(
            metadata
                .get_all_bin(AUTHORIZATION_BIN)
                .iter()
                .next()
                .is_some(),
            metadata
                .get_all("authorization")
                .iter()
                .map(MetadataValue::as_bytes),
            self.shared.credentials_limit,
        );
        let outcome = match self.shared.start::<C>(credential) {
            Step::Done(outcome) => outcome,
            // Unreachable: only a RemoteJwks waits, and `interceptor()`
            // refuses one. Fail closed all the same.
            Step::Wait(_) => Err(Rejection::KeysUnavailable {
                error: KeySetError::NotLoaded,
                retry_after: crate::DEFAULT_COOLDOWN,
            }),
        };
        match outcome {
            Ok(token) => {
                probe.accepted(token.algorithm);
                request.extensions_mut().insert(token);
                Ok(request)
            }
            Err(rejection) => {
                self.shared.report(&rejection);
                probe.refused(&rejection, credential.token());
                Err(status(&rejection))
            }
        }
    }
}

/// The credential of a gRPC request given as HTTP headers (the Tower form);
/// a value longer than `max_len` is not read.
fn credential(headers: &HeaderMap, max_len: usize) -> Credential<'_> {
    read(
        headers.contains_key(AUTHORIZATION_BIN),
        headers
            .get_all(AUTHORIZATION)
            .iter()
            .map(http::HeaderValue::as_bytes),
        max_len,
    )
}

/// The `authorization` values, read as the `Authorization` header is; any
/// `authorization-bin` entry refuses the request.
fn read<'a>(
    binary: bool,
    ascii: impl IntoIterator<Item = &'a [u8]>,
    max_len: usize,
) -> Credential<'a> {
    if binary {
        return Credential::Malformed(MalformedCredentials::BinaryAuthorization);
    }
    bearer::extract(ascii, max_len)
}

impl Rejection {
    /// The gRPC answer to this refusal, as [`GrpcAuthLayer`] and
    /// [`AuthInterceptor`] send it (feature `tonic`): `UNAUTHENTICATED`,
    /// `PERMISSION_DENIED` or `UNAVAILABLE`, a fixed message that says what
    /// the client should do (never the token, a claim or a key ID), the
    /// [`code`](Self::code) in the metadata entry [`ERROR_CODE_METADATA`],
    /// and for `UNAVAILABLE` the seconds until the next attempt to get the
    /// keys in `retry-after`.
    #[must_use]
    pub fn grpc_status(&self) -> Status {
        status(self)
    }
}

pub(crate) fn status(rejection: &Rejection) -> Status {
    let (code, message) = match rejection {
        Rejection::MissingCredentials => (
            Code::Unauthenticated,
            "no bearer token: send the access token as `authorization: Bearer <token>` metadata"
                .to_owned(),
        ),
        Rejection::OtherScheme => (
            Code::Unauthenticated,
            "the authorization metadata is not a bearer token: send the access token as \
             `authorization: Bearer <token>`"
                .to_owned(),
        ),
        Rejection::MalformedCredentials(_) => (
            Code::Unauthenticated,
            "the authorization metadata is not one valid bearer credential: send exactly one \
             ASCII entry `authorization: Bearer <token>`, with the token exactly as issued"
                .to_owned(),
        ),
        Rejection::InvalidToken(_) | Rejection::TestToken => (
            Code::Unauthenticated,
            "the bearer token was refused: obtain a new access token from the issuer and retry"
                .to_owned(),
        ),
        Rejection::InsufficientScope { required, .. } => {
            // As in the HTTP challenge: the scopes are named only if every
            // one is a scope-token, so the message carries nothing else.
            let message = if !required.is_empty() && required.iter().all(|s| is_scope_token(s)) {
                format!(
                    "the access token lacks a scope this service requires: obtain a token with \
                     the scope \"{}\"",
                    required.join(" ")
                )
            } else {
                "the access token lacks a scope this service requires: obtain a token with the \
                 scopes it requires"
                    .to_owned()
            };
            (Code::PermissionDenied, message)
        }
        Rejection::KeysUnavailable { .. } => (
            Code::Unavailable,
            format!(
                "the issuer's keys are not available, so no token can be verified now: retry in \
                 {} s",
                rejection.retry_after_secs().unwrap_or(1)
            ),
        ),
    };
    let mut metadata = MetadataMap::new();
    metadata.insert(
        ERROR_CODE_METADATA,
        MetadataValue::from_static(rejection.code()),
    );
    if let Some(seconds) = rejection.retry_after_secs() {
        metadata.insert("retry-after", MetadataValue::from(seconds));
    }
    Status::with_metadata(code, message, metadata)
}
