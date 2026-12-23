//! The layer, its service and its builder.

use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use http::{HeaderMap, Request, Response};
use latticegate_jose::{
    Algorithm, Claims, DEFAULT_LEEWAY_SECS, Error as JoseError, Issuer, JwkSet, Verifier,
    VerifyingKey, profile,
};
use pin_project_lite::pin_project;
use serde::de::DeserializeOwned;
use tower_layer::Layer;
use tower_service::Service;

use crate::bearer::{self, Credential, SCHEME_ROOM};
use crate::error::{invalid, sanitize};
use crate::observe::{self, VerificationProbe};
use crate::rejection::is_scope_token;
use crate::remote::Snapshot;
use crate::token::{ScopeClaim, WithScope};
use crate::{ConfigError, KeySetError, Rejection, RemoteJwks, VerifiedToken};

type RejectHook = Arc<dyn Fn(&Rejection) + Send + Sync>;

/// The `typ` header an [`AuthLayer`] requires unless told otherwise:
/// `"at+jwt"`, an OAuth 2.0 access token (RFC 9068, Section 2.1), so that
/// an ID token or any other JWT of the same issuer is not accepted as one
/// (RFC 8725, Section 3.11). The type every token of
/// [`AccessTokenIssuer`](latticegate_jose::AccessTokenIssuer) carries.
pub const DEFAULT_TYPE: &str = latticegate_jose::ACCESS_TOKEN_TYPE;

/// A Tower [`Layer`] that admits only requests with a valid post-quantum
/// bearer token.
///
/// For each request, [`AuthService`] reads `Authorization: Bearer <token>`,
/// verifies the token with [`latticegate_jose::Verifier`] (signature,
/// algorithm allow-list, issuer, audience, expiry, and the type if you
/// require one), checks the required scopes, then either inserts a
/// [`VerifiedToken<C>`] into the request extensions and calls the inner
/// service, or answers itself without calling it (see [`Rejection`] for the
/// answers). Build one with [`AuthLayer::builder`].
///
/// Cloning is cheap (one reference count).
pub struct AuthLayer<C = Claims> {
    shared: Arc<Shared>,
    claims: PhantomData<fn() -> C>,
}

impl<C> Clone for AuthLayer<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            claims: PhantomData,
        }
    }
}

impl<C> fmt::Debug for AuthLayer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthLayer")
            .field("keys", &self.shared.keys)
            .field("required_scopes", &self.shared.scopes)
            .finish_non_exhaustive()
    }
}

impl AuthLayer {
    /// Starts building a layer. Required: the [`issuer`](AuthLayerBuilder::issuer),
    /// the [`audience`](AuthLayerBuilder::audience) (or an explicit
    /// [`any_audience`](AuthLayerBuilder::any_audience)), and one key
    /// source: [`jwks`](AuthLayerBuilder::jwks),
    /// [`key`](AuthLayerBuilder::key)/[`key_set`](AuthLayerBuilder::key_set)
    /// or [`verifier`](AuthLayerBuilder::verifier).
    #[must_use]
    pub fn builder() -> AuthLayerBuilder {
        AuthLayerBuilder {
            issuers: Vec::new(),
            audiences: Vec::new(),
            any_audience: false,
            allow: None,
            required_type: None,
            any_type: false,
            leeway: None,
            scopes: Vec::new(),
            keys: Vec::new(),
            key_sets: Vec::new(),
            remote: Vec::new(),
            verifiers: Vec::new(),
            on_reject: None,
            accept_test_tokens: false,
            claims: PhantomData,
        }
    }
}

impl<C> AuthLayer<C> {
    /// Whether `other` is this layer or a clone of it: one configuration,
    /// built once. Two layers built separately are different, even from equal
    /// settings. For adapters that keep a verified token with the layer that
    /// verified it, and must not take it for another layer's.
    #[must_use]
    pub fn is_same_layer(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    /// What the layer checks with, for the other forms of it in this crate
    /// (the gRPC layer and interceptor of the `tonic` feature).
    #[cfg_attr(not(feature = "tonic"), allow(dead_code))]
    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }
}

impl<C: DeserializeOwned> AuthLayer<C> {
    /// Authenticates request headers without a Tower service, with exactly
    /// the checks of the layer (and the [`on_reject`](AuthLayerBuilder::on_reject)
    /// hook). For servers that answer authorization questions for a proxy,
    /// such as an Envoy `ext_authz` service; answer a rejection with
    /// [`Rejection::response`].
    ///
    /// # Errors
    ///
    /// The [`Rejection`] the layer would answer with.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<VerifiedToken<C>, Rejection> {
        self.authenticate_credential(bearer::from_headers(headers, self.shared.credentials_limit))
            .await
    }

    /// Authenticates a request of any HTTP library, given the values of its
    /// `Authorization` header field lines as raw bytes, in the order they
    /// arrived (none, one, or several: two lines are refused, as RFC 9110
    /// requires of a singleton field). The checks are the layer's, in the
    /// same order, with the same [`Rejection`]s, the same
    /// [`on_reject`](AuthLayerBuilder::on_reject) hook and the same
    /// telemetry; answer a rejection with [`Rejection::response`] (its
    /// status, headers and JSON body), which is what the actix-web adapter
    /// `latticegate-actix` and the Python package do. The token is never
    /// read from anywhere else (query string, body, cookie).
    ///
    /// ```
    /// # use latticegate_tower::jose::{Algorithm, SigningKey};
    /// # use latticegate_tower::{AuthLayer, Rejection};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # let key = SigningKey::generate(Algorithm::MlDsa65)?;
    /// let auth = AuthLayer::builder()
    ///     .issuer("https://id.example.com")
    ///     .audience("orders-api")
    ///     .key(key.verifying_key())
    ///     .build()?;
    /// // The `Authorization` lines of a request from another HTTP library.
    /// let lines: [&[u8]; 0] = [];
    /// let refused = auth.authenticate_values(lines).await.expect_err("no header");
    /// assert!(matches!(refused, Rejection::MissingCredentials));
    /// assert_eq!(refused.code(), "ERR_BEARER_MISSING");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// The [`Rejection`] the layer would answer with.
    pub fn authenticate_values<'a, I>(
        &'a self,
        values: I,
    ) -> impl Future<Output = Result<VerifiedToken<C>, Rejection>> + Send + 'a
    where
        I: IntoIterator<Item = &'a [u8]>,
        C: Send + 'a,
    {
        self.authenticate_credential(bearer::extract(values, self.shared.credentials_limit))
    }

    /// The checks, from the credential the request carries.
    pub(crate) async fn authenticate_credential(
        &self,
        credential: Credential<'_>,
    ) -> Result<VerifiedToken<C>, Rejection> {
        let probe = VerificationProbe::start();
        let outcome = match self.shared.start::<C>(credential) {
            Step::Done(outcome) => outcome,
            Step::Wait(pending) => {
                self.shared
                    .finish::<C>(&pending.token, pending.unknown_key)
                    .await
            }
        };
        match &outcome {
            Ok(token) => probe.accepted(token.algorithm),
            Err(rejection) => {
                self.shared.report(rejection);
                probe.refused(rejection, credential.token());
            }
        }
        outcome
    }
}

impl<S, C> Layer<S> for AuthLayer<C> {
    type Service = AuthService<S, C>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            shared: Arc::clone(&self.shared),
            claims: PhantomData,
        }
    }
}

/// The service [`AuthLayer`] wraps around yours. See [`AuthLayer`].
///
/// Its refusals are [`Rejection::response`]: a status, headers and a JSON
/// body, so the response body type of your service must be one that can be
/// made from a `&'static str` (axum's `Body`, `http_body_util::Full<Bytes>`,
/// `String`, `Bytes`, `Vec<u8>` …). In front of a tonic server, use
/// [`AuthLayer::grpc`] (feature `tonic`), which answers with gRPC statuses.
pub struct AuthService<S, C = Claims> {
    inner: S,
    shared: Arc<Shared>,
    claims: PhantomData<fn() -> C>,
}

impl<S: Clone, C> Clone for AuthService<S, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            shared: Arc::clone(&self.shared),
            claims: PhantomData,
        }
    }
}

impl<S: fmt::Debug, C> fmt::Debug for AuthService<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("inner", &self.inner)
            .field("keys", &self.shared.keys)
            .finish_non_exhaustive()
    }
}

impl<S, C, ReqBody, ResBody> Service<Request<ReqBody>> for AuthService<S, C>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: 'static,
    ReqBody: Send + 'static,
    ResBody: From<&'static str> + 'static,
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
            bearer::from_headers,
            Rejection::response,
        )
    }
}

/// The checks of a request in front of `inner`, for [`AuthService`] and
/// (feature `tonic`) the gRPC service: the credential is read with `read`,
/// and a refusal is answered with `respond`.
pub(crate) fn guard<S, C, ReqBody, ResBody>(
    shared: &Arc<Shared>,
    inner: &mut S,
    mut request: Request<ReqBody>,
    read: fn(&HeaderMap, usize) -> Credential<'_>,
    respond: fn(&Rejection) -> Response<ResBody>,
) -> ResponseFuture<S::Future, ResBody, S::Error>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: 'static,
    ReqBody: Send + 'static,
    ResBody: 'static,
    C: DeserializeOwned + Clone + Send + Sync + 'static,
{
    let probe = VerificationProbe::start();
    let credential = read(request.headers(), shared.credentials_limit);
    match shared.start::<C>(credential) {
        Step::Done(Ok(token)) => {
            probe.accepted(token.algorithm);
            request.extensions_mut().insert(token);
            ResponseFuture::inner(inner.call(request))
        }
        Step::Done(Err(rejection)) => {
            // The inner service is not called and stays ready for the
            // next request.
            shared.report(&rejection);
            probe.refused(&rejection, credential.token());
            ResponseFuture::rejected(respond(&rejection))
        }
        Step::Wait(Pending { token, unknown_key }) => {
            // Do not hold the capacity `poll_ready` reserved (a
            // `ConcurrencyLimit` permit, a `Buffer` slot …) while this
            // request waits for keys: an unauthenticated request must
            // not block valid ones. The ready instance stays here for
            // the next request; a clone is made ready, and called, only
            // once the token has verified.
            let mut inner = inner.clone();
            let shared = Arc::clone(shared);
            ResponseFuture::waiting(Box::pin(async move {
                match shared.finish::<C>(&token, unknown_key).await {
                    Ok(verified) => {
                        probe.accepted(verified.algorithm);
                        request.extensions_mut().insert(verified);
                        core::future::poll_fn(|cx| inner.poll_ready(cx)).await?;
                        inner.call(request).await
                    }
                    Err(rejection) => {
                        shared.report(&rejection);
                        probe.refused(&rejection, Some(&token));
                        Ok(respond(&rejection))
                    }
                }
            }))
        }
    }
}

pin_project! {
    /// The response future of [`AuthService`]: the inner service's future,
    /// an immediate rejection, or (only while a JWK Set is being fetched)
    /// a boxed future that waits for the keys first.
    pub struct ResponseFuture<F, B, E> {
        #[pin]
        kind: Kind<F, B, E>,
    }
}

pin_project! {
    #[project = KindProj]
    enum Kind<F, B, E> {
        Inner { #[pin] future: F },
        Rejected { response: Option<Response<B>> },
        Waiting { future: Pin<Box<dyn Future<Output = Result<Response<B>, E>> + Send>> },
    }
}

impl<F, B, E> ResponseFuture<F, B, E> {
    fn inner(future: F) -> Self {
        Self {
            kind: Kind::Inner { future },
        }
    }

    fn rejected(response: Response<B>) -> Self {
        Self {
            kind: Kind::Rejected {
                response: Some(response),
            },
        }
    }

    fn waiting(future: Pin<Box<dyn Future<Output = Result<Response<B>, E>> + Send>>) -> Self {
        Self {
            kind: Kind::Waiting { future },
        }
    }
}

impl<F, B, E> Future for ResponseFuture<F, B, E>
where
    F: Future<Output = Result<Response<B>, E>>,
{
    type Output = Result<Response<B>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project().kind.project() {
            KindProj::Inner { future } => future.poll(cx),
            KindProj::Rejected { response } => Poll::Ready(Ok(response
                .take()
                .expect("ResponseFuture polled after completion"))),
            KindProj::Waiting { future } => future.as_mut().poll(cx),
        }
    }
}

impl<F, B, E> fmt::Debug for ResponseFuture<F, B, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match &self.kind {
            Kind::Inner { .. } => "inner",
            Kind::Rejected { .. } => "rejected",
            Kind::Waiting { .. } => "waiting for keys",
        };
        f.debug_struct("ResponseFuture")
            .field("state", &state)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

pub(crate) struct Shared {
    keys: Keys,
    /// The longest `Authorization` value read: the verifier's token limit
    /// and [`SCHEME_ROOM`] (RFC 9110, Section 5.4). A longer one is refused
    /// as a token over the limit, before it is parsed.
    pub(crate) credentials_limit: usize,
    /// The verifier's token limit: a longer token is refused before any
    /// key is looked up or fetched, so that an unauthenticated request
    /// cannot make the layer fetch the issuer's JWK Set with it.
    token_limit: usize,
    /// Scopes every token must have (RFC 6749, Section 3.3 syntax).
    scopes: Arc<[String]>,
    on_reject: Option<RejectHook>,
    /// Only for a layer built by `TestIssuer`: tokens that carry
    /// [`TEST_TOKEN_CLAIM`](crate::TEST_TOKEN_CLAIM) are accepted.
    accept_test_tokens: bool,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared")
            .field("keys", &self.keys)
            .field("required_scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

enum Keys {
    Static(Verifier),
    Remote(RemoteKeys),
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(verifier) => f.debug_tuple("Static").field(verifier).finish(),
            Self::Remote(remote) => f.debug_tuple("Remote").field(&remote.jwks).finish(),
        }
    }
}

/// A remote key set and this layer's place among its users.
struct RemoteKeys {
    jwks: RemoteJwks,
    /// This layer's index in [`Snapshot::verifiers`]: every set fetched
    /// after the layer was built carries a verifier built for it, or was
    /// not installed.
    id: usize,
    settings: Settings,
    /// Only for a set fetched before this layer registered (a shared
    /// `RemoteJwks` and a layer built later): the verifier built for it,
    /// swapped atomically when such a set is replaced.
    late: ArcSwapOption<Built>,
}

struct Built {
    generation: u64,
    verifier: Result<Verifier, JoseError>,
}

/// Everything a verifier needs except the keys, kept so that a new
/// verifier can be built for every new key set.
#[derive(Clone)]
struct Settings {
    issuer: String,
    audiences: Vec<String>,
    any_audience: bool,
    allow: Vec<Algorithm>,
    required_type: Option<String>,
    leeway: i64,
}

impl Settings {
    /// The whole configuration is checked by `VerifierBuilder::build`.
    fn verifier(&self, issuer: Issuer) -> Result<Verifier, JoseError> {
        let mut builder = Verifier::builder()
            .allow(&self.allow)
            .issuer(issuer)
            .leeway(self.leeway);
        for audience in &self.audiences {
            builder = builder.audience(audience.clone());
        }
        if self.any_audience {
            builder = builder.any_audience();
        }
        if let Some(typ) = &self.required_type {
            builder = builder.require_type(typ.clone());
        }
        builder.build()
    }

    fn issuer(&self) -> Issuer {
        Issuer::new(self.issuer.clone())
    }
}

impl RemoteKeys {
    /// Runs `use_it` with this layer's verifier for `snapshot`.
    fn with_verifier<R>(
        &self,
        snapshot: &Snapshot,
        use_it: impl FnOnce(Result<&Verifier, &JoseError>) -> R,
    ) -> R {
        if let Some(verifier) = snapshot.verifiers.get(self.id) {
            return use_it(Ok(verifier));
        }
        let built = match self.late.load_full() {
            Some(built) if built.generation == snapshot.generation => built,
            _ => {
                let built = Arc::new(Built {
                    generation: snapshot.generation,
                    verifier: self
                        .settings
                        .verifier(self.settings.issuer().key_set(snapshot.set.clone())),
                });
                self.late.store(Some(Arc::clone(&built)));
                built
            }
        };
        use_it(built.verifier.as_ref())
    }
}

/// The result of the synchronous part of authentication.
pub(crate) enum Step<C> {
    Done(Result<VerifiedToken<C>, Rejection>),
    /// The key set must be fetched (or a fetch joined) first.
    Wait(Pending),
}

pub(crate) struct Pending {
    token: String,
    /// Set when the token's key was not in the snapshot with this
    /// generation: the original error, returned if a refetch does not
    /// bring a new set.
    unknown_key: Option<(u64, JoseError)>,
}

impl Shared {
    pub(crate) fn report(&self, rejection: &Rejection) {
        if let Some(hook) = &self.on_reject {
            hook(rejection);
        }
    }

    /// `true` when the keys are a [`RemoteJwks`]: verifying may have to
    /// wait for a fetch.
    #[cfg_attr(not(feature = "tonic"), allow(dead_code))]
    pub(crate) fn has_remote_keys(&self) -> bool {
        matches!(self.keys, Keys::Remote(_))
    }

    /// Everything that can be decided without waiting: the header, and
    /// verification with a static key or a current cached key set.
    pub(crate) fn start<C: DeserializeOwned>(&self, credential: Credential<'_>) -> Step<C> {
        let token = match credential {
            Credential::Bearer(token) if token.len() > self.token_limit => {
                // The verifier's own first check, made before the keys: the
                // same answer with every key source, and no fetch for it.
                return Step::Done(Err(Rejection::InvalidToken(JoseError::TokenTooLarge {
                    len: token.len(),
                    max: self.token_limit,
                })));
            }
            Credential::Bearer(token) => token,
            Credential::Missing => return Step::Done(Err(Rejection::MissingCredentials)),
            Credential::OtherScheme => return Step::Done(Err(Rejection::OtherScheme)),
            Credential::Malformed(why) => {
                return Step::Done(Err(Rejection::MalformedCredentials(why)));
            }
            Credential::TooLarge { len, max } => {
                return Step::Done(Err(Rejection::InvalidToken(JoseError::TokenTooLarge {
                    len,
                    max,
                })));
            }
        };
        let remote = match &self.keys {
            Keys::Static(verifier) => return Step::Done(self.verify(verifier, token)),
            Keys::Remote(remote) => remote,
        };
        let now = remote.jwks.now();
        let Some(snapshot) = remote.jwks.fresh(now) else {
            return Step::Wait(Pending {
                token: token.to_owned(),
                unknown_key: None,
            });
        };
        // In the last part of the set's lifetime, one request refreshes it
        // early (and waits for that); the others go on with the cached set.
        if remote.jwks.refresh_due(&snapshot, now) {
            return Step::Wait(Pending {
                token: token.to_owned(),
                unknown_key: None,
            });
        }
        let outcome = remote.with_verifier(&snapshot, |verifier| match verifier {
            Ok(verifier) => Ok(self.verify(verifier, token)),
            Err(error) => Err(error.clone()),
        });
        match outcome {
            // Only for a layer built after this set was fetched: the next
            // fetch, when the set expires, is validated for it too.
            Err(error) => Step::Done(Err(Rejection::KeysUnavailable {
                error: KeySetError::Unusable(error),
                retry_after: remote.jwks.expires_in(&snapshot, now),
            })),
            Ok(Err(Rejection::InvalidToken(error @ JoseError::KeyNotFound { .. })))
                if remote.jwks.would_refetch(now) =>
            {
                Step::Wait(Pending {
                    token: token.to_owned(),
                    unknown_key: Some((snapshot.generation, error)),
                })
            }
            Ok(outcome) => Step::Done(outcome),
        }
    }

    /// The part that waits for the key set: at most one fetch (or joined
    /// fetch) for a cold or expired cache, and at most one more for a key
    /// ID the set does not have.
    async fn finish<C: DeserializeOwned>(
        &self,
        token: &str,
        unknown_key: Option<(u64, JoseError)>,
    ) -> Result<VerifiedToken<C>, Rejection> {
        let Keys::Remote(remote) = &self.keys else {
            // `start` only waits for remote keys.
            return Err(Rejection::KeysUnavailable {
                error: KeySetError::NotLoaded,
                retry_after: crate::DEFAULT_COOLDOWN,
            });
        };
        let mut unknown_key = unknown_key;
        loop {
            let outcome = match &unknown_key {
                Some((seen, _)) => remote.jwks.refresh(*seen).await,
                None => remote.jwks.current().await,
            };
            let snapshot = match outcome {
                Ok(snapshot) => snapshot,
                // A refetch for an unknown key ID that fails leaves the
                // token's answer as it was: no such key.
                Err(error) => {
                    return Err(match unknown_key {
                        Some((_, original)) => Rejection::InvalidToken(original),
                        None => Rejection::KeysUnavailable {
                            error,
                            retry_after: remote.jwks.retry_after(remote.jwks.now()),
                        },
                    });
                }
            };
            if let Some((generation, original)) = &unknown_key {
                if snapshot.generation == *generation {
                    return Err(Rejection::InvalidToken(original.clone()));
                }
            }
            let outcome = remote.with_verifier(&snapshot, |verifier| match verifier {
                Ok(verifier) => Ok(self.verify(verifier, token)),
                Err(error) => Err(error.clone()),
            });
            match outcome {
                Err(error) => {
                    return Err(Rejection::KeysUnavailable {
                        error: KeySetError::Unusable(error),
                        retry_after: remote.jwks.expires_in(&snapshot, remote.jwks.now()),
                    });
                }
                Ok(Err(Rejection::InvalidToken(error @ JoseError::KeyNotFound { .. })))
                    if unknown_key.is_none() =>
                {
                    unknown_key = Some((snapshot.generation, error));
                }
                Ok(outcome) => return outcome,
            }
        }
    }

    /// Verification is `Verifier::verify_as`'s; this adds the scope check.
    fn verify<C: DeserializeOwned>(
        &self,
        verifier: &Verifier,
        token: &str,
    ) -> Result<VerifiedToken<C>, Rejection> {
        let verified = verifier
            .verify_as::<WithScope<C>>(token)
            .map_err(Rejection::InvalidToken)?;
        // Unreachable: no verifier this crate uses allows a classical
        // algorithm (checked at build). Kept so that the guarantee does not
        // rest on that check alone.
        if !verified.post_quantum {
            return Err(Rejection::InvalidToken(JoseError::AlgorithmNotAllowed {
                algorithm: verified.algorithm.name().to_owned(),
            }));
        }
        let WithScope {
            scope,
            test_token,
            claims,
        } = verified.claims;
        if test_token && !self.accept_test_tokens {
            return Err(Rejection::TestToken);
        }
        let scope = match scope {
            ScopeClaim::Absent => None,
            ScopeClaim::Text(scope) => Some(scope),
            ScopeClaim::NotText if self.scopes.is_empty() => None,
            ScopeClaim::NotText => {
                return Err(Rejection::InvalidToken(JoseError::InvalidClaim(
                    "scope must be a string of space-delimited scopes (RFC 9068, Section 2.2.3)",
                )));
            }
        };
        if !self.scopes.is_empty() {
            let granted = scope.as_deref().unwrap_or("");
            let missing: Vec<String> = self
                .scopes
                .iter()
                .filter(|required| !granted.split(' ').any(|scope| scope == required.as_str()))
                .cloned()
                .collect();
            if !missing.is_empty() {
                return Err(Rejection::InsufficientScope {
                    missing,
                    required: Arc::clone(&self.scopes),
                });
            }
        }
        Ok(VerifiedToken {
            claims,
            algorithm: verified.algorithm,
            post_quantum: verified.post_quantum,
            issuer: verified.issuer,
            key_id: verified.key_id,
            scope,
        })
    }
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Configures an [`AuthLayer`]. Every inconsistency is reported by
/// [`build`](Self::build), with what to change.
pub struct AuthLayerBuilder<C = Claims> {
    issuers: Vec<String>,
    audiences: Vec<String>,
    any_audience: bool,
    allow: Option<Vec<Algorithm>>,
    required_type: Option<String>,
    any_type: bool,
    leeway: Option<i64>,
    scopes: Vec<String>,
    keys: Vec<VerifyingKey>,
    key_sets: Vec<JwkSet>,
    remote: Vec<RemoteJwks>,
    verifiers: Vec<Verifier>,
    on_reject: Option<RejectHook>,
    accept_test_tokens: bool,
    claims: PhantomData<fn() -> C>,
}

impl<C> fmt::Debug for AuthLayerBuilder<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthLayerBuilder")
            .field("issuers", &self.issuers)
            .field("audiences", &self.audiences)
            .field("any_audience", &self.any_audience)
            .field("allow", &self.allow)
            .field("required_type", &self.required_type)
            .field("any_type", &self.any_type)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

impl<C> AuthLayerBuilder<C> {
    /// The issuer whose tokens are accepted: the exact `iss` value. Required
    /// (except with [`verifier`](Self::verifier)); one per layer.
    #[must_use]
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuers.push(issuer.into());
        self
    }

    /// Accepts tokens whose `aud` contains `audience`, usually this
    /// service's name or URL (RFC 8725, Section 3.9). Call it again to
    /// accept several. Required unless [`any_audience`](Self::any_audience).
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// Accepts tokens for any audience. Only when the issuer issues tokens
    /// for this service alone: otherwise tokens meant for other services
    /// are accepted here too. Cannot be combined with
    /// [`audience`](Self::audience).
    #[must_use]
    pub fn any_audience(mut self) -> Self {
        self.any_audience = true;
        self
    }

    /// The algorithm allow-list, replacing the default
    /// [`profile::PQ_WEB`] (ML-DSA-65 and ML-DSA-44): for example
    /// [`profile::CNSA2`] for ML-DSA-87 only. Post-quantum algorithms only.
    #[must_use]
    pub fn allow(mut self, algorithms: &[Algorithm]) -> Self {
        self.allow = Some(algorithms.to_vec());
        self
    }

    /// Requires another `typ` header than the default [`DEFAULT_TYPE`]
    /// (`"at+jwt"`, an OAuth access token, RFC 9068). Compared
    /// case-insensitively, with or without `application/`.
    #[must_use]
    pub fn require_type(mut self, typ: impl Into<String>) -> Self {
        self.required_type = Some(typ.into());
        self
    }

    /// Accepts tokens whatever their `typ` header, or without one. **This
    /// gives up the check that keeps an ID token, or any other JWT the
    /// issuer signs for this audience, from being accepted as an access
    /// token** (RFC 8725, Section 3.11). Only for an issuer that signs
    /// nothing but access tokens and cannot set `typ`. Cannot be combined
    /// with [`require_type`](Self::require_type).
    #[must_use]
    pub fn any_type(mut self) -> Self {
        self.any_type = true;
        self
    }

    /// Clock-skew allowance for `exp`, `nbf` and `iat`, in **seconds**
    /// (default 60, at most 600).
    #[must_use]
    pub fn leeway(mut self, seconds: i64) -> Self {
        self.leeway = Some(seconds);
        self
    }

    /// Requires every token to grant these scopes in its `scope` claim
    /// (RFC 9068, Section 2.2.3). A valid token without them is answered
    /// with 403 `insufficient_scope`. Call it again to require more.
    #[must_use]
    pub fn require_scopes<I>(mut self, scopes: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    /// Trusts this ML-DSA public key of the issuer (a static key source).
    /// Can be combined with [`key_set`](Self::key_set).
    #[must_use]
    pub fn key(mut self, key: VerifyingKey) -> Self {
        self.keys.push(key);
        self
    }

    /// Trusts the keys of this JWK Set of the issuer (a static key source).
    /// For a set that changes, use [`jwks`](Self::jwks).
    #[must_use]
    pub fn key_set(mut self, set: JwkSet) -> Self {
        self.key_sets.push(set);
        self
    }

    /// Trusts the issuer's published JWK Set, fetched and cached by
    /// [`RemoteJwks`] (the usual key source). Building the layer registers
    /// it with the `RemoteJwks`: from then on, a fetched set is installed
    /// only if this layer (and every other layer sharing the `RemoteJwks`)
    /// can build its verifier from it.
    #[must_use]
    pub fn jwks(mut self, jwks: RemoteJwks) -> Self {
        self.remote.push(jwks);
        self
    }

    /// Uses a verifier you built with [`Verifier::builder`]. It already
    /// fixes the issuers, audience, algorithms, type and leeway, so none of
    /// those may be set here; it must accept post-quantum algorithms only.
    #[must_use]
    pub fn verifier(mut self, verifier: Verifier) -> Self {
        self.verifiers.push(verifier);
        self
    }

    /// Calls `hook` with the precise reason for every refused request, for
    /// logs and metrics (the response body never carries it). Called on the
    /// request path: keep it fast and never panic in it.
    #[must_use]
    pub fn on_reject(mut self, hook: impl Fn(&Rejection) + Send + Sync + 'static) -> Self {
        self.on_reject = Some(Arc::new(hook));
        self
    }

    /// Deserializes the claims into your own type `T` (with
    /// [`Verifier::verify_as`]) instead of [`Claims`]. Handlers then read
    /// [`VerifiedToken<T>`] (or `Auth<T>` with the `axum` feature). A token
    /// whose claims do not deserialize into `T` is refused as invalid.
    #[must_use]
    pub fn claims<T>(self) -> AuthLayerBuilder<T> {
        AuthLayerBuilder {
            issuers: self.issuers,
            audiences: self.audiences,
            any_audience: self.any_audience,
            allow: self.allow,
            required_type: self.required_type,
            any_type: self.any_type,
            leeway: self.leeway,
            scopes: self.scopes,
            keys: self.keys,
            key_sets: self.key_sets,
            remote: self.remote,
            verifiers: self.verifiers,
            on_reject: self.on_reject,
            accept_test_tokens: self.accept_test_tokens,
            claims: PhantomData,
        }
    }

    /// Accepts tokens marked with [`TEST_TOKEN_CLAIM`](crate::TEST_TOKEN_CLAIM).
    /// Only `TestIssuer` calls this; it is not public.
    #[cfg(feature = "testing")]
    #[must_use]
    pub(crate) fn accept_test_tokens(mut self) -> Self {
        self.accept_test_tokens = true;
        self
    }

    /// Checks the configuration and builds the layer.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] when there is no key source or more than
    /// one kind; no issuer or more than one; settings next to
    /// [`verifier`](Self::verifier) that the verifier already fixes, or a
    /// verifier that accepts classical algorithms; a classical algorithm in
    /// [`allow`](Self::allow); a scope that is not a valid scope-token
    /// (RFC 6749, Section 3.3).
    ///
    /// [`ConfigError::Verifier`] for everything
    /// [`VerifierBuilder::build`](latticegate_jose::VerifierBuilder::build)
    /// refuses: no audience and no `any_audience`, or both; an empty
    /// allow-list; a leeway out of range; static keys none of which uses
    /// an allowed algorithm; two keys with the same key ID.
    pub fn build(mut self) -> Result<AuthLayer<C>, ConfigError> {
        observe::describe();
        for scope in &self.scopes {
            if !is_scope_token(scope) {
                return invalid(format!(
                    "\"{}\" is not a valid scope (RFC 6749, Section 3.3: visible ASCII without \
                     spaces, quotes or backslashes); pass each scope separately to require_scopes",
                    sanitize(scope)
                ));
            }
        }
        let static_keys = !self.keys.is_empty() || !self.key_sets.is_empty();
        let kinds = usize::from(static_keys)
            + usize::from(!self.remote.is_empty())
            + usize::from(!self.verifiers.is_empty());
        if kinds == 0 {
            return invalid(
                "no keys to verify tokens with: add the issuer's JWK Set with \
                 .jwks(RemoteJwks::new(\"https://issuer.example/.well-known/jwks.json\")?) \
                 (feature `fetch`), or static keys with .key(..)/.key_set(..), or .verifier(..)",
            );
        }
        if kinds > 1 || self.remote.len() > 1 || self.verifiers.len() > 1 {
            return invalid(
                "more than one key source: use exactly one of .jwks(..) (once), \
                 .key(..)/.key_set(..), or .verifier(..) (once)",
            );
        }
        let mut token_limit = latticegate_jose::jws::DEFAULT_MAX_TOKEN_LEN;
        let keys = match self.verifiers.pop() {
            Some(verifier) => {
                token_limit = verifier.max_token_len();
                let mut fixed = Vec::new();
                if !self.issuers.is_empty() {
                    fixed.push("issuer");
                }
                if !self.audiences.is_empty() || self.any_audience {
                    fixed.push("audience");
                }
                if self.allow.is_some() {
                    fixed.push("allow");
                }
                if self.required_type.is_some() || self.any_type {
                    fixed.push("the token type");
                }
                if self.leeway.is_some() {
                    fixed.push("leeway");
                }
                if !fixed.is_empty() {
                    return invalid(format!(
                        "the Verifier passed to .verifier(..) already fixes {}; set them on \
                         latticegate_jose::VerifierBuilder instead, or drop .verifier(..) and \
                         use .jwks(..) or .key(..)",
                        fixed.join(", ")
                    ));
                }
                if let Some(classical) = verifier
                    .allowed_algorithms()
                    .iter()
                    .find(|alg| !alg.is_post_quantum())
                {
                    return invalid(format!(
                        "the Verifier passed to .verifier(..) accepts {classical}, a \
                         quantum-vulnerable algorithm; latticegate-tower admits post-quantum \
                         (ML-DSA) tokens only, so build the verifier without classical algorithms"
                    ));
                }
                Keys::Static(verifier)
            }
            None => {
                let settings = self.settings()?;
                match self.remote.pop() {
                    Some(jwks) => {
                        // Check the whole configuration now rather than at
                        // the first request, by building a verifier with a
                        // stand-in key; it is never used.
                        let stand_in = placeholder_key(&settings.allow);
                        let mut issuer = settings.issuer();
                        if let Some(key) = stand_in {
                            issuer = issuer.key(key);
                        }
                        settings.verifier(issuer)?;
                        // Every set fetched from now on is installed only if
                        // this layer can build its verifier from it.
                        let consumer = settings.clone();
                        let id = jwks.register(Arc::new(move |set: &JwkSet| {
                            consumer.verifier(consumer.issuer().key_set(set.clone()))
                        }));
                        Keys::Remote(RemoteKeys {
                            jwks,
                            id,
                            settings,
                            late: ArcSwapOption::empty(),
                        })
                    }
                    None => {
                        let mut issuer = settings.issuer();
                        for key in self.keys {
                            issuer = issuer.key(key);
                        }
                        for set in self.key_sets {
                            issuer = issuer.key_set(set);
                        }
                        Keys::Static(settings.verifier(issuer)?)
                    }
                }
            }
        };
        Ok(AuthLayer {
            shared: Arc::new(Shared {
                keys,
                credentials_limit: token_limit.saturating_add(SCHEME_ROOM),
                token_limit,
                scopes: self.scopes.into(),
                on_reject: self.on_reject,
                accept_test_tokens: self.accept_test_tokens,
            }),
            claims: PhantomData,
        })
    }

    fn settings(&self) -> Result<Settings, ConfigError> {
        let issuer = match self.issuers.as_slice() {
            [] => {
                return invalid(
                    "no issuer: add .issuer(\"https://id.example.com\") with the exact iss value \
                     of the tokens you accept",
                );
            }
            [one] if one.is_empty() => {
                return invalid(
                    "the issuer name is empty: pass the iss of the tokens you accept, such as \
                     \"https://id.example.com\", to .issuer(..); if it comes from an environment \
                     variable, check that the variable is set",
                );
            }
            [one] => one.clone(),
            [..] => {
                return invalid(
                    "more than one issuer: an AuthLayer trusts one issuer; for several, build a \
                     latticegate_jose::Verifier with one .issuer(..) each and pass it with \
                     .verifier(..)",
                );
            }
        };
        if self.audiences.iter().any(String::is_empty) {
            return invalid(
                "the audience is empty: pass this service's name in the tokens' aud, such as \
                 \"orders-api\", to .audience(..); if it comes from an environment variable, check \
                 that the variable is set",
            );
        }
        let allow = self
            .allow
            .clone()
            .unwrap_or_else(|| profile::PQ_WEB.to_vec());
        if let Some(classical) = allow.iter().find(|alg| !alg.is_post_quantum()) {
            return invalid(format!(
                "{classical} is quantum-vulnerable; latticegate-tower admits post-quantum (ML-DSA) \
                 tokens only: allow profile::PQ_WEB (the default), profile::CNSA2 or \
                 profile::ML_DSA_ALL"
            ));
        }
        let required_type = match (&self.required_type, self.any_type) {
            (Some(_), true) => {
                return invalid(
                    "both .require_type(..) and .any_type() are set; keep .require_type(..) (the \
                     typ header tokens must have) and remove .any_type(), which switches that \
                     check off",
                );
            }
            (Some(typ), false) => Some(typ.clone()),
            (None, false) => Some(DEFAULT_TYPE.to_owned()),
            (None, true) => None,
        };
        Ok(Settings {
            issuer,
            audiences: self.audiences.clone(),
            any_audience: self.any_audience,
            allow,
            required_type,
            leeway: self.leeway.unwrap_or(DEFAULT_LEEWAY_SECS),
        })
    }
}

/// A syntactically valid ML-DSA public key for the first allowed algorithm,
/// used only to let `VerifierBuilder::build` check a remote configuration
/// before any key set has been fetched. Every byte string of the right
/// length is a valid encoding (FIPS 204, Algorithm 23).
fn placeholder_key(allow: &[Algorithm]) -> Option<VerifyingKey> {
    let algorithm = allow.iter().copied().find(|alg| alg.is_post_quantum())?;
    let len = algorithm.public_key_len()?;
    VerifyingKey::from_bytes(algorithm, &vec![0; len]).ok()
}

#[cfg(test)]
mod tests {
    use latticegate_jose::{Algorithm, profile};

    use super::{is_scope_token, placeholder_key};

    #[test]
    fn scope_tokens_follow_rfc_6749() {
        for ok in [
            "orders:read",
            "a",
            "https://api.example.com/orders.read",
            "!#[]~",
        ] {
            assert!(is_scope_token(ok), "{ok}");
        }
        for bad in ["", "a b", "a\"b", "a\\b", "é", "a\tb"] {
            assert!(!is_scope_token(bad), "{bad}");
        }
    }

    #[test]
    fn placeholder_keys_exist_for_every_profile() {
        for allow in [profile::PQ_WEB, profile::CNSA2, profile::ML_DSA_ALL] {
            let key = placeholder_key(allow).expect("placeholder");
            assert_eq!(key.algorithm(), allow[0]);
        }
        assert!(placeholder_key(&[]).is_none());
        assert!(placeholder_key(&[Algorithm::Es256]).is_none());
    }
}
