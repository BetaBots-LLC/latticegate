//! A JWK Set fetched from the issuer and cached, with the behaviour of the
//! reference implementation (`examples/tanstack-start-auth`, the orders
//! service): one fetch at a time shared by every request that needs it, a
//! cache lifetime, at most one fetch per cool-down whatever the tokens say
//! (failed fetches count), a timeout, and refusal when no current key set
//! can be had.

use core::any::Any;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use futures_util::FutureExt as _;
use futures_util::future::{Either, Shared, select};
use http::header::LOCATION;
use http::uri::{Authority, Scheme};
use http::{Response, StatusCode, Uri};
use latticegate_jose::{Error as JoseError, JwkSet, Verifier};
use serde_json::Value;

use crate::ConfigError;
use crate::error::{invalid, sanitize};
use crate::observe::{self, FetchProbe};

/// How long a fetched JWK Set is used before it is fetched again: five
/// minutes.
pub const DEFAULT_CACHE_LIFETIME: Duration = Duration::from_secs(300);

/// The cool-down: 30 seconds. After a fetch for an unknown key ID, and
/// after a fetch that failed, no fetch for an unknown key ID and no retry
/// for this long. A token with a made-up key ID (which anyone can send) or
/// an issuer that is down cannot make this crate fetch more often; a
/// successful routine fetch does not start it, so a key rotation right
/// after one is picked up at once.
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(30);

/// How long one fetch, redirects included, may take: five seconds.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest cache lifetime [`RemoteJwksBuilder::cache_lifetime`]
/// accepts: one day (86 400 s), as in the JavaScript kit. A key the issuer
/// withdraws (because it leaked, for example) is still trusted here until
/// the cached set expires.
pub const MAX_CACHE_LIFETIME: Duration = Duration::from_secs(86_400);

/// The shortest cool-down [`RemoteJwksBuilder::cooldown`] accepts: one
/// second. Below that, made-up key IDs could make this service fetch in a
/// loop.
pub const MIN_COOLDOWN: Duration = Duration::from_secs(1);

/// The longest cool-down [`RemoteJwksBuilder::cooldown`] accepts: five
/// minutes. A token signed with a key the issuer just published is refused
/// for up to one cool-down.
pub const MAX_COOLDOWN: Duration = Duration::from_secs(300);

/// The largest JWK Set document accepted: 128 KiB. An ML-DSA-87 public
/// JWK is about 3.6 KB (a 2592-byte key, base64url-encoded), so this holds
/// [`DEFAULT_MAX_KEYS`] of them with room for classical keys and
/// formatting.
pub const DEFAULT_MAX_BODY_LEN: usize = 128 * 1024;

/// The most keys accepted in one JWK Set: 32.
pub const DEFAULT_MAX_KEYS: usize = 32;

/// Redirects followed when [`RemoteJwksBuilder::allow_redirects`] is set: 5,
/// all on the configured URL's origin.
pub const MAX_REDIRECTS: usize = 5;

/// A boxed, sendable future, as returned by [`Timer`] and [`JwksFetcher`].
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// The time source of a [`RemoteJwks`]: a monotonic clock and a sleep.
/// Injectable so that tests control time, and so that a `RemoteJwks` runs
/// on an executor other than Tokio; the default is [`TokioTimer`].
pub trait Timer: Send + Sync + 'static {
    /// Monotonic time elapsed since a fixed origin chosen by the timer. If
    /// it ever goes back, a cached set fetched "later" is no longer trusted
    /// and the cool-down still counts from the last attempt.
    fn now(&self) -> Duration;

    /// A future that completes after `duration`. Used for the fetch
    /// timeout: when it completes first, the fetch is dropped.
    fn sleep(&self, duration: Duration) -> BoxFuture<()>;
}

/// The default [`Timer`]: `tokio::time`. Its `sleep` needs a Tokio runtime
/// with the timer enabled (`#[tokio::main]` enables it). Without one, a
/// [`RemoteJwks`] using it does not fetch and reports
/// [`KeySetError::NoRuntime`]; on another executor, give the builder your
/// own [`Timer`] (and a [`JwksFetcher`] that runs there).
#[derive(Clone, Copy, Debug)]
pub struct TokioTimer {
    origin: tokio::time::Instant,
}

impl TokioTimer {
    /// A timer whose origin is now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}

impl Default for TokioTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl Timer for TokioTimer {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// One HTTP GET, the only network access a [`RemoteJwks`] makes.
///
/// With the `fetch` feature the default is [`HttpsFetcher`](crate::HttpsFetcher).
/// Implement it to use your own HTTP client. The contract:
///
/// * Make exactly one `GET` of `uri`; do **not** follow redirects (return
///   the 3xx response: [`RemoteJwks`] applies its own redirect policy).
/// * Read at most `max_body_len` bytes of the body and return
///   [`FetchError::body_too_large`] beyond that, without buffering the rest.
/// * Verify TLS certificates as your client normally does.
///
/// Timeouts are applied by [`RemoteJwks`], which drops the future.
pub trait JwksFetcher: Send + Sync + 'static {
    /// Fetches `uri`.
    fn fetch(
        &self,
        uri: &Uri,
        max_body_len: usize,
    ) -> BoxFuture<Result<Response<Vec<u8>>, FetchError>>;
}

/// A [`JwksFetcher`] failure.
#[derive(Clone)]
pub struct FetchError {
    kind: FetchErrorKind,
}

#[derive(Clone)]
enum FetchErrorKind {
    BodyTooLarge { max: usize },
    Other(Arc<dyn std::error::Error + Send + Sync>),
}

impl FetchError {
    /// Wraps an error of your HTTP client (connection refused, TLS failure,
    /// DNS failure …).
    pub fn new(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self {
            kind: FetchErrorKind::Other(Arc::from(error.into())),
        }
    }

    /// The response body is longer than `max` bytes.
    #[must_use]
    pub fn body_too_large(max: usize) -> Self {
        Self {
            kind: FetchErrorKind::BodyTooLarge { max },
        }
    }

    /// `true` for [`body_too_large`](Self::body_too_large).
    #[must_use]
    pub fn is_body_too_large(&self) -> bool {
        matches!(self.kind, FetchErrorKind::BodyTooLarge { .. })
    }
}

impl fmt::Debug for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            FetchErrorKind::BodyTooLarge { max } => {
                f.debug_struct("BodyTooLarge").field("max", max).finish()
            }
            FetchErrorKind::Other(error) => f.debug_tuple("FetchError").field(error).finish(),
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            FetchErrorKind::BodyTooLarge { max } => {
                write!(f, "the response body is longer than {max} bytes")
            }
            FetchErrorKind::Other(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            FetchErrorKind::BodyTooLarge { .. } => None,
            FetchErrorKind::Other(error) => Some(&**error),
        }
    }
}

/// Why a [`RemoteJwks`] has no usable key set. Each message says what to
/// check or change.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum KeySetError {
    /// No current key set is cached and the cool-down does not allow a new
    /// attempt yet.
    NotLoaded,
    /// The default [`TokioTimer`] is in use but no Tokio runtime is
    /// running, so no fetch can be timed. Nothing was fetched.
    NoRuntime,
    /// The fetch did not finish within the timeout.
    TimedOut {
        /// The timeout.
        after: Duration,
    },
    /// The HTTP client failed (connection, DNS, TLS …).
    Fetch(FetchError),
    /// The server answered with a status other than 200.
    Status(StatusCode),
    /// The server answered with a redirect, and redirects are not allowed.
    Redirect {
        /// The redirect status.
        status: StatusCode,
        /// The `Location` header, without user information, query or
        /// fragment, sanitized for logs.
        location: Option<String>,
    },
    /// Redirects are allowed, but this one leads somewhere this crate does
    /// not fetch from (another origin, plain http, a relative reference, or
    /// one hop too many).
    RedirectRefused {
        /// The `Location` header, without user information, query or
        /// fragment, sanitized for logs.
        location: String,
        /// Why it was refused.
        reason: &'static str,
    },
    /// The document is longer than the limit.
    BodyTooLarge {
        /// The limit in bytes.
        max: usize,
    },
    /// The document is not a JWK Set (not UTF-8, not JSON, no `keys`
    /// array, duplicate member names …).
    InvalidDocument(String),
    /// The document has more keys than the limit.
    TooManyKeys {
        /// Number of entries in `keys`.
        count: usize,
        /// The limit.
        max: usize,
    },
    /// A key of the set contains private or symmetric key material. The
    /// whole set is refused: a published key set must never contain one,
    /// and anyone who fetched it can now sign tokens.
    PrivateKeyMaterial {
        /// Position of the key in `keys`.
        index: usize,
        /// Its `kid`, sanitized, if it has one.
        kid: Option<String>,
    },
    /// The set contains no ML-DSA key this crate can use.
    NoPostQuantumKey {
        /// How many keys were skipped (other algorithms, invalid keys).
        skipped: usize,
    },
    /// The verifier of a layer using this set refused it (for example: two
    /// keys with the same key ID, or no key for an algorithm the layer
    /// allows). The set is not installed; a previously cached set stays in
    /// use until it expires.
    Unusable(latticegate_jose::Error),
}

impl fmt::Display for KeySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoaded => f.write_str(
                "no current JWK Set is cached and the cool-down does not allow a fetch yet; \
                 retry after the cool-down, and check that the Timer never goes back",
            ),
            Self::NoRuntime => f.write_str(
                "no Tokio runtime is running, and the default TokioTimer needs one to time the \
                 fetch; run inside a Tokio runtime, or give RemoteJwksBuilder::timer (and \
                 RemoteJwksBuilder::fetcher) implementations for your executor",
            ),
            Self::TimedOut { after } => write!(
                f,
                "fetching the JWK Set took longer than {} ms; check that the issuer is reachable \
                 from this host",
                after.as_millis()
            ),
            Self::Fetch(error) => write!(
                f,
                "fetching the JWK Set failed: {error}; check the URL, DNS, network and TLS \
                 certificates"
            ),
            Self::Status(status) => write!(
                f,
                "the JWK Set URL answered {status} instead of 200; check the URL and the issuer"
            ),
            Self::Redirect { status, location } => write!(
                f,
                "the JWK Set URL answered {status} redirecting to \"{}\"; configure the final \
                 https URL. Allow same-origin redirects (RemoteJwksBuilder::allow_redirects) only \
                 if this service's configuration is the mistake",
                location.as_deref().unwrap_or("")
            ),
            Self::RedirectRefused { location, reason } => write!(
                f,
                "the redirect of the JWK Set URL to \"{location}\" was not followed: {reason}; \
                 configure the final https URL"
            ),
            Self::BodyTooLarge { max } => write!(
                f,
                "the JWK Set is longer than {max} bytes; check that the URL is the issuer's \
                 jwks_uri and that the issuer publishes only its current keys. Raise \
                 RemoteJwksBuilder::max_body_len only if this service's configuration is the \
                 mistake"
            ),
            Self::InvalidDocument(why) => write!(
                f,
                "the document at the JWK Set URL is not a JWK Set ({why}); check that the URL is \
                 the issuer's jwks_uri"
            ),
            Self::TooManyKeys { count, max } => write!(
                f,
                "the JWK Set has {count} keys, more than the limit of {max}; the issuer must \
                 publish fewer (retire keys whose tokens have expired). Raise \
                 RemoteJwksBuilder::max_keys only if this service's configuration is the mistake"
            ),
            Self::PrivateKeyMaterial { index, kid } => write!(
                f,
                "key {index} (kid \"{}\") of the JWK Set contains private or symmetric key \
                 material, so the whole set is refused; the issuer must remove it from the \
                 published set and replace that key, which is now compromised",
                kid.as_deref().unwrap_or("")
            ),
            Self::NoPostQuantumKey { skipped } => write!(
                f,
                "the JWK Set has no ML-DSA (AKP) key this crate can use ({skipped} keys skipped); \
                 the issuer must publish its ML-DSA public key (RFC 9964)"
            ),
            Self::Unusable(error) => write!(
                f,
                "the JWK Set cannot be used ({error}); the issuer must fix the set. Change the \
                 layer's allowed algorithms only if this service's configuration is the mistake"
            ),
        }
    }
}

impl std::error::Error for KeySetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fetch(error) => Some(error),
            Self::Unusable(error) => Some(error),
            _ => None,
        }
    }
}

/// An issuer's JWK Set, fetched from its URL (its `jwks_uri`) and cached.
///
/// Give it to [`AuthLayerBuilder::jwks`](crate::AuthLayerBuilder::jwks).
/// One `RemoteJwks` can be shared (it is cheap to clone) by several layers
/// that trust the same issuer: they then share one cache and one fetch.
///
/// Behaviour, with the defaults:
///
/// * The first request fetches the set; concurrent requests wait for that
///   one fetch (any number of them, each for at most the timeout). On a
///   Tokio runtime the fetch runs as its own task, so it completes even if
///   every waiting request is dropped.
/// * A fetched set is installed only if every layer using this
///   `RemoteJwks` can build its verifier from it; otherwise the previous
///   set stays in use and the attempt counts as failed.
/// * The set is used for less than 5 minutes ([`DEFAULT_CACHE_LIFETIME`],
///   at most [`MAX_CACHE_LIFETIME`]), counted from when its fetch started,
///   and never longer. In the last part of that time (from `lifetime -
///   min(2 × cool-down, lifetime / 2)`, 240 s by default) one request at a
///   time refreshes it, while the others keep using it; if that refresh
///   fails, the set is used until it expires and the refresh is retried
///   after the cool-down.
/// * A token whose key ID is not in the set triggers a refetch (that is
///   what a key rotation looks like from here), at most once per 30-second
///   cool-down ([`DEFAULT_COOLDOWN`]); a failed fetch also starts the
///   cool-down, a successful routine fetch does not. Within the cool-down
///   the token is refused.
/// * A fetch that takes longer than 5 seconds ([`DEFAULT_TIMEOUT`]) is
///   abandoned and counts as a failure, as does a fetch that panics (a bug
///   in a custom [`JwksFetcher`] or [`Timer`]).
/// * When the cached set has expired and cannot be refreshed, every request
///   is refused with 503: a key set the issuer may have revoked is not
///   trusted.
/// * Only `https` URLs, except loopback addresses (`localhost`,
///   `127.0.0.0/8`, `::1`) or with [`danger_allow_http`](RemoteJwksBuilder::danger_allow_http).
///   No redirects unless [`allow_redirects`](RemoteJwksBuilder::allow_redirects),
///   and then only on the same origin.
/// * The document must be at most 128 KiB with at most 32 keys, must
///   contain no private or symmetric key material, and must contain at
///   least one ML-DSA key; keys of other algorithms are skipped.
///
/// ```
/// # #[cfg(feature = "fetch")]
/// # fn main() -> Result<(), latticegate_tower::ConfigError> {
/// use latticegate_tower::RemoteJwks;
///
/// let jwks = RemoteJwks::new("https://id.example.com/.well-known/jwks.json")?;
/// # let _ = jwks;
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "fetch"))]
/// # fn main() {}
/// ```
#[derive(Clone)]
pub struct RemoteJwks {
    inner: Arc<Inner>,
}

struct Inner {
    url: Uri,
    fetcher: Arc<dyn JwksFetcher>,
    timer: Arc<dyn Timer>,
    /// The timer is a [`TokioTimer`], which needs a Tokio runtime.
    needs_tokio: bool,
    policy: Policy,
    /// The last key set fetched and accepted, read without a lock.
    cached: ArcSwapOption<Snapshot>,
    refresh: Mutex<RefreshState>,
    /// What each layer using this set builds from it; a fetched set is
    /// installed only if all of them succeed.
    consumers: RwLock<Vec<Consumer>>,
    /// What a fetched document becomes.
    contents: Contents,
}

/// What a fetched document becomes: an ML-DSA JWK Set for the layers that
/// use it, or (for the token exchange only) a provider's classical keys,
/// which never reach a layer or a `Verifier`.
#[derive(Clone)]
enum Contents {
    PostQuantum,
    #[cfg(feature = "exchange")]
    Classical(ClassicalParser),
}

/// A failure of a classical document's fetch, repeated without a new
/// attempt because the cool-down has not ended.
#[cfg(feature = "exchange")]
#[derive(Debug)]
pub(crate) struct Repeated {
    pub(crate) error: KeySetError,
    pub(crate) wait: Duration,
}

#[cfg(feature = "exchange")]
impl fmt::Display for Repeated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.wait.as_secs() + u64::from(self.wait.subsec_nanos() > 0);
        write!(f, "{} (not retried for another {seconds} s)", self.error)
    }
}

#[cfg(feature = "exchange")]
impl std::error::Error for Repeated {}

/// Validates a provider's classical JWK Set document (UTF-8 text).
#[cfg(feature = "exchange")]
pub(crate) type ClassicalParser =
    Arc<dyn Fn(&str) -> Result<crate::exchange::ClassicalKeys, KeySetError> + Send + Sync>;

/// Builds the verifier of one layer from a key set.
pub(crate) type Consumer = Arc<dyn Fn(&JwkSet) -> Result<Verifier, JoseError> + Send + Sync>;

#[derive(Clone, Copy, Debug)]
struct Policy {
    cache_lifetime: Duration,
    cooldown: Duration,
    timeout: Duration,
    max_body_len: usize,
    max_keys: usize,
    follow_redirects: bool,
    /// Age from which a set is refreshed early.
    refresh_after: Duration,
}

/// A key set as fetched and accepted, numbered, with the verifier of every
/// layer registered when it was fetched (indexed by the layer's
/// registration number).
pub(crate) struct Snapshot {
    pub(crate) generation: u64,
    pub(crate) set: JwkSet,
    pub(crate) verifiers: Vec<Verifier>,
    /// The provider's keys, for a set made with
    /// [`RemoteJwksBuilder::build_classical`] (the set above is then empty).
    #[cfg(feature = "exchange")]
    pub(crate) classical: Option<Arc<crate::exchange::ClassicalKeys>>,
    fetched_at: Duration,
}

type FlightOutcome = Result<Arc<Snapshot>, KeySetError>;

/// What started a fetch: recorded by the `telemetry` feature, and an
/// unknown key ID starts the cool-down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FetchReason {
    /// No current set is cached: the first request, or the set expired.
    Load,
    /// The early refresh in the last part of the cache lifetime.
    Refresh,
    /// A token named a key the cached set does not have.
    UnknownKid,
}

/// A fetched set every layer can use, and its verifiers.
struct Accepted {
    set: JwkSet,
    verifiers: Vec<Verifier>,
    #[cfg(feature = "exchange")]
    classical: Option<Arc<crate::exchange::ClassicalKeys>>,
}
type Flight = Shared<BoxFuture<FlightOutcome>>;

/// What the locked part of [`RemoteJwks::current`] or
/// [`RemoteJwks::refresh`] concluded.
enum Decision {
    /// The answer, at once.
    Ready(FlightOutcome),
    /// Wait for this fetch.
    Wait(Flight),
    /// Wait for this early refresh; if it fails, use the set that is still
    /// current.
    Refresh {
        flight: Flight,
        current: Arc<Snapshot>,
    },
}

async fn settle(decision: Decision) -> FlightOutcome {
    match decision {
        Decision::Ready(outcome) => outcome,
        Decision::Wait(flight) => flight.await,
        Decision::Refresh { flight, current } => Ok(flight.await.unwrap_or(current)),
    }
}

#[derive(Default)]
struct RefreshState {
    /// The fetch in progress, if any. A completed flight may linger here
    /// until the next one replaces it; it is recognised by `peek`.
    flight: Option<Flight>,
    /// No fetch for an unknown key ID, and no retry after a failed fetch,
    /// before this time. Set when a fetch for an unknown key ID starts and
    /// when any fetch fails (counted from its start); a successful routine
    /// fetch (first load, expiry, early refresh) leaves it alone.
    blocked_until: Option<Duration>,
    /// Why the last fetch failed, if it did.
    last_error: Option<KeySetError>,
    generation: u64,
}

impl RemoteJwks {
    /// A remote JWK Set at `url` with every default and the built-in
    /// [`HttpsFetcher`](crate::HttpsFetcher).
    ///
    /// # Errors
    ///
    /// As [`RemoteJwksBuilder::build`].
    #[cfg(feature = "fetch")]
    pub fn new(url: &str) -> Result<Self, ConfigError> {
        Self::builder(url).build()
    }

    /// Starts configuring a remote JWK Set at `url`.
    #[must_use]
    pub fn builder(url: &str) -> RemoteJwksBuilder {
        RemoteJwksBuilder {
            url: url.to_owned(),
            fetcher: None,
            timer: None,
            cache_lifetime: DEFAULT_CACHE_LIFETIME,
            cooldown: DEFAULT_COOLDOWN,
            timeout: DEFAULT_TIMEOUT,
            max_body_len: DEFAULT_MAX_BODY_LEN,
            max_keys: DEFAULT_MAX_KEYS,
            follow_redirects: false,
            allow_http: false,
        }
    }

    /// The URL the set is fetched from.
    #[must_use]
    pub fn url(&self) -> &Uri {
        &self.inner.url
    }

    /// Fetches the set now unless a current copy is cached, so that the
    /// first request does not wait and a wrong URL shows at start-up (for
    /// example from a readiness check). After a failed fetch, the cool-down
    /// applies.
    ///
    /// # Errors
    ///
    /// Why no key set is available.
    pub async fn preload(&self) -> Result<(), KeySetError> {
        self.current().await.map(|_| ())
    }

    pub(crate) fn now(&self) -> Duration {
        self.inner.timer.now()
    }

    /// Registers what a layer builds from every fetched set; returns its
    /// index in [`Snapshot::verifiers`]. Sets fetched from now on are
    /// installed only if this succeeds too.
    pub(crate) fn register(&self, consumer: Consumer) -> usize {
        let mut consumers = self
            .inner
            .consumers
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        consumers.push(consumer);
        consumers.len() - 1
    }

    /// The cached set if it is younger than the cache lifetime. A set that
    /// looks fetched in the future (the timer went back) is not trusted.
    pub(crate) fn fresh(&self, now: Duration) -> Option<Arc<Snapshot>> {
        let cached = self.inner.cached.load_full()?;
        let age = now.checked_sub(cached.fetched_at)?;
        (age < self.inner.policy.cache_lifetime).then_some(cached)
    }

    /// In the last part of its lifetime, from `lifetime - min(2 × cool-down,
    /// lifetime / 2)` (240 s with the defaults), a set is refreshed early.
    fn in_refresh_window(&self, snapshot: &Snapshot, now: Duration) -> bool {
        now.saturating_sub(snapshot.fetched_at) >= self.inner.policy.refresh_after
    }

    /// `true` if this request should refresh the still-current `snapshot`
    /// early, and wait for it: in the refresh window, with no fetch in
    /// progress and none blocked by a recent failure.
    pub(crate) fn refresh_due(&self, snapshot: &Snapshot, now: Duration) -> bool {
        if !self.in_refresh_window(snapshot, now) {
            return false;
        }
        let state = self.inner.lock();
        Inner::in_progress(&state).is_none() && !self.inner.blocked(&state, now)
    }

    /// `true` if [`refresh`](Self::refresh) would fetch or join a fetch
    /// now, rather than answer from the cache.
    pub(crate) fn would_refetch(&self, now: Duration) -> bool {
        let state = self.inner.lock();
        Inner::in_progress(&state).is_some() || !self.inner.blocked(&state, now)
    }

    /// How long until the next fetch attempt is allowed (at least 1 s).
    pub(crate) fn retry_after(&self, now: Duration) -> Duration {
        let state = self.inner.lock();
        let wait = match state.blocked_until {
            Some(until) => until.saturating_sub(now),
            None => self.inner.policy.cooldown,
        };
        wait.max(Duration::from_secs(1))
    }

    /// How long until the cached set expires (at least 1 s).
    pub(crate) fn expires_in(&self, snapshot: &Snapshot, now: Duration) -> Duration {
        let age = now.saturating_sub(snapshot.fetched_at);
        self.inner
            .policy
            .cache_lifetime
            .saturating_sub(age)
            .max(Duration::from_secs(1))
    }

    /// The set to verify a request with: the cached set while it is
    /// current (refreshed early by one request in its refresh window), else
    /// a fetch, shared with every request that needs it. After a failed
    /// fetch, no new one before the cool-down ends.
    pub(crate) async fn current(&self) -> FlightOutcome {
        let now = self.now();
        if let Some(fresh) = self.fresh(now) {
            if !self.in_refresh_window(&fresh, now) {
                return Ok(fresh);
            }
        }
        settle(self.decide_current(now)).await
    }

    /// A set newer than the one numbered `seen`, for a token whose key ID
    /// that set lacks: a set installed since, a fetch in progress, or a new
    /// fetch unless the cool-down blocks it (then the current set).
    pub(crate) async fn refresh(&self, seen: u64) -> FlightOutcome {
        let now = self.now();
        settle(self.decide_refresh(now, seen)).await
    }

    /// The locked part of [`current`](Self::current). The cache is read
    /// again here: a fetch may have completed since the lock-free check,
    /// and `complete` installs sets under this same lock.
    fn decide_current(&self, now: Duration) -> Decision {
        let mut state = self.inner.lock();
        let fresh = self.fresh(now);
        let in_progress = Inner::in_progress(&state);
        if let Some(fresh) = fresh {
            if in_progress.is_some()
                || !self.in_refresh_window(&fresh, now)
                || self.inner.blocked(&state, now)
            {
                return Decision::Ready(Ok(fresh));
            }
            return match self.start(&mut state, now, FetchReason::Refresh) {
                Ok(flight) => Decision::Refresh {
                    flight,
                    current: fresh,
                },
                Err(_) => Decision::Ready(Ok(fresh)),
            };
        }
        if let Some(flight) = in_progress {
            return Decision::Wait(flight);
        }
        if let Some(error) = &state.last_error {
            if self.inner.blocked(&state, now) {
                #[cfg(feature = "exchange")]
                if matches!(self.inner.contents, Contents::Classical(_)) {
                    // As the npm package's key cache: a failure repeated
                    // within the cool-down is an unavailable set, whatever
                    // the failure was.
                    let wait = state
                        .blocked_until
                        .map_or(Duration::ZERO, |until| until.saturating_sub(now));
                    return Decision::Ready(Err(KeySetError::Fetch(FetchError::new(Repeated {
                        error: error.clone(),
                        wait,
                    }))));
                }
                return Decision::Ready(Err(error.clone()));
            }
        }
        match self.start(&mut state, now, FetchReason::Load) {
            Ok(flight) => Decision::Wait(flight),
            Err(error) => Decision::Ready(Err(error)),
        }
    }

    /// The locked part of [`refresh`](Self::refresh).
    fn decide_refresh(&self, now: Duration, seen: u64) -> Decision {
        let mut state = self.inner.lock();
        let fresh = self.fresh(now);
        if let Some(fresh) = &fresh {
            if fresh.generation != seen {
                return Decision::Ready(Ok(Arc::clone(fresh)));
            }
        }
        if let Some(flight) = Inner::in_progress(&state) {
            return Decision::Wait(flight);
        }
        if self.inner.blocked(&state, now) {
            return Decision::Ready(match fresh {
                Some(fresh) => Ok(fresh),
                None => Err(state.last_error.clone().unwrap_or(KeySetError::NotLoaded)),
            });
        }
        match self.start(&mut state, now, FetchReason::UnknownKid) {
            Ok(flight) => Decision::Wait(flight),
            Err(error) => Decision::Ready(Err(error)),
        }
    }

    /// Starts a fetch, under the lock. A fetch for an unknown key ID starts
    /// the cool-down at once; any fetch that fails starts it when it fails.
    fn start(
        &self,
        state: &mut RefreshState,
        now: Duration,
        reason: FetchReason,
    ) -> Result<Flight, KeySetError> {
        let runtime = tokio::runtime::Handle::try_current().ok();
        if self.inner.needs_tokio && runtime.is_none() {
            // Nothing is fetched, so this is not an attempt.
            return Err(KeySetError::NoRuntime);
        }
        if reason == FetchReason::UnknownKid {
            state.block_until(now.saturating_add(self.inner.policy.cooldown));
        }
        let flight = Inner::start_flight(&self.inner, now, reason);
        state.flight = Some(flight.clone());
        // Drive the fetch on the runtime, so that it completes (and fills
        // the cache) even if every request waiting for it is dropped, as a
        // promise would in the reference. Without a Tokio runtime the
        // waiting requests drive it.
        if let Some(runtime) = runtime {
            drop(runtime.spawn(flight.clone()));
        }
        Ok(flight)
    }
}

impl RefreshState {
    /// Extends the block; never shortens it.
    fn block_until(&mut self, until: Duration) {
        self.blocked_until = Some(
            self.blocked_until
                .map_or(until, |current| current.max(until)),
        );
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, RefreshState> {
        // The state is consistent after every statement, so a panic
        // elsewhere while it was held does not leave it half-updated.
        self.refresh.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn in_progress(state: &RefreshState) -> Option<Flight> {
        state
            .flight
            .as_ref()
            .filter(|flight| flight.peek().is_none())
            .cloned()
    }

    /// A timer that went back keeps the block: it must not open the way to
    /// a burst of fetches.
    fn blocked(&self, state: &RefreshState, now: Duration) -> bool {
        state.blocked_until.is_some_and(|until| now < until)
    }

    fn consumers(&self) -> Vec<Consumer> {
        self.consumers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// One fetch with its timeout, shared by everyone who waits for it.
    /// Everything that runs foreign or fallible code (the fetcher, the
    /// timer, the parser, the verifiers) runs inside `catch_unwind`, so a
    /// panic becomes a failed attempt instead of a shared future that
    /// panics for every later request. The flight keeps only a weak
    /// reference to `Inner`, so a dropped `RemoteJwks` is not kept alive by
    /// a fetch that never completes. A set it installs counts as fetched at
    /// `started_at`.
    fn start_flight(inner: &Arc<Self>, started_at: Duration, reason: FetchReason) -> Flight {
        let weak = Arc::downgrade(inner);
        let policy = inner.policy;
        let fetcher = Arc::clone(&inner.fetcher);
        let timer = Arc::clone(&inner.timer);
        let url = inner.url.clone();
        let contents = inner.contents.clone();
        // Fetches of the issuer's ML-DSA keys only; the token exchange's
        // classical key set is not a key set any layer verifies with.
        let probe = matches!(contents, Contents::PostQuantum).then(|| FetchProbe::start(reason));
        let flight: BoxFuture<FlightOutcome> = Box::pin(async move {
            let consumers = weak.upgrade().map(|inner| inner.consumers());
            let attempt = AssertUnwindSafe(async move {
                let fetch: BoxFuture<Result<Vec<u8>, KeySetError>> =
                    Box::pin(fetch_document(fetcher, url, policy));
                let deadline = timer.sleep(policy.timeout);
                let body = match select(fetch, deadline).await {
                    Either::Left((body, _deadline)) => body?,
                    // Dropping the fetch future here cancels the request.
                    Either::Right(((), _fetch)) => {
                        return Err(KeySetError::TimedOut {
                            after: policy.timeout,
                        });
                    }
                };
                match contents {
                    Contents::PostQuantum => {}
                    #[cfg(feature = "exchange")]
                    Contents::Classical(parse) => {
                        let text = core::str::from_utf8(&body).map_err(|_| {
                            KeySetError::InvalidDocument("is not JSON (UTF-8)".to_owned())
                        })?;
                        // As TextDecoder does by default: a leading byte
                        // order mark is not part of the text.
                        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
                        return Ok(Accepted {
                            set: JwkSet::new(),
                            verifiers: Vec::new(),
                            classical: Some(Arc::new(parse(text)?)),
                        });
                    }
                }
                let set = parse_document(&body, policy)?;
                // Every layer using this set must be able to use it, or it
                // is not installed (the previous set stays).
                let verifiers = consumers
                    .unwrap_or_default()
                    .iter()
                    .map(|consumer| consumer(&set))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(KeySetError::Unusable)?;
                Ok(Accepted {
                    set,
                    verifiers,
                    #[cfg(feature = "exchange")]
                    classical: None,
                })
            })
            .catch_unwind()
            .await;
            let outcome = attempt.unwrap_or_else(|payload| {
                Err(KeySetError::Fetch(FetchError::new(format!(
                    "the fetch panicked ({}); this is a bug in the JwksFetcher or Timer in use",
                    panic_message(payload.as_ref())
                ))))
            });
            if let Some(probe) = probe {
                probe.finish(&outcome);
            }
            match weak.upgrade() {
                Some(inner) => inner.complete(outcome, started_at),
                None => outcome.map(|accepted| {
                    Arc::new(Snapshot {
                        generation: 0,
                        set: accepted.set,
                        verifiers: accepted.verifiers,
                        #[cfg(feature = "exchange")]
                        classical: accepted.classical,
                        fetched_at: started_at,
                    })
                }),
            }
        });
        flight.shared()
    }

    /// Installs an accepted set, or records why the attempt failed and
    /// starts the cool-down. Runs no foreign code.
    fn complete(
        &self,
        outcome: Result<Accepted, KeySetError>,
        started_at: Duration,
    ) -> FlightOutcome {
        let mut state = self.lock();
        match outcome {
            Ok(accepted) => {
                state.generation = state.generation.wrapping_add(1);
                let snapshot = Arc::new(Snapshot {
                    generation: state.generation,
                    set: accepted.set,
                    verifiers: accepted.verifiers,
                    #[cfg(feature = "exchange")]
                    classical: accepted.classical,
                    fetched_at: started_at,
                });
                self.cached.store(Some(Arc::clone(&snapshot)));
                state.last_error = None;
                Ok(snapshot)
            }
            Err(error) => {
                state.block_until(started_at.saturating_add(self.policy.cooldown));
                state.last_error = Some(error.clone());
                Err(error)
            }
        }
    }
}

/// The text of a panic payload, sanitized.
fn panic_message(payload: &(dyn Any + Send)) -> String {
    let text = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message");
    sanitize(text)
}

impl fmt::Debug for RemoteJwks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteJwks")
            .field("url", &redact(&self.inner.url.to_string()))
            .field("policy", &self.inner.policy)
            .finish_non_exhaustive()
    }
}

/// GET with the redirect policy; returns the body of the 200 response.
/// Redirects, when allowed, must stay on the configured URL's origin
/// (scheme, host and port): no downgrade to http, no other host.
async fn fetch_document(
    fetcher: Arc<dyn JwksFetcher>,
    configured: Uri,
    policy: Policy,
) -> Result<Vec<u8>, KeySetError> {
    let mut url = configured.clone();
    for _ in 0..=MAX_REDIRECTS {
        let response = fetcher
            .fetch(&url, policy.max_body_len)
            .await
            .map_err(|error| {
                if error.is_body_too_large() {
                    KeySetError::BodyTooLarge {
                        max: policy.max_body_len,
                    }
                } else {
                    KeySetError::Fetch(error)
                }
            })?;
        let status = response.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok());
            let (true, Some(location)) = (policy.follow_redirects, location) else {
                return Err(KeySetError::Redirect {
                    status,
                    location: location.map(redact),
                });
            };
            url = resolve_redirect(&url, location)
                .and_then(|next| same_origin(&configured, &next).map(|()| next))
                .map_err(|reason| KeySetError::RedirectRefused {
                    location: redact(location),
                    reason,
                })?;
            continue;
        }
        if status != StatusCode::OK {
            return Err(KeySetError::Status(status));
        }
        let body = response.into_body();
        if body.len() > policy.max_body_len {
            return Err(KeySetError::BodyTooLarge {
                max: policy.max_body_len,
            });
        }
        return Ok(body);
    }
    Err(KeySetError::RedirectRefused {
        location: redact(&url.to_string()),
        reason: "more than 5 redirects",
    })
}

/// A redirect target must have the configured URL's scheme, host (compared
/// case-insensitively) and port: no downgrade from https to http, and no
/// other host or port, loopback included.
fn same_origin(configured: &Uri, target: &Uri) -> Result<(), &'static str> {
    if !target.authority().is_some_and(has_valid_port) {
        return Err("its port is not a number from 0 to 65535");
    }
    let port = |uri: &Uri| {
        uri.port_u16().or_else(|| match uri.scheme_str() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        })
    };
    let host = |uri: &Uri| uri.host().map(str::to_ascii_lowercase);
    if target.scheme() != configured.scheme() {
        return Err("it changes the scheme (a redirect never downgrades https to http)");
    }
    if host(target) != host(configured) || port(target) != port(configured) {
        return Err(
            "it leads to another host or port; redirects are followed on the same origin only",
        );
    }
    if target
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'))
    {
        return Err("it contains user information (user@host)");
    }
    Ok(())
}

/// A URL for logs and error messages: no user information, no query, no
/// fragment (any of which may carry a secret), sanitized.
///
/// A valid `https` or `http` URL without user information is shown as it is
/// up to its query: what precedes the first `/` is then the host that
/// requests go to, and an `@` after it belongs to the path (Google publishes
/// a service account's keys at `.../jwk/NAME@PROJECT.iam.gserviceaccount.com`).
/// So is an absolute path, which has no authority at all.
///
/// Anything else is text that was meant to be a URL and may hold a password
/// where a parser does not expect one (`https://user:pass/word@host/`, a
/// missing scheme or slash), so its structure is not trusted: nothing that
/// precedes the last `@` is copied, wherever that `@` is (only the scheme,
/// `https://` or `http://`, is written again). If a `?` or `#` precedes it,
/// the rest is either the host after a password with such a character or
/// the end of a query, and none of it is shown.
pub(crate) fn redact(url: &str) -> String {
    if has_plain_structure(url) {
        return match url.find(['?', '#']) {
            Some(cut) => format!("{}?<redacted>", sanitize(&url[..cut])),
            None => sanitize(url),
        };
    }
    let scheme = ["https://", "http://"]
        .into_iter()
        .find(|scheme| url.starts_with(scheme))
        .unwrap_or("");
    let shown = match url.rsplit_once('@') {
        Some((before, _)) if before.contains(['?', '#']) => {
            return format!("{scheme}<redacted>");
        }
        Some((_, after)) => format!("{scheme}{after}"),
        None => url.to_owned(),
    };
    match shown.find(['?', '#']) {
        Some(cut) => format!("{}?<redacted>", sanitize(&shown[..cut])),
        None => sanitize(&shown),
    }
}

/// Whether `url` is an absolute path, or a valid `https` or `http` URL whose
/// authority is a host and at most a port. What such a URL has before its
/// first `/` is where a request to it goes, never a credential that this
/// crate would send.
fn has_plain_structure(url: &str) -> bool {
    if url.starts_with('/') {
        return !url.starts_with("//");
    }
    let Ok(uri) = url.parse::<Uri>() else {
        return false;
    };
    matches!(uri.scheme_str(), Some("https" | "http"))
        && uri.authority().is_some_and(|authority| {
            !authority.as_str().contains('@')
                && !authority.host().is_empty()
                && has_valid_port(authority)
        })
}

/// Members whose presence marks a JWK as private or symmetric (RFC 7518,
/// Sections 6.2.2, 6.3.2 and 6.4.1; RFC 8037, Section 2; RFC 9964,
/// Section 4).
const SECRET_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "k", "priv"];

fn parse_document(body: &[u8], policy: Policy) -> Result<JwkSet, KeySetError> {
    let text = core::str::from_utf8(body)
        .map_err(|_| KeySetError::InvalidDocument("it is not UTF-8".to_owned()))?;
    let document: Value = serde_json::from_str(text)
        .map_err(|_| KeySetError::InvalidDocument("it is not JSON".to_owned()))?;
    let Some(keys) = document.get("keys").and_then(Value::as_array) else {
        return Err(KeySetError::InvalidDocument(
            "it has no keys array (RFC 7517, Section 5)".to_owned(),
        ));
    };
    if keys.len() > policy.max_keys {
        return Err(KeySetError::TooManyKeys {
            count: keys.len(),
            max: policy.max_keys,
        });
    }
    for (index, key) in keys.iter().enumerate() {
        let Some(key) = key.as_object() else { continue };
        if SECRET_MEMBERS.iter().any(|name| key.contains_key(*name)) {
            return Err(KeySetError::PrivateKeyMaterial {
                index,
                kid: key.get("kid").and_then(Value::as_str).map(sanitize),
            });
        }
    }
    // The strict parse (duplicate members anywhere are refused) and the
    // per-key checks are latticegate-jose's.
    let set =
        JwkSet::from_json(text).map_err(|error| KeySetError::InvalidDocument(error.to_string()))?;
    if set.post_quantum_keys().next().is_none() {
        return Err(KeySetError::NoPostQuantumKey {
            skipped: set.skipped().len(),
        });
    }
    Ok(set)
}

/// Resolves a `Location` value: an absolute URI, or an absolute path on the
/// same origin. Other relative references are refused.
fn resolve_redirect(base: &Uri, location: &str) -> Result<Uri, &'static str> {
    if location.starts_with('/') && !location.starts_with("//") {
        let mut parts = base.clone().into_parts();
        parts.path_and_query = Some(
            location
                .parse()
                .map_err(|_| "the Location header is not a valid path")?,
        );
        return Uri::from_parts(parts).map_err(|_| "the Location header is not a valid URL");
    }
    let uri: Uri = location
        .parse()
        .map_err(|_| "the Location header is not a valid URL")?;
    if uri.scheme().is_none() || uri.authority().is_none() {
        return Err("relative redirect targets other than an absolute path are not followed");
    }
    Ok(uri)
}

/// The URL rules: `https`, or `http` to a loopback address (or with the
/// explicit opt-in); a host; no user information; a valid port or none.
fn check_url(uri: &Uri, allow_http: bool) -> Result<(), &'static str> {
    let authority = uri
        .authority()
        .ok_or("the URL has no host; use an absolute https:// URL")?;
    if authority.as_str().contains('@') {
        return Err(
            "the URL contains user information (user@host), which is not supported; remove it \
             (a JWK Set is public and needs no credentials)",
        );
    }
    if authority.host().is_empty() {
        return Err("the URL has no host; use an absolute https:// URL");
    }
    if !has_valid_port(authority) {
        return Err(
            "what follows the host is not a port (a number from 0 to 65535); correct the port or \
             remove it, and if the URL has a user name or password, remove them too (a JWK Set is \
             public and needs no credentials)",
        );
    }
    match uri.scheme() {
        Some(scheme) if *scheme == Scheme::HTTPS => Ok(()),
        Some(scheme) if *scheme == Scheme::HTTP => {
            if allow_http || is_loopback(authority) {
                Ok(())
            } else {
                Err(
                    "plain http is refused because anyone on the path could replace the keys; \
                     use the issuer's https:// URL. Plain http is accepted for loopback \
                     addresses, and elsewhere only with RemoteJwksBuilder::danger_allow_http, \
                     for a network you fully control",
                )
            }
        }
        _ => Err("only https:// URLs are supported; use the issuer's https:// jwks_uri"),
    }
}

/// Whether nothing follows the host, or `:` and a port: digits that fit a
/// `u16`, or none (RFC 3986, Section 3.2.3: the scheme's default port).
/// `http::Uri` parses `host:anything` and then reports no port, which would
/// silently stand for the default one.
fn has_valid_port(authority: &Authority) -> bool {
    let text = authority.as_str();
    let host_and_port = text.rsplit_once('@').map_or(text, |(_, after)| after);
    match host_and_port.strip_prefix(authority.host()) {
        Some("" | ":") => true,
        Some(rest) => rest.strip_prefix(':').is_some_and(|port| {
            port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
        }),
        None => false,
    }
}

fn is_loopback(authority: &Authority) -> bool {
    let host = authority.host();
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Configures a [`RemoteJwks`]. Every setting has a default; see
/// [`RemoteJwks`] for what they mean.
pub struct RemoteJwksBuilder {
    url: String,
    fetcher: Option<Arc<dyn JwksFetcher>>,
    timer: Option<(Arc<dyn Timer>, bool)>,
    cache_lifetime: Duration,
    cooldown: Duration,
    timeout: Duration,
    max_body_len: usize,
    max_keys: usize,
    follow_redirects: bool,
    allow_http: bool,
}

impl RemoteJwksBuilder {
    /// Uses your own HTTP client. Required without the `fetch` feature;
    /// with it, the default is [`HttpsFetcher`](crate::HttpsFetcher).
    #[must_use]
    pub fn fetcher(mut self, fetcher: impl JwksFetcher) -> Self {
        self.fetcher = Some(Arc::new(fetcher));
        self
    }

    /// Uses another time source (default [`TokioTimer`]): for tests, and
    /// to run on an executor other than Tokio.
    #[must_use]
    pub fn timer(mut self, timer: impl Timer) -> Self {
        let needs_tokio = (&timer as &dyn Any).is::<TokioTimer>();
        self.timer = Some((Arc::new(timer), needs_tokio));
        self
    }

    /// How long a fetched set is used, counted from when its fetch started
    /// (default [`DEFAULT_CACHE_LIFETIME`]). At least the cool-down, at most
    /// [`MAX_CACHE_LIFETIME`].
    #[must_use]
    pub fn cache_lifetime(mut self, lifetime: Duration) -> Self {
        self.cache_lifetime = lifetime;
        self
    }

    /// The cool-down after a fetch for an unknown key ID or a failed fetch
    /// (default [`DEFAULT_COOLDOWN`]), from [`MIN_COOLDOWN`] to
    /// [`MAX_COOLDOWN`], and at most the cache lifetime.
    #[must_use]
    pub fn cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    /// How long one fetch may take, redirects included (default
    /// [`DEFAULT_TIMEOUT`]). Not zero, and at most the cool-down.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The largest document accepted, in bytes (default
    /// [`DEFAULT_MAX_BODY_LEN`]).
    #[must_use]
    pub fn max_body_len(mut self, bytes: usize) -> Self {
        self.max_body_len = bytes;
        self
    }

    /// The most keys accepted in the set (default [`DEFAULT_MAX_KEYS`]).
    #[must_use]
    pub fn max_keys(mut self, keys: usize) -> Self {
        self.max_keys = keys;
        self
    }

    /// Follows up to [`MAX_REDIRECTS`] redirects (301, 302, 303, 307,
    /// 308) on the configured URL's origin: same scheme, host and port, so
    /// never from https to http and never to another host. Off by default:
    /// configure the final URL instead when you can.
    #[must_use]
    pub fn allow_redirects(mut self) -> Self {
        self.follow_redirects = true;
        self
    }

    /// Accepts plain `http://` URLs to any host. **Anyone on the network
    /// path can then replace the issuer's keys and sign tokens your
    /// service accepts.** Loopback addresses are accepted without this.
    /// Only for a network you fully control.
    #[must_use]
    pub fn danger_allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }

    /// Checks the configuration and builds the [`RemoteJwks`]. Nothing is
    /// fetched yet (see [`RemoteJwks::preload`]).
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] when the URL is not an absolute `https`
    /// URL (or `http` to a loopback address); when there is no fetcher
    /// (without the `fetch` feature) or the built-in one cannot load the
    /// system's root certificates; when the cool-down is outside
    /// [`MIN_COOLDOWN`]..=[`MAX_COOLDOWN`], the cache lifetime is shorter
    /// than the cool-down or longer than [`MAX_CACHE_LIFETIME`], the timeout
    /// is zero or longer than the cool-down; or when a size limit is zero.
    pub fn build(self) -> Result<RemoteJwks, ConfigError> {
        self.build_with(Contents::PostQuantum)
    }

    /// As [`build`](Self::build), for a provider's classical JWK Set: each
    /// fetched document is validated by `parse` instead, and installed as
    /// the snapshot's [`classical`](Snapshot::classical) keys. For the
    /// token exchange only; no layer can use such a set.
    #[cfg(feature = "exchange")]
    pub(crate) fn build_classical(self, parse: ClassicalParser) -> Result<RemoteJwks, ConfigError> {
        self.build_with(Contents::Classical(parse))
    }

    fn build_with(self, contents: Contents) -> Result<RemoteJwks, ConfigError> {
        observe::describe();
        let url: Uri = match self.url.parse() {
            Ok(url) => url,
            Err(_) => {
                return invalid(format!(
                    "\"{}\" is not a valid URL; use the issuer's absolute https:// jwks_uri",
                    redact(&self.url)
                ));
            }
        };
        if let Err(reason) = check_url(&url, self.allow_http) {
            return invalid(format!("JWK Set URL \"{}\": {reason}", redact(&self.url)));
        }
        if self.cooldown < MIN_COOLDOWN {
            return invalid(
                "the cool-down is under one second, which would let tokens with made-up key IDs \
                 make this service fetch the JWK Set in a loop; keep the default of 30 seconds",
            );
        }
        if self.cooldown > MAX_COOLDOWN {
            return invalid(
                "the cool-down is over five minutes, so a token signed with a key the issuer just \
                 published would be refused for that long; keep the default of 30 seconds",
            );
        }
        if self.cache_lifetime > MAX_CACHE_LIFETIME {
            return invalid(
                "the cache lifetime is over one day (86400 seconds), so a key the issuer withdraws \
                 would still be trusted for that long; keep the default of 5 minutes",
            );
        }
        if self.cache_lifetime < self.cooldown {
            return invalid(
                "the cache lifetime is shorter than the cool-down, so the cached key set would \
                 expire while no new fetch is allowed and requests would fail; make the lifetime \
                 at least the cool-down",
            );
        }
        if self.timeout.is_zero() || self.timeout > self.cooldown {
            return invalid(
                "the fetch timeout must be more than zero and at most the cool-down; keep the \
                 default of 5 seconds",
            );
        }
        if self.max_body_len == 0 || self.max_keys == 0 {
            return invalid("the size limits must be more than zero; keep the defaults");
        }
        let fetcher = match self.fetcher {
            Some(fetcher) => fetcher,
            None => default_fetcher()?,
        };
        let (timer, needs_tokio) = self
            .timer
            .unwrap_or_else(|| (Arc::new(TokioTimer::new()), true));
        Ok(RemoteJwks {
            inner: Arc::new(Inner {
                url,
                fetcher,
                timer,
                needs_tokio,
                policy: Policy {
                    cache_lifetime: self.cache_lifetime,
                    cooldown: self.cooldown,
                    timeout: self.timeout,
                    max_body_len: self.max_body_len,
                    max_keys: self.max_keys,
                    follow_redirects: self.follow_redirects,
                    // Early refresh in the last min(2 × cool-down, half the
                    // lifetime): at most two tries before the set expires,
                    // never in its first half.
                    refresh_after: self.cache_lifetime.saturating_sub(
                        self.cooldown.saturating_mul(2).min(self.cache_lifetime / 2),
                    ),
                },
                cached: ArcSwapOption::empty(),
                refresh: Mutex::new(RefreshState::default()),
                consumers: RwLock::new(Vec::new()),
                contents,
            }),
        })
    }
}

impl fmt::Debug for RemoteJwksBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteJwksBuilder")
            .field("url", &redact(&self.url))
            .field("cache_lifetime", &self.cache_lifetime)
            .field("cooldown", &self.cooldown)
            .field("timeout", &self.timeout)
            .field("max_body_len", &self.max_body_len)
            .field("max_keys", &self.max_keys)
            .field("allow_redirects", &self.follow_redirects)
            .field("danger_allow_http", &self.allow_http)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "fetch")]
fn default_fetcher() -> Result<Arc<dyn JwksFetcher>, ConfigError> {
    match crate::HttpsFetcher::new() {
        Ok(fetcher) => Ok(Arc::new(fetcher)),
        Err(error) => invalid(format!(
            "the built-in HTTPS client cannot load the system's root certificates ({error}); \
             install them (for example the ca-certificates package), or set SSL_CERT_FILE"
        )),
    }
}

#[cfg(not(feature = "fetch"))]
fn default_fetcher() -> Result<Arc<dyn JwksFetcher>, ConfigError> {
    invalid(
        "no HTTP client: enable the `fetch` feature of latticegate-tower for the built-in HTTPS \
         client, or pass your own with RemoteJwksBuilder::fetcher",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use http::{Response, Uri};
    use latticegate_jose::{Algorithm, JwkSet, SigningKey};

    use super::{
        BoxFuture, Decision, FetchError, JwksFetcher, KeySetError, RemoteJwks, Timer, check_url,
        redact, resolve_redirect, same_origin,
    };

    struct Never;

    impl JwksFetcher for Never {
        fn fetch(&self, _: &Uri, _: usize) -> BoxFuture<Result<Response<Vec<u8>>, FetchError>> {
            Box::pin(std::future::pending())
        }
    }

    struct Stopped;

    impl Timer for Stopped {
        fn now(&self) -> Duration {
            Duration::from_secs(100)
        }

        fn sleep(&self, _: Duration) -> BoxFuture<()> {
            Box::pin(std::future::pending())
        }
    }

    /// The interleaving of review finding F4, replayed step by step: a
    /// request finds no cached set without the lock, then the fetch in
    /// progress completes, then the request takes the lock. Deciding with
    /// the observation made before the lock answered 503 `NotLoaded`
    /// although a current set was cached.
    #[test]
    fn the_decision_under_the_lock_sees_a_set_installed_after_the_lock_free_check() {
        let jwks = RemoteJwks::builder("https://id.example.com/jwks")
            .fetcher(Never)
            .timer(Stopped)
            .build()
            .expect("build");
        let now = jwks.now();
        // 1. The lock-free check: nothing cached.
        assert!(jwks.fresh(now).is_none());
        // 2. Meanwhile the fetch started at `now` completes.
        let key = SigningKey::from_seed(Algorithm::MlDsa65, &[1; 32]).expect("key");
        let set = JwkSet::new().with_key(key.verifying_key());
        let installed = jwks
            .inner
            .complete(
                Ok(super::Accepted {
                    set,
                    verifiers: Vec::new(),
                    #[cfg(feature = "exchange")]
                    classical: None,
                }),
                now,
            )
            .expect("installed");
        // 3. The request takes the lock: it must use that set, neither
        //    refuse nor fetch again.
        match jwks.decide_current(now) {
            Decision::Ready(Ok(snapshot)) => assert!(Arc::ptr_eq(&snapshot, &installed)),
            Decision::Ready(Err(error)) => panic!("refused although a set is cached: {error}"),
            Decision::Wait(_) | Decision::Refresh { .. } => panic!("fetched again"),
        }
        // A token whose key was missing from the set seen before (number 0)
        // gets the set installed since, without a fetch.
        match jwks.decide_refresh(now, 0) {
            Decision::Ready(Ok(snapshot)) => assert!(Arc::ptr_eq(&snapshot, &installed)),
            _ => panic!("did not use the set installed since"),
        }
        assert!(!matches!(
            jwks.decide_refresh(now, installed.generation),
            Decision::Ready(Err(KeySetError::NotLoaded))
        ));
    }

    #[test]
    fn redaction_drops_user_information_query_and_fragment() {
        for (url, shown) in [
            ("https://id.example.com/jwks", "https://id.example.com/jwks"),
            (
                "https://id.example.com/jwks?key=SECRET",
                "https://id.example.com/jwks?<redacted>",
            ),
            (
                "https://user:SECRET@id.example.com:8443/jwks#SECRET",
                "https://id.example.com:8443/jwks?<redacted>",
            ),
            ("/next?SECRET", "/next?<redacted>"),
            ("https://a@b@id.example.com", "https://id.example.com"),
            // Not URLs, or not the ones that were meant: a password with a
            // character that ends the authority, a missing scheme or slash.
            (
                "https://user:SECRET/SECRET@id.example.com/jwks",
                "https://id.example.com/jwks",
            ),
            (
                "https://user:SECRET?SECRET@id.example.com/jwks",
                "https://<redacted>",
            ),
            (
                "https://user:SECRET#SECRET@id.example.com/",
                "https://<redacted>",
            ),
            ("user:SECRET@id.example.com/jwks", "id.example.com/jwks"),
            (
                "https:/user:SECRET@id.example.com/jwks",
                "id.example.com/jwks",
            ),
            ("https:\\\\user:SECRET@id.example.com/", "id.example.com/"),
            // A valid URL: an `@` after its host is in the path or the query.
            (
                "https://id.example.com/jwks?mail=SECRET@SECRET",
                "https://id.example.com/jwks?<redacted>",
            ),
            (
                "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",
                "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",
            ),
            (
                "http://127.0.0.1:8080/jwk/a@b?key=SECRET#SECRET",
                "http://127.0.0.1:8080/jwk/a@b?<redacted>",
            ),
            ("/jwk/a@b.example?SECRET", "/jwk/a@b.example?<redacted>"),
            ("//user:SECRET@id.example.com/jwks", "id.example.com/jwks"),
            (
                "SECRET@id.example.com/?SECRET",
                "id.example.com/?<redacted>",
            ),
        ] {
            assert_eq!(redact(url), shown);
        }
    }

    #[test]
    fn redirects_stay_on_the_configured_origin() {
        let configured = uri("https://id.example.com/jwks");
        for ok in [
            "https://id.example.com/v2/jwks",
            "https://ID.EXAMPLE.COM:443/jwks?x=1",
        ] {
            assert_eq!(same_origin(&configured, &uri(ok)), Ok(()), "{ok}");
        }
        for refused in [
            "https://id.example.com:notaport/jwks",
            "https://id.example.com:99999/jwks",
            "http://id.example.com/jwks",
            "http://id.example.com:443/jwks",
            "http://127.0.0.1:6379/jwks",
            "https://keys.example.com/jwks",
            "https://id.example.com:8443/jwks",
            "https://user@id.example.com/jwks",
        ] {
            assert!(
                same_origin(&configured, &uri(refused)).is_err(),
                "{refused}"
            );
        }
        let loopback = uri("http://127.0.0.1:8080/jwks");
        assert_eq!(
            same_origin(&loopback, &uri("http://127.0.0.1:8080/v2")),
            Ok(())
        );
        assert!(same_origin(&loopback, &uri("http://127.0.0.1:8081/v2")).is_err());
    }

    fn uri(text: &str) -> Uri {
        text.parse().expect("test URL")
    }

    #[test]
    fn url_rules() {
        for ok in [
            "https://id.example.com/jwks",
            "https://id.example.com:8443/.well-known/jwks.json?x=1",
            "http://localhost:3030/jwks",
            "http://LOCALHOST/jwks",
            "http://127.0.0.1:8080/jwks",
            "http://127.1.2.3/jwks",
            "http://[::1]:8080/jwks",
        ] {
            assert_eq!(check_url(&uri(ok), false), Ok(()), "{ok}");
        }
        for refused in [
            "https://id.example.com:notaport/jwks",
            "https://id.example.com:99999/jwks",
            "http://id.example.com/jwks",
            "http://10.0.0.7/jwks",
            "http://[::2]/jwks",
            "http://localhost.evil.example/jwks",
            "ftp://id.example.com/jwks",
            "https://user:pass@id.example.com/jwks",
            "/jwks",
        ] {
            assert!(check_url(&uri(refused), false).is_err(), "{refused}");
        }
        assert_eq!(check_url(&uri("http://10.0.0.7/jwks"), true), Ok(()));
    }

    #[test]
    fn redirect_targets() {
        let base = uri("https://id.example.com/old?x=1");
        assert_eq!(
            resolve_redirect(&base, "/new").expect("path"),
            uri("https://id.example.com/new")
        );
        assert_eq!(
            resolve_redirect(&base, "https://keys.example.com/jwks").expect("absolute"),
            uri("https://keys.example.com/jwks")
        );
        assert!(resolve_redirect(&base, "new").is_err());
        assert!(resolve_redirect(&base, "//evil.example/jwks").is_err());
    }
}
