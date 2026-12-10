//! Signing with a key this process never holds: a key held by a
//! key-management service or a hardware module (decision record 0019).
//!
//! A [`Signer`] states its algorithm and its public key up front and signs
//! the bytes it is given, asynchronously. [`AccessTokenIssuerBuilder::signer`]
//! takes one in place of a [`SigningKey`](crate::SigningKey); the issuer
//! then signs with [`AccessTokenIssuer::sign_async`]. The issuer never
//! trusts what the signer returns: it verifies every signature with the
//! public key it was given when it was built, through the same [`Verifier`]
//! that checks tokens, before it returns a token. A wrong, truncated or
//! over-long signature, a signature under another key, a signer that fails
//! or does not answer in time, all end in an [`Error`] and no token.
//!
//! The AWS KMS implementation is the crate `latticegate-aws-kms`, outside
//! this one, so that nobody who does not use it gets the AWS SDK.
//!
//! [`AccessTokenIssuerBuilder::signer`]: crate::AccessTokenIssuerBuilder::signer
//! [`AccessTokenIssuer::sign_async`]: crate::AccessTokenIssuer::sign_async
//! [`Verifier`]: crate::Verifier

use core::cmp;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::BinaryHeap;
use std::panic::{AssertUnwindSafe, catch_unwind};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::{Algorithm, Error, VerifyingKey};

/// What [`Signer::sign`] returns: the signature, later. Boxed, so that a
/// [`Signer`] can be held as `dyn Signer` and its future sent between
/// threads, with no dependency on an asynchronous runtime.
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, SignerError>> + Send + 'a>>;

/// The longest time an issuer waits for a signer by default: five seconds,
/// as long as a JWK Set fetch may take. See
/// [`AccessTokenIssuerBuilder::signer_timeout`](crate::AccessTokenIssuerBuilder::signer_timeout).
pub const DEFAULT_SIGNER_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest [`signer_timeout`](crate::AccessTokenIssuerBuilder::signer_timeout)
/// an issuer accepts: one minute.
pub const MAX_SIGNER_TIMEOUT: Duration = Duration::from_secs(60);

/// How many signatures an issuer waits for at once by default: 128. One
/// more fails at once with [`Error::SignerUnavailable`], without asking
/// the signer. See
/// [`AccessTokenIssuerBuilder::max_signatures_in_flight`](crate::AccessTokenIssuerBuilder::max_signatures_in_flight).
pub const DEFAULT_MAX_SIGNATURES_IN_FLIGHT: usize = 128;

/// The largest [`max_signatures_in_flight`](crate::AccessTokenIssuerBuilder::max_signatures_in_flight)
/// an issuer accepts: 10,000.
pub const MAX_SIGNATURES_IN_FLIGHT: usize = 10_000;

/// A signing key held elsewhere: a key-management service or a hardware
/// module that signs the bytes it is given and never hands out the
/// private key (decision record 0019).
///
/// Not a `hazmat` interface: an [`AccessTokenIssuer`](crate::AccessTokenIssuer)
/// built with a signer checks, when it is built, that [`algorithm`](Self::algorithm)
/// is an ML-DSA algorithm and is the algorithm of [`public_key`](Self::public_key),
/// reads the public key once, and verifies every signature the signer
/// returns with that key before it returns a token. A signer that lies
/// cannot make the issuer return a token that does not verify under the
/// key it publishes.
///
/// What the signer receives is the whole JWS signing input
/// (`BASE64URL(header) '.' BASE64URL(claims)`, RFC 7515, Section 5.1): the
/// token's header and claims leave this process. It must sign exactly those
/// bytes with ML-DSA (FIPS 204, Algorithm 2) and the empty context string,
/// as RFC 9964, Section 5 requires; hedged signing is what FIPS 204,
/// Section 3.4 recommends.
///
/// ```
/// use latticegate::{SignatureAlgorithm, SigningKey};
/// use latticegate_jose::{
///     AccessClaims, AccessTokenIssuer, Algorithm, SignFuture, Signer, SignerError, VerifyingKey,
/// };
///
/// /// For this example only: the key is in this process, which is what a
/// /// real signer (a key-management service) avoids.
/// struct InProcess(SigningKey);
///
/// impl Signer for InProcess {
///     fn algorithm(&self) -> Algorithm {
///         Algorithm::MlDsa65
///     }
///     fn public_key(&self) -> VerifyingKey {
///         let bytes = self.0.verifying_key().to_bytes();
///         VerifyingKey::from_bytes(Algorithm::MlDsa65, &bytes).expect("an ML-DSA-65 key")
///     }
///     fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
///         // A real signer sends `message` to the service and awaits its answer.
///         Box::pin(async move {
///             self.0.sign(message, b"").map_err(|error| SignerError::Unavailable(error.to_string()))
///         })
///     }
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let key = SigningKey::generate(SignatureAlgorithm::MlDsa65)?;
/// let issuer = AccessTokenIssuer::builder()
///     .issuer("https://id.example.com")
///     .audience("orders-api")
///     .signer(InProcess(key))
///     .build()?;
/// // In an asynchronous handler: issuer.sign_async(&claims).await?
/// # let token = block_on(issuer.sign_async(&AccessClaims::new("user-123")))?;
/// # assert_eq!(token.split('.').count(), 3);
/// # Ok(())
/// # }
/// # fn block_on<F: core::future::Future>(future: F) -> F::Output {
/// #     use std::task::{Context, Poll, Wake, Waker};
/// #     struct Thread(std::thread::Thread);
/// #     impl Wake for Thread { fn wake(self: std::sync::Arc<Self>) { self.0.unpark(); } }
/// #     let waker = Waker::from(std::sync::Arc::new(Thread(std::thread::current())));
/// #     let mut future = std::pin::pin!(future);
/// #     loop {
/// #         if let Poll::Ready(out) = future.as_mut().poll(&mut Context::from_waker(&waker)) { return out; }
/// #         std::thread::park_timeout(std::time::Duration::from_millis(100));
/// #     }
/// # }
/// ```
pub trait Signer: Send + Sync {
    /// The ML-DSA parameter set of the key: the `alg` of every token.
    fn algorithm(&self) -> Algorithm;

    /// The public key, with the key ID (`kid`) the tokens carry: by
    /// default its RFC 9964 thumbprint, as for a [`SigningKey`](crate::SigningKey)
    /// ([`VerifyingKey::with_kid`] sets another). The issuer calls this
    /// once, when it is built, and keeps what it got: it publishes that key
    /// and verifies every signature with it.
    fn public_key(&self) -> VerifyingKey;

    /// The longest message the signer signs whole, in bytes, if it has a
    /// limit (AWS KMS: 4096). The issuer refuses a token whose signing
    /// input is longer before it sends anything; it never cuts the message
    /// or signs it in another form. Default: no limit.
    fn max_message_len(&self) -> Option<usize> {
        None
    }

    /// Signs `message` (the JWS signing input) with ML-DSA and the empty
    /// context string. The future resolves to the signature, or to a
    /// [`SignerError`] that says why there is none. It is dropped, which
    /// cancels it, when the issuer's deadline passes.
    ///
    /// Neither `sign` nor its future may block the thread. The issuer keeps
    /// its deadline between polls and cannot interrupt a call that blocks (a
    /// synchronous HSM or PKCS#11 call, blocking HTTP): such a call holds the
    /// caller's task, and the executor's thread, for as long as it lasts.
    /// When it returns after the deadline, its answer is discarded and the
    /// signature fails with [`Error::SignerUnavailable`]. Run blocking work
    /// on a thread of its own (Tokio's `spawn_blocking`, for example) and
    /// await it.
    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a>;
}

/// Why a [`Signer`] returned no signature. The issuer turns it into the
/// matching [`Error`] ([`Error::SignerUnavailable`], [`Error::SignerRefused`],
/// [`Error::SignerSignatureInvalid`]) and returns no token.
///
/// The text is shown in the error's message: write what happened (the
/// service's error code, a time-out), never the message that was to be
/// signed, a credential or a request identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignerError {
    /// The service did not answer, not in time, or answered that it cannot
    /// sign now (throttling, an internal error, a network failure): a later
    /// attempt may succeed.
    Unavailable(String),
    /// The service refused to sign with this key, and trying again will
    /// not change that: the key is disabled, pending deletion or missing,
    /// the caller may not use it, or it is not an ML-DSA signing key.
    Refused(String),
    /// The service answered, but not with a signature by the key it was
    /// asked for: another key, another algorithm, or a malformed answer.
    InvalidResponse(String),
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(what) => write!(f, "the signer is unavailable: {what}"),
            Self::Refused(what) => write!(f, "the signer refused to sign: {what}"),
            Self::InvalidResponse(what) => write!(f, "the signer's answer is not usable: {what}"),
        }
    }
}

impl std::error::Error for SignerError {}

/// A signer's text, as an error of this crate carries it: at most 300
/// characters, control and non-ASCII characters replaced by `?`, so that
/// it is safe to log whatever the signer wrote.
fn signer_text(what: &str) -> String {
    what.chars()
        .take(300)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

impl From<SignerError> for Error {
    fn from(error: SignerError) -> Self {
        match error {
            SignerError::Unavailable(what) => Self::SignerUnavailable(signer_text(&what)),
            SignerError::Refused(what) => Self::SignerRefused(signer_text(&what)),
            SignerError::InvalidResponse(what) => Self::SignerSignatureInvalid(signer_text(&what)),
        }
    }
}

/// The signer of an issuer: the signer, what it stated when the issuer was
/// built, the issuer's deadline for it, and the signatures it waits for.
pub(crate) struct RemoteKey {
    pub(crate) signer: Arc<dyn Signer>,
    pub(crate) public: VerifyingKey,
    pub(crate) algorithm: Algorithm,
    pub(crate) max_message_len: Option<usize>,
    pub(crate) timeout: Duration,
    pub(crate) max_in_flight: usize,
    in_flight: AtomicUsize,
    /// The process's one timer thread ([`Timer::shared`]); tests use their own.
    pub(crate) timer: Arc<Timer>,
}

impl fmt::Debug for RemoteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("algorithm", &self.algorithm.name())
            .field("kid", &self.public.kid())
            .field("max_message_len", &self.max_message_len)
            .field("timeout", &self.timeout)
            .field("max_in_flight", &self.max_in_flight)
            .finish_non_exhaustive()
    }
}

impl RemoteKey {
    /// Reads `signer` once and checks what it states: an ML-DSA algorithm,
    /// which is its public key's, and a message limit above zero.
    pub(crate) fn new(
        signer: Arc<dyn Signer>,
        timeout: Duration,
        max_in_flight: usize,
    ) -> Result<Self, Error> {
        // The builder checks both first; these keep the timer's arithmetic
        // and the bound sound whoever calls this.
        if timeout.is_zero() || timeout > MAX_SIGNER_TIMEOUT {
            return Err(Error::Configuration(format!(
                "signer_timeout is {} ms; it must be more than zero and at most {} s",
                timeout.as_millis(),
                MAX_SIGNER_TIMEOUT.as_secs()
            )));
        }
        if !(1..=MAX_SIGNATURES_IN_FLIGHT).contains(&max_in_flight) {
            return Err(Error::Configuration(format!(
                "max_signatures_in_flight is {max_in_flight}; it must be from 1 to \
                 {MAX_SIGNATURES_IN_FLIGHT}"
            )));
        }
        let algorithm = signer.algorithm();
        if !algorithm.is_post_quantum() {
            return Err(Error::Configuration(format!(
                "the signer states the algorithm {algorithm}; an issuer signs with ML-DSA-44, \
                 ML-DSA-65 or ML-DSA-87 only: make the signer with an ML-DSA key (in AWS KMS, key \
                 spec ML_DSA_65)"
            )));
        }
        let public = signer.public_key();
        if public.algorithm() != algorithm {
            return Err(Error::Configuration(format!(
                "the signer states the algorithm {algorithm}, but its public key is an {} key; the \
                 alg of the tokens, the signer and the key must agree: fix the signer, or make it \
                 with the key it signs with",
                public.algorithm()
            )));
        }
        let max_message_len = signer.max_message_len();
        if max_message_len == Some(0) {
            return Err(Error::Configuration(
                "the signer states that it signs messages of at most 0 bytes, so it can sign no \
                 token; fix its max_message_len"
                    .to_owned(),
            ));
        }
        Ok(Self {
            signer,
            public,
            algorithm,
            max_message_len,
            timeout,
            max_in_flight,
            in_flight: AtomicUsize::new(0),
            timer: Timer::shared(),
        })
    }

    /// The signer's signature of `message`, within the deadline, if fewer
    /// than `max_in_flight` signatures are waiting.
    pub(crate) async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let _slot = InFlight::take(&self.in_flight, self.max_in_flight).ok_or_else(|| {
            Error::SignerUnavailable(format!(
                "{} signatures are already waiting for the signer \
                 (AccessTokenIssuerBuilder::max_signatures_in_flight), so it was not asked for \
                 another",
                self.max_in_flight
            ))
        })?;
        let deadline = self.timer.start(self.timeout)?;
        // A panic of `sign` itself, before it returns a future, ends the
        // signature as a panic of the future does; its payload is dropped
        // under the same guard, in case its destructor panics too.
        let future = match catch_unwind(AssertUnwindSafe(|| self.signer.sign(message))) {
            Ok(future) => Some(future),
            Err(payload) => {
                drop_quietly(payload);
                None
            }
        };
        let outcome = WithDeadline { future, deadline }.await;
        match outcome {
            Outcome::Answered(Ok(signature)) => Ok(signature),
            Outcome::Answered(Err(error)) => Err(error.into()),
            Outcome::Panicked => Err(Error::SignerUnavailable(
                "the signer panicked while signing, and its future was dropped".to_owned(),
            )),
            Outcome::TimedOut => Err(Error::SignerUnavailable(format!(
                "no answer within {} ms (AccessTokenIssuerBuilder::signer_timeout)",
                self.timeout.as_millis()
            ))),
            Outcome::TimerFailed => Err(Error::SignerUnavailable(
                "the issuer's timer stopped, so it stopped waiting for the signer".to_owned(),
            )),
        }
    }
}

/// One signature waiting, counted until it ends.
struct InFlight<'a>(&'a AtomicUsize);

impl<'a> InFlight<'a> {
    fn take(count: &'a AtomicUsize, max: usize) -> Option<Self> {
        count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(count))
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Drops `value`, catching a panic of its destructor. A panic payload whose
/// own destructor panics is leaked rather than dropped: nothing more can be
/// done with it without risking a third panic.
fn drop_quietly<T>(value: T) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(move || drop(value))) {
        if let Err(again) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
            core::mem::forget(again);
        }
    }
}

/// Wakes each task. A waker that panics (a bug of its executor, or one that
/// sends on a closed channel) wakes nothing, but the panic is caught here: it
/// keeps none of the other tasks asleep, does not end the timer thread, and
/// does not abort the process when the thread is already unwinding.
fn wake_each(wakers: Vec<Waker>) {
    for waker in wakers {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(move || waker.wake())) {
            drop_quietly(payload);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section leaves the data consistent: a panic elsewhere
    // while holding the lock does not make it unusable.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

const PENDING: u8 = 0;
const PASSED: u8 = 1;
const FAILED: u8 = 2;

/// One deadline, as the timer and the waiting future share it.
struct Entry {
    outcome: AtomicU8,
    waker: Mutex<Option<Waker>>,
}

impl Entry {
    /// Sets the outcome once, and hands back the waker to wake.
    fn fire(&self, outcome: u8) -> Option<Waker> {
        self.outcome
            .compare_exchange(PENDING, outcome, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .and_then(|_| lock(&self.waker).take())
    }
}

/// A deadline in the timer's heap; the earliest first. It holds the entry
/// weakly: a signature that ended leaves a dead item, removed when its time
/// comes or when the heap is pruned.
struct Item {
    at: Instant,
    seq: u64,
    entry: Weak<Entry>,
}

impl PartialEq for Item {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}

impl Eq for Item {}

impl PartialOrd for Item {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Item {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        // Reversed: `BinaryHeap` is a max-heap, the timer wants the earliest.
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct TimerState {
    heap: BinaryHeap<Item>,
    next: u64,
    /// The process whose thread keeps the deadlines, if one does. A child
    /// made with `fork` has another process ID and no such thread, so its
    /// first signature starts one of its own.
    running: Option<u32>,
}

/// The deadlines of every remote signature of the process, kept by one
/// thread, started at the first remote signature: a heap of deadlines and a
/// condition variable, so that the number of threads does not grow with the
/// number of signatures waiting, and no asynchronous runtime is needed. If
/// the thread cannot be started, the signature fails with
/// [`Error::SignerUnavailable`] before the signer is asked (the next one
/// tries again); if it panics, every signature waiting fails at once with
/// that error, and the next one starts a new thread. A waker that panics is
/// caught and the others are woken. After `fork`, a child starts its own
/// thread at its first remote signature; a fork while another thread holds
/// the timer's lock leaves that lock held in the child for good, as any lock,
/// so forking a process once it has started signing remotely is not
/// supported.
pub(crate) struct Timer {
    state: Mutex<TimerState>,
    wake: Condvar,
    /// Deadlines not yet dropped, to know when the heap is mostly dead items.
    live: AtomicUsize,
    #[cfg(test)]
    spawns: AtomicUsize,
    #[cfg(test)]
    fail_spawn: AtomicBool,
    #[cfg(test)]
    panic_next: AtomicBool,
    #[cfg(test)]
    stops: AtomicUsize,
}

static SHARED_TIMER: LazyLock<Arc<Timer>> = LazyLock::new(|| Arc::new(Timer::new()));

impl Timer {
    fn new() -> Self {
        Self {
            state: Mutex::new(TimerState {
                heap: BinaryHeap::new(),
                next: 0,
                running: None,
            }),
            wake: Condvar::new(),
            live: AtomicUsize::new(0),
            #[cfg(test)]
            spawns: AtomicUsize::new(0),
            #[cfg(test)]
            fail_spawn: AtomicBool::new(false),
            #[cfg(test)]
            panic_next: AtomicBool::new(false),
            #[cfg(test)]
            stops: AtomicUsize::new(0),
        }
    }

    /// The timer of the process.
    pub(crate) fn shared() -> Arc<Self> {
        Arc::clone(&SHARED_TIMER)
    }

    /// A deadline `timeout` from now; starts the thread if it is not running.
    fn start(self: &Arc<Self>, timeout: Duration) -> Result<Deadline, Error> {
        let at = Instant::now().checked_add(timeout).ok_or_else(|| {
            Error::Configuration(format!(
                "a signer timeout of {} s is past what this platform's clock can count; set \
                 AccessTokenIssuerBuilder::signer_timeout to at most {} s",
                timeout.as_secs(),
                MAX_SIGNER_TIMEOUT.as_secs()
            ))
        })?;
        self.start_at(at)
    }

    /// A deadline at `at`; starts the thread if this process has none.
    fn start_at(self: &Arc<Self>, at: Instant) -> Result<Deadline, Error> {
        let entry = Arc::new(Entry {
            outcome: AtomicU8::new(PENDING),
            waker: Mutex::new(None),
        });
        let mut state = lock(&self.state);
        let process = std::process::id();
        if state.running != Some(process) {
            self.spawn()?;
            state.running = Some(process);
        }
        let live = self.live.load(Ordering::Acquire);
        if state.heap.len() > 256 && state.heap.len() > live.saturating_mul(2) {
            state.heap.retain(|item| item.entry.strong_count() > 0);
        }
        let seq = state.next;
        state.next = state.next.wrapping_add(1);
        let earliest = state.heap.peek().is_none_or(|top| at < top.at);
        state.heap.push(Item {
            at,
            seq,
            entry: Arc::downgrade(&entry),
        });
        self.live.fetch_add(1, Ordering::AcqRel);
        drop(state);
        if earliest {
            self.wake.notify_one();
        }
        Ok(Deadline {
            timer: Arc::clone(self),
            entry,
            at,
        })
    }

    fn spawn(self: &Arc<Self>) -> Result<(), Error> {
        let refused = || {
            Error::SignerUnavailable(
                "the issuer could not start its timer thread, so it did not call the signer"
                    .to_owned(),
            )
        };
        #[cfg(test)]
        if self.fail_spawn.load(Ordering::Acquire) {
            return Err(refused());
        }
        let timer = Arc::clone(self);
        std::thread::Builder::new()
            .name("latticegate-signer-timer".to_owned())
            .spawn(move || timer.run())
            .map_err(|_| refused())?;
        #[cfg(test)]
        self.spawns.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// The thread: wakes each deadline when it passes, sleeps until the next.
    fn run(self: Arc<Self>) {
        let _stopped = Stopped(Arc::clone(&self));
        let mut state = lock(&self.state);
        loop {
            #[cfg(test)]
            if self.panic_next.swap(false, Ordering::AcqRel) {
                panic!("a panic planted in the signer timer by a test");
            }
            let now = Instant::now();
            let mut due = Vec::new();
            while state.heap.peek().is_some_and(|top| top.at <= now) {
                if let Some(entry) = state.heap.pop().and_then(|item| item.entry.upgrade()) {
                    due.extend(entry.fire(PASSED));
                }
            }
            if !due.is_empty() {
                drop(state);
                wake_each(due);
                state = lock(&self.state);
                continue;
            }
            state = match state
                .heap
                .peek()
                .map(|top| top.at.saturating_duration_since(now))
            {
                Some(wait) => {
                    self.wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
    }

    #[cfg(test)]
    fn pending(&self) -> usize {
        lock(&self.state).heap.len()
    }
}

/// Runs when the timer thread ends, which only a panic does: every
/// signature waiting fails at once, and the next one starts a new thread.
struct Stopped(Arc<Timer>);

impl Drop for Stopped {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.running = None;
        let mut failed = Vec::new();
        for item in state.heap.drain() {
            if let Some(entry) = item.entry.upgrade() {
                failed.extend(entry.fire(FAILED));
            }
        }
        drop(state);
        // This runs while the thread unwinds: a waker's panic escaping here
        // would abort the process.
        wake_each(failed);
        #[cfg(test)]
        self.0.stops.fetch_add(1, Ordering::AcqRel);
    }
}

/// A deadline of the timer, for one signature.
struct Deadline {
    timer: Arc<Timer>,
    entry: Arc<Entry>,
    at: Instant,
}

impl Deadline {
    /// `PENDING`, `PASSED` or `FAILED`; while pending, `cx` is woken when it
    /// changes. `PASSED` by the clock too, before the timer thread wakes.
    fn state(&self, cx: &Context<'_>) -> u8 {
        // The waker is stored before the outcome is read: an outcome set in
        // between finds it and wakes this task.
        {
            let mut slot = lock(&self.entry.waker);
            match slot.as_ref() {
                Some(waker) if waker.will_wake(cx.waker()) => {}
                _ => *slot = Some(cx.waker().clone()),
            }
        }
        match self.entry.outcome.load(Ordering::Acquire) {
            PENDING if Instant::now() >= self.at => PASSED,
            outcome => outcome,
        }
    }

    /// Whether the deadline has passed, by the clock or by the timer.
    fn passed(&self) -> bool {
        Instant::now() >= self.at || self.entry.outcome.load(Ordering::Acquire) == PASSED
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        self.timer.live.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How a signature ended.
enum Outcome {
    Answered(Result<Vec<u8>, SignerError>),
    Panicked,
    TimedOut,
    TimerFailed,
}

/// The signer's future and its deadline. The deadline is looked at before
/// the signer is polled, and again when it answers: the signer is not polled
/// once its deadline has passed, and an answer it gives after it (from a
/// `sign` or a poll that blocked past it) is discarded. A panic in the
/// signer's code is caught (`catch_unwind`; the future is never polled
/// again, and dropped), so that it ends this signature, not the caller's
/// task: no state of the issuer is shared with the signer's code, which is
/// why asserting unwind safety is sound here. Builds with `panic = "abort"`
/// abort instead.
struct WithDeadline<'a> {
    /// `None` once the signer panicked (or panicked making its future).
    future: Option<SignFuture<'a>>,
    deadline: Deadline,
}

impl Future for WithDeadline<'_> {
    type Output = Outcome;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.future.is_none() {
            return Poll::Ready(Outcome::Panicked);
        }
        match this.deadline.state(cx) {
            PASSED => return Poll::Ready(Outcome::TimedOut),
            FAILED => return Poll::Ready(Outcome::TimerFailed),
            _ => {}
        }
        let Some(future) = this.future.as_mut() else {
            return Poll::Ready(Outcome::Panicked);
        };
        match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(Poll::Ready(_)) if this.deadline.passed() => Poll::Ready(Outcome::TimedOut),
            Ok(Poll::Ready(outcome)) => Poll::Ready(Outcome::Answered(outcome)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) => {
                // Dropping the future or the payload may panic again.
                drop_quietly(this.future.take());
                drop_quietly(payload);
                Poll::Ready(Outcome::Panicked)
            }
        }
    }
}

impl Drop for WithDeadline<'_> {
    fn drop(&mut self) {
        // A signer whose future panics when it is cancelled ends here too.
        drop_quietly(self.future.take());
    }
}

#[cfg(test)]
mod tests {
    use super::{FAILED, Outcome, PENDING, RemoteKey, Timer, WithDeadline, lock};
    use crate::{Algorithm, Error, SignFuture, Signer, SignerError, SigningKey, VerifyingKey};
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Wake;
    use std::time::{Duration, Instant};

    /// How long a test waits for a wake-up before it calls it lost: far
    /// beyond every deadline here, so that a loaded runner does not fail a
    /// test that works, and a lost wake-up fails the test instead of hanging.
    const LOST: Duration = Duration::from_secs(30);

    /// How long a signer that blocks blocks: well past its 50 ms deadline.
    const BLOCKS: Duration = Duration::from_millis(150);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Mode {
        /// Never answers.
        Silent,
        /// Its future panics.
        PanicsInFuture,
        /// `sign` panics before it returns a future.
        PanicsInSign,
        /// `sign` panics with a payload whose destructor panics too.
        PanicsInSignLoudly,
        /// `sign` blocks past the deadline, then returns an answer.
        BlocksInSign,
        /// The future's first poll blocks past the deadline, then answers.
        BlocksInPoll,
    }

    struct Fake {
        public: VerifyingKey,
        mode: Mode,
        calls: AtomicUsize,
        /// Polls of its futures.
        polls: AtomicUsize,
    }

    /// A panic payload whose destructor panics.
    struct LoudDrop;

    impl Drop for LoudDrop {
        fn drop(&mut self) {
            panic!("a panic payload whose destructor panics");
        }
    }

    impl Signer for Fake {
        fn algorithm(&self) -> Algorithm {
            Algorithm::MlDsa65
        }
        fn public_key(&self) -> VerifyingKey {
            self.public.clone()
        }
        fn sign<'a>(&'a self, _message: &'a [u8]) -> SignFuture<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mode = self.mode;
            let polls = &self.polls;
            match mode {
                Mode::PanicsInSign => panic!("a signer whose sign panics"),
                Mode::PanicsInSignLoudly => std::panic::panic_any(LoudDrop),
                Mode::BlocksInSign => std::thread::sleep(BLOCKS),
                _ => {}
            }
            Box::pin(async move {
                polls.fetch_add(1, Ordering::SeqCst);
                match mode {
                    Mode::PanicsInFuture => panic!("a signer that panics while signing"),
                    Mode::BlocksInSign => Ok(vec![1, 2, 3]),
                    Mode::BlocksInPoll => {
                        std::thread::sleep(BLOCKS);
                        Ok(vec![1, 2, 3])
                    }
                    _ => std::future::pending().await,
                }
            })
        }
    }

    fn remote(mode: Mode, timeout: Duration, max_in_flight: usize) -> (RemoteKey, Arc<Fake>) {
        let key = SigningKey::generate(Algorithm::MlDsa65).expect("a key");
        let fake = Arc::new(Fake {
            public: key.verifying_key(),
            mode,
            calls: AtomicUsize::new(0),
            polls: AtomicUsize::new(0),
        });
        let mut remote = RemoteKey::new(fake.clone(), timeout, max_in_flight).expect("a signer");
        // A timer of its own, so that the counts are this test's.
        remote.timer = Arc::new(Timer::new());
        (remote, fake)
    }

    /// A second signer that shares `other`'s timer.
    fn remote_with_timer(other: &RemoteKey, timeout: Duration) -> (RemoteKey, Arc<Fake>) {
        let (mut remote, fake) = remote(Mode::Silent, timeout, 10);
        remote.timer = Arc::clone(&other.timer);
        (remote, fake)
    }

    /// A waker that records each wake-up and unparks the test's thread.
    struct Flag {
        woken: AtomicBool,
        count: AtomicUsize,
        thread: std::thread::Thread,
    }

    impl Flag {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                woken: AtomicBool::new(false),
                count: AtomicUsize::new(0),
                thread: std::thread::current(),
            })
        }

        /// Waits for a wake-up; fails the test if none comes within `LOST`.
        fn wait(&self) {
            let started = Instant::now();
            while !self.woken.swap(false, Ordering::SeqCst) {
                assert!(
                    started.elapsed() < LOST,
                    "no wake-up within {LOST:?}: a lost wake-up"
                );
                std::thread::park_timeout(Duration::from_millis(100));
            }
        }
    }

    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.woken.store(true, Ordering::SeqCst);
            self.thread.unpark();
        }
    }

    /// A waker of a broken executor: waking it panics.
    struct Panics(AtomicUsize);

    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("a waker that panics");
        }
    }

    /// Polls every future on this thread until all are ready, waiting for a
    /// wake-up between rounds (not polling again regardless, which would hide
    /// a lost one). `after_first` runs once, after the first round.
    fn run_all_then<F: Future>(futures: Vec<F>, after_first: impl FnOnce()) -> Vec<F::Output> {
        let flag = Flag::new();
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        let mut futures: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
        let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
        let mut after_first = Some(after_first);
        loop {
            let mut pending = 0;
            for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
                if output.is_none() {
                    match future.as_mut().poll(&mut cx) {
                        Poll::Ready(value) => *output = Some(value),
                        Poll::Pending => pending += 1,
                    }
                }
            }
            if let Some(after_first) = after_first.take() {
                after_first();
            }
            if pending == 0 {
                return outputs.into_iter().flatten().collect();
            }
            flag.wait();
        }
    }

    fn run_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
        run_all_then(futures, || {})
    }

    /// The threads of this process, where the platform says: Linux in /proc,
    /// macOS through `ps`.
    #[cfg(target_os = "linux")]
    fn threads() -> Option<usize> {
        std::fs::read_dir("/proc/self/task")
            .ok()
            .map(Iterator::count)
    }

    #[cfg(target_os = "macos")]
    fn threads() -> Option<usize> {
        let pid = std::process::id().to_string();
        let out = std::process::Command::new("ps")
            .args(["-M", "-p", &pid])
            .output()
            .ok()?;
        // A header, then one line per thread.
        let lines = String::from_utf8_lossy(&out.stdout).lines().count();
        (out.status.success() && lines > 1).then(|| lines - 1)
    }

    /// Elsewhere the tests rely on the timer's own count of the threads it
    /// started, which a thread started anywhere else would not change.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn threads() -> Option<usize> {
        None
    }

    /// Makes the timer thread panic the next time it wakes. The flag is set
    /// under the timer's lock, which the thread holds from reading the flag
    /// until it waits, so the notification cannot fall in between and be lost.
    fn plant_panic(timer: &Timer) {
        let state = lock(&timer.state);
        timer.panic_next.store(true, Ordering::SeqCst);
        drop(state);
        timer.wake.notify_all();
    }

    /// A signature's future that never answers, with a deadline at `at`.
    fn waiting(timer: &Arc<Timer>, at: Instant) -> Pin<Box<WithDeadline<'static>>> {
        let never: SignFuture<'static> =
            Box::pin(std::future::pending::<Result<Vec<u8>, SignerError>>());
        Box::pin(WithDeadline {
            future: Some(never),
            deadline: timer.start_at(at).expect("a deadline"),
        })
    }

    #[test]
    fn thousands_of_signatures_waiting_use_one_thread_end_at_the_deadline_and_leave_nothing() {
        let (remote, fake) = remote(Mode::Silent, Duration::from_millis(300), 5_000);
        let before = threads();
        let started = Instant::now();
        let outcomes = run_all_then((0..4_000).map(|_| remote.sign(b"input")).collect(), || {
            // All 4,000 are waiting now. A thread per signature would add
            // 4,000; the other tests of this binary, running at the same
            // time, add a few dozen at most.
            if let (Some(before), Some(now)) = (before, threads()) {
                assert!(
                    now < before + 256,
                    "{before} threads before, {now} with 4,000 signatures waiting"
                );
            }
        });
        let waited = started.elapsed();
        assert_eq!(outcomes.len(), 4_000);
        for outcome in &outcomes {
            assert!(
                matches!(outcome, Err(Error::SignerUnavailable(what)) if what.contains("300 ms")),
                "{outcome:?}"
            );
        }
        assert!(waited >= Duration::from_millis(300), "{waited:?}");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 4_000);
        assert_eq!(
            remote.timer.spawns.load(Ordering::SeqCst),
            1,
            "one timer thread"
        );
        assert_eq!(remote.timer.pending(), 0, "no deadline left in the heap");
        assert_eq!(remote.timer.live.load(Ordering::SeqCst), 0);
        assert_eq!(remote.in_flight.load(Ordering::SeqCst), 0);
        // Another round reuses the same thread.
        let again = run_all((0..10).map(|_| remote.sign(b"input")).collect());
        assert!(again.iter().all(Result::is_err));
        assert_eq!(remote.timer.spawns.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn signatures_over_the_bound_fail_at_once_without_asking_the_signer() {
        let (remote, fake) = remote(Mode::Silent, Duration::from_millis(200), 3);
        let started = Instant::now();
        let outcomes = run_all((0..10).map(|_| remote.sign(b"input")).collect());
        let refused_at_once = outcomes
            .iter()
            .filter(|outcome| {
                matches!(outcome, Err(Error::SignerUnavailable(what)) if what.contains("max_signatures_in_flight"))
            })
            .count();
        assert_eq!(refused_at_once, 7);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert_eq!(remote.in_flight.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn deadlines_of_signatures_that_ended_are_pruned() {
        let timer = Arc::new(Timer::new());
        let deadlines: Vec<_> = (0..1_000)
            .map(|_| timer.start(Duration::from_secs(60)).expect("a deadline"))
            .collect();
        assert_eq!(timer.pending(), 1_000);
        drop(deadlines);
        let kept = timer.start(Duration::from_secs(60)).expect("a deadline");
        assert_eq!(timer.pending(), 1, "the dead deadlines were pruned");
        drop(kept);
    }

    #[test]
    fn the_waker_of_the_latest_poll_is_the_one_woken_at_the_deadline() {
        // Long enough that the two polls below come before it on any runner.
        let (remote, _) = remote(Mode::Silent, Duration::from_secs(3), 10);
        let mut signing = Box::pin(remote.sign(b"input"));
        let (first, second) = (Flag::new(), Flag::new());
        let first_waker = Waker::from(Arc::clone(&first));
        let second_waker = Waker::from(Arc::clone(&second));
        assert!(
            signing
                .as_mut()
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending()
        );
        assert!(
            signing
                .as_mut()
                .poll(&mut Context::from_waker(&second_waker))
                .is_pending()
        );
        second.wait();
        assert_eq!(
            first.count.load(Ordering::SeqCst),
            0,
            "the first was replaced"
        );
        assert!(matches!(
            signing.as_mut().poll(&mut Context::from_waker(&second_waker)),
            Poll::Ready(Err(Error::SignerUnavailable(what))) if what.contains("3000 ms")
        ));
    }

    #[test]
    fn a_waker_that_panics_on_the_timer_thread_keeps_no_other_signature_waiting() {
        let timer = Arc::new(Timer::new());
        // Two deadlines at the same instant, so that the thread wakes both at
        // once, the panicking one first.
        let at = Instant::now() + Duration::from_secs(2);
        let mut first = waiting(&timer, at);
        let mut second = waiting(&timer, at);
        let broken = Arc::new(Panics(AtomicUsize::new(0)));
        let broken_waker = Waker::from(Arc::clone(&broken));
        let flag = Flag::new();
        let waker = Waker::from(Arc::clone(&flag));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&broken_waker))
                .is_pending()
        );
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        flag.wait();
        assert_eq!(
            broken.0.load(Ordering::SeqCst),
            1,
            "the broken waker was woken"
        );
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            second.as_mut().poll(&mut cx),
            Poll::Ready(Outcome::TimedOut)
        ));
        assert!(matches!(
            first.as_mut().poll(&mut cx),
            Poll::Ready(Outcome::TimedOut)
        ));
        // The thread lives on: a later deadline is kept by the same one.
        let later = run_all(vec![waiting(
            &timer,
            Instant::now() + Duration::from_millis(100),
        )]);
        assert!(matches!(later[0], Outcome::TimedOut));
        assert_eq!(timer.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(timer.stops.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn wakers_that_panic_while_the_timer_thread_unwinds_do_not_end_the_process() {
        let timer = Arc::new(Timer::new());
        let broken = Arc::new(Panics(AtomicUsize::new(0)));
        let broken_waker = Waker::from(Arc::clone(&broken));
        let at = Instant::now() + Duration::from_secs(60);
        let mut both = [waiting(&timer, at), waiting(&timer, at)];
        for signature in &mut both {
            assert!(
                signature
                    .as_mut()
                    .poll(&mut Context::from_waker(&broken_waker))
                    .is_pending()
            );
        }
        plant_panic(&timer);
        // The thread panics, and while it unwinds wakes both broken wakers,
        // which panic in turn: the process survives, and the thread ends.
        let started = Instant::now();
        while timer.stops.load(Ordering::SeqCst) == 0 {
            assert!(started.elapsed() < LOST, "the timer thread did not end");
            std::thread::park_timeout(Duration::from_millis(10));
        }
        assert_eq!(broken.0.load(Ordering::SeqCst), 2, "both were woken");
        let flag = Flag::new();
        let waker = Waker::from(flag);
        for signature in &mut both {
            assert!(matches!(
                signature.as_mut().poll(&mut Context::from_waker(&waker)),
                Poll::Ready(Outcome::TimerFailed)
            ));
            assert_eq!(
                signature.deadline.entry.outcome.load(Ordering::SeqCst),
                FAILED
            );
        }
        assert_eq!(lock(&timer.state).running, None);
    }

    #[test]
    fn a_panic_of_the_timer_fails_the_waiting_signatures_at_once_and_a_new_thread_takes_over() {
        let (remote, _) = remote(Mode::Silent, Duration::from_secs(30), 10);
        let flag = Flag::new();
        let waker = Waker::from(Arc::clone(&flag));
        let mut waiting = Box::pin(remote.sign(b"input"));
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        plant_panic(&remote.timer);
        flag.wait();
        let outcome = waiting.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(
            matches!(&outcome, Poll::Ready(Err(Error::SignerUnavailable(what))) if what.contains("timer stopped")),
            "{outcome:?}"
        );
        // The next signature starts a new thread and ends at its deadline.
        let (short, _) = remote_with_timer(&remote, Duration::from_millis(100));
        let outcomes = run_all(vec![short.sign(b"input")]);
        assert!(
            matches!(&outcomes[0], Err(Error::SignerUnavailable(what)) if what.contains("100 ms"))
        );
        assert_eq!(remote.timer.spawns.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_child_process_after_fork_starts_a_timer_thread_of_its_own() {
        let (remote, _) = remote(Mode::Silent, Duration::from_millis(100), 10);
        assert!(run_all(vec![remote.sign(b"input")])[0].is_err());
        assert_eq!(remote.timer.spawns.load(Ordering::SeqCst), 1);
        // As in a child after fork: the thread was started by another
        // process, the parent, and the child has none. (Simulated: the test
        // cannot fork, and the parent's thread here still runs.)
        lock(&remote.timer.state).running = Some(std::process::id().wrapping_add(1));
        let outcomes = run_all(vec![remote.sign(b"input")]);
        assert!(
            matches!(&outcomes[0], Err(Error::SignerUnavailable(what)) if what.contains("100 ms"))
        );
        assert_eq!(remote.timer.spawns.load(Ordering::SeqCst), 2);
        assert_eq!(lock(&remote.timer.state).running, Some(std::process::id()));
    }

    #[test]
    fn a_timer_that_cannot_start_fails_closed_before_the_signer_is_asked() {
        let (remote, fake) = remote(Mode::Silent, Duration::from_secs(1), 10);
        remote.timer.fail_spawn.store(true, Ordering::SeqCst);
        let outcomes = run_all(vec![remote.sign(b"input")]);
        assert!(
            matches!(&outcomes[0], Err(Error::SignerUnavailable(what)) if what.contains("timer thread")),
            "{:?}",
            outcomes[0]
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
        assert_eq!(remote.in_flight.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_signer_that_panics_ends_its_signature_not_the_caller() {
        for mode in [
            Mode::PanicsInFuture,
            Mode::PanicsInSign,
            Mode::PanicsInSignLoudly,
        ] {
            let (remote, fake) = remote(mode, Duration::from_secs(5), 10);
            let outcomes = run_all(vec![remote.sign(b"input")]);
            assert!(
                matches!(&outcomes[0], Err(Error::SignerUnavailable(what)) if what.contains("panicked")),
                "{mode:?}: {:?}",
                outcomes[0]
            );
            assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
            assert_eq!(remote.in_flight.load(Ordering::SeqCst), 0);
            assert_eq!(remote.timer.live.load(Ordering::SeqCst), 0);
        }
        // And the future of a panicked signer reports it again if polled.
        let timer = Arc::new(Timer::new());
        let mut ended = Box::pin(WithDeadline {
            future: None,
            deadline: timer.start(Duration::from_secs(5)).expect("a deadline"),
        });
        let waker = Waker::from(Flag::new());
        assert!(matches!(
            ended.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Ready(Outcome::Panicked)
        ));
    }

    #[test]
    fn an_answer_after_the_deadline_from_a_signer_that_blocked_is_discarded() {
        for mode in [Mode::BlocksInSign, Mode::BlocksInPoll] {
            let (remote, fake) = remote(mode, Duration::from_millis(50), 10);
            let outcomes = run_all(vec![remote.sign(b"input")]);
            assert!(
                matches!(&outcomes[0], Err(Error::SignerUnavailable(what)) if what.contains("50 ms")),
                "{mode:?}: {:?}",
                outcomes[0]
            );
            assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
            // A `sign` that returned after the deadline: its future is not
            // polled at all.
            let polls = usize::from(mode == Mode::BlocksInPoll);
            assert_eq!(fake.polls.load(Ordering::SeqCst), polls, "{mode:?}");
        }
    }

    #[test]
    fn a_deadline_past_the_clock_or_the_bounds_is_refused() {
        let timer = Arc::new(Timer::new());
        assert!(matches!(
            timer.start(Duration::MAX),
            Err(Error::Configuration(what)) if what.contains("signer_timeout")
        ));
        let key = SigningKey::generate(Algorithm::MlDsa65).expect("a key");
        let fake = Arc::new(Fake {
            public: key.verifying_key(),
            mode: Mode::Silent,
            calls: AtomicUsize::new(0),
            polls: AtomicUsize::new(0),
        });
        for (timeout, max) in [
            (Duration::MAX, 1),
            (Duration::ZERO, 1),
            (Duration::from_secs(1), 0),
            (Duration::from_secs(1), 10_001),
        ] {
            assert!(matches!(
                RemoteKey::new(fake.clone(), timeout, max),
                Err(Error::Configuration(_))
            ));
        }
        assert_eq!(PENDING, 0);
    }
}
