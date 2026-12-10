//! `AccessTokenIssuer` with a remote [`Signer`] (decision record 0019): the
//! issuer verifies every signature it gets back with the public key the
//! signer stated when the issuer was built, so that a wrong, truncated or
//! over-long signature, one by another key, a signer that fails or does not
//! answer, and a public key that changes all end in a typed error and no
//! token; the checks made when the issuer is built; the size limit; and the
//! synchronous API, unchanged for local keys.

mod common;

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use common::{AUDIENCE, ISSUER, NOW};
use latticegate::SignatureAlgorithm;
use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, AccessTokenIssuerBuilder, Algorithm, Error, ErrorKind,
    FixedClock, IssueOptions, Issuer, JwkSet, SignFuture, Signer, SignerError, SigningKey,
    Verifier, VerifyingKey, profile,
};

/// Runs a future to completion on this thread: the issuer needs no runtime.
/// Polls again only when woken, and fails the test if no wake-up comes within
/// 30 seconds (a lost wake-up), rather than hanging the test binary.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Flag(AtomicBool, std::thread::Thread);
    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
            self.1.unpark();
        }
    }
    let flag = Arc::new(Flag(AtomicBool::new(false), std::thread::current()));
    let waker = Waker::from(Arc::clone(&flag));
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return output;
        }
        let waiting = Instant::now();
        while !flag.0.swap(false, Ordering::SeqCst) {
            assert!(
                waiting.elapsed() < Duration::from_secs(30),
                "no wake-up within 30 s: a lost wake-up"
            );
            std::thread::park_timeout(Duration::from_millis(100));
        }
    }
}

fn backend(algorithm: Algorithm) -> SignatureAlgorithm {
    match algorithm {
        Algorithm::MlDsa44 => SignatureAlgorithm::MlDsa44,
        Algorithm::MlDsa65 => SignatureAlgorithm::MlDsa65,
        _ => SignatureAlgorithm::MlDsa87,
    }
}

fn raw_key(algorithm: Algorithm) -> latticegate::SigningKey {
    latticegate::SigningKey::generate(backend(algorithm)).expect("a key")
}

fn public_of(algorithm: Algorithm, key: &latticegate::SigningKey) -> VerifyingKey {
    VerifyingKey::from_bytes(algorithm, &key.verifying_key().to_bytes()).expect("a public key")
}

/// What a fake signer does with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behaviour {
    /// Signs it with its key.
    Honest,
    /// Signs other bytes.
    WrongMessage,
    /// Drops the signature's last byte.
    Truncated,
    /// Appends a byte to the signature.
    OverLong,
    /// Signs it with another key of the same parameter set.
    OtherKey,
    /// Answers that it is unavailable.
    Unavailable,
    /// Answers that the service refused.
    Refused,
    /// Answers with an invalid response.
    InvalidResponse,
    /// Never answers.
    Hangs,
    /// States one public key first and another one afterwards, and signs
    /// with the second.
    ChangesKey,
}

struct Fake {
    /// The parameter set of its keys.
    key_algorithm: Algorithm,
    /// The algorithm it states, which a faulty signer gets wrong.
    stated: Algorithm,
    key: latticegate::SigningKey,
    other: latticegate::SigningKey,
    behaviour: Behaviour,
    max: Option<usize>,
    calls: Arc<AtomicUsize>,
    public_key_calls: AtomicUsize,
    messages: Arc<Mutex<Vec<Vec<u8>>>>,
    dropped: Arc<AtomicUsize>,
}

impl Fake {
    fn new(behaviour: Behaviour) -> Self {
        Self::with_algorithm(Algorithm::MlDsa65, behaviour)
    }

    fn with_algorithm(algorithm: Algorithm, behaviour: Behaviour) -> Self {
        Self {
            key_algorithm: algorithm,
            stated: algorithm,
            key: raw_key(algorithm),
            other: raw_key(algorithm),
            behaviour,
            max: None,
            calls: Arc::new(AtomicUsize::new(0)),
            public_key_calls: AtomicUsize::new(0),
            messages: Arc::new(Mutex::new(Vec::new())),
            dropped: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn public(&self) -> VerifyingKey {
        public_of(self.key_algorithm, &self.key)
    }
}

/// Counts drops: the issuer must cancel the future of a signer that does
/// not answer.
struct DropCounter(Arc<AtomicUsize>);

impl Drop for DropCounter {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Signer for Fake {
    fn algorithm(&self) -> Algorithm {
        self.stated
    }

    fn public_key(&self) -> VerifyingKey {
        let first = self.public_key_calls.fetch_add(1, Ordering::SeqCst) == 0;
        if self.behaviour == Behaviour::ChangesKey && !first {
            public_of(self.key_algorithm, &self.other)
        } else {
            self.public()
        }
    }

    fn max_message_len(&self) -> Option<usize> {
        self.max
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut messages) = self.messages.lock() {
            messages.push(message.to_vec());
        }
        let guard = DropCounter(Arc::clone(&self.dropped));
        Box::pin(async move {
            let _guard = guard;
            let sign = |key: &latticegate::SigningKey, bytes: &[u8]| {
                key.sign(bytes, b"")
                    .map_err(|error| SignerError::Unavailable(error.to_string()))
            };
            match self.behaviour {
                Behaviour::Honest => sign(&self.key, message),
                Behaviour::WrongMessage => sign(&self.key, b"other bytes"),
                Behaviour::Truncated => {
                    let mut signature = sign(&self.key, message)?;
                    signature.pop();
                    Ok(signature)
                }
                Behaviour::OverLong => {
                    let mut signature = sign(&self.key, message)?;
                    signature.push(0);
                    Ok(signature)
                }
                Behaviour::OtherKey | Behaviour::ChangesKey => sign(&self.other, message),
                Behaviour::Unavailable => Err(SignerError::Unavailable(
                    "ThrottlingException\n(rate exceeded)".to_owned(),
                )),
                Behaviour::Refused => Err(SignerError::Refused("DisabledException".to_owned())),
                Behaviour::InvalidResponse => Err(SignerError::InvalidResponse(
                    "the answer names another key".to_owned(),
                )),
                Behaviour::Hangs => std::future::pending().await,
            }
        })
    }
}

fn builder() -> AccessTokenIssuerBuilder {
    AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
}

fn verifier(set: JwkSet) -> Verifier {
    Verifier::builder()
        .allow(profile::ML_DSA_ALL)
        .issuer(Issuer::new(ISSUER).key_set(set))
        .audience(AUDIENCE)
        .require_type("at+jwt")
        .clock(FixedClock(NOW))
        .build()
        .expect("valid verifier")
}

fn claims() -> AccessClaims {
    AccessClaims::new("user-123").scope("orders:read")
}

/// The error of signing with a fake that behaves as `behaviour`, and how
/// often it was asked.
fn failure(behaviour: Behaviour) -> (Error, usize) {
    let fake = Fake::new(behaviour);
    let calls = Arc::clone(&fake.calls);
    let issuer = builder().signer(fake).build().expect("an issuer");
    let error = block_on(issuer.sign_async(&claims())).expect_err("no token");
    (error, calls.load(Ordering::SeqCst))
}

#[test]
fn an_honest_signer_issues_tokens_that_verify_with_the_published_set() {
    for algorithm in Algorithm::POST_QUANTUM {
        let fake = Fake::with_algorithm(algorithm, Behaviour::Honest);
        let public = fake.public();
        let messages = Arc::clone(&fake.messages);
        let issuer = builder().signer(fake).build().expect("an issuer");
        assert!(issuer.signs_remotely());
        assert_eq!(issuer.algorithm(), algorithm);
        assert_eq!(
            issuer.key_id(),
            public.thumbprint(),
            "the kid of a local key: the thumbprint"
        );
        assert_eq!(issuer.verifying_key(), public);
        let token = block_on(issuer.sign_async(&claims())).expect("a token");
        let verified = verifier(issuer.jwk_set())
            .verify(&token)
            .expect("it verifies");
        assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
        assert_eq!(verified.header.key_id(), Some(public.thumbprint().as_str()));
        assert_eq!(verified.header.algorithm(), Some(algorithm));
        // What left the process is exactly the signing input of the token.
        let sent = messages.lock().expect("lock").clone();
        let (input, _) = token.rsplit_once('.').expect("three parts");
        assert_eq!(sent, vec![input.as_bytes().to_vec()]);
        // The audience and the time of one token, as with a local key.
        let with = IssueOptions::new().expires_in(60).issued_at(NOW - 10);
        let token = block_on(issuer.sign_with_async(&claims(), &with)).expect("a token");
        verifier(issuer.jwk_set())
            .verify(&token)
            .expect("it verifies");
    }
}

#[test]
fn a_custom_key_id_is_the_kid_of_the_tokens_and_of_the_published_key() {
    struct Labelled(Fake);
    impl Signer for Labelled {
        fn algorithm(&self) -> Algorithm {
            self.0.algorithm()
        }
        fn public_key(&self) -> VerifyingKey {
            self.0.public_key().with_kid("kms-issuer-2026-12")
        }
        fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
            self.0.sign(message)
        }
    }
    let issuer = builder()
        .signer(Labelled(Fake::new(Behaviour::Honest)))
        .build()
        .expect("an issuer");
    assert_eq!(issuer.key_id(), "kms-issuer-2026-12");
    let token = block_on(issuer.sign_async(&claims())).expect("a token");
    let verified = verifier(issuer.jwk_set())
        .verify(&token)
        .expect("it verifies");
    assert_eq!(verified.header.key_id(), Some("kms-issuer-2026-12"));
    assert!(
        issuer
            .jwk_set()
            .to_json()
            .contains("\"kid\":\"kms-issuer-2026-12\"")
    );
}

#[test]
fn a_wrong_signature_is_refused_and_no_token_is_returned() {
    let (error, calls) = failure(Behaviour::WrongMessage);
    assert_eq!(calls, 1);
    assert!(
        matches!(error, Error::SignerSignatureInvalid(_)),
        "{error:?}"
    );
    assert_eq!(error.kind(), ErrorKind::Configuration);
    let message = error.to_string();
    assert!(message.contains("does not verify"), "{message}");
    assert!(message.contains("no token was issued"), "{message}");
}

#[test]
fn truncated_and_over_long_signatures_are_refused_by_their_length() {
    for (behaviour, length) in [
        (Behaviour::Truncated, "3308"),
        (Behaviour::OverLong, "3310"),
    ] {
        let (error, _) = failure(behaviour);
        assert!(
            matches!(error, Error::SignerSignatureInvalid(_)),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(
            message.contains(length) && message.contains("3309"),
            "{message}"
        );
    }
}

#[test]
fn a_signature_by_another_key_is_refused() {
    let (error, _) = failure(Behaviour::OtherKey);
    assert!(
        matches!(error, Error::SignerSignatureInvalid(_)),
        "{error:?}"
    );
}

#[test]
fn a_public_key_that_changes_after_the_issuer_was_built_changes_nothing_it_publishes() {
    let fake = Fake::new(Behaviour::ChangesKey);
    let first = fake.public();
    let issuer = builder().signer(fake).build().expect("an issuer");
    // The issuer read the key once: it publishes and verifies with that one.
    assert_eq!(issuer.verifying_key(), first);
    assert_eq!(issuer.jwk_set().len(), 1);
    let error = block_on(issuer.sign_async(&claims())).expect_err("no token");
    assert!(
        matches!(error, Error::SignerSignatureInvalid(_)),
        "{error:?}"
    );
}

#[test]
fn the_signers_own_errors_keep_their_meaning() {
    let (error, _) = failure(Behaviour::Unavailable);
    assert!(
        matches!(&error, Error::SignerUnavailable(what) if what.contains("ThrottlingException"))
    );
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    // The signer's text is sanitized like every other string in an error.
    assert!(!error.to_string().contains('\n'), "{error}");
    assert!(error.to_string().contains("503"), "{error}");

    let (error, _) = failure(Behaviour::Refused);
    assert!(matches!(&error, Error::SignerRefused(what) if what == "DisabledException"));
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(
        error.to_string().contains("trying again will not help"),
        "{error}"
    );

    let (error, _) = failure(Behaviour::InvalidResponse);
    assert!(
        matches!(error, Error::SignerSignatureInvalid(_)),
        "{error:?}"
    );
}

#[test]
fn a_signer_that_does_not_answer_times_out_and_its_future_is_dropped() {
    let fake = Fake::new(Behaviour::Hangs);
    let dropped = Arc::clone(&fake.dropped);
    let issuer = builder()
        .signer(fake)
        .signer_timeout(Duration::from_millis(150))
        .build()
        .expect("an issuer");
    let started = Instant::now();
    let error = block_on(issuer.sign_async(&claims())).expect_err("no token");
    let waited = started.elapsed();
    assert!(
        matches!(&error, Error::SignerUnavailable(what) if what.contains("150 ms")),
        "{error:?}"
    );
    assert!(waited >= Duration::from_millis(150), "{waited:?}");
    // Generous: a loaded runner may be slow to schedule the timer's thread.
    assert!(waited < Duration::from_secs(30), "{waited:?}");
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "the signer's future was cancelled"
    );
}

#[test]
fn the_deadline_does_not_slow_down_a_signer_that_answers() {
    let issuer = builder()
        .signer(Fake::new(Behaviour::Honest))
        .signer_timeout(Duration::from_secs(60))
        .build()
        .expect("an issuer");
    let started = Instant::now();
    for _ in 0..20 {
        block_on(issuer.sign_async(&claims())).expect("a token");
    }
    // Less than one deadline for all twenty: none waited for it.
    assert!(started.elapsed() < Duration::from_secs(60));
}

#[test]
fn a_signing_input_over_the_signers_limit_is_refused_before_anything_is_sent() {
    let mut fake = Fake::new(Behaviour::Honest);
    fake.max = Some(600);
    let calls = Arc::clone(&fake.calls);
    let issuer = builder().signer(fake).build().expect("an issuer");
    // Small claims fit.
    block_on(issuer.sign_async(&claims())).expect("a token");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let large = claims().with("profile", "x".repeat(500));
    let error = block_on(issuer.sign_async(&large)).expect_err("no token");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "nothing was sent");
    let message = match error {
        Error::Configuration(message) => message,
        other => panic!("{other:?}"),
    };
    assert!(
        message.contains("600 bytes the signer signs whole"),
        "{message}"
    );
    assert!(message.contains("\"profile\""), "{message}");
    // A token over the verifiers' limit is refused as with a local key.
    let huge = claims().with("profile", "x".repeat(20_000));
    let error = block_on(issuer.sign_async(&huge)).expect_err("no token");
    assert!(
        error.to_string().contains("DEFAULT_MAX_TOKEN_LEN"),
        "{error}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "nothing was sent");
}

#[test]
fn the_synchronous_api_refuses_an_issuer_with_a_signer_and_sends_nothing() {
    let fake = Fake::new(Behaviour::Honest);
    let calls = Arc::clone(&fake.calls);
    let issuer = builder().signer(fake).build().expect("an issuer");
    for result in [
        issuer.sign(&claims()),
        issuer.sign_with(&claims(), &IssueOptions::new()),
        issuer.sign_test_token(&claims()),
        issuer.sign_with_rng(&claims(), &mut latticegate_jose::SystemRandom),
    ] {
        let error = result.expect_err("no token");
        assert!(error.to_string().contains("sign_async"), "{error}");
        assert_eq!(error.kind(), ErrorKind::Configuration);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_local_key_signs_asynchronously_as_it_signs_synchronously() {
    let key = SigningKey::generate(Algorithm::MlDsa65).expect("a key");
    let issuer = builder().key(key).build().expect("an issuer");
    assert!(!issuer.signs_remotely());
    let token = block_on(issuer.sign_async(&claims())).expect("a token");
    verifier(issuer.jwk_set())
        .verify(&token)
        .expect("it verifies");
    let token = issuer.sign(&claims()).expect("a token");
    verifier(issuer.jwk_set())
        .verify(&token)
        .expect("it verifies");
}

#[test]
fn the_future_of_sign_async_can_move_between_threads() {
    fn assert_send<T: Send>(_: &T) {}
    let issuer = builder()
        .signer(Fake::new(Behaviour::Honest))
        .build()
        .expect("an issuer");
    let claims = claims();
    let future = issuer.sign_async(&claims);
    assert_send(&future);
    let token = std::thread::scope(|scope| {
        scope
            .spawn(move || block_on(future))
            .join()
            .expect("no panic")
    });
    token.expect("a token");
}

fn refused(builder: AccessTokenIssuerBuilder) -> String {
    match builder.build() {
        Err(error @ Error::Configuration(_)) => error.to_string(),
        Err(other) => panic!("not a configuration error: {other:?}"),
        Ok(issuer) => panic!("built: {issuer:?}"),
    }
}

#[test]
fn what_the_signer_states_is_checked_when_the_issuer_is_built() {
    // An algorithm that is not ML-DSA.
    let mut fake = Fake::new(Behaviour::Honest);
    fake.stated = Algorithm::Es256;
    let calls = Arc::clone(&fake.calls);
    let message = refused(builder().signer(fake));
    assert!(
        message.contains("ES256") && message.contains("ML-DSA"),
        "{message}"
    );
    // An algorithm that is not its public key's.
    let mut fake = Fake::new(Behaviour::Honest);
    fake.stated = Algorithm::MlDsa44;
    let message = refused(builder().signer(fake));
    assert!(
        message.contains("ML-DSA-44") && message.contains("ML-DSA-65"),
        "{message}"
    );
    // A message limit of zero.
    let mut fake = Fake::new(Behaviour::Honest);
    fake.max = Some(0);
    assert!(refused(builder().signer(fake)).contains("at most 0 bytes"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "nothing is signed to check a signer"
    );
}

#[test]
fn one_key_or_one_signer_and_a_deadline_that_makes_sense() {
    let key = || SigningKey::generate(Algorithm::MlDsa65).expect("a key");
    let both = refused(builder().key(key()).signer(Fake::new(Behaviour::Honest)));
    assert!(both.contains("both .key(..) and .signer(..)"), "{both}");
    let two = refused(
        builder()
            .signer(Fake::new(Behaviour::Honest))
            .signer(Fake::new(Behaviour::Honest)),
    );
    assert!(
        two.contains(".signer(..) was called more than once"),
        "{two}"
    );
    let none = refused(builder());
    assert!(none.contains(".signer(..)"), "{none}");
    let pointless = refused(builder().key(key()).signer_timeout(Duration::from_secs(1)));
    assert!(pointless.contains("has none"), "{pointless}");
    let pointless = refused(builder().key(key()).max_signatures_in_flight(8));
    assert!(pointless.contains("has none"), "{pointless}");
    for max in [0, 10_001] {
        let message = refused(
            builder()
                .signer(Fake::new(Behaviour::Honest))
                .max_signatures_in_flight(max),
        );
        assert!(message.contains("max_signatures_in_flight"), "{message}");
    }
    for timeout in [Duration::ZERO, Duration::from_secs(61)] {
        let message = refused(
            builder()
                .signer(Fake::new(Behaviour::Honest))
                .signer_timeout(timeout),
        );
        assert!(message.contains("signer_timeout"), "{message}");
    }
}

#[test]
fn the_signers_key_is_published_once_and_rotation_works_as_with_local_keys() {
    let current = Fake::new(Behaviour::Honest);
    let next = Fake::new(Behaviour::Honest);
    let current_public = current.public();
    let next_public = next.public();
    // Published twice: refused.
    let twice = Fake::new(Behaviour::Honest);
    let twice_public = twice.public();
    let message = refused(builder().signer(twice).next_key(twice_public));
    assert!(message.contains("published twice"), "{message}");
    // Step 1: sign with the current signer, publish the next key.
    let step1 = builder()
        .signer(current)
        .next_key(next_public.clone())
        .build()
        .expect("step 1");
    let old_token = block_on(step1.sign_async(&claims())).expect("a token");
    assert_eq!(step1.jwk_set().len(), 2);
    // Step 2: sign with the next signer, keep the old key published.
    let step2 = builder()
        .signer(next)
        .previous_key(current_public)
        .build()
        .expect("step 2");
    let new_token = block_on(step2.sign_async(&claims())).expect("a token");
    for token in [&old_token, &new_token] {
        verifier(step2.jwk_set())
            .verify(token)
            .expect("both verify");
        verifier(step1.jwk_set())
            .verify(token)
            .expect("both verify");
    }
}
