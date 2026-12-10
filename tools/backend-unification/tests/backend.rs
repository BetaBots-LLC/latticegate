//! An application that enables `latticegate/aws-lc` and uses
//! latticegate-jose and latticegate-tower with their default features
//! (decision record 0016, decision 4): its tokens are signed and verified
//! on the backend `latticegate::backend::active()` reports, AWS-LC.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Error, SigningKey, SystemRandom, jws,
};
use latticegate_tower::AuthLayer;

/// Runs a future that needs no I/O (keys held in memory) to completion.
fn ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("verification with in-memory keys does not wait"),
    }
}

#[test]
fn the_reported_backend_is_aws_lc() {
    let backend = latticegate::backend::active();
    assert_eq!(backend.name(), "aws-lc");
    assert!(backend.self_test_failures().is_empty());
}

/// latticegate-jose's own `aws-lc` feature is off here. Signing with the
/// caller's randomness is what the AWS-LC backend refuses and the
/// first-party code does: the refusal shows that jose's keys are
/// latticegate's AWS-LC keys.
#[test]
fn jose_signs_on_the_reported_backend() {
    let key = SigningKey::generate(Algorithm::MlDsa65).unwrap();
    let refused = jws::sign_with_rng(&key, &jws::Header::new(), b"x", &mut SystemRandom);
    match refused {
        Err(Error::Configuration(message)) => {
            assert!(message.contains("the aws-lc backend"), "{message}");
        }
        other => panic!("signed outside AWS-LC: {other:?}"),
    }
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(key)
        .build()
        .unwrap();
    assert!(matches!(
        issuer.sign_with_rng(&AccessClaims::new("user-1"), &mut SystemRandom),
        Err(Error::Configuration(_))
    ));
}

/// A token jose signs (in AWS-LC) is accepted by tower's layer, whose
/// verification goes through the same `latticegate::VerifyingKey`; one
/// changed signature byte is refused.
#[test]
fn tower_verifies_on_the_reported_backend() {
    let key = SigningKey::generate(Algorithm::MlDsa44).unwrap();
    let public = key.verifying_key();
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(key)
        .build()
        .unwrap();
    let token = issuer.sign(&AccessClaims::new("user-1")).unwrap();
    let auth: AuthLayer = AuthLayer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .key(public)
        .build()
        .unwrap();
    let header = format!("Bearer {token}");
    let verified = ready(auth.authenticate_values([header.as_bytes()])).unwrap();
    assert_eq!(verified.algorithm, Algorithm::MlDsa44);

    let mut tampered = header.into_bytes();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let refused = ready(auth.authenticate_values([&tampered[..]])).unwrap_err();
    assert_eq!(refused.code(), "ERR_JWT_SIGNATURE_INVALID");
}
