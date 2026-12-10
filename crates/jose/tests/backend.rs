//! Tokens cross between the backends (decision record 0016): a token this
//! crate signs verifies under the first-party ML-DSA primitive, and a
//! signature the primitive makes over this crate's signing input verifies
//! here, whichever backend `latticegate` uses in this build (the
//! first-party one, or AWS-LC with the `aws-lc` feature).

#![allow(missing_docs)]

mod common;

use latticegate_jose::{Algorithm, Error, SigningKey, SystemRandom, VerifyingKey, jws};
use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};

/// The first-party primitive's verdict on `signature` over `message`.
fn first_party_verifies(
    algorithm: Algorithm,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    match algorithm {
        Algorithm::MlDsa44 => mldsa44::VerifyingKey::from_bytes(public)
            .is_ok_and(|key| key.verify(message, b"", signature).is_ok()),
        Algorithm::MlDsa65 => mldsa65::VerifyingKey::from_bytes(public)
            .is_ok_and(|key| key.verify(message, b"", signature).is_ok()),
        _ => mldsa87::VerifyingKey::from_bytes(public)
            .is_ok_and(|key| key.verify(message, b"", signature).is_ok()),
    }
}

#[test]
fn tokens_cross_between_backends() {
    for algorithm in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
        for key in [
            SigningKey::generate(algorithm).unwrap(),
            common::key(algorithm, 3),
        ] {
            let public = key.verifying_key();
            let token = jws::sign(&key, &jws::Header::new(), b"payload").unwrap();
            let (input, signature) = token.rsplit_once('.').unwrap();
            let signature = common::unb64(signature);
            // This crate's signature verifies under the first-party primitive.
            assert!(first_party_verifies(
                algorithm,
                &public.to_bytes(),
                input.as_bytes(),
                &signature
            ));
            assert_eq!(jws::verify(&token, &public).unwrap().payload, b"payload");
            // The private JWK holds the seed; the primitive derives the same
            // public key from it.
            let jwk = key.to_jwk();
            let reloaded = SigningKey::from_jwk(&jwk).unwrap();
            assert_eq!(reloaded.verifying_key(), public);
            // Hedged: two tokens of one payload differ.
            assert_ne!(
                jws::sign(&key, &jws::Header::new(), b"payload").unwrap(),
                token
            );
        }
        // A token whose signature the first-party primitive made verifies
        // here; one flipped bit does not.
        let label = 21;
        let header = format!(r#"{{"alg":"{}"}}"#, algorithm.name());
        let forged = common::forge(algorithm, label, &header, b"{}");
        let public = VerifyingKey::from_bytes(
            algorithm,
            &common::key(algorithm, label).verifying_key().to_bytes(),
        )
        .unwrap();
        assert!(jws::verify(&forged, &public).is_ok());
        let mut tampered = forged.into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            jws::verify(core::str::from_utf8(&tampered).unwrap(), &public).unwrap_err(),
            Error::InvalidSignature
        );
    }
}

/// `jws::sign_with_rng` takes the caller's randomness under the
/// first-party backend and is refused under `aws-lc`, with a message that
/// names the feature; `jws::sign` works under both.
#[test]
fn caller_randomness_is_refused_only_by_aws_lc() {
    let key = common::key(Algorithm::MlDsa65, 4);
    let result = jws::sign_with_rng(&key, &jws::Header::new(), b"x", &mut SystemRandom);
    if cfg!(feature = "aws-lc") {
        match result {
            Err(Error::Configuration(message)) => {
                assert!(
                    message.contains("without the `aws-lc` Cargo feature"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
    } else {
        jws::verify(&result.unwrap(), &key.verifying_key()).unwrap();
    }
    jws::verify(
        &jws::sign(&key, &jws::Header::new(), b"x").unwrap(),
        &key.verifying_key(),
    )
    .unwrap();
}
