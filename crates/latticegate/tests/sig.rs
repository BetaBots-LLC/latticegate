//! The runtime signature API: round trips for every parameter set,
//! agreement with the typed `latticegate-mldsa` keys on the same seeds and
//! randomness, every rejection path, and the secret-type properties.
//!
//! These run under either backend. Where the `aws-lc` backend refuses a
//! capability (decision record 0016), the test asserts the refusal;
//! `tests/aws_lc.rs` compares the two backends.

#![allow(missing_docs)]

mod common;

#[cfg(not(feature = "aws-lc"))]
use common::Scripted;
use common::{AWS_LC, CONTEXT, Failing, assert_refused};
use latticegate::{
    Error, PreHash, SignatureAlgorithm, SigningKey, SystemRandom, VerifyingKey, backend,
};
use latticegate_mldsa::mldsa65;
#[cfg(not(feature = "aws-lc"))]
use latticegate_mldsa::{mldsa44, mldsa87};

const SEED: [u8; 32] = [7u8; 32];

#[test]
fn round_trip_every_algorithm() {
    for &algorithm in backend::active().signature_algorithms() {
        let key = SigningKey::generate(algorithm).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        let signature = key.sign(b"message", CONTEXT).unwrap();
        assert_eq!(signature.len(), algorithm.signature_len());

        let public = key.verifying_key().to_bytes();
        assert_eq!(public.len(), algorithm.verifying_key_len());
        let verifier = VerifyingKey::from_bytes(algorithm, &public).unwrap();
        assert_eq!(verifier.algorithm(), algorithm);
        verifier.verify(b"message", CONTEXT, &signature).unwrap();
        assert_eq!(
            verifier.verify(b"messagE", CONTEXT, &signature),
            Err(Error::InvalidSignature)
        );
        if AWS_LC {
            // Another context: refused, never verified as if empty.
            assert_refused(verifier.verify(b"message", b"ctx", &signature));
            assert_refused(key.sign(b"message", b"ctx"));
        } else {
            assert_eq!(
                verifier.verify(b"message", b"", &signature),
                Err(Error::InvalidSignature)
            );
        }

        // Seed round trip.
        let seed = key.to_seed().unwrap();
        assert_eq!(seed.len(), algorithm.seed_len());
        let restored = SigningKey::from_seed(algorithm, seed.as_bytes()).unwrap();
        assert_eq!(restored.verifying_key(), key.verifying_key());

        // Hedged: two signatures of one message differ, and both verify.
        let again = key.sign(b"message", CONTEXT).unwrap();
        assert_ne!(again, signature);
        verifier.verify(b"message", CONTEXT, &again).unwrap();
    }
}

/// The runtime API produces exactly what the typed primitive produces for
/// the same seed and the same signing randomness. (Under `aws-lc`, which
/// takes no signing randomness, contexts, pre-hashes or μ, see
/// `tests/aws_lc.rs`.)
#[cfg(not(feature = "aws-lc"))]
#[test]
fn agrees_with_the_typed_primitives() {
    let rnd = [0x5au8; 32];
    let message = b"agreement";
    let context = b"latticegate";

    macro_rules! check {
        ($algorithm:expr, $module:ident) => {{
            let typed = $module::SigningKey::from_seed(&SEED);
            let runtime = SigningKey::from_seed($algorithm, &SEED).unwrap();
            assert_eq!(
                runtime.verifying_key().to_bytes(),
                typed.verifying_key().to_bytes().to_vec()
            );
            let typed_signature = typed
                .sign(&mut Scripted::new(&rnd), message, context)
                .unwrap();
            let runtime_signature = runtime
                .sign_with_rng(&mut Scripted::new(&rnd), message, context)
                .unwrap();
            assert_eq!(runtime_signature, typed_signature.to_vec());

            // HashML-DSA with SHA-512 (adequate for every parameter set).
            let digest = [0x11u8; 64];
            let typed_prehashed = typed
                .sign_prehashed(
                    &mut Scripted::new(&rnd),
                    PreHash::Sha2_512,
                    &digest,
                    context,
                )
                .unwrap();
            let runtime_prehashed = runtime
                .sign_prehashed_with_rng(
                    &mut Scripted::new(&rnd),
                    PreHash::Sha2_512,
                    &digest,
                    context,
                )
                .unwrap();
            assert_eq!(runtime_prehashed, typed_prehashed.to_vec());

            // External μ.
            let mut hasher = typed.verifying_key().mu_hasher(context).unwrap();
            hasher.update(message);
            let mu = hasher.finalize();
            let runtime_mu = runtime
                .sign_mu_with_rng(&mut Scripted::new(&rnd), &mu)
                .unwrap();
            assert_eq!(
                runtime_mu,
                typed_signature.to_vec(),
                "μ signing equals pure signing"
            );

            // The typed verifier accepts the runtime signatures.
            typed
                .verifying_key()
                .verify(message, context, &runtime_signature)
                .unwrap();
        }};
    }
    check!(SignatureAlgorithm::MlDsa44, mldsa44);
    check!(SignatureAlgorithm::MlDsa65, mldsa65);
    check!(SignatureAlgorithm::MlDsa87, mldsa87);
}

/// Under `aws-lc`: `tests/aws_lc.rs` asserts the refusals.
#[cfg(not(feature = "aws-lc"))]
#[test]
fn prehash_and_mu_round_trips() {
    // External μ is ML-DSA only; tests/slh_dsa.rs covers SLH-DSA.
    for &algorithm in SignatureAlgorithm::ALL.iter().filter(|a| !a.is_slh_dsa()) {
        let key = SigningKey::generate(algorithm).unwrap();
        let verifier = key.verifying_key();
        let digest = [0x22u8; 64];
        for prehash in [PreHash::Sha2_512, PreHash::Sha3_512, PreHash::Shake256] {
            let signature = key.sign_prehashed(prehash, &digest, b"").unwrap();
            verifier
                .verify_prehashed(prehash, &digest, b"", &signature)
                .unwrap();
            assert_eq!(
                verifier.verify_prehashed(prehash, &[0x23u8; 64], b"", &signature),
                Err(Error::InvalidSignature)
            );
            // A pre-hash signature is not a pure signature.
            assert_eq!(
                verifier.verify(&digest, b"", &signature),
                Err(Error::InvalidSignature)
            );
        }
        let mut hasher = verifier.mu_hasher(b"").unwrap();
        hasher.update(b"streamed ");
        hasher.update(b"message");
        let mu = hasher.finalize();
        let signature = key.sign_mu(&mu).unwrap();
        verifier.verify_mu(&mu, &signature).unwrap();
        verifier
            .verify(b"streamed message", b"", &signature)
            .unwrap();
        let mut other = mu;
        other[0] ^= 1;
        assert_eq!(
            verifier.verify_mu(&other, &signature),
            Err(Error::InvalidSignature)
        );
    }
}

#[test]
fn weak_prehash_is_refused_for_the_parameter_set() {
    let key65 = SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &SEED).unwrap();
    let key87 = SigningKey::from_seed(SignatureAlgorithm::MlDsa87, &SEED).unwrap();
    let key44 = SigningKey::from_seed(SignatureAlgorithm::MlDsa44, &SEED).unwrap();
    // An adequate pre-hash signs, or is refused by a backend without
    // HashML-DSA; a weak one is refused first, under either backend.
    let adequate = |result: Result<Vec<u8>, Error>| {
        if AWS_LC {
            assert_refused(result);
        } else {
            result.unwrap();
        }
    };
    // SHA-256 (128 bits) is enough for ML-DSA-44 only.
    adequate(key44.sign_prehashed(PreHash::Sha2_256, &[0u8; 32], b""));
    assert_eq!(
        key65.sign_prehashed(PreHash::Sha2_256, &[0u8; 32], b""),
        Err(Error::WeakPreHash {
            algorithm: "ML-DSA-65",
            required_bits: 192
        })
    );
    // SHA-384 (192 bits) is enough for ML-DSA-65, not for ML-DSA-87.
    adequate(key65.sign_prehashed(PreHash::Sha2_384, &[0u8; 48], b""));
    assert!(matches!(
        key87.sign_prehashed(PreHash::Sha2_384, &[0u8; 48], b""),
        Err(Error::WeakPreHash { .. })
    ));
    // Verification refuses the same functions, before looking at the
    // signature.
    let signature = key44.sign(b"m", b"").unwrap();
    assert!(matches!(
        key65
            .verifying_key()
            .verify_prehashed(PreHash::Sha2_256, &[0u8; 32], b"", &signature),
        Err(Error::WeakPreHash { .. })
    ));
    // Wrong digest length.
    assert_eq!(
        key65.sign_prehashed(PreHash::Sha2_512, &[0u8; 63], b""),
        Err(Error::InvalidLength {
            what: "pre-hash digest",
            expected: 64,
            actual: 63
        })
    );
}

#[test]
fn rejection_paths() {
    let key = SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &SEED).unwrap();
    let verifier = key.verifying_key();

    // Context longer than 255 bytes: the same errors under either backend.
    assert_eq!(key.sign(b"m", &[0u8; 256]), Err(Error::ContextTooLong));
    let context: &[u8] = if AWS_LC {
        // A 255-byte context is refused by aws-lc (empty context only).
        assert_refused(key.sign(b"m", &[0u8; 255]));
        b""
    } else {
        &[0u8; 255]
    };
    let signature = key.sign(b"m", context).unwrap();
    verifier.verify(b"m", context, &signature).unwrap();
    assert_eq!(
        verifier.verify(b"m", &[0u8; 256], &signature),
        Err(Error::InvalidSignature)
    );
    // The same for HashML-DSA, which the aws-lc backend refuses: the length
    // check comes first (decision record 0016, "a context over 255 bytes").
    let digest = [0u8; 64];
    assert_eq!(
        key.sign_prehashed(PreHash::Sha2_512, &digest, &[0u8; 256]),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        key.sign_prehashed_with_rng(&mut SystemRandom, PreHash::Sha2_512, &digest, &[0u8; 256]),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        verifier.verify_prehashed(PreHash::Sha2_512, &digest, &[0u8; 256], &signature),
        Err(Error::InvalidSignature)
    );
    // ... and the check a caller can make before any work.
    assert_eq!(
        backend::active().check_context(&[0u8; 256]),
        Err(Error::ContextTooLong)
    );
    assert_eq!(backend::active().check_context(b""), Ok(()));
    if AWS_LC {
        assert_refused(backend::active().check_context(b"ctx"));
    } else {
        assert_eq!(backend::active().check_context(&[0u8; 255]), Ok(()));
    }

    // Signatures of every wrong length, and every byte flipped at a few
    // positions.
    for len in [0, 1, signature.len() - 1, signature.len() + 1] {
        let mut wrong = signature.clone();
        wrong.resize(len, 0);
        assert_eq!(
            verifier.verify(b"m", context, &wrong),
            Err(Error::InvalidSignature)
        );
    }
    for position in [0, 100, signature.len() / 2, signature.len() - 1] {
        let mut wrong = signature.clone();
        wrong[position] ^= 0x01;
        assert_eq!(
            verifier.verify(b"m", context, &wrong),
            Err(Error::InvalidSignature)
        );
    }

    // Wrong-length seeds and public keys.
    for len in [0, 31, 33, 64] {
        assert_eq!(
            SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &vec![0u8; len]).unwrap_err(),
            Error::InvalidLength {
                what: "ML-DSA seed",
                expected: 32,
                actual: len
            }
        );
    }
    for &algorithm in backend::active().signature_algorithms() {
        for &other in SignatureAlgorithm::ALL {
            let bytes = vec![0u8; other.verifying_key_len()];
            let result = VerifyingKey::from_bytes(algorithm, &bytes);
            // Lengths are the only check; SLH-DSA sets of one security
            // category share a public-key length.
            assert_eq!(
                result.is_ok(),
                algorithm.verifying_key_len() == other.verifying_key_len()
            );
        }
        let len = algorithm.expanded_signing_key_len();
        assert!(matches!(
            SigningKey::from_expanded_bytes(algorithm, &vec![0u8; len - 1]),
            Err(Error::InvalidLength { .. })
        ));
    }

    // A key of one parameter set does not verify signatures of another.
    let key44 = SigningKey::from_seed(SignatureAlgorithm::MlDsa44, &SEED).unwrap();
    let signature44 = key44.sign(b"m", b"").unwrap();
    assert_eq!(
        verifier.verify(b"m", b"", &signature44),
        Err(Error::InvalidSignature)
    );

    // The random source failing is an error, never a fallback.
    assert_eq!(
        SigningKey::generate_with_rng(SignatureAlgorithm::MlDsa65, &mut Failing).unwrap_err(),
        Error::RandomSource
    );
    if AWS_LC {
        // AWS-LC takes no signing randomness from the caller.
        assert_refused(key.sign_with_rng(&mut Failing, b"m", b""));
    } else {
        assert_eq!(
            key.sign_with_rng(&mut Failing, b"m", b""),
            Err(Error::RandomSource)
        );
    }
}

#[test]
fn expanded_import_has_no_seed() {
    let typed = mldsa65::SigningKey::from_seed(&SEED);
    let expanded = typed.to_expanded_bytes();
    let key = SigningKey::from_expanded_bytes(SignatureAlgorithm::MlDsa65, &expanded[..]).unwrap();
    assert_eq!(
        key.verifying_key().to_bytes(),
        typed.verifying_key().to_bytes().to_vec()
    );
    assert_eq!(key.to_seed().unwrap_err(), Error::SeedUnavailable);
    assert_eq!(key.to_pkcs8_der().unwrap_err(), Error::SeedUnavailable);
    // A modified s1 coefficient breaks the t0 consistency check.
    let mut corrupted = expanded.to_vec();
    corrupted[128] ^= 0x01;
    assert_eq!(
        SigningKey::from_expanded_bytes(SignatureAlgorithm::MlDsa65, &corrupted).unwrap_err(),
        Error::InvalidPrivateKey
    );
}

#[test]
fn names() {
    for &algorithm in SignatureAlgorithm::ALL {
        assert_eq!(
            SignatureAlgorithm::from_name(algorithm.name()),
            Ok(algorithm)
        );
        assert_eq!(
            algorithm.to_string().parse::<SignatureAlgorithm>(),
            Ok(algorithm)
        );
        if algorithm.is_slh_dsa() {
            assert_eq!(
                algorithm.seed_len(),
                algorithm.expanded_signing_key_len() / 4 * 3
            );
            assert_eq!(algorithm.specification(), "FIPS 205");
        } else {
            assert_eq!(algorithm.seed_len(), 32);
            assert_eq!(algorithm.specification(), "FIPS 204");
        }
    }
    assert_eq!(SignatureAlgorithm::default(), SignatureAlgorithm::MlDsa65);
    assert_eq!(
        (
            SignatureAlgorithm::MlDsa44.verifying_key_len(),
            SignatureAlgorithm::MlDsa65.verifying_key_len(),
            SignatureAlgorithm::MlDsa87.verifying_key_len()
        ),
        (1312, 1952, 2592)
    );
    assert_eq!(
        (
            SignatureAlgorithm::MlDsa44.signature_len(),
            SignatureAlgorithm::MlDsa65.signature_len(),
            SignatureAlgorithm::MlDsa87.signature_len()
        ),
        (2420, 3309, 4627)
    );

    // Near misses get a suggestion; names are exact.
    match SignatureAlgorithm::from_name("ml-dsa-65") {
        Err(Error::UnknownAlgorithm { did_you_mean, .. }) => {
            assert_eq!(did_you_mean, Some("ML-DSA-65"))
        }
        other => panic!("{other:?}"),
    }
    match SignatureAlgorithm::from_name("MLDSA87") {
        Err(Error::UnknownAlgorithm { did_you_mean, .. }) => {
            assert_eq!(did_you_mean, Some("ML-DSA-87"))
        }
        other => panic!("{other:?}"),
    }
    match SignatureAlgorithm::from_name("ES256") {
        Err(
            error @ Error::UnknownAlgorithm {
                did_you_mean: None, ..
            },
        ) => {
            assert!(
                error
                    .to_string()
                    .contains("ML-DSA-44, ML-DSA-65, ML-DSA-87")
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        SignatureAlgorithm::from_name(""),
        Err(Error::UnknownAlgorithm { .. })
    ));
    // A KEM name is the wrong kind.
    assert_eq!(
        SignatureAlgorithm::from_name("ML-KEM-768"),
        Err(Error::WrongAlgorithmKind {
            algorithm: "ML-KEM-768",
            expected: "signature"
        })
    );
    // Very long names are truncated in the error.
    match SignatureAlgorithm::from_name(&"x".repeat(10_000)) {
        Err(Error::UnknownAlgorithm { name, .. }) => assert_eq!(name.len(), 64),
        other => panic!("{other:?}"),
    }
}

#[test]
fn secret_types_do_not_print_key_material() {
    let key = SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &[0xabu8; 32]).unwrap();
    let shown = format!("{key:?}");
    assert_eq!(shown, "SigningKey { algorithm: ML-DSA-65, .. }");
    let seed = key.to_seed().unwrap();
    assert!(!format!("{seed:?}").contains("ab"));
    let pem = key.to_pkcs8_pem().unwrap();
    assert!(!format!("{pem:?}").contains("BEGIN"));
}

/// Every byte string of the right length is a public key (FIPS 204,
/// Algorithm 23), under either backend: also one whose first bytes are a
/// complete SubjectPublicKeyInfo of a smaller parameter set (aws-lc-rs's
/// parser tries that form first and accepts trailing data, so the aws-lc
/// backend hands raw keys over in its own SubjectPublicKeyInfo).
#[test]
fn a_raw_key_that_begins_with_another_sets_spki_is_a_raw_key() {
    let small = SigningKey::from_seed(SignatureAlgorithm::MlDsa44, &SEED).unwrap();
    let spki = small.verifying_key().to_public_key_der();
    for algorithm in [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87] {
        let mut raw = spki.clone();
        raw.resize(algorithm.verifying_key_len(), 0x5a);
        let key = VerifyingKey::from_bytes(algorithm, &raw).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        assert_eq!(key.to_bytes(), raw);
        // It verifies nothing the real key signed, and refuses cleanly.
        let signature = small.sign(b"m", b"").unwrap();
        assert_eq!(
            key.verify(b"m", b"", &signature),
            Err(Error::InvalidSignature)
        );
    }
}
