//! The runtime key-encapsulation API: round trips for every algorithm in
//! the build, agreement with the typed `latticegate-mlkem` keys on the same
//! seeds and randomness, and every rejection path.
//!
//! These run under either backend. The `aws-lc` backend cannot make an
//! ML-KEM key from a seed (decision record 0016): there the keys are the
//! first-party primitive's expanded keys, imported, and the tests assert
//! the refusals; `tests/aws_lc.rs` compares the two backends.

#![allow(missing_docs)]

mod common;

#[cfg(not(feature = "aws-lc"))]
use common::Scripted;
use common::{AWS_LC, Failing, assert_refused, fresh_kem_key, mlkem_key};
use latticegate::{DecapsulationKey, EncapsulationKey, Error, KemAlgorithm, backend};
use latticegate_mlkem::mlkem768;
#[cfg(not(feature = "aws-lc"))]
use latticegate_mlkem::{mlkem512, mlkem1024};

const SEED: [u8; 64] = [3u8; 64];

#[test]
fn round_trip_every_algorithm() {
    for &algorithm in backend::active().kem_algorithms() {
        let receiver = fresh_kem_key(algorithm);
        assert_eq!(receiver.algorithm(), algorithm);
        let public = receiver.encapsulation_key().to_bytes();
        assert_eq!(public.len(), algorithm.encapsulation_key_len());

        let key = EncapsulationKey::from_bytes(algorithm, &public).unwrap();
        assert_eq!(key, receiver.encapsulation_key());
        let (ciphertext, sent) = key.encapsulate().unwrap();
        assert_eq!(ciphertext.len(), algorithm.ciphertext_len());
        assert_eq!(sent.len(), algorithm.shared_secret_len());
        assert_eq!(sent.algorithm(), algorithm);
        let received = receiver.decapsulate(&ciphertext).unwrap();
        assert!(received.ct_eq(&sent), "{algorithm}");

        // Fresh randomness per encapsulation.
        let (ciphertext2, sent2) = key.encapsulate().unwrap();
        assert_ne!(ciphertext2, ciphertext);
        assert!(!sent2.ct_eq(&sent));

        // Seed round trip where the algorithm defines a seed (and the
        // backend keeps one).
        if AWS_LC {
            assert_eq!(receiver.to_seed().unwrap_err(), Error::SeedUnavailable);
            assert_refused(DecapsulationKey::generate(algorithm));
            assert_refused(DecapsulationKey::from_seed(algorithm, &[0u8; 64]));
            continue;
        }
        match algorithm.seed_len() {
            Some(len) => {
                let seed = receiver.to_seed().unwrap();
                assert_eq!(seed.len(), len);
                let restored = DecapsulationKey::from_seed(algorithm, seed.as_bytes()).unwrap();
                assert_eq!(restored.encapsulation_key(), receiver.encapsulation_key());
                assert!(restored.decapsulate(&ciphertext).unwrap().ct_eq(&sent));
            }
            None => {
                assert!(matches!(
                    receiver.to_seed(),
                    Err(Error::SeedNotDefined { .. })
                ));
                assert!(matches!(
                    DecapsulationKey::from_seed(algorithm, &[0u8; 32]),
                    Err(Error::SeedNotDefined { .. })
                ));
            }
        }
    }
}

/// The runtime API produces exactly what the typed primitive produces for
/// the same seed and the same encapsulation randomness. (Under `aws-lc`,
/// which takes neither, see `tests/aws_lc.rs`.)
#[cfg(not(feature = "aws-lc"))]
#[test]
fn agrees_with_the_typed_primitives() {
    let m = [0x42u8; 32];
    macro_rules! check {
        ($algorithm:expr, $module:ident) => {{
            let typed = $module::DecapsulationKey::from_seed(&SEED);
            let runtime = DecapsulationKey::from_seed($algorithm, &SEED).unwrap();
            let public = typed.encapsulation_key().to_bytes();
            assert_eq!(runtime.encapsulation_key().to_bytes(), public.to_vec());
            assert_eq!(runtime.to_seed().unwrap().as_bytes(), &SEED[..]);

            let (typed_ct, typed_ss) = typed
                .encapsulation_key()
                .encapsulate(&mut Scripted::new(&m))
                .unwrap();
            let runtime_key = EncapsulationKey::from_bytes($algorithm, &public).unwrap();
            let (runtime_ct, runtime_ss) = runtime_key
                .encapsulate_with_rng(&mut Scripted::new(&m))
                .unwrap();
            assert_eq!(runtime_ct, typed_ct.to_vec());
            assert_eq!(runtime_ss.as_bytes(), typed_ss.as_bytes());
            assert_eq!(
                runtime.decapsulate(&typed_ct).unwrap().as_bytes(),
                typed_ss.as_bytes()
            );

            // Implicit rejection agrees too: a modified ciphertext gives the
            // same unrelated secret through both APIs.
            let mut modified = typed_ct;
            modified[0] ^= 1;
            assert_eq!(
                runtime.decapsulate(&modified).unwrap().as_bytes(),
                typed.decapsulate(&modified).as_bytes()
            );
            assert_ne!(
                runtime.decapsulate(&modified).unwrap().as_bytes(),
                typed_ss.as_bytes()
            );

            // Generation draws d, z and the self-test message, in that order.
            let mut script = Scripted::new(&[[1u8; 32], [2u8; 32], [9u8; 32]].concat());
            let generated = DecapsulationKey::generate_with_rng($algorithm, &mut script).unwrap();
            assert!(script.exhausted());
            let mut d_z = [1u8; 64];
            d_z[32..].fill(2);
            assert_eq!(generated.to_seed().unwrap().as_bytes(), &d_z[..]);
        }};
    }
    check!(KemAlgorithm::MlKem512, mlkem512);
    check!(KemAlgorithm::MlKem768, mlkem768);
    check!(KemAlgorithm::MlKem1024, mlkem1024);
}

#[test]
fn expanded_import() {
    let typed = mlkem768::DecapsulationKey::from_seed(&SEED);
    let expanded = typed.to_expanded_bytes();
    let key = DecapsulationKey::from_expanded_bytes(KemAlgorithm::MlKem768, &expanded[..]).unwrap();
    assert_eq!(
        key.encapsulation_key().to_bytes(),
        typed.encapsulation_key().to_bytes().to_vec()
    );
    assert_eq!(key.to_seed().unwrap_err(), Error::SeedUnavailable);
    assert_eq!(key.to_pkcs8_der().unwrap_err(), Error::SeedUnavailable);

    // H(ek) modified: the FIPS 203 Section 7.3 hash check fails.
    let hash_at = 384 * 3 + mlkem768::ENCAPSULATION_KEY_LEN;
    let mut bad_hash = expanded.to_vec();
    bad_hash[hash_at] ^= 1;
    assert_eq!(
        DecapsulationKey::from_expanded_bytes(KemAlgorithm::MlKem768, &bad_hash).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // A coefficient of ŝ modified (still below q): Section 7.3 accepts it,
    // the relation check of the import does not, under either backend and
    // before any randomness is drawn.
    let mut bad_secret = expanded.to_vec();
    bad_secret[0] ^= 1;
    assert_eq!(
        DecapsulationKey::from_expanded_bytes(KemAlgorithm::MlKem768, &bad_secret).unwrap_err(),
        Error::InvalidPrivateKey
    );
    assert_eq!(
        DecapsulationKey::from_expanded_bytes_with_rng(
            KemAlgorithm::MlKem768,
            &bad_secret,
            &mut Failing
        )
        .unwrap_err(),
        Error::InvalidPrivateKey
    );
    // The consistency test needs randomness; failure is reported as such.
    // AWS-LC draws it itself and takes none from the caller.
    let with_failing = DecapsulationKey::from_expanded_bytes_with_rng(
        KemAlgorithm::MlKem768,
        &expanded[..],
        &mut Failing,
    );
    if AWS_LC {
        assert_refused(with_failing);
    } else {
        assert_eq!(with_failing.unwrap_err(), Error::RandomSource);
    }
    // Wrong length.
    assert!(matches!(
        DecapsulationKey::from_expanded_bytes(KemAlgorithm::MlKem768, &expanded[1..]),
        Err(Error::InvalidLength { .. })
    ));
}

/// The import gives the same outcome for the same bytes, every time and
/// under either backend: keys whose secret part does not belong to their
/// public part are refused by the deterministic relation check (here: the
/// secret vector of another key, one polynomial of it, and one coefficient
/// of `ŝ` set to every value but its own in a sample of positions); the
/// keys of the primitive import.
#[test]
fn expanded_import_outcome_depends_only_on_the_bytes() {
    for algorithm in [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ] {
        let k = (algorithm.encapsulation_key_len() - 32) / 384;
        let s_len = 384 * k;
        let own = common::mlkem_expanded(algorithm, &[0x61; 64]);
        let other = common::mlkem_expanded(algorithm, &[0x62; 64]);
        DecapsulationKey::from_expanded_bytes(algorithm, &own).unwrap();
        let mut refused = Vec::new();
        let mut swapped = own.clone();
        swapped[..s_len].copy_from_slice(&other[..s_len]);
        refused.push(swapped);
        let mut one = own.clone();
        one[..384].copy_from_slice(&other[..384]);
        refused.push(one);
        for (position, value) in [(0usize, 1u16), (1, 1664), (255, 3328), (256 * k - 1, 7)] {
            let mut changed = own.clone();
            let byte = 3 * (position / 2);
            let current = if position % 2 == 0 {
                u16::from(changed[byte]) | (u16::from(changed[byte + 1] & 0x0f) << 8)
            } else {
                u16::from(changed[byte + 1] >> 4) | (u16::from(changed[byte + 2]) << 4)
            };
            let new = (current + value) % 3329;
            let [low, high] = new.to_le_bytes();
            if position % 2 == 0 {
                changed[byte] = low;
                changed[byte + 1] = (changed[byte + 1] & 0xf0) | high;
            } else {
                changed[byte + 1] = (changed[byte + 1] & 0x0f) | (low << 4);
                changed[byte + 2] = u8::try_from(new >> 4).unwrap();
            }
            refused.push(changed);
        }
        for bad in &refused {
            for _ in 0..3 {
                assert_eq!(
                    DecapsulationKey::from_expanded_bytes(algorithm, bad).unwrap_err(),
                    Error::InvalidPrivateKey,
                    "{algorithm}"
                );
                assert_eq!(
                    DecapsulationKey::from_expanded_bytes_with_rng(algorithm, bad, &mut Failing)
                        .unwrap_err(),
                    Error::InvalidPrivateKey,
                    "{algorithm}"
                );
            }
        }
    }
}

/// `from_expanded_bytes_expecting`, under either backend: the key's own
/// encapsulation key imports; another key's is refused with
/// `InconsistentPrivateKey` before the secret part is looked at. And the
/// limit it closes, pinned: `t̂` altered so that `e` changes in one
/// coefficient (the constant `c` added to the last polynomial of `e`),
/// `H(ek)` recomputed. The plain import then accepts exactly while that
/// coefficient stays within `[−η1, η1]`, an answer that depends on the
/// secret (a prefix `c = 1..=m` is accepted, with `m` depending on `e`);
/// the expecting import refuses every such key on public data.
#[test]
fn expanded_import_expecting_the_encapsulation_key() {
    for (algorithm, eta1) in [
        (KemAlgorithm::MlKem512, 3u16),
        (KemAlgorithm::MlKem768, 2),
        (KemAlgorithm::MlKem1024, 2),
    ] {
        let ek_len = algorithm.encapsulation_key_len();
        let k = (ek_len - 32) / 384;
        let own = common::mlkem_expanded(algorithm, &[0x71; 64]);
        let other = common::mlkem_expanded(algorithm, &[0x72; 64]);
        let own_ek = &own[384 * k..384 * k + ek_len];
        let expected = EncapsulationKey::from_bytes(algorithm, own_ek).unwrap();
        let stranger =
            EncapsulationKey::from_bytes(algorithm, &other[384 * k..384 * k + ek_len]).unwrap();
        let key = DecapsulationKey::from_expanded_bytes_expecting(&expected, &own).unwrap();
        assert_eq!(
            key.encapsulation_key().to_bytes(),
            own_ek.to_vec(),
            "{algorithm}"
        );
        assert_eq!(
            DecapsulationKey::from_expanded_bytes_expecting(&stranger, &own).unwrap_err(),
            Error::InconsistentPrivateKey,
            "{algorithm}"
        );
        assert!(matches!(
            DecapsulationKey::from_expanded_bytes_expecting(&expected, &own[1..]),
            Err(Error::InvalidLength { .. })
        ));

        let mut accepted = Vec::new();
        for c in 1..=2 * eta1 + 1 {
            let mut altered = own.clone();
            let last = &mut altered[384 * k + 384 * (k - 1)..768 * k];
            for pair in last.chunks_exact_mut(3) {
                let value = u16::from(pair[0]) | (u16::from(pair[1] & 0x0f) << 8);
                let [low, high] = ((value + c) % 3329).to_le_bytes();
                pair[0] = low;
                pair[1] = (pair[1] & 0xf0) | high;
            }
            let h = latticegate_keccak::Sha3_256::digest(&altered[384 * k..768 * k + 32]);
            altered[768 * k + 32..768 * k + 64].copy_from_slice(&h);
            let plain = DecapsulationKey::from_expanded_bytes(algorithm, &altered);
            if let Err(error) = &plain {
                assert_eq!(*error, Error::InvalidPrivateKey, "{algorithm} c {c}");
            }
            accepted.push(plain.is_ok());
            assert_eq!(
                DecapsulationKey::from_expanded_bytes_expecting(&expected, &altered).unwrap_err(),
                Error::InconsistentPrivateKey,
                "{algorithm} c {c}"
            );
        }
        // Accepted for c = 1..=m and refused after, with m = η1 − e < 2η1 + 1.
        let m = accepted.iter().take_while(|&&ok| ok).count();
        assert!(
            accepted[m..].iter().all(|&ok| !ok),
            "{algorithm}: {accepted:?}"
        );
        assert!(m < accepted.len(), "{algorithm}");
    }
}

#[test]
fn rejection_paths() {
    for &algorithm in backend::active().kem_algorithms() {
        let receiver = fresh_kem_key(algorithm);
        let public = receiver.encapsulation_key().to_bytes();
        // Encapsulation keys and ciphertexts of every other length.
        for len in [0, 1, public.len() - 1, public.len() + 1] {
            let mut wrong = public.clone();
            wrong.resize(len, 0);
            assert!(matches!(
                EncapsulationKey::from_bytes(algorithm, &wrong),
                Err(Error::InvalidLength { .. })
            ));
        }
        let ct_len = algorithm.ciphertext_len();
        for len in [0, 1, ct_len - 1, ct_len + 1] {
            assert!(matches!(
                receiver.decapsulate(&vec![0u8; len]),
                Err(Error::InvalidLength { .. })
            ));
        }
        let key = EncapsulationKey::from_bytes(algorithm, &public).unwrap();
        if AWS_LC {
            // No seeds and no caller randomness: refused whatever the input.
            assert_refused(DecapsulationKey::from_seed(algorithm, &[0u8; 1]));
            assert_refused(DecapsulationKey::generate_with_rng(algorithm, &mut Failing));
            assert_refused(key.encapsulate_with_rng(&mut Failing));
            continue;
        }
        // Seeds of the wrong length.
        if let Some(seed_len) = algorithm.seed_len() {
            for len in [0, seed_len - 1, seed_len + 1] {
                assert!(matches!(
                    DecapsulationKey::from_seed(algorithm, &vec![0u8; len]),
                    Err(Error::InvalidLength { .. })
                ));
            }
        }
        // The random source failing is an error.
        assert_eq!(
            DecapsulationKey::generate_with_rng(algorithm, &mut Failing).unwrap_err(),
            Error::RandomSource
        );
        assert_eq!(
            key.encapsulate_with_rng(&mut Failing).unwrap_err(),
            Error::RandomSource
        );
    }

    // The FIPS 203 Section 7.2 modulus check: a coefficient encoded as q.
    for &algorithm in &[
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ] {
        let mut public = fresh_kem_key(algorithm).encapsulation_key().to_bytes();
        // First coefficient := 3329 = 0xD01 (12 bits, little-endian packing).
        public[0] = 0x01;
        public[1] = (public[1] & 0xf0) | 0x0d;
        assert_eq!(
            EncapsulationKey::from_bytes(algorithm, &public),
            Err(Error::InvalidEncapsulationKey)
        );
    }

    // Expanded keys are an ML-KEM concept only.
    #[cfg(feature = "hybrid")]
    assert!(matches!(
        DecapsulationKey::from_expanded_bytes(KemAlgorithm::XWing, &[0u8; 32]),
        Err(Error::NoEncoding { .. })
    ));
}

#[test]
fn names_and_sizes() {
    for &algorithm in KemAlgorithm::ALL {
        assert_eq!(KemAlgorithm::from_name(algorithm.name()), Ok(algorithm));
        assert_eq!(algorithm.to_string().parse::<KemAlgorithm>(), Ok(algorithm));
    }
    assert_eq!(KemAlgorithm::default(), KemAlgorithm::MlKem768);
    let sizes: Vec<_> = [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ]
    .iter()
    .map(|a| {
        (
            a.encapsulation_key_len(),
            a.ciphertext_len(),
            a.shared_secret_len(),
            a.seed_len(),
        )
    })
    .collect();
    assert_eq!(
        sizes,
        [
            (800, 768, 32, Some(64)),
            (1184, 1088, 32, Some(64)),
            (1568, 1568, 32, Some(64))
        ]
    );
    assert!(!KemAlgorithm::MlKem768.is_hybrid());
    assert_eq!(KemAlgorithm::MlKem768.draft(), None);
    assert_eq!(KemAlgorithm::MlKem1024.security_category(), 5);

    assert_eq!(
        KemAlgorithm::from_name("ML-DSA-65"),
        Err(Error::WrongAlgorithmKind {
            algorithm: "ML-DSA-65",
            expected: "key-encapsulation"
        })
    );
    match KemAlgorithm::from_name("mlkem768") {
        Err(Error::UnknownAlgorithm { did_you_mean, .. }) => {
            assert_eq!(did_you_mean, Some("ML-KEM-768"))
        }
        other => panic!("{other:?}"),
    }

    #[cfg(feature = "hybrid")]
    {
        assert_eq!(
            KemAlgorithm::from_name("X25519MLKEM768"),
            Ok(KemAlgorithm::X25519MlKem768)
        );
        assert_eq!(KemAlgorithm::from_name("XWing"), Ok(KemAlgorithm::XWing));
        assert_eq!(
            KemAlgorithm::from_name("MLKEM768-X25519"),
            Ok(KemAlgorithm::XWing)
        );
        assert_eq!(
            KemAlgorithm::XWing.draft(),
            Some("draft-connolly-cfrg-xwing-kem-11")
        );
        assert_eq!(KemAlgorithm::X25519MlKem768.draft(), None);
        assert_eq!(KemAlgorithm::X25519MlKem768.shared_secret_len(), 64);
        assert!(
            KemAlgorithm::X25519MlKem768
                .specification()
                .starts_with("RFC 10024")
        );
    }
    #[cfg(not(feature = "hybrid"))]
    {
        let error = KemAlgorithm::from_name("X-Wing").unwrap_err();
        assert_eq!(
            error,
            Error::AlgorithmNotEnabled {
                algorithm: "X-Wing",
                feature: "hybrid"
            }
        );
        assert!(error.to_string().contains("\"hybrid\""));
        assert!(matches!(
            KemAlgorithm::from_name("X25519MLKEM768"),
            Err(Error::AlgorithmNotEnabled { .. })
        ));
    }
}

#[test]
fn shared_secrets_and_keys_do_not_print_secrets() {
    let receiver = mlkem_key(KemAlgorithm::MlKem768, &SEED);
    assert_eq!(
        format!("{receiver:?}"),
        "DecapsulationKey { algorithm: ML-KEM-768, .. }"
    );
    let (_, secret) = receiver.encapsulation_key().encapsulate().unwrap();
    assert_eq!(
        format!("{secret:?}"),
        "SharedSecret { algorithm: ML-KEM-768, .. }"
    );
}
