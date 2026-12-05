//! Negative and property tests of the public API, for every parameter set.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use common::{FailingRandom, FixedRandom};
use latticegate_mldsa::{Error, PreHash, SystemRandom};

/// Expands to a module of tests for one parameter set.
macro_rules! property_tests {
    ($tests:ident, $module:ident, $omega:literal, $k:literal) => {
        mod $tests {
            use super::*;
            use latticegate_mldsa::$module::{
                SIGNATURE_LEN, SIGNING_KEY_LEN, SigningKey, VERIFYING_KEY_LEN, VerifyingKey,
            };

            const OMEGA: usize = $omega;
            const K: usize = $k;

            fn key(byte: u8) -> SigningKey {
                SigningKey::from_seed(&[byte; 32])
            }

            /// Flipping any byte of a valid signature, at every position,
            /// makes verification fail (strong unforgeability needs strict
            /// decoding: FIPS 204, Section 3.6.2 and Algorithm 21).
            #[test]
            fn every_single_byte_modification_is_rejected() {
                let sk = key(1);
                let vk = sk.verifying_key();
                let signature = sk.sign_deterministic(b"flip me", b"ctx").unwrap();
                assert_eq!(vk.verify(b"flip me", b"ctx", &signature), Ok(()));
                let mut rejected = 0usize;
                for position in 0..SIGNATURE_LEN {
                    for mask in [0xff_u8, 0x01] {
                        let mut modified = signature;
                        modified[position] ^= mask;
                        assert_eq!(
                            vk.verify(b"flip me", b"ctx", &modified),
                            Err(Error::Verification),
                            "position {position} mask {mask:#x}"
                        );
                        rejected += 1;
                    }
                }
                assert_eq!(rejected, 2 * SIGNATURE_LEN);
            }

            /// Hand-built malformed hint encodings (FIPS 204, Algorithm 21)
            /// in an otherwise valid signature.
            #[test]
            fn malformed_hints_are_rejected() {
                let sk = key(2);
                let vk = sk.verifying_key();
                // Find a deterministic signature whose first hint polynomial
                // has at least two ones and that leaves padding free.
                let (message, signature) = (0u32..)
                    .map(|i| {
                        let message = i.to_le_bytes();
                        let signature = sk.sign_deterministic(&message, b"").unwrap();
                        (message, signature)
                    })
                    .find(|(_, s)| {
                        let y = &s[SIGNATURE_LEN - OMEGA - K..];
                        usize::from(y[OMEGA]) >= 2 && usize::from(y[OMEGA + K - 1]) < OMEGA
                    })
                    .expect("a suitable signature exists");
                assert_eq!(vk.verify(&message, b"", &signature), Ok(()));
                let hint_start = SIGNATURE_LEN - OMEGA - K;
                let total = usize::from(signature[SIGNATURE_LEN - 1]);

                // Repeated index inside one polynomial.
                let mut repeated = signature;
                repeated[hint_start + 1] = repeated[hint_start];
                // Decreasing indices inside one polynomial.
                let mut decreasing = signature;
                decreasing.swap(hint_start, hint_start + 1);
                // Final count above ω.
                let mut too_many = signature;
                too_many[SIGNATURE_LEN - 1] = u8::try_from(OMEGA + 1).unwrap();
                // Cumulative counts that decrease.
                let mut count_decreases = signature;
                count_decreases[hint_start + OMEGA + 1] = 0;
                // Non-zero padding after the last index.
                let mut padding = signature;
                padding[hint_start + OMEGA - 1] = 1;
                assert!(total < OMEGA);

                for (name, modified) in [
                    ("repeated index", repeated),
                    ("decreasing index", decreasing),
                    ("count above omega", too_many),
                    ("decreasing count", count_decreases),
                    ("non-zero padding", padding),
                ] {
                    assert_eq!(
                        vk.verify(&message, b"", &modified),
                        Err(Error::Verification),
                        "{name}"
                    );
                }
            }

            /// Wrong lengths and over-long contexts are errors, never panics.
            #[test]
            fn wrong_lengths_and_long_contexts_are_rejected() {
                let sk = key(3);
                let vk = sk.verifying_key();
                let pk = vk.to_bytes();
                let expanded = sk.to_expanded_bytes();
                let signature = sk.sign_deterministic(b"m", b"").unwrap();

                for len in [0, 1, VERIFYING_KEY_LEN - 1, VERIFYING_KEY_LEN + 1] {
                    let mut bytes = pk.to_vec();
                    bytes.resize(len, 0);
                    assert_eq!(
                        VerifyingKey::from_bytes(&bytes),
                        Err(Error::InvalidLength),
                        "{len}"
                    );
                }
                for len in [0, 32, SIGNING_KEY_LEN - 1, SIGNING_KEY_LEN + 1] {
                    let mut bytes = expanded.to_vec();
                    bytes.resize(len, 0);
                    assert_eq!(
                        SigningKey::from_expanded_bytes(&bytes).map(|_| ()),
                        Err(Error::InvalidLength),
                        "{len}"
                    );
                }
                for len in [
                    0,
                    1,
                    SIGNATURE_LEN - 1,
                    SIGNATURE_LEN + 1,
                    2 * SIGNATURE_LEN,
                ] {
                    let mut bytes = signature.to_vec();
                    bytes.resize(len, 0);
                    assert_eq!(
                        vk.verify(b"m", b"", &bytes),
                        Err(Error::Verification),
                        "{len}"
                    );
                    let mu = [0u8; 64];
                    assert_eq!(vk.verify_mu(&mu, &bytes), Err(Error::Verification), "{len}");
                }

                let long = [7u8; 256];
                let longest = [7u8; 255];
                let mut rng = FixedRandom::new(&[0; 32]);
                assert_eq!(sk.sign(&mut rng, b"m", &long), Err(Error::ContextTooLong));
                assert_eq!(
                    sk.sign_deterministic(b"m", &long),
                    Err(Error::ContextTooLong)
                );
                assert_eq!(vk.verify(b"m", &long, &signature), Err(Error::Verification));
                assert_eq!(vk.mu_hasher(&long).map(|_| ()), Err(Error::ContextTooLong));
                let with_longest = sk.sign_deterministic(b"m", &longest).unwrap();
                assert_eq!(vk.verify(b"m", &longest, &with_longest), Ok(()));

                for prehash in PreHash::ALL {
                    let digest = vec![9u8; prehash.digest_len()];
                    let mut rng = FixedRandom::new(&[0; 32]);
                    assert_eq!(
                        sk.sign_prehashed(&mut rng, prehash, &digest, &long),
                        Err(Error::ContextTooLong)
                    );
                    for wrong in [0, prehash.digest_len() - 1, prehash.digest_len() + 1] {
                        let mut rng = FixedRandom::new(&[0; 32]);
                        assert_eq!(
                            sk.sign_prehashed(&mut rng, prehash, &digest[..1].repeat(wrong), b""),
                            Err(Error::InvalidLength),
                            "{prehash:?} {wrong}"
                        );
                    }
                    let mut rng = FixedRandom::new(&[0; 32]);
                    let signed = sk.sign_prehashed(&mut rng, prehash, &digest, b"c").unwrap();
                    assert_eq!(vk.verify_prehashed(prehash, &digest, b"c", &signed), Ok(()));
                    assert_eq!(
                        vk.verify_prehashed(prehash, &digest[1..], b"c", &signed),
                        Err(Error::Verification)
                    );
                    assert_eq!(
                        vk.verify_prehashed(prehash, &digest, &long, &signed),
                        Err(Error::Verification)
                    );
                    // Pure and pre-hash signatures are domain separated.
                    assert_eq!(vk.verify(&digest, b"c", &signed), Err(Error::Verification));
                }
            }

            /// Hedged signing gives a fresh signature every time, and all
            /// verify.
            #[test]
            fn hedged_signatures_differ_and_verify() {
                let mut rng = SystemRandom;
                let sk = SigningKey::generate(&mut rng).unwrap();
                let vk = sk.verifying_key();
                let signatures: Vec<_> = (0..4)
                    .map(|_| sk.sign(&mut rng, b"same message", b"").unwrap())
                    .collect();
                for (i, a) in signatures.iter().enumerate() {
                    assert_eq!(vk.verify(b"same message", b"", a), Ok(()));
                    for b in &signatures[i + 1..] {
                        assert_ne!(a[..], b[..]);
                    }
                }
                let deterministic = sk.sign_deterministic(b"same message", b"").unwrap();
                assert_eq!(
                    sk.sign_deterministic(b"same message", b"").unwrap(),
                    deterministic
                );
                assert!(signatures.iter().all(|s| s[..] != deterministic[..]));
            }

            /// A failing random source makes every randomised operation
            /// return an error (no predictable fallback).
            #[test]
            fn failing_random_source_is_an_error() {
                assert_eq!(
                    SigningKey::generate(&mut FailingRandom).map(|_| ()),
                    Err(Error::Random)
                );
                // The seed is drawn, but the pairwise consistency test needs
                // fresh rnd and cannot get it.
                assert_eq!(
                    SigningKey::generate(&mut FixedRandom::new(&[5; 32])).map(|_| ()),
                    Err(Error::Random)
                );
                let sk = key(4);
                let digest = [0u8; 32];
                assert_eq!(sk.sign(&mut FailingRandom, b"m", b""), Err(Error::Random));
                assert_eq!(
                    sk.sign_prehashed(&mut FailingRandom, PreHash::Sha2_256, &digest, b""),
                    Err(Error::Random)
                );
                assert_eq!(sk.sign_mu(&mut FailingRandom, &[0; 64]), Err(Error::Random));

                // With enough bytes, generation draws exactly ξ then rnd.
                let mut bytes = [5u8; 64];
                bytes[32..].fill(6);
                let mut rng = FixedRandom::new(&bytes);
                let generated = SigningKey::generate(&mut rng).unwrap();
                assert!(rng.fully_consumed());
                assert_eq!(generated.verifying_key(), key(5).verifying_key());
                assert_eq!(generated.to_seed().as_deref(), Some(&[5u8; 32]));
            }

            /// Seed and expanded imports of the same key agree.
            #[test]
            fn seed_and_expanded_imports_agree() {
                let from_seed = key(6);
                let expanded = from_seed.to_expanded_bytes();
                let from_expanded = SigningKey::from_expanded_bytes(&expanded[..]).unwrap();
                assert_eq!(from_seed.verifying_key(), from_expanded.verifying_key());
                assert_eq!(&from_expanded.to_expanded_bytes()[..], &expanded[..]);
                assert_eq!(from_seed.to_seed().as_deref(), Some(&[6u8; 32]));
                assert!(from_expanded.to_seed().is_none());
                for message in [&b""[..], b"abc", &[0xa5; 1000]] {
                    assert_eq!(
                        from_seed.sign_deterministic(message, b"x").unwrap(),
                        from_expanded.sign_deterministic(message, b"x").unwrap()
                    );
                    let rnd = [0x5a; 32];
                    assert_eq!(
                        from_seed
                            .sign(&mut FixedRandom::new(&rnd), message, b"")
                            .unwrap(),
                        from_expanded
                            .sign(&mut FixedRandom::new(&rnd), message, b"")
                            .unwrap()
                    );
                }
                // The verifying key round-trips through its encoding.
                let vk = from_seed.verifying_key();
                assert_eq!(VerifyingKey::from_bytes(&vk.to_bytes()).unwrap(), vk);
            }

            /// Tampered expanded keys are rejected: coefficients out of
            /// range, and any inconsistency between ρ, s1, s2, t0 and tr.
            #[test]
            fn tampered_expanded_keys_are_rejected() {
                let expanded = key(7).to_expanded_bytes();
                // ρ (byte 0), tr (byte 64), s1 (byte 128), s2 and t0 (last byte).
                for position in [0, 64, 100, 127, 128, 200, SIGNING_KEY_LEN - 1] {
                    let mut bytes = *expanded;
                    bytes[position] ^= 0x01;
                    assert_eq!(
                        SigningKey::from_expanded_bytes(&bytes).map(|_| ()),
                        Err(Error::InvalidKey),
                        "position {position}"
                    );
                }
                // The private seed K (bytes 32..64) cannot be checked against
                // anything; changing it gives another valid key.
                let mut bytes = *expanded;
                bytes[40] ^= 0x01;
                assert!(SigningKey::from_expanded_bytes(&bytes).is_ok());
                // All-ones s1 bytes decode to coefficients outside [−η, η].
                let mut bytes = *expanded;
                bytes[128..131].fill(0xff);
                assert_eq!(
                    SigningKey::from_expanded_bytes(&bytes).map(|_| ()),
                    Err(Error::InvalidKey)
                );
            }

            /// μ computed by streaming the message in arbitrary chunks equals
            /// the one-shot computation, and external-μ signing round-trips
            /// with the message-based API.
            #[test]
            fn mu_hasher_streaming_matches_one_shot() {
                let sk = key(8);
                let vk = sk.verifying_key();
                let message: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3).to_le_bytes()[0]).collect();
                let mut one_shot = vk.mu_hasher(b"context").unwrap();
                one_shot.update(&message);
                let mu = one_shot.finalize();
                for chunk in [1, 7, 64, 135, 136, 137, 999, 1000] {
                    let mut hasher = vk.mu_hasher(b"context").unwrap();
                    for piece in message.chunks(chunk) {
                        hasher.update(piece);
                    }
                    assert_eq!(hasher.finalize(), mu, "chunk size {chunk}");
                }
                let mut hasher = vk.mu_hasher(b"context").unwrap();
                hasher.update(&[]);
                hasher.update(&message[..500]);
                hasher.update(&[]);
                hasher.update(&message[500..]);
                assert_eq!(hasher.finalize(), mu);

                let mut rng = SystemRandom;
                let signature = sk.sign_mu(&mut rng, &mu).unwrap();
                assert_eq!(vk.verify(&message, b"context", &signature), Ok(()));
                assert_eq!(vk.verify_mu(&mu, &signature), Ok(()));
                assert_eq!(
                    vk.verify(&message, b"other", &signature),
                    Err(Error::Verification)
                );
                // sign_mu and sign agree when given the same rnd.
                let rnd = [0x11; 32];
                assert_eq!(
                    sk.sign_mu(&mut FixedRandom::new(&rnd), &mu).unwrap(),
                    sk.sign(&mut FixedRandom::new(&rnd), &message, b"context")
                        .unwrap()
                );
            }

            /// Debug output never contains key material.
            #[test]
            fn debug_output_hides_the_private_key() {
                let sk = key(9);
                let text = format!("{sk:?}");
                let expanded = sk.to_expanded_bytes();
                assert!(!text.contains(&hex::encode(&expanded[32..48])));
                assert!(text.contains("SigningKey"));
                let vk_text = format!("{:?}", sk.verifying_key());
                assert!(vk_text.contains(&hex::encode(&sk.verifying_key().to_bytes()[..32])));
            }
        }
    };
}

property_tests!(mldsa44_properties, mldsa44, 80, 4);
property_tests!(mldsa65_properties, mldsa65, 55, 6);
property_tests!(mldsa87_properties, mldsa87, 75, 8);

/// The same seed expands to unrelated keys under different parameter sets
/// (FIPS 204, Algorithm 6, line 1 and footnote 8).
#[test]
fn seeds_are_domain_separated_between_parameter_sets() {
    let seed = [42u8; 32];
    let a = latticegate_mldsa::mldsa44::SigningKey::from_seed(&seed)
        .verifying_key()
        .to_bytes();
    let b = latticegate_mldsa::mldsa65::SigningKey::from_seed(&seed)
        .verifying_key()
        .to_bytes();
    let c = latticegate_mldsa::mldsa87::SigningKey::from_seed(&seed)
        .verifying_key()
        .to_bytes();
    assert_ne!(a[..32], b[..32]);
    assert_ne!(b[..32], c[..32]);
    assert_ne!(a[..32], c[..32]);
}

#[test]
fn errors_display_without_secrets() {
    for error in [
        Error::Random,
        Error::InvalidLength,
        Error::ContextTooLong,
        Error::InvalidKey,
        Error::Verification,
        Error::PairwiseConsistency,
    ] {
        let text = error.to_string();
        assert!(!text.is_empty());
        let _: &dyn std::error::Error = &error;
    }
}

/// Records the size of the key objects (they cache Â) and guards against
/// unnoticed growth; the README's memory table is taken from this output.
#[test]
fn key_object_sizes() {
    use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
    use std::mem::size_of;
    let sizes = [
        (
            "ML-DSA-44",
            size_of::<mldsa44::SigningKey>(),
            size_of::<mldsa44::VerifyingKey>(),
        ),
        (
            "ML-DSA-65",
            size_of::<mldsa65::SigningKey>(),
            size_of::<mldsa65::VerifyingKey>(),
        ),
        (
            "ML-DSA-87",
            size_of::<mldsa87::SigningKey>(),
            size_of::<mldsa87::VerifyingKey>(),
        ),
    ];
    for (name, signing, verifying) in sizes {
        println!("{name}: SigningKey {signing} bytes, VerifyingKey {verifying} bytes");
        assert!(signing < 100 * 1024 && verifying < 70 * 1024, "{name}");
    }
}
