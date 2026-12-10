//! Property tests of the public API: round trips, implicit rejection of every
//! single-byte modification, agreement of seed and expanded keys, length
//! checks, and failure of the random source.

#![allow(missing_docs)]

mod common;

use common::{ALL, coefficient12, implicit_rejection_key, set_coefficient12};
use latticegate_mlkem::{
    Error, RandomError, SEED_LEN, SecureRandom, SystemRandom, mlkem512, mlkem768, mlkem1024,
};

/// A random source that succeeds for the first `successes` calls and fails
/// afterwards.
struct FailingAfter {
    successes: usize,
    calls: usize,
}

impl SecureRandom for FailingAfter {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        self.calls += 1;
        if self.calls > self.successes {
            return Err(RandomError);
        }
        SystemRandom.fill(destination)
    }
}

macro_rules! property_tests {
    ($module:ident, $test_mod:ident) => {
        mod $test_mod {
            use super::*;
            use $module::{
                CIPHERTEXT_LEN, DECAPSULATION_KEY_LEN, DecapsulationKey, ENCAPSULATION_KEY_LEN,
                EncapsulationKey,
            };

            #[test]
            fn random_keys_round_trip() {
                let mut rng = SystemRandom;
                for _ in 0..50 {
                    let dk = DecapsulationKey::generate(&mut rng).expect("generate");
                    assert!(dk.to_seed().is_some());
                    let ek = EncapsulationKey::from_bytes(&dk.encapsulation_key().to_bytes())
                        .expect("own key passes the checks");
                    let (c, k) = ek.encapsulate(&mut rng).expect("encapsulate");
                    let k2 = dk.decapsulate(&c);
                    assert!(k.ct_eq(&k2).declassify());
                    assert_eq!(k.as_bytes(), k2.as_bytes());
                    // Two encapsulations use fresh randomness.
                    let (c3, k3) = ek.encapsulate(&mut rng).expect("encapsulate");
                    assert_ne!(c3, c);
                    assert!(!k3.ct_eq(&k).declassify());
                }
            }

            /// Every single-byte change of a valid ciphertext, at every
            /// position, yields a secret different from the honest one and
            /// equal to `J(z‖c')` computed independently. This catches
            /// comparisons that skip bytes (wolfSSL CVE-2026-10097 and
            /// CVE-2026-6330 checked only part of the ciphertext).
            #[test]
            fn every_single_byte_modification_is_implicitly_rejected() {
                let dk = DecapsulationKey::from_seed(&[0x5a; SEED_LEN]);
                let expanded = dk.to_expanded_bytes();
                let (c, honest) = dk
                    .encapsulation_key()
                    .encapsulate_deterministic(&[0xa5; 32]);
                assert_eq!(dk.decapsulate(&c).as_bytes(), honest.as_bytes());
                let mut positions = 0;
                for position in 0..CIPHERTEXT_LEN {
                    let mut modified = c;
                    // Vary the flipped bits with the position.
                    modified[position] ^= 1 << (position % 8);
                    let secret = dk.decapsulate(&modified);
                    assert_ne!(secret.as_bytes(), honest.as_bytes(), "position {position}");
                    assert_eq!(
                        *secret.as_bytes(),
                        implicit_rejection_key(&*expanded, &modified),
                        "position {position}"
                    );
                    positions += 1;
                }
                assert_eq!(positions, CIPHERTEXT_LEN);
            }

            #[test]
            fn seed_and_expanded_imports_agree() {
                let mut rng = SystemRandom;
                for _ in 0..10 {
                    let from_rng = DecapsulationKey::generate(&mut rng).expect("generate");
                    let seed = from_rng.to_seed().expect("generated keys keep their seed");
                    let from_seed = DecapsulationKey::from_seed(&seed);
                    let expanded = from_seed.to_expanded_bytes();
                    let from_expanded =
                        DecapsulationKey::from_expanded_bytes(&*expanded).expect("valid key");
                    assert!(from_expanded.to_seed().is_none());
                    assert_eq!(from_rng.to_expanded_bytes(), expanded);
                    assert_eq!(from_expanded.to_expanded_bytes(), expanded);
                    assert_eq!(
                        from_seed.encapsulation_key(),
                        from_expanded.encapsulation_key()
                    );
                    assert_eq!(
                        from_rng.encapsulation_key(),
                        from_expanded.encapsulation_key()
                    );
                    let (c, k) = from_seed
                        .encapsulation_key()
                        .encapsulate(&mut rng)
                        .expect("encapsulate");
                    assert_eq!(from_expanded.decapsulate(&c).as_bytes(), k.as_bytes());
                    // The same holds for a rejected ciphertext.
                    let mut bad = c;
                    bad[0] ^= 0xff;
                    assert_eq!(
                        from_expanded.decapsulate(&bad).as_bytes(),
                        from_seed.decapsulate(&bad).as_bytes()
                    );
                    // And the seed survives a slice import.
                    let again = DecapsulationKey::from_seed_slice(&seed[..]).expect("64 bytes");
                    assert_eq!(again.to_seed().as_deref(), Some(&*seed));
                }
            }

            #[test]
            fn encodings_round_trip() {
                let dk = DecapsulationKey::from_seed(&[3; SEED_LEN]);
                let ek_bytes = dk.encapsulation_key().to_bytes();
                assert_eq!(ek_bytes.len(), ENCAPSULATION_KEY_LEN);
                let ek = EncapsulationKey::from_bytes(&ek_bytes).expect("valid");
                assert_eq!(ek.to_bytes(), ek_bytes);
                assert_eq!(ek, dk.encapsulation_key());
                assert_eq!(ek.clone(), ek);
                let dk_bytes = dk.to_expanded_bytes();
                assert_eq!(dk_bytes.len(), DECAPSULATION_KEY_LEN);
                // The expanded key embeds the encapsulation key (FIPS 203,
                // Algorithm 16 line 3).
                let k = (DECAPSULATION_KEY_LEN - 96) / 2;
                assert_eq!(dk_bytes[k..2 * k + 32], ek_bytes[..]);
                let again = DecapsulationKey::from_expanded_bytes(&*dk_bytes).expect("valid");
                assert_eq!(again.to_expanded_bytes(), dk_bytes);
                assert_eq!(dk.to_seed().as_deref(), Some(&[3; SEED_LEN]));
            }

            #[test]
            fn wrong_lengths_are_rejected() {
                let dk = DecapsulationKey::from_seed(&[4; SEED_LEN]);
                let ek_bytes = dk.encapsulation_key().to_bytes();
                let dk_bytes = dk.to_expanded_bytes();
                let mut long = ek_bytes.to_vec();
                long.push(0);
                for bad in [
                    &[][..],
                    &ek_bytes[1..],
                    &ek_bytes[..ENCAPSULATION_KEY_LEN - 1],
                    &long,
                ] {
                    assert_eq!(EncapsulationKey::from_bytes(bad), Err(Error::InvalidLength));
                }
                let mut long = dk_bytes.to_vec();
                long.push(0);
                for bad in [
                    &[][..],
                    &dk_bytes[1..],
                    &dk_bytes[..DECAPSULATION_KEY_LEN - 1],
                    &long,
                ] {
                    assert_eq!(
                        DecapsulationKey::from_expanded_bytes(bad).map(|_| ()),
                        Err(Error::InvalidLength)
                    );
                }
                for len in [0, 1, 32, 63, 65, 96] {
                    assert_eq!(
                        DecapsulationKey::from_seed_slice(&vec![0; len]).map(|_| ()),
                        Err(Error::InvalidLength)
                    );
                }
                for len in [
                    0,
                    1,
                    CIPHERTEXT_LEN - 1,
                    CIPHERTEXT_LEN + 1,
                    2 * CIPHERTEXT_LEN,
                ] {
                    assert_eq!(
                        dk.decapsulate_slice(&vec![0; len]).map(|_| ()),
                        Err(Error::InvalidLength)
                    );
                }
                assert!(dk.decapsulate_slice(&vec![0; CIPHERTEXT_LEN]).is_ok());
            }

            /// A corrupted hash, embedded key or secret coefficient makes the
            /// import fail (FIPS 203 Section 7.3 and the additional checks).
            #[test]
            fn corrupted_decapsulation_keys_are_rejected() {
                let dk = DecapsulationKey::from_seed(&[5; SEED_LEN]);
                let good = dk.to_expanded_bytes();
                let k = (DECAPSULATION_KEY_LEN - 96) / 2;
                // Hash check: flip a bit of H(ek).
                let mut bad = *good;
                bad[2 * k + 32] ^= 1;
                assert_eq!(
                    DecapsulationKey::from_expanded_bytes(&bad).map(|_| ()),
                    Err(Error::InvalidDecapsulationKey)
                );
                // Embedded ek changed: the hash no longer matches.
                let mut bad = *good;
                bad[k + 5] ^= 1;
                assert_eq!(
                    DecapsulationKey::from_expanded_bytes(&bad).map(|_| ()),
                    Err(Error::InvalidDecapsulationKey)
                );
                // A coefficient v < 4096 − q of ŝ written as v + q (≥ q): the
                // same key modulo q, so only the range check on ŝ refuses it.
                let mut bad = *good;
                let index = (0..2 * k / 3)
                    .find(|&i| coefficient12(&bad[..], i) < 4096 - 3329)
                    .expect("a coefficient below 767");
                let v = coefficient12(&bad[..], index);
                set_coefficient12(&mut bad[..], index, v + 3329);
                assert_eq!(
                    DecapsulationKey::from_expanded_bytes(&bad).map(|_| ()),
                    Err(Error::InvalidDecapsulationKey)
                );
                // z is not covered by any check; changing it changes only the
                // implicit-rejection key.
                let mut other_z = *good;
                other_z[DECAPSULATION_KEY_LEN - 1] ^= 1;
                let other = DecapsulationKey::from_expanded_bytes(&other_z).expect("valid");
                let (c, k_honest) = dk.encapsulation_key().encapsulate_deterministic(&[1; 32]);
                assert_eq!(other.decapsulate(&c).as_bytes(), k_honest.as_bytes());
                let zeros = [0u8; CIPHERTEXT_LEN];
                assert_ne!(
                    other.decapsulate(&zeros).as_bytes(),
                    dk.decapsulate(&zeros).as_bytes()
                );
            }

            /// FIPS 203 Algorithms 19 and 20 return an error when the random
            /// source fails, at every draw.
            #[test]
            fn random_source_failure_is_an_error() {
                // generate draws d, z and the pairwise-consistency message.
                for successes in 0..3 {
                    let mut rng = FailingAfter {
                        successes,
                        calls: 0,
                    };
                    assert_eq!(
                        DecapsulationKey::generate(&mut rng).map(|_| ()),
                        Err(Error::RandomSource),
                        "failure after {successes} draws"
                    );
                    assert_eq!(rng.calls, successes + 1, "no draw after a failure");
                }
                let mut rng = FailingAfter {
                    successes: 3,
                    calls: 0,
                };
                let dk = DecapsulationKey::generate(&mut rng).expect("three draws suffice");
                assert_eq!(rng.calls, 3);
                // encapsulate draws m.
                let ek = dk.encapsulation_key();
                let mut rng = FailingAfter {
                    successes: 0,
                    calls: 0,
                };
                assert_eq!(
                    ek.encapsulate(&mut rng).map(|_| ()),
                    Err(Error::RandomSource)
                );
                // A trait object works as the source too.
                let mut boxed: Box<dyn SecureRandom> = Box::new(FailingAfter {
                    successes: 0,
                    calls: 0,
                });
                assert_eq!(
                    ek.encapsulate(&mut *boxed).map(|_| ()),
                    Err(Error::RandomSource)
                );
            }

            #[test]
            fn seeds_are_bound_to_the_parameter_set() {
                // FIPS 203 Section 5.1 footnote 1: the same seed expanded
                // under another parameter set yields an unrelated key.
                let seed = [6u8; SEED_LEN];
                let ours = DecapsulationKey::from_seed(&seed)
                    .encapsulation_key()
                    .to_bytes();
                let a = mlkem512::DecapsulationKey::from_seed(&seed)
                    .encapsulation_key()
                    .to_bytes();
                let b = mlkem768::DecapsulationKey::from_seed(&seed)
                    .encapsulation_key()
                    .to_bytes();
                let c = mlkem1024::DecapsulationKey::from_seed(&seed)
                    .encapsulation_key()
                    .to_bytes();
                let rhos = [&a[a.len() - 32..], &b[b.len() - 32..], &c[c.len() - 32..]];
                assert_ne!(rhos[0], rhos[1]);
                assert_ne!(rhos[1], rhos[2]);
                assert_ne!(rhos[0], rhos[2]);
                assert!(rhos.contains(&&ours[ours.len() - 32..]));
            }
        }
    };
}

property_tests!(mlkem512, ml_kem_512);
property_tests!(mlkem768, ml_kem_768);
property_tests!(mlkem1024, ml_kem_1024);

/// Keys of one parameter set are rejected by the others (type check).
#[test]
fn keys_of_other_parameter_sets_are_rejected() {
    for ops in &ALL {
        for other in &ALL {
            if ops.name == other.name {
                continue;
            }
            let (ek, dk) = (other.keygen)(&[7; SEED_LEN]).expect("valid");
            assert_eq!((ops.import_ek)(&ek), Err(Error::InvalidLength));
            assert_eq!((ops.import_dk)(&dk).map(|_| ()), Err(Error::InvalidLength));
        }
    }
}
