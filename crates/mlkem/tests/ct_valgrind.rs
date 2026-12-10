//! Constant-time taint test: secret inputs are marked *undefined* for
//! Valgrind memcheck, which then reports every conditional branch and every
//! memory address that depends on them in the compiled binary (the
//! ctgrind/TIMECOP technique; see `latticegate-ct-grind`).
//!
//! Outside Valgrind the marks are no-ops and this is an ordinary functional
//! test. To run the check (from the workspace root, with the image built from
//! `tools/ct-valgrind/Dockerfile`), at every optimisation level a user might
//! build with:
//!
//! ```text
//! for o in 3 2 1 s z; do
//!   docker run --rm -v "$PWD":/work -w /work \
//!     -e CARGO_TARGET_DIR=/work/target/mlkem-valgrind \
//!     -e CARGO_PROFILE_RELEASE_OPT_LEVEL=$o \
//!     -e LATTICEGATE_REQUIRE_VALGRIND=1 latticegate-ct-valgrind:1.96 \
//!     sh -c 'cargo test -p latticegate-mlkem --release --features valgrind,hazmat \
//!              --test ct_valgrind --no-run --message-format=json \
//!            | grep -o "\"executable\":\"[^\"]*ct_valgrind[^\"]*\"" | cut -d\" -f4 \
//!            | xargs -I{} valgrind --error-exitcode=99 --track-origins=yes {} --test-threads=1' \
//!     || exit 1
//! done
//! ```
//!
//! Run a negative control (a deliberate branch on a poisoned byte, as in
//! `tools/ct-valgrind/harness/src/bin/selftest_leak.rs`) alongside, to show
//! that Valgrind does report leaks in that setup.
//!
//! What is marked secret: the key-generation seed `d‖z` (from a random
//! source and through `from_seed`/`from_seed_slice`), every random byte a
//! `SecureRandom` returns (including the pairwise-consistency message), the
//! encapsulation message `m`, and an imported expanded decapsulation key.
//! What the library declassifies is exactly its list of `DECLASSIFY:` sites
//! (ρ, t̂, the ciphertext output by encapsulation, the public parts of an
//! imported decapsulation key, the outcome of the import's range and
//! relation checks, and the outcome of the pairwise-consistency test).
//! Expanded keys are imported valid, and invalid in two ways the relation
//! check refuses (another key's `ŝ`; one coefficient of `ŝ` moved). Test assertions declassify
//! the values they inspect, with `unpoison`, because the test itself
//! branches on them.
//!
//! Implicit rejection is exercised for modifications in the first and last
//! byte, on both sides of the `c1`/`c2` boundary, in every 64-byte block, and
//! for the all-zero and all-0xff ciphertexts: the comparison of `c` with the
//! re-encryption and the `K'`/`K_bar` select must not branch on any of them.
//!
//! A clean run is evidence about branches and addresses on one target with
//! one compiler; memcheck does not model variable-latency instructions,
//! caches, speculation or power.

#![allow(missing_docs)]

use latticegate_ct_grind::{poison, running_on_valgrind, unpoison};
use latticegate_mlkem::{RandomError, SecureRandom};

/// A deterministic source whose output is marked secret, standing in for an
/// operating-system generator.
struct PoisonedSource(u8);

impl SecureRandom for PoisonedSource {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        for byte in destination.iter_mut() {
            self.0 = self.0.wrapping_mul(17).wrapping_add(29);
            *byte = self.0;
        }
        poison(destination);
        Ok(())
    }
}

/// A run meant as a taint check must really be under Valgrind, or it would
/// pass vacuously.
fn require_valgrind_if_asked() {
    if std::env::var_os("LATTICEGATE_REQUIRE_VALGRIND").is_some() {
        assert!(running_on_valgrind(), "not running under Valgrind");
    }
}

macro_rules! taint_tests {
    ($module:ident, $c1_len:expr) => {
        mod $module {
            use super::*;
            use latticegate_mlkem::$module::{CIPHERTEXT_LEN, DecapsulationKey, EncapsulationKey};

            /// Key generation, both encapsulations, both decapsulation paths
            /// and expanded-key import.
            #[test]
            fn every_operation() {
                require_valgrind_if_asked();

                // ML-KEM.KeyGen with a secret random source, including the
                // pairwise-consistency test.
                let mut rng = PoisonedSource(1);
                let generated = DecapsulationKey::generate(&mut rng).expect("generate");

                // ML-KEM.KeyGen_internal from a secret seed.
                let mut seed = [0u8; 64];
                rng.fill(&mut seed).expect("fill");
                let dk = DecapsulationKey::from_seed(&seed);

                // The encapsulation key is public after key generation; the
                // Section 7.2 check below branches on it.
                let ek_bytes = dk.encapsulation_key().to_bytes();
                let ek = EncapsulationKey::from_bytes(&ek_bytes).expect("valid");

                // Encapsulation with a secret message, randomized and
                // derandomized.
                let (c_random, k_random) = ek.encapsulate(&mut rng).expect("encapsulate");
                let mut m = [0u8; 32];
                rng.fill(&mut m).expect("fill");
                let (c, k) = ek.encapsulate_deterministic(&m);

                // Decapsulation: the accepting path and the
                // implicit-rejection path.
                let accepted = dk.decapsulate(&c);
                let mut modified = c;
                modified[c.len() / 2] ^= 0x10;
                let rejected = dk.decapsulate(&modified);
                let accepted_random = dk.decapsulate(&c_random);

                // Import of an expanded decapsulation key whose bytes are
                // secret: only the declassified bit of the range and
                // relation checks and the public ek and H(ek) may be
                // branched on.
                let expanded = dk.to_expanded_bytes();
                let mut secret_bytes = *expanded;
                poison(&secret_bytes);
                let imported = DecapsulationKey::from_expanded_bytes(&secret_bytes);
                assert!(
                    imported.is_ok(),
                    "only the public Ok/Err shape is inspected"
                );
                let imported = imported.expect("valid");
                let imported_result = imported.decapsulate(&c);
                // The same through the import that compares the embedded ek
                // with the expected one first (public data, declassified),
                // with the key's own ek and with another key's (refused
                // before anything that depends on ŝ runs).
                let expecting = DecapsulationKey::from_expanded_bytes_expecting(&ek, &secret_bytes);
                assert!(
                    expecting.is_ok(),
                    "only the public Ok/Err shape is inspected"
                );
                let stranger = DecapsulationKey::from_seed(&[0x6b; 64]).encapsulation_key();
                assert!(
                    DecapsulationKey::from_expanded_bytes_expecting(&stranger, &secret_bytes)
                        .is_err()
                );

                // Two secret keys the import must refuse, through the same
                // code: ŝ of another key (its s is small, its e is not, as
                // with the ACVP "m' mismatch" keys) and one coefficient of
                // ŝ moved by one (its s is not small). Only the refusal, one
                // declassified bit, may be branched on.
                let other = DecapsulationKey::from_seed(&[0x5a; 64]).to_expanded_bytes();
                let s_len = (other.len() - 96) / 2;
                let mut swapped = *expanded;
                swapped[..s_len].copy_from_slice(&other[..s_len]);
                poison(&swapped);
                assert!(DecapsulationKey::from_expanded_bytes(&swapped).is_err());
                let mut nudged = *expanded;
                let low = u16::from(nudged[0]) | (u16::from(nudged[1] & 0x0f) << 8);
                let moved = (low + 1) % 3329;
                nudged[0] = moved.to_le_bytes()[0];
                nudged[1] = (nudged[1] & 0xf0) | moved.to_le_bytes()[1];
                poison(&nudged);
                assert!(DecapsulationKey::from_expanded_bytes(&nudged).is_err());
                swapped.fill(0);
                nudged.fill(0);

                // The test inspects the results: declassify them first.
                let mut results = [[0u8; 32]; 6];
                results[0] = *k.as_bytes();
                results[1] = *accepted.as_bytes();
                results[2] = *rejected.as_bytes();
                results[3] = *k_random.as_bytes();
                results[4] = *accepted_random.as_bytes();
                results[5] = *imported_result.as_bytes();
                unpoison(&results);
                assert_eq!(results[0], results[1]);
                assert_ne!(results[0], results[2]);
                assert_eq!(results[3], results[4]);
                assert_eq!(results[0], results[5]);
                // The generated key's encapsulation key is public (t̂ is
                // declassified by key generation), so comparing it needs no
                // unpoison.
                let generated_ek = generated.encapsulation_key().to_bytes();
                assert_ne!(generated_ek, ek_bytes);
                secret_bytes.fill(0);
            }

            /// The slice entry points, the key-pair check, the exports of the
            /// secret key, and implicit rejection at many positions.
            #[test]
            fn slice_entry_points_exports_and_rejection_positions() {
                require_valgrind_if_asked();

                let mut rng = PoisonedSource(5);
                let mut seed = [0u8; 64];
                rng.fill(&mut seed).expect("fill");

                // from_seed_slice with a secret seed.
                let dk = DecapsulationKey::from_seed_slice(&seed).expect("length");
                let ek = dk.encapsulation_key();

                // The optional key-pair check, with a secret test message;
                // its pass/fail outcome is declassified by the library.
                assert!(dk.check_key_pair(&mut rng).is_ok());

                // to_seed and to_expanded_bytes: encoding the secret must not
                // branch; the results are secret, so unpoison before
                // inspecting.
                let exported_seed = dk.to_seed().expect("seeded key");
                let expanded = dk.to_expanded_bytes();
                let mut probe = [exported_seed[0], expanded[0], expanded[expanded.len() - 1]];
                unpoison(&probe);
                std::hint::black_box(&probe);
                probe.fill(0);

                // Encapsulate with a secret m; c is declassified by the
                // library.
                let (c, k) = ek.encapsulate(&mut rng).expect("encapsulate");
                let mut accepted = *dk.decapsulate_slice(&c).expect("length").as_bytes();
                let mut expected = *k.as_bytes();
                unpoison(&accepted);
                unpoison(&expected);
                assert_eq!(accepted, expected);

                // Implicit rejection at many positions; every result is
                // computed with a secret key and must be produced without
                // branching.
                let mut positions = vec![0, CIPHERTEXT_LEN - 1, $c1_len - 1, $c1_len];
                positions.extend((0..CIPHERTEXT_LEN).step_by(64));
                let tested = positions.len();
                for position in positions {
                    let mut modified: [u8; CIPHERTEXT_LEN] = c;
                    modified[position] ^= 0x01;
                    let mut rejected = *dk.decapsulate(&modified).as_bytes();
                    unpoison(&rejected);
                    assert_ne!(rejected, expected, "position {position}");
                    rejected.fill(0);
                }
                assert_eq!(tested, 4 + CIPHERTEXT_LEN.div_ceil(64));
                for fill in [0x00u8, 0xff] {
                    let constant = [fill; CIPHERTEXT_LEN];
                    let mut rejected = *dk.decapsulate_slice(&constant).expect("length").as_bytes();
                    unpoison(&rejected);
                    assert_ne!(rejected, expected);
                    rejected.fill(0);
                }
                accepted.fill(0);
                expected.fill(0);
            }
        }
    };
}

// c1 is 32·d_u·k bytes: 640 (512), 960 (768), 1408 (1024).
taint_tests!(mlkem512, 640);
taint_tests!(mlkem768, 960);
taint_tests!(mlkem1024, 1408);
