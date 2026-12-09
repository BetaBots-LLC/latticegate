//! Every public operation of every parameter set completes on a thread with
//! a 512 KiB stack: the default size of a secondary POSIX thread on macOS,
//! and a common size for thread pools and threads created by foreign
//! callers. (The same budget as `latticegate-mldsa`.)
//!
//! SLH-DSA keys are small (at most 128 bytes) and the computation needs
//! about 8 KiB of frames; what uses stack is the signature, up to 49,856
//! bytes, which an unoptimised build copies several times on its way to the
//! caller. The measured figures are in the README ("Memory footprint",
//! `tests/stack_usage.rs`). A stack overflow aborts this test binary, which
//! fails the run.

#![allow(missing_docs)]

use std::hint::black_box;

use latticegate_slhdsa::{PreHash, SystemRandom};

/// Stack of the thread each operation runs on.
const BUDGET: usize = 512 * 1024;

fn on_small_stack(name: &str, operation: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(BUDGET)
        .spawn(operation)
        .expect("spawn")
        .join()
        .unwrap_or_else(|_| panic!("{name} panicked"));
}

macro_rules! budget_tests {
    ($tests:ident, $module:ident) => {
        mod $tests {
            use super::*;
            use latticegate_slhdsa::$module::{SEED_LEN, SigningKey, VerifyingKey};

            #[test]
            fn every_operation_fits() {
                on_small_stack("generate", || {
                    let key = SigningKey::generate(&mut SystemRandom).expect("generate");
                    black_box(&key);
                });
                on_small_stack("from_seed", || {
                    let key = SigningKey::from_seed(black_box(&[7; SEED_LEN]));
                    black_box(&key);
                });
                let expanded = SigningKey::from_seed(&[7; SEED_LEN])
                    .to_expanded_bytes()
                    .to_vec();
                on_small_stack("from_expanded_bytes", move || {
                    let key =
                        SigningKey::from_expanded_bytes(black_box(&expanded)).expect("import");
                    black_box(&key);
                });
                let key = SigningKey::from_seed(&[7; SEED_LEN]);
                let public = key.verifying_key().to_bytes();
                on_small_stack("sign, sign_prehashed, verify", move || {
                    let signature = key
                        .sign(&mut SystemRandom, b"message", b"ctx")
                        .expect("sign");
                    let verifying_key = VerifyingKey::from_bytes(&public).expect("public key");
                    verifying_key
                        .verify(b"message", b"ctx", &signature)
                        .expect("valid");
                    let digest = [3u8; 64];
                    let signature = key
                        .sign_prehashed(&mut SystemRandom, PreHash::Shake256, &digest, b"")
                        .expect("sign");
                    verifying_key
                        .verify_prehashed(PreHash::Shake256, &digest, b"", &signature)
                        .expect("valid");
                    black_box(key.to_seed());
                });
            }
        }
    };
}

budget_tests!(shake128s_budget, shake128s);
budget_tests!(shake128f_budget, shake128f);
budget_tests!(shake192s_budget, shake192s);
budget_tests!(shake192f_budget, shake192f);
budget_tests!(shake256s_budget, shake256s);
budget_tests!(shake256f_budget, shake256f);
