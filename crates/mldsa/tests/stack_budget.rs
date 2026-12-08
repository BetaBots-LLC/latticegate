//! Every public operation of every parameter set completes on a thread with
//! a 512 KiB stack: the default size of a secondary POSIX thread on macOS,
//! and a common size for thread pools and threads created by foreign
//! callers.
//!
//! On Windows the budget is 1 MiB, the default stack of every Windows
//! thread. The first run of this test there (x86_64-pc-windows-msvc, CI,
//! 2026-12-07) overflowed 512 KiB in key generation, when the operation
//! needed 468 KiB on aarch64-apple-darwin; it needs 372 KiB there now
//! (issue 54). `tests/stack_usage.rs` measures every platform in CI: once
//! its figures for Windows are known, this budget follows them. The larger
//! budget is stated in the README next to the figures.
//!
//! Regression test for review finding ROB-1: key generation and expanded-key
//! import used to build the 37–97 KB key object, and its 89 KB of parts,
//! several times over on the stack (about 650 KiB for ML-DSA-87 in release
//! builds), and aborted the process on such a thread. A stack overflow
//! aborts this test binary, which fails the run. The measured peaks per
//! operation are in the README ("Memory footprint"); this test runs under
//! the workspace test profile (opt-level 2).

#![allow(missing_docs)]

use std::hint::black_box;

use latticegate_mldsa::{PreHash, SystemRandom};

/// Stack of the thread each operation runs on.
#[cfg(not(windows))]
const BUDGET: usize = 512 * 1024;

/// Stack of the thread each operation runs on: on Windows, the default stack
/// of a thread there (see the module documentation and issue 54).
#[cfg(windows)]
const BUDGET: usize = 1024 * 1024;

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
            use latticegate_mldsa::$module::{SigningKey, VerifyingKey};

            #[test]
            fn key_generation_and_import() {
                on_small_stack("generate", || {
                    let key = SigningKey::generate(&mut SystemRandom).expect("generate");
                    black_box(&key);
                });
                on_small_stack("from_seed", || {
                    let key = SigningKey::from_seed(black_box(&[7; 32]));
                    black_box(&key);
                });
                let expanded = SigningKey::from_seed(&[7; 32]).to_expanded_bytes().to_vec();
                on_small_stack("from_expanded_bytes", move || {
                    let key =
                        SigningKey::from_expanded_bytes(black_box(&expanded)).expect("import");
                    black_box(&key);
                });
                let mut tampered = SigningKey::from_seed(&[7; 32]).to_expanded_bytes().to_vec();
                *tampered.last_mut().expect("non-empty") ^= 1;
                on_small_stack("from_expanded_bytes (rejected)", move || {
                    assert!(SigningKey::from_expanded_bytes(black_box(&tampered)).is_err());
                });
                on_small_stack("to_expanded_bytes and verifying_key", || {
                    let key = Box::new(SigningKey::from_seed(&[7; 32]));
                    black_box(key.to_expanded_bytes());
                    black_box(key.to_seed());
                    black_box(key.verifying_key());
                });
            }

            #[test]
            fn signing_and_verification() {
                on_small_stack("sign", || {
                    let key = Box::new(SigningKey::from_seed(&[7; 32]));
                    let mut rng = SystemRandom;
                    black_box(key.sign(&mut rng, b"message", b"ctx").expect("sign"));
                    black_box(
                        key.sign_prehashed(&mut rng, PreHash::Sha2_512, &[1; 64], b"")
                            .expect("sign_prehashed"),
                    );
                    black_box(key.sign_mu(&mut rng, &[2; 64]).expect("sign_mu"));
                });
                let key = SigningKey::from_seed(&[7; 32]);
                let public = key.verifying_key().to_bytes().to_vec();
                let signature = key
                    .sign(&mut SystemRandom, b"message", b"ctx")
                    .expect("sign")
                    .to_vec();
                on_small_stack("from_bytes and verify", move || {
                    let verifying_key = VerifyingKey::from_bytes(black_box(&public)).expect("pk");
                    verifying_key
                        .verify(b"message", b"ctx", black_box(&signature))
                        .expect("valid");
                    assert!(verifying_key.verify(b"other", b"ctx", &signature).is_err());
                });
            }
        }
    };
}

budget_tests!(mldsa44_budget, mldsa44);
budget_tests!(mldsa65_budget, mldsa65);
budget_tests!(mldsa87_budget, mldsa87);
