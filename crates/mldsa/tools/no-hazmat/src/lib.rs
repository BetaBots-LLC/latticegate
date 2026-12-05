//! Compile tests of latticegate-mldsa built without the `hazmat` feature
//! (review finding ROB-8): the derandomised entry points of FIPS 204,
//! Section 6 must not exist, and the ordinary API must.
//!
//! The ordinary API compiles:
//!
//! ```
//! use latticegate_mldsa::mldsa44::{SigningKey, VerifyingKey};
//! let key = SigningKey::from_seed(&[1; 32]);
//! let verifying_key: VerifyingKey = key.verifying_key();
//! let _ = verifying_key.mu_hasher(b"");
//! ```
//!
//! Deterministic signing does not:
//!
//! ```compile_fail,E0599
//! let key = latticegate_mldsa::mldsa44::SigningKey::from_seed(&[1; 32]);
//! let _ = key.sign_deterministic(b"message", b"");
//! ```
//!
//! Sign_internal with a caller-supplied rnd does not:
//!
//! ```compile_fail,E0599
//! let key = latticegate_mldsa::mldsa65::SigningKey::from_seed(&[1; 32]);
//! let _ = key.sign_internal(b"M'", &[0; 32]);
//! ```
//!
//! External-μ signing with a caller-supplied rnd does not:
//!
//! ```compile_fail,E0599
//! let key = latticegate_mldsa::mldsa87::SigningKey::from_seed(&[1; 32]);
//! let _ = key.sign_mu_internal(&[0; 64], &[0; 32]);
//! ```
//!
//! Verify_internal on a caller-formatted M′ does not:
//!
//! ```compile_fail,E0599
//! let key = latticegate_mldsa::mldsa44::SigningKey::from_seed(&[1; 32]);
//! let _ = key.verifying_key().verify_internal(b"M'", &[0; 2420]);
//! ```
