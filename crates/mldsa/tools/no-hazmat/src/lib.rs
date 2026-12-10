//! Compile tests of latticegate-mldsa built without the `hazmat` feature
//! (review finding ROB-8): the derandomised entry points of FIPS 204,
//! Section 6, and the pre-hash functions without the strength check of
//! Section 5.4, must not exist, and the ordinary API must.
//!
//! The ordinary API compiles, the checked pre-hash functions included:
//!
//! ```
//! use latticegate_mldsa::mldsa44::{SigningKey, VerifyingKey};
//! use latticegate_mldsa::{Error, PreHash, RandomError, SecureRandom};
//! struct Failing;
//! impl SecureRandom for Failing {
//!     fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
//!         Err(RandomError)
//!     }
//! }
//! let key = SigningKey::from_seed(&[1; 32]);
//! let verifying_key: VerifyingKey = key.verifying_key();
//! let _ = verifying_key.mu_hasher(b"");
//! assert_eq!(
//!     key.sign_prehashed(&mut Failing, PreHash::Sha2_224, &[0; 28], b""),
//!     Err(Error::PreHashTooWeak)
//! );
//! assert_eq!(
//!     verifying_key.verify_prehashed(PreHash::Sha2_224, &[0; 28], b"", &[0; 2420]),
//!     Err(Error::PreHashTooWeak)
//! );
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
//!
//! Pre-hash signing without the strength check does not:
//!
//! ```compile_fail,E0599
//! use latticegate_mldsa::{PreHash, RandomError, SecureRandom};
//! struct Failing;
//! impl SecureRandom for Failing {
//!     fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
//!         Err(RandomError)
//!     }
//! }
//! let key = latticegate_mldsa::mldsa87::SigningKey::from_seed(&[1; 32]);
//! let _ = key.sign_prehashed_unchecked(&mut Failing, PreHash::Sha2_256, &[0; 32], b"");
//! ```
//!
//! Pre-hash verification without the strength check does not:
//!
//! ```compile_fail,E0599
//! use latticegate_mldsa::PreHash;
//! let key = latticegate_mldsa::mldsa65::SigningKey::from_seed(&[1; 32]);
//! let _ = key
//!     .verifying_key()
//!     .verify_prehashed_unchecked(PreHash::Sha2_256, &[0; 32], b"", &[0; 3309]);
//! ```
