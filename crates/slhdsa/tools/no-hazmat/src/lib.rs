//! Compile tests of latticegate-slhdsa built without the `hazmat` feature:
//! deterministic signing and the internal functions of FIPS 205, Section 9
//! ("should not be made available to applications"), and the pre-hash
//! functions without the strength check of Section 10.2 (ADR 0018), must
//! not exist, and the ordinary API must.
//!
//! The ordinary API compiles:
//!
//! ```
//! use latticegate_slhdsa::shake128f::{SEED_LEN, SigningKey, VerifyingKey};
//! let key = SigningKey::from_seed(&[1; SEED_LEN]);
//! let verifying_key: VerifyingKey = key.verifying_key();
//! let _ = verifying_key.verify(b"message", b"", &[0; 17_088]);
//! ```
//!
//! Deterministic signing does not:
//!
//! ```compile_fail,E0599
//! use latticegate_slhdsa::shake128f::{SEED_LEN, SigningKey};
//! let key = SigningKey::from_seed(&[1; SEED_LEN]);
//! let _ = key.sign_deterministic(b"message", b"");
//! ```
//!
//! slh_sign_internal with a caller-chosen addrnd, or none, does not:
//!
//! ```compile_fail,E0599
//! use latticegate_slhdsa::shake256f::{SEED_LEN, SigningKey};
//! let key = SigningKey::from_seed(&[1; SEED_LEN]);
//! let _ = key.sign_internal(b"M'", None);
//! ```
//!
//! slh_verify_internal on a caller-formatted M′ does not:
//!
//! ```compile_fail,E0599
//! use latticegate_slhdsa::shake128s::{SEED_LEN, SigningKey};
//! let key = SigningKey::from_seed(&[1; SEED_LEN]);
//! let _ = key.verifying_key().verify_internal(b"M'", &[0; 7_856]);
//! ```
//!
//! Pre-hash signing without the strength check does not:
//!
//! ```compile_fail,E0599
//! use latticegate_slhdsa::shake256f::{SEED_LEN, SigningKey};
//! use latticegate_slhdsa::{PreHash, RandomError, SecureRandom};
//! struct Failing;
//! impl SecureRandom for Failing {
//!     fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
//!         Err(RandomError)
//!     }
//! }
//! let key = SigningKey::from_seed(&[1; SEED_LEN]);
//! let _ = key.sign_prehashed_unchecked(&mut Failing, PreHash::Sha2_256, &[0; 32], b"");
//! ```
//!
//! Pre-hash verification without the strength check does not:
//!
//! ```compile_fail,E0599
//! use latticegate_slhdsa::PreHash;
//! use latticegate_slhdsa::shake192f::{SEED_LEN, SigningKey};
//! let key = SigningKey::from_seed(&[1; SEED_LEN]);
//! let _ = key
//!     .verifying_key()
//!     .verify_prehashed_unchecked(PreHash::Sha2_256, &[0; 32], b"", &[0; 35_664]);
//! ```
