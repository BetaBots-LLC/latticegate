//! ML-DSA, the Module-Lattice-Based Digital Signature Algorithm of
//! [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) (2024-08-13), in safe,
//! allocation-free, `no_std` Rust.
//!
//! **Status: unaudited.** This crate implements FIPS 204 and is tested
//! against the NIST ACVP sample vectors, the C2SP Wycheproof vectors and the
//! C2SP CCTV accumulated vectors. It is not FIPS 140-3 validated and has not
//! been reviewed by a third party.
//!
//! # Parameter sets
//!
//! | Module | FIPS 204 name | Category | Public key | Signature |
//! |---|---|---|---|---|
//! | [`mldsa44`] | ML-DSA-44 | 2 | 1312 B | 2420 B |
//! | [`mldsa65`] | ML-DSA-65 | 3 | 1952 B | 3309 B |
//! | [`mldsa87`] | ML-DSA-87 | 5 | 2592 B | 4627 B |
//!
//! Each module has the same API: a `SigningKey`, a `VerifyingKey`, and
//! length constants.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "getrandom")] {
//! use latticegate_mldsa::{mldsa65, SystemRandom};
//!
//! let mut rng = SystemRandom;
//! let signing_key = mldsa65::SigningKey::generate(&mut rng)?;
//! let verifying_key = signing_key.verifying_key();
//!
//! let signature = signing_key.sign(&mut rng, b"message", b"")?;
//! verifying_key.verify(b"message", b"", &signature)?;
//! assert!(verifying_key.verify(b"other message", b"", &signature).is_err());
//!
//! // Store the 32-byte seed; it regenerates the whole key pair.
//! let seed = signing_key.to_seed().expect("generated keys keep their seed");
//! let restored = mldsa65::SigningKey::from_seed(&seed);
//! assert_eq!(restored.verifying_key(), verifying_key);
//! # }
//! # Ok::<(), latticegate_mldsa::Error>(())
//! ```
//!
//! # Interfaces
//!
//! * **Pure ML-DSA** (`sign`, `verify`; FIPS 204, Algorithms 2 and 3), the
//!   variant the standard prefers. Signing is always hedged: fresh randomness
//!   is drawn for every signature.
//! * **HashML-DSA** (`sign_prehashed`, `verify_prehashed`; Algorithms 4 and
//!   5) over a digest computed by the caller with one of the twelve
//!   [`PreHash`] functions. Both refuse, with [`Error::PreHashTooWeak`], a
//!   function weaker than the parameter set (FIPS 204, Section 5.4: the
//!   digest "needs to be generated using" one with at least λ bits of
//!   collision and second-preimage strength).
//! * **External μ** (`VerifyingKey::mu_hasher`, `sign_mu`, `verify_mu`): the
//!   message representative μ is computed separately, possibly elsewhere, as
//!   the NIST FAQ of 2025-03-19 on FIPS 204, Section 6 permits.
//! * With the `hazmat` feature only: deterministic signing and the internal
//!   algorithms with caller-supplied randomness, for known-answer testing
//!   (FIPS 204, Section 6: these "should not be made available to
//!   applications"), and pre-hash signing and verification without the
//!   strength check (`sign_prehashed_unchecked`,
//!   `verify_prehashed_unchecked`), for the ACVP vectors and for
//!   interoperability tests with implementations that accept weak pairings.
//!
//! # Security notes
//!
//! * All randomness comes from a caller-supplied [`SecureRandom`]; a failure
//!   is returned as [`Error::Random`] and never replaced by predictable data.
//!   The quality of that source is the caller's responsibility: a source
//!   that returns constant bytes makes signing deterministic.
//! * Secret data is handled without secret-dependent branches, memory
//!   addresses or division instructions at the source level; the few values
//!   that are deliberately disclosed are listed, with their justification, in
//!   comments starting with `DECLASSIFY:`. This is a property of the source.
//!   The compiled code is checked by two tools in this crate's directory,
//!   for the targets and optimisation levels the README lists:
//!   `scripts/asm-scan.py` (no division at opt-level 3, no branch on a sign
//!   bit at any level) and `tools/ct-valgrind` (Valgrind taint checks of key
//!   generation, signing and key import on the host architecture). Neither
//!   is a guarantee: no compiler promises to preserve the property, and the
//!   checks cover specific targets and compiler versions. It applies to
//!   optimised builds without debug assertions; debug and test builds add
//!   assertion and overflow checks on secret values.
//! * Not protected against power or electromagnetic analysis, fault
//!   injection, or microarchitectural leakage beyond timing. See the crate
//!   README for the full threat model.
//!
//! # Features
//!
//! * `getrandom` (default): re-exports `SystemRandom`, the operating
//!   system's generator.
//! * `hazmat`: test-only access to the derandomised internal functions and
//!   to pre-hash signing and verification without the strength check.

#![no_std]

#[cfg(test)]
extern crate std;

#[macro_use]
mod api;
#[cfg(test)]
mod coverage_tests;
mod ct_util;
mod dit;
mod encode;
mod field;
mod hash;
mod ntt;
mod params;
mod poly;
mod prehash;
mod rounding;
mod sample;
mod scheme;
mod scrub;

use core::fmt;

pub use hash::MuHasher;
#[cfg(feature = "getrandom")]
pub use latticegate_rng::SystemRandom;
pub use latticegate_rng::{RandomError, SecureRandom};
pub use prehash::PreHash;

/// Length in bytes of the key-generation seed ξ (FIPS 204, Algorithm 1).
pub const SEED_LEN: usize = 32;

/// The errors of this crate. None carries data derived from a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The random source failed (FIPS 204, Algorithms 1, 2 and 4: "return
    /// an error indication if random bit generation failed").
    Random,
    /// An input had the wrong length: an expanded signing key, a public key
    /// passed to `from_bytes`, or a pre-hash digest passed for signing.
    InvalidLength,
    /// The context string is longer than 255 bytes (FIPS 204, Algorithms 2
    /// and 4, line 1).
    ContextTooLong,
    /// An expanded signing key failed validation (coefficients out of range
    /// or inconsistent with its own public part).
    InvalidKey,
    /// The signature is not valid. Every verification failure maps here,
    /// including malformed signatures, wrong lengths and over-long contexts.
    Verification,
    /// The pairwise consistency test of key generation failed, which
    /// indicates a fault (FIPS 140-3 IG 10.3.A).
    PairwiseConsistency,
    /// The pre-hash function is weaker than the parameter set: FIPS 204,
    /// Section 5.4 says the digest "needs to be generated using" a function
    /// with at least λ bits of collision and second-preimage strength
    /// (`LAMBDA`, `PreHash::is_adequate_for`). Returned by `sign_prehashed`
    /// and `verify_prehashed`, never by the `hazmat` `*_unchecked` variants.
    PreHashTooWeak,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the random source failed",
            Self::InvalidLength => "input has the wrong length",
            Self::ContextTooLong => "context string is longer than 255 bytes",
            Self::InvalidKey => "signing key is malformed",
            Self::Verification => "signature verification failed",
            Self::PairwiseConsistency => "key pair failed the pairwise consistency test",
            Self::PreHashTooWeak => {
                "pre-hash function too weak for this parameter set (FIPS 204, Section 5.4): use \
                 SHA2-512, SHA3-512 or SHAKE256, which suit every set; SHA2-384 and SHA3-384 \
                 suit ML-DSA-44 and ML-DSA-65, and SHA2-256, SHA2-512/256, SHA3-256 and \
                 SHAKE128 suit ML-DSA-44 only (PreHash::is_adequate_for(LAMBDA) checks a choice)"
            }
        })
    }
}

impl core::error::Error for Error {}

/// Compiles and runs the README example as a doctest (it uses
/// `SystemRandom`).
#[cfg(all(doctest, feature = "getrandom"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

impl From<RandomError> for Error {
    fn from(_: RandomError) -> Self {
        Self::Random
    }
}

parameter_set! {
    /// ML-DSA-44 (FIPS 204, Table 1): security category 2, k = 4, ℓ = 4.
    module: mldsa44,
    params: crate::params::Params44,
    k: 4,
    l: 4,
    lambda: 128,
    name: "ML-DSA-44",
}

parameter_set! {
    /// ML-DSA-65 (FIPS 204, Table 1): security category 3, k = 6, ℓ = 5.
    module: mldsa65,
    params: crate::params::Params65,
    k: 6,
    l: 5,
    lambda: 192,
    name: "ML-DSA-65",
}

parameter_set! {
    /// ML-DSA-87 (FIPS 204, Table 1): security category 5, k = 8, ℓ = 7.
    /// This is the parameter set of NSA's CNSA 2.0 suite.
    module: mldsa87,
    params: crate::params::Params87,
    k: 8,
    l: 7,
    lambda: 256,
    name: "ML-DSA-87",
}
