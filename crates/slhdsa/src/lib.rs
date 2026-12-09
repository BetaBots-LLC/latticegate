//! SLH-DSA, the Stateless Hash-Based Digital Signature Algorithm of
//! [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) (2024-08-13), in safe,
//! allocation-free, `no_std` Rust: the six SHAKE parameter sets.
//!
//! **Status: unaudited.** This crate implements FIPS 205 and is tested
//! against the NIST ACVP sample vectors. It is not FIPS 140-3 validated and
//! has not been reviewed by a third party.
//!
//! SLH-DSA's security rests on the hash function alone (here SHAKE256), not
//! on a lattice problem: it is the signature scheme to move to if ML-DSA's
//! assumptions fail. Its price is size and speed: signatures of 7,856 to
//! 49,856 bytes, and signing that takes tens of milliseconds ("f" sets) to
//! about a second ("s" sets). See the README for when it is the right
//! choice.
//!
//! # Parameter sets
//!
//! | Module | FIPS 205 name | Category | Public key | Signature |
//! |---|---|---|---|---|
//! | [`shake128s`] | SLH-DSA-SHAKE-128s | 1 | 32 B | 7,856 B |
//! | [`shake128f`] | SLH-DSA-SHAKE-128f | 1 | 32 B | 17,088 B |
//! | [`shake192s`] | SLH-DSA-SHAKE-192s | 3 | 48 B | 16,224 B |
//! | [`shake192f`] | SLH-DSA-SHAKE-192f | 3 | 48 B | 35,664 B |
//! | [`shake256s`] | SLH-DSA-SHAKE-256s | 5 | 64 B | 29,792 B |
//! | [`shake256f`] | SLH-DSA-SHAKE-256f | 5 | 64 B | 49,856 B |
//!
//! The six SLH-DSA-SHA2 parameter sets are not implemented: they need
//! SHA-256 and SHA-512, which this workspace does not have first-party
//! (decision record 0012).
//!
//! Each module has the same API: a `SigningKey`, a `VerifyingKey`, and
//! length constants.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "getrandom")] {
//! use latticegate_slhdsa::{shake128f, SystemRandom};
//!
//! let mut rng = SystemRandom;
//! let signing_key = shake128f::SigningKey::generate(&mut rng)?;
//! let verifying_key = signing_key.verifying_key();
//!
//! let signature = signing_key.sign(&mut rng, b"message", b"")?;
//! verifying_key.verify(b"message", b"", &signature)?;
//! assert!(verifying_key.verify(b"other message", b"", &signature).is_err());
//!
//! // Store the 48-byte seed; it regenerates the whole key pair.
//! let seed = signing_key.to_seed();
//! let restored = shake128f::SigningKey::from_seed(&seed);
//! assert_eq!(restored.verifying_key(), verifying_key);
//! # }
//! # Ok::<(), latticegate_slhdsa::Error>(())
//! ```
//!
//! # Interfaces
//!
//! * **Pure SLH-DSA** (`sign`, `verify`; FIPS 205, Algorithms 22 and 24),
//!   the variant the standard prefers. Signing is always hedged: a fresh
//!   n-byte addrnd is drawn for every signature.
//! * **HashSLH-DSA** (`sign_prehashed`, `verify_prehashed`; Algorithms 23
//!   and 25) over a digest computed by the caller with one of the twelve
//!   [`PreHash`] functions. Both refuse, with [`Error::PreHashTooWeak`], a
//!   function weaker than the parameter set (FIPS 205, Section 10.2: the
//!   digest "needs to be generated using" one with at least 8n bits of
//!   collision and second-preimage strength).
//! * With the `hazmat` feature only: deterministic signing, pre-hash signing
//!   and verification without the strength check, and the internal
//!   algorithms (Algorithms 19 and 20), for known-answer testing (FIPS 205,
//!   Section 9: these "should not be made available to applications").
//!
//! # Security notes
//!
//! * All randomness comes from a caller-supplied [`SecureRandom`]; a failure
//!   is returned as [`Error::Random`] and never replaced by predictable data.
//! * Secret data (SK.seed, SK.prf, addrnd and the WOTS+ and FORS secret
//!   values derived from them) is handled without secret-dependent branches,
//!   memory addresses or division instructions at the source level. The
//!   values deliberately disclosed are listed in comments starting with
//!   `DECLASSIFY:`: the public key, the randomizer R, the FORS public key
//!   and the XMSS roots (which every verifier recomputes from the
//!   signature), the signature, and the outcome of a key-import check. The
//!   compiled code is checked by `tools/ct-valgrind` in this crate's
//!   directory: Valgrind taint checks of key generation, import and signing
//!   for the "f" sets, of key generation and import for the "s" sets, and
//!   of one SLH-DSA-SHAKE-128s signature on a schedule. That is not a
//!   guarantee: no compiler promises to preserve the property, and the
//!   checks cover specific targets, optimisation levels and compiler
//!   versions.
//! * Not protected against power or electromagnetic analysis, fault
//!   injection, or microarchitectural leakage beyond timing. See the crate
//!   README.
//!
//! # Stack
//!
//! Every key operation (`generate`, `from_seed`, `from_expanded_bytes`) and
//! every signature needs **at least 36 KiB of stack** below the caller's
//! frame, on any parameter set: its own frames (5 to 14 KiB measured), then
//! 32 KiB that it overwrites with zeros when it returns, to destroy the
//! copies of secrets the compiler leaves in dead stack. Signing needs the
//! signature on top, once or twice. Provide, beyond your own frames,
//! 40 KiB for key operations, 40 KiB plus twice `SIGNATURE_LEN` for
//! signing, 8 KiB for `to_seed` and `to_expanded_bytes`, and 16 KiB for
//! verification. On a target without stack protection (no guard page or MPU
//! region, as on many `thumbv7em` parts), a smaller stack is not detected:
//! the operation and its scrub write over whatever memory lies below the
//! stack. The figures were measured on aarch64; measure on your target. The
//! crate README ("Memory footprint") has the per-set table.
//!
//! # Features
//!
//! * `getrandom` (default): re-exports `SystemRandom`, the operating
//!   system's generator.
//! * `hazmat`: test-only access to deterministic signing and the internal
//!   functions.
//! * `dit`: sets the AArch64 `DIT` bit around operations on secret data
//!   (decision record 0007).

#![no_std]

#[cfg(test)]
extern crate std;

#[macro_use]
mod api;
mod address;
mod dit;
mod fors;
mod hash;
mod params;
mod prehash;
mod scheme;
mod scrub;
mod wots;
mod xmss;

use core::fmt;

#[cfg(feature = "getrandom")]
pub use latticegate_rng::SystemRandom;
pub use latticegate_rng::{RandomError, SecureRandom};
pub use prehash::PreHash;

/// The errors of this crate. None carries data derived from a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The random source failed (FIPS 205, Algorithm 21, line 5, and
    /// Algorithms 22 and 23, line 6: "return an error indication if random
    /// bit generation failed").
    Random,
    /// An input had the wrong length: a private key passed to
    /// `from_expanded_bytes`, a public key passed to `from_bytes`, or a
    /// pre-hash digest passed for signing.
    InvalidLength,
    /// The context string is longer than 255 bytes (FIPS 205, Algorithms 22
    /// and 23, line 1).
    ContextTooLong,
    /// An imported private key failed the check of FIPS 205, Section 3.1:
    /// PK.root recomputed from SK.seed and PK.seed differs from the PK.root
    /// it holds.
    InvalidKey,
    /// The signature is not valid. Every verification failure maps here,
    /// including wrong lengths and over-long contexts.
    Verification,
    /// The minimal pairwise consistency check of key generation failed: the
    /// encoded public key does not carry the private key's PK.seed and
    /// PK.root (FIPS 140-3 IG 10.3.A, Additional Comment 1). Only a memory
    /// fault makes it fail; see `SigningKey::generate`.
    PairwiseConsistency,
    /// The pre-hash function is weaker than the parameter set: FIPS 205,
    /// Section 10.2 says the digest "needs to be generated using" a function
    /// with at least 8n bits of collision and second-preimage strength
    /// (`PREHASH_STRENGTH`, `PreHash::is_adequate_for`).
    PreHashTooWeak,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the random source failed",
            Self::InvalidLength => "input has the wrong length",
            Self::ContextTooLong => "context string is longer than 255 bytes",
            Self::InvalidKey => {
                "private key is inconsistent: PK.root does not match SK.seed and PK.seed"
            }
            Self::Verification => "signature verification failed",
            Self::PairwiseConsistency => {
                "key pair failed the pairwise consistency check: discard it and generate another"
            }
            Self::PreHashTooWeak => {
                "pre-hash function too weak for this parameter set: use one for which \
                 PreHash::is_adequate_for(PREHASH_STRENGTH) holds (SHA2-512, SHA3-512 and \
                 SHAKE256 suit every set)"
            }
        })
    }
}

impl core::error::Error for Error {}

impl From<RandomError> for Error {
    fn from(_: RandomError) -> Self {
        Self::Random
    }
}

/// Compiles and runs the README example as a doctest (it uses
/// `SystemRandom`).
#[cfg(all(doctest, feature = "getrandom"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

parameter_set! {
    /// SLH-DSA-SHAKE-128s (FIPS 205, Table 2): security category 1, small
    /// signatures (7,856 bytes), slow signing.
    module: shake128s,
    params: crate::params::Shake128s,
    n: 16,
    name: "SLH-DSA-SHAKE-128s",
}

parameter_set! {
    /// SLH-DSA-SHAKE-128f (FIPS 205, Table 2): security category 1, fast
    /// signing, 17,088-byte signatures.
    module: shake128f,
    params: crate::params::Shake128f,
    n: 16,
    name: "SLH-DSA-SHAKE-128f",
}

parameter_set! {
    /// SLH-DSA-SHAKE-192s (FIPS 205, Table 2): security category 3, small
    /// signatures (16,224 bytes), slow signing.
    module: shake192s,
    params: crate::params::Shake192s,
    n: 24,
    name: "SLH-DSA-SHAKE-192s",
}

parameter_set! {
    /// SLH-DSA-SHAKE-192f (FIPS 205, Table 2): security category 3, fast
    /// signing, 35,664-byte signatures.
    module: shake192f,
    params: crate::params::Shake192f,
    n: 24,
    name: "SLH-DSA-SHAKE-192f",
}

parameter_set! {
    /// SLH-DSA-SHAKE-256s (FIPS 205, Table 2): security category 5, small
    /// signatures (29,792 bytes), slow signing.
    module: shake256s,
    params: crate::params::Shake256s,
    n: 32,
    name: "SLH-DSA-SHAKE-256s",
}

parameter_set! {
    /// SLH-DSA-SHAKE-256f (FIPS 205, Table 2): security category 5, fast
    /// signing, 49,856-byte signatures.
    module: shake256f,
    params: crate::params::Shake256f,
    n: 32,
    name: "SLH-DSA-SHAKE-256f",
}
