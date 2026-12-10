//! ML-KEM, the module-lattice-based key-encapsulation mechanism of
//! [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) (2024-08-13), for the
//! parameter sets ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
//!
//! > **Status: unaudited.** This crate implements FIPS 203 and is tested
//! > against the NIST ACVP sample vectors, the C2SP Wycheproof and CCTV
//! > vectors, and an accumulated known-answer run cross-checked against the
//! > Go standard library. It has not been independently audited and it is
//! > **not** a FIPS 140-3 validated module.
//!
//! # Usage
//!
//! ```
//! # fn main() -> Result<(), latticegate_mlkem::Error> {
//! use latticegate_mlkem::{SystemRandom, mlkem768};
//!
//! let mut rng = SystemRandom;
//!
//! // The receiver generates a key pair and publishes the encapsulation key.
//! let dk = mlkem768::DecapsulationKey::generate(&mut rng)?;
//! let ek_bytes = dk.encapsulation_key().to_bytes();
//!
//! // The sender checks the key (FIPS 203 Section 7.2) and encapsulates.
//! let ek = mlkem768::EncapsulationKey::from_bytes(&ek_bytes)?;
//! let (ciphertext, sender_secret) = ek.encapsulate(&mut rng)?;
//!
//! // The receiver decapsulates. This never fails: a modified ciphertext
//! // yields an unrelated secret (implicit rejection).
//! let receiver_secret = dk.decapsulate(&ciphertext);
//! assert_eq!(receiver_secret.as_bytes(), sender_secret.as_bytes());
//! # Ok(())
//! # }
//! ```
//!
//! Store a private key as its 64-byte seed ([`mlkem768::DecapsulationKey::to_seed`],
//! [`mlkem768::DecapsulationKey::from_seed`]), together with the parameter set
//! it belongs to; FIPS 203 Section 3.3 allows this and NIST's PQC FAQ calls
//! the seed "an acceptable alternative format for a key-pair". `from_seed` is
//! meant only for seeds that `generate` produced: it is FIPS 203's internal
//! key-generation function and runs no pairwise-consistency test (use
//! [`mlkem768::DecapsulationKey::check_key_pair`] for a key of uncertain
//! origin). The expanded encoding of FIPS 203 is available for
//! interoperability; keep an expanded key only where it cannot be altered
//! unnoticed (the import's answer depends on the secret part once the
//! public part has been changed: see
//! [`mlkem768::DecapsulationKey::from_expanded_bytes`]).
//!
//! # Which parameter set
//!
//! NIST "recommends using ML-KEM-768 as the default parameter set" (FIPS 203,
//! Section 8). ML-KEM-1024 is the CNSA 2.0 parameter set.
//!
//! # Design
//!
//! * `no_std`, no allocation, no `unsafe`, no floating point (FIPS 203
//!   Section 3.3 forbids it). Dependencies: `latticegate-keccak` (SHA-3,
//!   SHAKE), `latticegate-ct` (constant-time selection), `latticegate-rng`
//!   (the random-source trait) and `zeroize`.
//! * Input checks are enforced by the types: an [`mlkem768::EncapsulationKey`]
//!   can only be built through the modulus check of Section 7.2, and a
//!   decapsulation key only through key generation or the validating import
//!   of an expanded key (the hash check of Section 7.3, and a check that its
//!   secret part belongs to its public part); ciphertext lengths are fixed
//!   by the array type or checked by `decapsulate_slice`.
//! * Every random value is drawn from the caller's [`SecureRandom`], and a
//!   failure is returned as [`Error::RandomSource`], never replaced.
//! * Key generation runs the pairwise-consistency test of FIPS 140-3
//!   IG 10.3.A before returning; `check_key_pair` runs it on demand.
//! * Secret-dependent code is written without branches, secret memory
//!   indices or division: see the security notes in the README. Neither Rust
//!   nor LLVM guarantees that such source stays constant-time after
//!   compilation, so this is a design discipline checked on binaries, not a
//!   guarantee.
//! * Keys and shared secrets are built in place and handed over with a copy
//!   that wipes the working storage, so that no copy of a secret is left in
//!   this crate's stack frames (FIPS 203 Section 3.3, "destruction of
//!   intermediate values"); see the README for what this does and does not
//!   cover.
//!
//! # Features
//!
//! * `getrandom` (default): re-exports [`SystemRandom`], the operating
//!   system's random number generator.
//! * `hazmat`: **test only.** Exposes the derandomised encapsulation of
//!   Algorithm 17 for known-answer testing. FIPS 203 Section 3.3 says these
//!   internal interfaces "should not be made available to applications other
//!   than for testing purposes". Cargo features are additive: if any crate in
//!   a build enables `hazmat` in its `[dependencies]`, every user of this
//!   crate in that build gets the method. Enable it only in
//!   `[dev-dependencies]`; the README gives a check for CI.
//! * `valgrind`: **test only.** Forwards to `latticegate-ct/valgrind` so that
//!   test binaries can be checked for secret-dependent branches under
//!   Valgrind.

#![no_std]

#[cfg(test)]
extern crate std;

mod ct_util;
mod dit;
mod encode;
mod field;
mod hash;
mod kem;
mod kpke;
mod poly;
mod sample;

#[cfg(test)]
mod test_util;
#[cfg(test)]
mod tests_cctv;
#[cfg(test)]
mod tests_import;

// The README's code blocks are compiled and run as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use core::fmt;

pub use latticegate_ct::Choice;
#[cfg(feature = "getrandom")]
pub use latticegate_rng::SystemRandom;
pub use latticegate_rng::{RandomError, SecureRandom};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length in bytes of a key-generation seed `d‖z` (FIPS 203, Algorithm 16).
pub const SEED_LEN: usize = 64;

/// Length in bytes of a shared secret key `K` (FIPS 203, Table 3).
pub const SHARED_SECRET_LEN: usize = 32;

/// A 32-byte shared secret key produced by encapsulation or decapsulation.
///
/// The bytes are zeroized when the value is dropped. The type implements
/// neither `Clone`, `Copy` nor `PartialEq`, and its `Debug` output is
/// redacted. Compare two secrets with [`SharedSecret::ct_eq`].
///
/// FIPS 203 Section 3.3: if further keys are needed they "shall be derived
/// from this 256-bit shared secret key in an approved manner, as specified in
/// SP 800-108 and SP 800-56C".
pub struct SharedSecret([u8; SHARED_SECRET_LEN]);

impl SharedSecret {
    /// An all-zero placeholder that the crate overwrites, in place, before
    /// handing it out.
    const EMPTY: Self = Self([0; SHARED_SECRET_LEN]);

    /// [`Self::EMPTY`] as a function, for [`build_in_place`].
    const fn empty() -> Self {
        Self::EMPTY
    }

    /// The bytes, for the crate to write the secret into in place.
    fn bytes_mut(&mut self) -> &mut [u8; SHARED_SECRET_LEN] {
        &mut self.0
    }

    /// The secret key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }

    /// Compares two shared secrets in constant time: every byte of both is
    /// read regardless of where they differ. The result is a [`Choice`];
    /// call [`Choice::declassify`] where it is safe to branch on it.
    pub fn ct_eq(&self, other: &Self) -> Choice {
        let _dit = dit::Guard::enable();
        latticegate_ct::eq_bytes(&self.0, &other.0)
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

/// The errors of this crate.
///
/// No variant carries data, and none is derived from secret data: in
/// particular, decapsulation never returns an error for a modified
/// ciphertext (implicit rejection, FIPS 203 Section 6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random source failed. FIPS 203 Algorithms 19 and 20 return `⊥`
    /// ("an error indication if random bit generation failed").
    RandomSource,
    /// An encapsulation key, decapsulation key, seed or ciphertext had the
    /// wrong length for the parameter set (the type checks of FIPS 203
    /// Sections 7.2 and 7.3).
    InvalidLength,
    /// An encapsulation key failed the modulus check of FIPS 203
    /// Section 7.2: an encoded coefficient was not below `q`.
    InvalidEncapsulationKey,
    /// A decapsulation key failed the hash check of FIPS 203 Section 7.3,
    /// held an embedded encapsulation key or a coefficient of `ŝ` that is
    /// not reduced modulo `q`, or failed the relation check: its secret
    /// part does not belong to its public part (`s = NTT⁻¹(ŝ)` or
    /// `e = NTT⁻¹(t̂ − Â ∘ ŝ)` has a coefficient outside `[−η1, η1]`).
    InvalidDecapsulationKey,
    /// A key pair failed the pairwise-consistency test of FIPS 140-3
    /// IG 10.3.A: an encapsulation to the key's own encapsulation key did
    /// not decapsulate to the same secret. After key generation this
    /// indicates a fault in the platform, and the key has been discarded.
    /// From `check_key_pair`, for a key that passed the import's relation
    /// check (every `DecapsulationKey` has), it indicates a decryption
    /// failure (for a key from ML-KEM.KeyGen at most 2^-138.8 per trial,
    /// FIPS 203 Table 1; more often for keys built with `s` and `e` at the
    /// extremes of the range) or a fault.
    PairwiseConsistency,
    /// The encapsulation key inside an expanded decapsulation key is not
    /// the one the caller expected (`from_expanded_bytes_expecting`).
    /// Decided on public data only, before any check that depends on the
    /// secret part.
    EncapsulationKeyMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RandomSource => "the random source failed",
            Self::InvalidLength => "input has the wrong length for the ML-KEM parameter set",
            Self::InvalidEncapsulationKey => "encapsulation key failed the FIPS 203 modulus check",
            Self::InvalidDecapsulationKey => {
                "decapsulation key failed the FIPS 203 input checks or its secret part does not \
                 belong to its public part"
            }
            Self::PairwiseConsistency => "key pair failed the pairwise-consistency test",
            Self::EncapsulationKeyMismatch => {
                "decapsulation key does not contain the expected encapsulation key"
            }
        })
    }
}

impl core::error::Error for Error {}

impl From<RandomError> for Error {
    fn from(_: RandomError) -> Self {
        Self::RandomSource
    }
}

/// Hands `work` over to the caller and wipes the storage it was built in.
///
/// Returning a local by value copies it into the caller's slot and leaves the
/// local behind: a moved-from value is not dropped, so a secret type's
/// `Drop` never zeroizes it, and a full copy of the secret stays in dead
/// stack. [`core::mem::replace`] copies the value into the return slot and
/// puts `empty` in its place instead; `work` is then dropped normally, and
/// for the secret types that drop zeroizes the storage. (`replace` is
/// written so that it compiles to these two copies with no temporary in
/// between; `residue-probe/` checks the outcome on the binary.)
#[inline(always)]
fn hand_over<T>(work: &mut T, empty: T) -> T {
    core::mem::replace(work, empty)
}

/// Builds a value in place and hands it over: `fill` completes `empty()`
/// where it lies, inside the `Result` that [`hand_over`] then returns, so the
/// value is never moved while it holds secret data. On an error the partly
/// filled value is dropped in place (and so zeroized, for the secret types)
/// when the `Result` is overwritten with the error.
#[inline(always)]
fn build_in_place<T>(
    empty: fn() -> T,
    fill: impl FnOnce(&mut T) -> Result<(), Error>,
) -> Result<T, Error> {
    let mut work = Ok(empty());
    if let Ok(value) = &mut work {
        if let Err(error) = fill(value) {
            work = Err(error);
        }
    }
    hand_over(&mut work, Ok(empty()))
}

/// Writes `bytes` as lowercase hexadecimal (public data only).
fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        let pair = [
            DIGITS[usize::from(byte >> 4)],
            DIGITS[usize::from(byte & 15)],
        ];
        // DIGITS holds ASCII only.
        f.write_str(core::str::from_utf8(&pair).map_err(|_| fmt::Error)?)?;
    }
    Ok(())
}

/// Generates the public module of one parameter set of FIPS 203 Table 2 from
/// the generic internals.
macro_rules! parameter_set {
    (
        $(#[$attr:meta])*
        module: $module:ident,
        name: $name:literal,
        k: $k:literal,
        eta1: $eta1:literal,
        du: $du:literal,
        dv: $dv:literal $(,)?
    ) => {
        $(#[$attr])*
        pub mod $module {
            use core::fmt;

            use zeroize::{ZeroizeOnDrop, Zeroizing};

            use crate::kem::{self, DecapsulationKeyInner, EncapsulationKeyInner};
            use crate::{Error, SEED_LEN, SecureRandom, SharedSecret, build_in_place, hand_over};

            /// The module rank `k` (FIPS 203, Table 2).
            const K: usize = $k;
            /// `η1` (FIPS 203, Table 2).
            const ETA1: usize = $eta1;
            /// `d_u` (FIPS 203, Table 2).
            const DU: usize = $du;
            /// `d_v` (FIPS 203, Table 2).
            const DV: usize = $dv;

            #[doc = concat!("Length in bytes of an ", $name, " encapsulation key, `384·k + 32` (FIPS 203, Table 3).")]
            pub const ENCAPSULATION_KEY_LEN: usize = 384 * K + 32;

            #[doc = concat!("Length in bytes of an ", $name, " decapsulation key in the expanded encoding of FIPS 203, `768·k + 96` (Table 3).")]
            pub const DECAPSULATION_KEY_LEN: usize = 768 * K + 96;

            #[doc = concat!("Length in bytes of an ", $name, " ciphertext, `32·(d_u·k + d_v)` (FIPS 203, Table 3).")]
            pub const CIPHERTEXT_LEN: usize = 32 * (DU * K + DV);

            #[doc = concat!("An ", $name, " decapsulation (private) key.")]
            ///
            /// Secret. The key material, including the seed when known, is
            /// zeroized on drop. The type implements neither `Clone` nor
            /// `PartialEq`, and its `Debug` output is redacted. FIPS 203
            /// Section 7.1: "the decapsulation key shall remain private."
            pub struct DecapsulationKey {
                inner: DecapsulationKeyInner<K>,
            }

            impl DecapsulationKey {
                /// An all-zero placeholder that the constructors fill in
                /// place before handing it out.
                const EMPTY: Self = Self {
                    inner: DecapsulationKeyInner::EMPTY,
                };

                /// [`Self::EMPTY`] as a function, for [`build_in_place`].
                const fn empty() -> Self {
                    Self::EMPTY
                }

                /// Generates a new key pair: FIPS 203, Algorithm 19
                /// (ML-KEM.KeyGen).
                ///
                /// Draws the seeds `d` and `z` from `rng`, expands them with
                /// Algorithm 16, and then runs the pairwise-consistency test
                /// required by FIPS 140-3 IG 10.3.A (encapsulate with a fresh
                /// random message, decapsulate, compare) before returning.
                /// The random source is called three times, for `d`, `z` and
                /// the test message, in that order.
                ///
                /// # Errors
                ///
                /// [`Error::RandomSource`] if `rng` fails (Algorithm 19 lines
                /// 3–5, requirement KEM-R22; no other source is substituted),
                /// and
                /// [`Error::PairwiseConsistency`] if the self-test fails.
                /// The partly built key is zeroized in either case.
                pub fn generate<R: SecureRandom + ?Sized>(rng: &mut R) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    build_in_place(Self::empty, |key| {
                        key.inner.generate::<ETA1, DU, DV, R>(rng)
                    })
                }

                /// Re-creates a key pair from its 64-byte seed `d‖z`:
                /// FIPS 203, Algorithm 16 (ML-KEM.KeyGen_internal).
                ///
                /// **For seeds this module produced.** Pass only a seed
                /// obtained from [`DecapsulationKey::to_seed`] of a key made
                /// by [`DecapsulationKey::generate`]. FIPS 203 Section 3.3
                /// allows storing that seed and expanding it again later
                /// (exception 1); the internal key-generation function itself
                /// "should not be made available to applications other than
                /// for testing purposes", and "the sampling of random values
                /// required for key generation ... shall be performed by the
                /// cryptographic module". This function does not, and cannot,
                /// check where a seed came from: a seed that is predictable
                /// (derived from a password, a counter, a constant) gives a
                /// predictable key.
                ///
                /// No pairwise-consistency test runs here. FIPS 140-3
                /// IG 10.3.A exempts re-expansion of a stored seed only when
                /// the key pair was tested before the seed was first exported
                /// or used, which `generate` does. For a seed from any other
                /// source, run [`DecapsulationKey::check_key_pair`] before
                /// first use.
                ///
                /// The seed "is sensitive data and shall be treated with the
                /// same safeguards as a decapsulation key" (FIPS 203,
                /// Section 3.3, requirement KEM-R12). It is not bound to the
                /// parameter set: store which set a seed belongs to alongside
                /// it, because the same 64 bytes expand to an unrelated valid
                /// key under another parameter set.
                #[must_use]
                pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
                    let _dit = crate::dit::Guard::enable();
                    let mut key = Self::EMPTY;
                    key.inner.expand_seed::<ETA1>(seed);
                    hand_over(&mut key, Self::EMPTY)
                }

                /// Like [`DecapsulationKey::from_seed`], for a seed of
                /// unchecked length.
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] unless `seed` is exactly
                /// [`SEED_LEN`] bytes long.
                pub fn from_seed_slice(seed: &[u8]) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| Error::InvalidLength)?;
                    build_in_place(Self::empty, |key| {
                        key.inner.expand_seed::<ETA1>(seed);
                        Ok(())
                    })
                }

                /// The 64-byte seed `d‖z` the key was created from, or `None`
                /// when the key was imported in the expanded encoding (which
                /// does not contain `d`).
                ///
                /// `Zeroizing` wipes the returned copy on drop, but it
                /// implements `Clone` and a variable-time `==`: do not clone
                /// it, and compare seeds with `latticegate_ct::eq_bytes`.
                #[must_use]
                pub fn to_seed(&self) -> Option<Zeroizing<[u8; SEED_LEN]>> {
                    let _dit = crate::dit::Guard::enable();
                    if !self.inner.has_seed() {
                        return None;
                    }
                    let mut out = Some(Zeroizing::new([0u8; SEED_LEN]));
                    if let Some(seed) = &mut out {
                        seed.copy_from_slice(self.inner.seed());
                    }
                    hand_over(&mut out, Some(Zeroizing::new([0u8; SEED_LEN])))
                }

                /// Imports a decapsulation key in the expanded encoding of
                /// FIPS 203, `dk_PKE‖ek‖H(ek)‖z`, with the decapsulation-key
                /// checks of Section 7.3 and a check that the secret part
                /// belongs to the public part. Prefer seeds
                /// ([`DecapsulationKey::from_seed`]): a key made from its seed
                /// is consistent by construction. When you know which
                /// encapsulation key the key must have, use
                /// [`DecapsulationKey::from_expanded_bytes_expecting`].
                ///
                /// Checks: the length (type check) and `H(ek)` against the
                /// stored hash (hash check), as Section 7.3 requires; and
                /// three checks that every key from ML-KEM.KeyGen passes:
                /// the modulus check of Section 7.2 on the embedded
                /// encapsulation key, the range `[0, q)` of every coefficient
                /// of `ŝ`, and the relation check: `s = NTT⁻¹(ŝ)` and
                /// `e = NTT⁻¹(t̂ − Â ∘ ŝ)` must have every coefficient in
                /// `[−η1, η1]`, as K-PKE.KeyGen makes them (Algorithm 13,
                /// lines 9–18). Because of these three, the import
                /// **rejects some inputs that FIPS 203 Section 7.3 accepts**
                /// (Algorithm 18 has a defined output for them). The checks
                /// run once here, so that decapsulation never runs with an
                /// unchecked key (requirement KEM-R21), and they are a
                /// function of the bytes alone: no randomness, the same
                /// answer every time. The checks on public data (length,
                /// Section 7.2, hash) come first and return early.
                ///
                /// Refused always: the NIST ACVP FIPS203-tr1 "m' mismatch"
                /// keys (an error vector sampled with a much larger η), and
                /// any change of one stored coefficient of `ŝ` (or of the
                /// two of one NTT pair), by any amount (it moves at least
                /// 122 coefficients of `s` out of range). Refused except
                /// with negligible probability: a secret vector from another
                /// key, and a secret part of random bytes. Not detected: a
                /// different secret that satisfies the relation too (it
                /// would decapsulate the same; for a uniformly random `Â`,
                /// a union bound puts the probability that one exists at
                /// most `((4η1 + 1)²/q)^(256k)`, 2^-2201.6 for ML-KEM-512,
                /// rigorous when the difference of the two secrets is
                /// non-zero in every NTT slot and a heuristic otherwise),
                /// a change of `z` (any 32 bytes are valid), and where the
                /// key came from: a key someone else generated, or chose
                /// with `s` and `e` anywhere in the range, is accepted. The
                /// check says nothing about the quality of a key (`s = 0`
                /// passes), only that its two parts fit. The README
                /// ("Expanded-key import") has the details and the numbers.
                ///
                /// **The answer depends on the secret part when the public
                /// part has been altered.** Once `t̂` is not the one the key
                /// was made with, whether the import succeeds depends on
                /// `e`. Someone who can write a stored key but not read it
                /// (for example a key kept under encryption without
                /// integrity protection: `ek` and `H(ek)` are public, so
                /// the changes to make are known) can add `c·X^j` to one
                /// polynomial of `t`, recompute `H(ek)`, and learn from each
                /// import whether `e[i][j] + c` is within the range: on
                /// average 2.3 to 2.6 imports per coefficient give all of
                /// `e` (about 1 800 for ML-KEM-768), and then `ŝ`. Before
                /// this check, the same write access already let such a
                /// person turn decapsulation into a decryption-failure
                /// oracle, if they could also see whether decapsulations of
                /// their ciphertexts succeed; the import now answers more
                /// cheaply and without that. Keep an expanded key only in
                /// storage with integrity protection (an AEAD or a MAC,
                /// not encryption alone), keep seeds where you can (ADR
                /// 0004), or use
                /// [`DecapsulationKey::from_expanded_bytes_expecting`],
                /// which refuses an altered `t̂` or `ρ` before any check
                /// that depends on the secret part.
                ///
                /// The range and relation checks are written without a
                /// branch, memory index or early exit that depends on `ŝ`;
                /// they run to completion and only their combined verdict is
                /// disclosed (see "Security notes" in the README for what
                /// that discipline does and does not establish).
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] for a wrong length and
                /// [`Error::InvalidDecapsulationKey`] for a failed check.
                pub fn from_expanded_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    build_in_place(Self::empty, |key| key.inner.decode_checked::<ETA1>(bytes))
                }

                /// Like [`DecapsulationKey::from_expanded_bytes`], for a key
                /// that must contain `expected`: the encapsulation key you
                /// know belongs to it, from a source that whoever could
                /// alter the stored private key cannot alter (your
                /// configuration, a certificate, the peer that holds it).
                ///
                /// First, on public data only, the length and whether the
                /// encapsulation key inside `bytes` is byte for byte
                /// `expected`; if not, the key is refused with
                /// [`Error::EncapsulationKeyMismatch`] before anything that
                /// depends on the secret part runs, so that answer says
                /// nothing about the secret. Then every check of
                /// [`DecapsulationKey::from_expanded_bytes`].
                ///
                /// This closes the dependence of the answer on the secret
                /// part described there for every change of `t̂`, `ρ` or
                /// `H(ek)`. What a person who can alter the stored key
                /// still controls is `ŝ` and `z`. A change of `ŝ` is
                /// refused whatever `ŝ` was: within one NTT pair always,
                /// and in general unless a nonzero `x` exists with `x` and
                /// `Â·x` both in `[−2η1, 2η1]`, which for a uniform `Â` has
                /// probability at most `((4η1 + 1)²/q)^(256k)` (the bound
                /// above), a property of `ρ` and not of the secret. `z` is
                /// not checked and changes only the implicit-rejection key.
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] for a wrong length,
                /// [`Error::EncapsulationKeyMismatch`] if the embedded
                /// encapsulation key is not `expected`, and
                /// [`Error::InvalidDecapsulationKey`] for a failed check.
                pub fn from_expanded_bytes_expecting(
                    expected: &EncapsulationKey,
                    bytes: &[u8],
                ) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    build_in_place(Self::empty, |key| {
                        key.inner
                            .decode_checked_expecting::<ETA1>(bytes, &expected.inner)
                    })
                }

                /// The expanded encoding of FIPS 203,
                /// `dk_PKE‖ek‖H(ek)‖z` (Algorithm 16, line 3).
                ///
                /// `Zeroizing` wipes the returned copy on drop, but it
                /// implements `Clone` and a variable-time `==`: do not clone
                /// it, and compare keys with `latticegate_ct::eq_bytes`.
                #[must_use]
                pub fn to_expanded_bytes(&self) -> Zeroizing<[u8; DECAPSULATION_KEY_LEN]> {
                    let _dit = crate::dit::Guard::enable();
                    let mut out = Zeroizing::new([0u8; DECAPSULATION_KEY_LEN]);
                    self.inner.encode(&mut *out);
                    hand_over(&mut out, Zeroizing::new([0u8; DECAPSULATION_KEY_LEN]))
                }

                /// The matching encapsulation (public) key.
                #[must_use]
                pub fn encapsulation_key(&self) -> EncapsulationKey {
                    EncapsulationKey {
                        inner: self.inner.ek.clone(),
                    }
                }

                /// The optional key-pair check of FIPS 203 Section 7.1, for a
                /// key whose origin or storage is not trusted (for example a
                /// seed from another module, or an expanded key read back
                /// from storage).
                ///
                /// Items 2 and 3 of Section 7.1 (the encapsulation-key and
                /// decapsulation-key input checks) always hold for a
                /// `DecapsulationKey`: every constructor runs them or
                /// produces keys that pass them by construction. Item 1
                /// (seed consistency) holds by construction for a key
                /// created from a seed, since everything is derived from it,
                /// and an imported expanded key has passed the relation
                /// check, which a key whose secret part does not belong to
                /// its public part fails. This method runs item 4, the
                /// pairwise-consistency test, a check of the implementation
                /// and the platform with this key:
                /// it encapsulates to the key's own encapsulation key with a
                /// fresh 32-byte message from `rng`, decapsulates, and
                /// compares the two shared secrets. This is the same test
                /// that [`DecapsulationKey::generate`] runs (FIPS 140-3
                /// IG 10.3.A).
                ///
                /// # Errors
                ///
                /// [`Error::RandomSource`] if `rng` fails, and
                /// [`Error::PairwiseConsistency`] if the encapsulation did
                /// not decapsulate to the same secret: a decryption failure
                /// or a fault (a secret part that does not belong to the
                /// public part never gets this far; every constructor
                /// refuses or never makes one).
                pub fn check_key_pair<R: SecureRandom + ?Sized>(&self, rng: &mut R) -> Result<(), Error> {
                    let _dit = crate::dit::Guard::enable();
                    let mut m = Zeroizing::new([0u8; 32]);
                    rng.fill(&mut *m)?;
                    kem::pairwise_consistency_test::<K, ETA1, DU, DV>(&self.inner, &m)
                }

                /// Decapsulates `ciphertext`: FIPS 203, Algorithm 21
                /// (ML-KEM.Decaps), which runs Algorithm 18.
                ///
                /// Never fails. A ciphertext that does not re-encrypt to
                /// itself yields the implicit-rejection key `J(z‖c)`, chosen
                /// in constant time; the caller cannot tell the two cases
                /// apart (FIPS 203 Section 6.3). The ciphertext type check of
                /// Section 7.3 is enforced by the parameter's type. For
                /// ML-KEM-1024 the ciphertext and the encapsulation key have
                /// the same length (1568 bytes), so passing an encapsulation
                /// key here by mistake compiles and yields an unrelated
                /// secret rather than an error.
                #[must_use]
                pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_LEN]) -> SharedSecret {
                    let _dit = crate::dit::Guard::enable();
                    let mut shared_secret = SharedSecret::EMPTY;
                    kem::decaps_internal::<K, ETA1, DU, DV>(
                        &self.inner,
                        ciphertext,
                        shared_secret.bytes_mut(),
                    );
                    hand_over(&mut shared_secret, SharedSecret::EMPTY)
                }

                /// Like [`DecapsulationKey::decapsulate`], for a ciphertext
                /// of unchecked length: performs the ciphertext type check of
                /// FIPS 203 Section 7.3 first, on every call (requirement
                /// KEM-R21).
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] unless `ciphertext` is exactly
                /// [`CIPHERTEXT_LEN`] bytes long. The length is public; no
                /// other error is possible.
                pub fn decapsulate_slice(&self, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
                    let _dit = crate::dit::Guard::enable();
                    let ciphertext: &[u8; CIPHERTEXT_LEN] =
                        ciphertext.try_into().map_err(|_| Error::InvalidLength)?;
                    build_in_place(SharedSecret::empty, |shared_secret| {
                        kem::decaps_internal::<K, ETA1, DU, DV>(
                            &self.inner,
                            ciphertext,
                            shared_secret.bytes_mut(),
                        );
                        Ok(())
                    })
                }
            }

            impl ZeroizeOnDrop for DecapsulationKey {}

            impl fmt::Debug for DecapsulationKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!($name, " DecapsulationKey { .. }"))
                }
            }

            #[doc = concat!("An ", $name, " encapsulation (public) key that has passed the checks of FIPS 203, Section 7.2.")]
            ///
            /// The decoded key `t̂`, the seed `ρ`, the expanded matrix `Â` and
            /// `H(ek)` are cached, so that encapsulation repeats none of that
            /// work. Equality compares the encoded keys.
            #[derive(Clone)]
            pub struct EncapsulationKey {
                inner: EncapsulationKeyInner<K>,
            }

            impl EncapsulationKey {
                /// Imports an encapsulation key, running the
                /// encapsulation-key check of FIPS 203, Section 7.2: the
                /// type check (length) and the modulus check. A key that has
                /// not passed both can never reach encapsulation
                /// (requirements KEM-R10, KEM-R20).
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] for a wrong length and
                /// [`Error::InvalidEncapsulationKey`] if an encoded
                /// coefficient is not below `q`.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    // Built in place to keep peak stack use low (the cached
                    // matrix makes the key up to 10 KiB); the data is public.
                    let mut key = Self {
                        inner: EncapsulationKeyInner::EMPTY,
                    };
                    key.inner.decode_checked(bytes)?;
                    Ok(key)
                }

                /// The encoded key `ByteEncode_12(t̂)‖ρ`.
                #[must_use]
                pub fn to_bytes(&self) -> [u8; ENCAPSULATION_KEY_LEN] {
                    let mut out = [0u8; ENCAPSULATION_KEY_LEN];
                    self.inner.encode(&mut out);
                    out
                }

                /// Encapsulates a fresh shared secret: FIPS 203, Algorithm 20
                /// (ML-KEM.Encaps). Returns the ciphertext to send and the
                /// shared secret.
                ///
                /// # Errors
                ///
                /// [`Error::RandomSource`] if `rng` fails to supply the
                /// 32-byte message `m` (Algorithm 20, lines 2–4, requirement
                /// KEM-R22). A fresh `m` is drawn on every call
                /// (requirement KEM-R09).
                pub fn encapsulate<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                ) -> Result<([u8; CIPHERTEXT_LEN], SharedSecret), Error> {
                    let _dit = crate::dit::Guard::enable();
                    build_in_place(
                        || ([0u8; CIPHERTEXT_LEN], SharedSecret::EMPTY),
                        |(ciphertext, shared_secret)| {
                            // Lines 1–4: m ← 32 random bytes, or ⊥.
                            let mut m = Zeroizing::new([0u8; 32]);
                            rng.fill(&mut *m)?;
                            // Line 5.
                            kem::encaps_internal::<K, ETA1, DU, DV>(
                                &self.inner,
                                &m,
                                ciphertext,
                                shared_secret.bytes_mut(),
                            );
                            Ok(())
                        },
                    )
                }

                /// **Test only (`hazmat` feature).** The derandomised
                /// FIPS 203 Algorithm 17 (ML-KEM.Encaps_internal) with a
                /// caller-chosen `m`.
                ///
                /// FIPS 203 Section 3.3: "The interfaces for these functions
                /// should not be made available to applications other than
                /// for testing purposes. In particular, the sampling of
                /// random values required for … encapsulation … shall be
                /// performed by the cryptographic module." Reusing or
                /// predicting `m` reveals the shared secret.
                #[cfg(feature = "hazmat")]
                #[must_use]
                pub fn encapsulate_deterministic(
                    &self,
                    m: &[u8; 32],
                ) -> ([u8; CIPHERTEXT_LEN], SharedSecret) {
                    let _dit = crate::dit::Guard::enable();
                    let mut out = ([0u8; CIPHERTEXT_LEN], SharedSecret::EMPTY);
                    let (ciphertext, shared_secret) = &mut out;
                    kem::encaps_internal::<K, ETA1, DU, DV>(
                        &self.inner,
                        m,
                        ciphertext,
                        shared_secret.bytes_mut(),
                    );
                    hand_over(&mut out, ([0u8; CIPHERTEXT_LEN], SharedSecret::EMPTY))
                }
            }

            impl PartialEq for EncapsulationKey {
                /// Public data: an ordinary (variable-time) comparison of the
                /// encoded keys.
                fn eq(&self, other: &Self) -> bool {
                    self.to_bytes() == other.to_bytes()
                }
            }

            impl Eq for EncapsulationKey {}

            impl fmt::Debug for EncapsulationKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!($name, " EncapsulationKey { H(ek): "))?;
                    crate::write_hex(f, &self.inner.h)?;
                    f.write_str(" }")
                }
            }
        }
    };
}

parameter_set! {
    /// ML-KEM-512 (security category 1): `k = 2`, `η1 = 3`, `η2 = 2`,
    /// `d_u = 10`, `d_v = 4` (FIPS 203, Table 2). Requires a random source of
    /// at least 128 bits of security strength.
    module: mlkem512,
    name: "ML-KEM-512",
    k: 2,
    eta1: 3,
    du: 10,
    dv: 4,
}

parameter_set! {
    /// ML-KEM-768 (security category 3), the parameter set NIST recommends
    /// as the default: `k = 3`, `η1 = 2`, `η2 = 2`, `d_u = 10`, `d_v = 4`
    /// (FIPS 203, Table 2). Requires a random source of at least 192 bits of
    /// security strength.
    module: mlkem768,
    name: "ML-KEM-768",
    k: 3,
    eta1: 2,
    du: 10,
    dv: 4,
}

parameter_set! {
    /// ML-KEM-1024 (security category 5): `k = 4`, `η1 = 2`, `η2 = 2`,
    /// `d_u = 11`, `d_v = 5` (FIPS 203, Table 2). Requires a random source of
    /// at least 256 bits of security strength.
    module: mlkem1024,
    name: "ML-KEM-1024",
    k: 4,
    eta1: 2,
    du: 11,
    dv: 5,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 203, Table 3.
    #[test]
    fn sizes_match_table_3() {
        assert_eq!(mlkem512::ENCAPSULATION_KEY_LEN, 800);
        assert_eq!(mlkem512::DECAPSULATION_KEY_LEN, 1632);
        assert_eq!(mlkem512::CIPHERTEXT_LEN, 768);
        assert_eq!(mlkem768::ENCAPSULATION_KEY_LEN, 1184);
        assert_eq!(mlkem768::DECAPSULATION_KEY_LEN, 2400);
        assert_eq!(mlkem768::CIPHERTEXT_LEN, 1088);
        assert_eq!(mlkem1024::ENCAPSULATION_KEY_LEN, 1568);
        assert_eq!(mlkem1024::DECAPSULATION_KEY_LEN, 3168);
        assert_eq!(mlkem1024::CIPHERTEXT_LEN, 1568);
        assert_eq!(SHARED_SECRET_LEN, 32);
        assert_eq!(SEED_LEN, 64);
    }

    /// The pairwise-consistency test passes for a correct key and catches a
    /// corrupted one (here: a single coefficient of ŝ changed, as a memory
    /// fault would).
    #[test]
    fn pairwise_consistency_test_detects_a_corrupted_key() {
        // ML-KEM-768: k = 3, η1 = 2, d_u = 10, d_v = 4.
        let mut key = kem::DecapsulationKeyInner::<3>::EMPTY;
        key.expand_seed::<2>(&[7u8; SEED_LEN]);
        let m = [9u8; 32];
        assert_eq!(
            kem::pairwise_consistency_test::<3, 2, 10, 4>(&key, &m),
            Ok(())
        );
        key.s_hat[1].0[17] = key.s_hat[1].0[17] + field::Fe::from_const(1000);
        assert_eq!(
            kem::pairwise_consistency_test::<3, 2, 10, 4>(&key, &m),
            Err(Error::PairwiseConsistency)
        );
    }

    #[test]
    fn debug_output_is_redacted() {
        let key = mlkem512::DecapsulationKey::from_seed(&[1u8; SEED_LEN]);
        let text = std::format!("{key:?}");
        assert_eq!(text, "ML-KEM-512 DecapsulationKey { .. }");
        let ek = key.encapsulation_key();
        let ek_text = std::format!("{ek:?}");
        assert!(ek_text.starts_with("ML-KEM-512 EncapsulationKey { H(ek): "));
        let secret = key.decapsulate(&[0u8; mlkem512::CIPHERTEXT_LEN]);
        assert_eq!(std::format!("{secret:?}"), "SharedSecret(..)");
    }

    #[test]
    fn error_display() {
        let message = std::format!("{}", Error::InvalidEncapsulationKey);
        assert!(message.contains("modulus check"));
        assert_eq!(Error::from(RandomError), Error::RandomSource);
    }
}
