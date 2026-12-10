//! Signatures: ML-DSA (FIPS 204) and, with the `slh-dsa` feature, SLH-DSA
//! (FIPS 205, the six SHAKE parameter sets), chosen at run time.
//!
//! ```
//! use latticegate::{SignatureAlgorithm, SigningKey, VerifyingKey};
//!
//! // The algorithm usually comes from configuration.
//! let algorithm: SignatureAlgorithm = "ML-DSA-65".parse()?;
//!
//! let signing_key = SigningKey::generate(algorithm)?;
//! let signature = signing_key.sign(b"hello", b"")?;
//!
//! // The verifier gets the public key as bytes, with its algorithm.
//! let public = signing_key.verifying_key().to_bytes();
//! let verifying_key = VerifyingKey::from_bytes(algorithm, &public)?;
//! verifying_key.verify(b"hello", b"", &signature)?;
//! # Ok::<(), latticegate::Error>(())
//! ```

use core::fmt;
use core::str::FromStr;

use latticegate_mldsa::{MuHasher, PreHash, mldsa44, mldsa65, mldsa87};
use latticegate_rng::SecureRandom;
#[cfg(not(feature = "aws-lc"))]
use latticegate_rng::SystemRandom;
#[cfg(feature = "slh-dsa")]
use latticegate_slhdsa::{shake128f, shake128s, shake192f, shake192s, shake256f, shake256s};

use crate::Error;
use crate::names::{self, Known};
use crate::secret::SecretBytes;
#[cfg(not(feature = "aws-lc"))]
use crate::secret::{boxed, key_scrub_words};

/// A signature algorithm: one of the three ML-DSA parameter sets of
/// FIPS 204 and, with the `slh-dsa` feature, the six SHAKE parameter sets of
/// SLH-DSA (FIPS 205).
///
/// The canonical names are the JOSE and COSE algorithm identifiers of
/// RFC 9964 for ML-DSA, `"ML-DSA-44"`, `"ML-DSA-65"`, `"ML-DSA-87"`, and the
/// names FIPS 205 gives its parameter sets for SLH-DSA,
/// `"SLH-DSA-SHAKE-128s"` to `"SLH-DSA-SHAKE-256f"`. Parse them with
/// [`SignatureAlgorithm::from_name`] or `str::parse`; names are exact. In a
/// build without the `slh-dsa` feature, an SLH-DSA name is refused with
/// [`Error::AlgorithmNotEnabled`].
///
/// The default is ML-DSA-65 (security category 3). FIPS 204 recommends no
/// default; ML-DSA-65 is this project's choice for general use (see
/// `docs/research/G3-hybrid-and-parameter-default-interop.md`). ML-DSA-87 is
/// the CNSA 2.0 parameter set.
///
/// SLH-DSA is never a default. Its signatures are 7,856 to 49,856 bytes and
/// signing takes 25 to 83 ms ("f" sets) or half a second to a second ("s"
/// sets); it is for detached signatures made rarely and kept long (releases,
/// firmware, documents), not for tokens: no JOSE or COSE identifier is
/// registered for it, and `latticegate-jose` has none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// ML-DSA-44: security category 2, 1312-byte public key, 2420-byte
    /// signature.
    MlDsa44,
    /// ML-DSA-65: security category 3, 1952-byte public key, 3309-byte
    /// signature. The default.
    #[default]
    MlDsa65,
    /// ML-DSA-87: security category 5, 2592-byte public key, 4627-byte
    /// signature. The CNSA 2.0 parameter set.
    MlDsa87,
    /// SLH-DSA-SHAKE-128s (FIPS 205): security category 1, 32-byte public
    /// key, 7,856-byte signature; signing takes about half a second.
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128f (FIPS 205): security category 1, 32-byte public
    /// key, 17,088-byte signature; fast signing (tens of milliseconds).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-192s (FIPS 205): security category 3, 48-byte public
    /// key, 16,224-byte signature; signing takes about a second.
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192s,
    /// SLH-DSA-SHAKE-192f (FIPS 205): security category 3, 48-byte public
    /// key, 35,664-byte signature; fast signing (tens of milliseconds).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192f,
    /// SLH-DSA-SHAKE-256s (FIPS 205): security category 5, 64-byte public
    /// key, 29,792-byte signature; signing takes about a second.
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256s,
    /// SLH-DSA-SHAKE-256f (FIPS 205): security category 5, 64-byte public
    /// key, 49,856-byte signature; fast signing (under 100 ms).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256f,
}

/// The canonical signature algorithm names, for error messages.
#[cfg(not(feature = "slh-dsa"))]
const SIGNATURE_NAMES: &str = "ML-DSA-44, ML-DSA-65, ML-DSA-87";
/// The canonical signature algorithm names, for error messages.
#[cfg(feature = "slh-dsa")]
const SIGNATURE_NAMES: &str = "ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-128s, \
                               SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-192f, \
                               SLH-DSA-SHAKE-256s, SLH-DSA-SHAKE-256f";

/// The SLH-DSA parameter set names, known in every build so that a build
/// without the `slh-dsa` feature can say which feature a name needs.
#[cfg_attr(all(feature = "slh-dsa", not(test)), allow(dead_code))]
pub(crate) const SLH_DSA_NAMES: [&str; 6] = [
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

impl SignatureAlgorithm {
    /// Every signature algorithm in this build: the ML-DSA parameter sets,
    /// weakest first, then (with the `slh-dsa` feature) the SLH-DSA sets,
    /// weakest first.
    #[cfg(not(feature = "slh-dsa"))]
    pub const ALL: &'static [Self] = &[Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// Every signature algorithm in this build: the ML-DSA parameter sets,
    /// weakest first, then (with the `slh-dsa` feature) the SLH-DSA sets,
    /// weakest first.
    #[cfg(feature = "slh-dsa")]
    pub const ALL: &'static [Self] = &[
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::SlhDsaShake128s,
        Self::SlhDsaShake128f,
        Self::SlhDsaShake192s,
        Self::SlhDsaShake192f,
        Self::SlhDsaShake256s,
        Self::SlhDsaShake256f,
    ];

    /// Whether this is an SLH-DSA parameter set (FIPS 205) rather than
    /// ML-DSA (FIPS 204). SLH-DSA keys have no JOSE form and no external μ,
    /// and they sign far more slowly; see the type's documentation.
    #[must_use]
    pub const fn is_slh_dsa(self) -> bool {
        !matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// Whether signing is slow: the SLH-DSA "s" (small-signature) parameter
    /// sets, which take roughly half a second to a second per signature.
    /// Tools use it to warn before signing.
    #[must_use]
    pub const fn is_slow_signer(self) -> bool {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => false,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => true,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => false,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => true,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => false,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => true,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => false,
        }
    }

    /// The canonical name (RFC 9964 identifier), for example `"ML-DSA-65"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => "SLH-DSA-SHAKE-192f",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// Parses a canonical name.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for a name this crate does not know (with
    /// a suggestion when the name differs only in case or punctuation),
    /// [`Error::AlgorithmNotEnabled`] for an SLH-DSA name in a build without
    /// the `slh-dsa` feature, and [`Error::WrongAlgorithmKind`] for a
    /// key-encapsulation name.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        match names::lookup(name, SIGNATURE_NAMES)? {
            Known::Signature(algorithm) => Ok(algorithm),
            Known::SignatureDisabled { name, feature } => Err(Error::AlgorithmNotEnabled {
                algorithm: name,
                feature,
            }),
            Known::Kem(algorithm) => Err(Error::WrongAlgorithmKind {
                algorithm: algorithm.name(),
                expected: "signature",
            }),
            Known::KemDisabled { name, .. } => Err(Error::WrongAlgorithmKind {
                algorithm: name,
                expected: "signature",
            }),
        }
    }

    /// The NIST security category (FIPS 204, Table 1; FIPS 205, Table 2).
    #[must_use]
    pub const fn security_category(self) -> u8 {
        match self {
            Self::MlDsa44 => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 5,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => 1,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => 1,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => 3,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => 3,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => 5,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => 5,
        }
    }

    /// The length of an encoded verifying (public) key, in bytes.
    #[must_use]
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => mldsa44::VERIFYING_KEY_LEN,
            Self::MlDsa65 => mldsa65::VERIFYING_KEY_LEN,
            Self::MlDsa87 => mldsa87::VERIFYING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => shake128s::VERIFYING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => shake128f::VERIFYING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => shake192s::VERIFYING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => shake192f::VERIFYING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => shake256s::VERIFYING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => shake256f::VERIFYING_KEY_LEN,
        }
    }

    /// The length of a signature, in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => mldsa44::SIGNATURE_LEN,
            Self::MlDsa65 => mldsa65::SIGNATURE_LEN,
            Self::MlDsa87 => mldsa87::SIGNATURE_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => shake128s::SIGNATURE_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => shake128f::SIGNATURE_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => shake192s::SIGNATURE_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => shake192f::SIGNATURE_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => shake256s::SIGNATURE_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => shake256f::SIGNATURE_LEN,
        }
    }

    /// The length of the private-key seed, in bytes: ξ for ML-DSA (32 for
    /// every parameter set); SK.seed ‖ SK.prf ‖ PK.seed for SLH-DSA (3n: 48,
    /// 72 or 96).
    #[must_use]
    pub const fn seed_len(self) -> usize {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => latticegate_mldsa::SEED_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => shake128s::SEED_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => shake128f::SEED_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => shake192s::SEED_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => shake192f::SEED_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => shake256s::SEED_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => shake256f::SEED_LEN,
        }
    }

    /// The length of the expanded private-key encoding, in bytes: FIPS 204,
    /// Algorithm 24 for ML-DSA, which this crate imports but never exports;
    /// for SLH-DSA, the 4n-byte private key of FIPS 205 (SK.seed ‖ SK.prf ‖
    /// PK.seed ‖ PK.root), which begins with the seed and is the form
    /// RFC 9909 puts in PKCS#8.
    #[must_use]
    pub const fn expanded_signing_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => mldsa44::SIGNING_KEY_LEN,
            Self::MlDsa65 => mldsa65::SIGNING_KEY_LEN,
            Self::MlDsa87 => mldsa87::SIGNING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => shake128s::SIGNING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => shake128f::SIGNING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => shake192s::SIGNING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => shake192f::SIGNING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => shake256s::SIGNING_KEY_LEN,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => shake256f::SIGNING_KEY_LEN,
        }
    }

    /// The strength in bits that a pre-hash function must have for this
    /// parameter set: λ, the collision strength of FIPS 204 (Table 1 and
    /// Section 5.4), for ML-DSA; 8n, the collision and second-preimage
    /// strength of FIPS 205, Section 10.2, for SLH-DSA.
    #[must_use]
    pub const fn lambda(self) -> u16 {
        match self {
            Self::MlDsa44 => mldsa44::LAMBDA,
            Self::MlDsa65 => mldsa65::LAMBDA,
            Self::MlDsa87 => mldsa87::LAMBDA,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s => shake128s::PREHASH_STRENGTH,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f => shake128f::PREHASH_STRENGTH,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s => shake192s::PREHASH_STRENGTH,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f => shake192f::PREHASH_STRENGTH,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => shake256s::PREHASH_STRENGTH,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f => shake256f::PREHASH_STRENGTH,
        }
    }

    /// The specification that defines the algorithm: `"FIPS 204"` or
    /// `"FIPS 205"`.
    #[must_use]
    pub const fn specification(self) -> &'static str {
        if self.is_slh_dsa() {
            "FIPS 205"
        } else {
            "FIPS 204"
        }
    }

    /// Fails with [`Error::WeakPreHash`] if `prehash` is weaker than this
    /// parameter set requires.
    ///
    /// The one rule for pre-hash strength, for ML-DSA and SLH-DSA under
    /// either backend: the rule of the primitives, `PreHash::is_adequate_for`
    /// against their own constants (`LAMBDA` of `latticegate-mldsa`,
    /// `PREHASH_STRENGTH` of `latticegate-slhdsa`, which
    /// [`lambda`](Self::lambda) returns). Every public pre-hash function
    /// applies it after the context length and before the backend is called
    /// (the order of the primitives, ADR 0018), so that the AWS-LC backend,
    /// which has no HashML-DSA, still answers a weak function with this
    /// error rather than its refusal of the capability. The first-party
    /// primitives check again and their refusal becomes the same error
    /// ([`PreHashRefusal`]).
    fn check_prehash(self, prehash: PreHash) -> Result<(), Error> {
        if prehash.is_adequate_for(self.lambda()) {
            Ok(())
        } else {
            Err(self.weak_prehash())
        }
    }

    /// The error for a pre-hash function weaker than this parameter set.
    fn weak_prehash(self) -> Error {
        Error::WeakPreHash {
            algorithm: self.name(),
            required_bits: self.lambda(),
        }
    }
}

/// An error of a primitive's pre-hash function, which may be its refusal of
/// a function weaker than the parameter set: `PreHashTooWeak` of
/// `latticegate-mldsa` (FIPS 204, Section 5.4) and of `latticegate-slhdsa`
/// (FIPS 205, Section 10.2). That refusal is reported as
/// [`Error::WeakPreHash`], the error of
/// [`SignatureAlgorithm::check_prehash`], never as a key or signature error.
#[cfg(not(feature = "aws-lc"))]
trait PreHashRefusal: Into<Error> {
    /// Whether this is the refusal of a weak pre-hash function.
    fn is_weak_prehash(&self) -> bool;

    /// The error of pre-hash signing: [`Error::WeakPreHash`] for the
    /// refusal, otherwise the usual conversion.
    fn signing_error(self, algorithm: SignatureAlgorithm) -> Error {
        if self.is_weak_prehash() {
            algorithm.weak_prehash()
        } else {
            self.into()
        }
    }

    /// The error of pre-hash verification: [`Error::WeakPreHash`] for the
    /// refusal, otherwise [`Error::InvalidSignature`].
    fn verifying_error(self, algorithm: SignatureAlgorithm) -> Error {
        if self.is_weak_prehash() {
            algorithm.weak_prehash()
        } else {
            Error::InvalidSignature
        }
    }
}

#[cfg(not(feature = "aws-lc"))]
impl PreHashRefusal for latticegate_mldsa::Error {
    fn is_weak_prehash(&self) -> bool {
        *self == Self::PreHashTooWeak
    }
}

#[cfg(all(feature = "slh-dsa", not(feature = "aws-lc")))]
impl PreHashRefusal for latticegate_slhdsa::Error {
    fn is_weak_prehash(&self) -> bool {
        *self == Self::PreHashTooWeak
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for SignatureAlgorithm {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        Self::from_name(name)
    }
}

// ---- The keys of the backend this build uses -------------------------------
//
// `SigningKey` and `VerifyingKey` hold the key of whichever backend this
// build selected (decision records 0002 and 0016): the typed first-party
// keys below, or with the `aws-lc` feature the AWS-LC keys of
// `crate::aws_lc`. Both inner types have the same crate-internal methods;
// the public methods add the checks every backend shares (lengths, pre-hash
// strength) and the documentation.

#[cfg(feature = "aws-lc")]
use crate::aws_lc::{SigningInner, VerifyingInner};

/// The typed primitive key behind a [`SigningKey`]. Boxed: the ML-DSA key
/// objects cache the expanded matrix and are 37 to 97 KB; the SLH-DSA ones
/// are the 4n-byte key (64 to 128 bytes), boxed so that every key lives on
/// the heap.
#[cfg(not(feature = "aws-lc"))]
enum SigningInner {
    MlDsa44(Box<mldsa44::SigningKey>),
    MlDsa65(Box<mldsa65::SigningKey>),
    MlDsa87(Box<mldsa87::SigningKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128s(Box<shake128s::SigningKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128f(Box<shake128f::SigningKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192s(Box<shake192s::SigningKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192f(Box<shake192f::SigningKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256s(Box<shake256s::SigningKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256f(Box<shake256f::SigningKey>),
}

/// The typed primitive key behind a [`VerifyingKey`] (22 to 68 KB for
/// ML-DSA, 32 to 64 bytes for SLH-DSA; boxed).
#[cfg(not(feature = "aws-lc"))]
#[derive(Clone)]
enum VerifyingInner {
    MlDsa44(Box<mldsa44::VerifyingKey>),
    MlDsa65(Box<mldsa65::VerifyingKey>),
    MlDsa87(Box<mldsa87::VerifyingKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128s(Box<shake128s::VerifyingKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128f(Box<shake128f::VerifyingKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192s(Box<shake192s::VerifyingKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192f(Box<shake192f::VerifyingKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256s(Box<shake256s::VerifyingKey>),
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256f(Box<shake256f::VerifyingKey>),
}

/// Runs `$body` with `$key` bound to the typed key of whichever parameter
/// set `$inner` holds. The second form takes one body for the ML-DSA keys
/// and another for the SLH-DSA keys, for operations whose types differ.
#[cfg(not(feature = "aws-lc"))]
macro_rules! with_signing_key {
    ($inner:expr, |$key:ident| $body:expr) => {
        with_signing_key!($inner, ml_dsa | $key | $body, slh_dsa | $key | $body)
    };
    ($inner:expr, ml_dsa |$ml:ident| $ml_body:expr, slh_dsa |$slh:ident| $slh_body:expr) => {
        match $inner {
            SigningInner::MlDsa44($ml) => $ml_body,
            SigningInner::MlDsa65($ml) => $ml_body,
            SigningInner::MlDsa87($ml) => $ml_body,
            #[cfg(feature = "slh-dsa")]
            SigningInner::SlhDsaShake128s($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            SigningInner::SlhDsaShake128f($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            SigningInner::SlhDsaShake192s($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            SigningInner::SlhDsaShake192f($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            SigningInner::SlhDsaShake256s($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            SigningInner::SlhDsaShake256f($slh) => $slh_body,
        }
    };
}

/// As [`with_signing_key`], for verifying keys.
#[cfg(not(feature = "aws-lc"))]
macro_rules! with_verifying_key {
    ($inner:expr, |$key:ident| $body:expr) => {
        with_verifying_key!($inner, ml_dsa | $key | $body, slh_dsa | $key | $body)
    };
    ($inner:expr, ml_dsa |$ml:ident| $ml_body:expr, slh_dsa |$slh:ident| $slh_body:expr) => {
        match $inner {
            VerifyingInner::MlDsa44($ml) => $ml_body,
            VerifyingInner::MlDsa65($ml) => $ml_body,
            VerifyingInner::MlDsa87($ml) => $ml_body,
            #[cfg(feature = "slh-dsa")]
            VerifyingInner::SlhDsaShake128s($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            VerifyingInner::SlhDsaShake128f($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            VerifyingInner::SlhDsaShake192s($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            VerifyingInner::SlhDsaShake192f($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            VerifyingInner::SlhDsaShake256s($slh) => $slh_body,
            #[cfg(feature = "slh-dsa")]
            VerifyingInner::SlhDsaShake256f($slh) => $slh_body,
        }
    };
}

/// The SLH-DSA primitive's description of `prehash`: the same twelve
/// functions, with the same object identifiers (FIPS 205, Section 10.2.2).
#[cfg(all(feature = "slh-dsa", not(feature = "aws-lc")))]
fn slh_prehash(prehash: PreHash) -> Result<latticegate_slhdsa::PreHash, Error> {
    use latticegate_slhdsa::PreHash as Slh;
    Ok(match prehash {
        PreHash::Sha2_224 => Slh::Sha2_224,
        PreHash::Sha2_256 => Slh::Sha2_256,
        PreHash::Sha2_384 => Slh::Sha2_384,
        PreHash::Sha2_512 => Slh::Sha2_512,
        PreHash::Sha2_512_224 => Slh::Sha2_512_224,
        PreHash::Sha2_512_256 => Slh::Sha2_512_256,
        PreHash::Sha3_224 => Slh::Sha3_224,
        PreHash::Sha3_256 => Slh::Sha3_256,
        PreHash::Sha3_384 => Slh::Sha3_384,
        PreHash::Sha3_512 => Slh::Sha3_512,
        PreHash::Shake128 => Slh::Shake128,
        PreHash::Shake256 => Slh::Shake256,
        // A function a later version of the ML-DSA crate adds: not one the
        // SLH-DSA primitive knows, so it is refused.
        _ => {
            return Err(Error::UnsupportedEncoding {
                reason: "this pre-hash function is not available for SLH-DSA; use SHA2-512, \
                         SHA3-512 or SHAKE256",
            });
        }
    })
}

/// Fails with [`Error::OperationNotSupported`] for an SLH-DSA key asked for
/// an ML-DSA-only operation.
#[cfg(all(feature = "slh-dsa", not(feature = "aws-lc")))]
fn no_external_mu<T>(algorithm: SignatureAlgorithm) -> Result<T, Error> {
    Err(Error::OperationNotSupported {
        algorithm: algorithm.name(),
        operation: "an external message representative (μ); FIPS 205 defines none",
    })
}

#[cfg(not(feature = "aws-lc"))]
impl SigningInner {
    /// FIPS 204, Algorithm 1 or FIPS 205, Algorithm 21, with randomness
    /// from the operating system.
    fn generate(algorithm: SignatureAlgorithm) -> Result<Self, Error> {
        Self::generate_with_rng(algorithm, &mut SystemRandom)
    }

    fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: SignatureAlgorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        Ok(match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                Self::MlDsa44(boxed::<_, { key_scrub_words::<mldsa44::SigningKey>() }>(
                    || Ok(mldsa44::SigningKey::generate(rng)?),
                )?)
            }
            SignatureAlgorithm::MlDsa65 => {
                Self::MlDsa65(boxed::<_, { key_scrub_words::<mldsa65::SigningKey>() }>(
                    || Ok(mldsa65::SigningKey::generate(rng)?),
                )?)
            }
            SignatureAlgorithm::MlDsa87 => {
                Self::MlDsa87(boxed::<_, { key_scrub_words::<mldsa87::SigningKey>() }>(
                    || Ok(mldsa87::SigningKey::generate(rng)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake128s => {
                Self::SlhDsaShake128s(boxed::<_, { key_scrub_words::<shake128s::SigningKey>() }>(
                    || Ok(shake128s::SigningKey::generate(rng)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake128f => {
                Self::SlhDsaShake128f(boxed::<_, { key_scrub_words::<shake128f::SigningKey>() }>(
                    || Ok(shake128f::SigningKey::generate(rng)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake192s => {
                Self::SlhDsaShake192s(boxed::<_, { key_scrub_words::<shake192s::SigningKey>() }>(
                    || Ok(shake192s::SigningKey::generate(rng)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake192f => {
                Self::SlhDsaShake192f(boxed::<_, { key_scrub_words::<shake192f::SigningKey>() }>(
                    || Ok(shake192f::SigningKey::generate(rng)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                Self::SlhDsaShake256s(boxed::<_, { key_scrub_words::<shake256s::SigningKey>() }>(
                    || Ok(shake256s::SigningKey::generate(rng)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256f => {
                Self::SlhDsaShake256f(boxed::<_, { key_scrub_words::<shake256f::SigningKey>() }>(
                    || Ok(shake256f::SigningKey::generate(rng)?),
                )?)
            }
        })
    }

    /// `seed` has the length of `algorithm` (checked by the caller).
    fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "slh-dsa")]
        if algorithm.is_slh_dsa() {
            return Self::from_slh_dsa_seed(algorithm, seed);
        }
        let seed: &[u8; latticegate_mldsa::SEED_LEN] =
            seed.try_into().map_err(|_| Error::InvalidLength {
                what: "ML-DSA seed",
                expected: latticegate_mldsa::SEED_LEN,
                actual: seed.len(),
            })?;
        Ok(match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                Self::MlDsa44(boxed::<_, { key_scrub_words::<mldsa44::SigningKey>() }>(
                    || Ok(mldsa44::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::MlDsa65 => {
                Self::MlDsa65(boxed::<_, { key_scrub_words::<mldsa65::SigningKey>() }>(
                    || Ok(mldsa65::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::MlDsa87 => {
                Self::MlDsa87(boxed::<_, { key_scrub_words::<mldsa87::SigningKey>() }>(
                    || Ok(mldsa87::SigningKey::from_seed(seed)),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            _ => unreachable!("SLH-DSA seeds are handled above"),
        })
    }

    /// [`SigningInner::from_seed`] for an SLH-DSA parameter set; `seed` has
    /// the length of the set.
    #[cfg(feature = "slh-dsa")]
    fn from_slh_dsa_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        let length = |_| Error::InvalidLength {
            what: "SLH-DSA seed",
            expected: algorithm.seed_len(),
            actual: seed.len(),
        };
        Ok(match algorithm {
            SignatureAlgorithm::SlhDsaShake128s => {
                let seed: &[u8; shake128s::SEED_LEN] = seed.try_into().map_err(length)?;
                Self::SlhDsaShake128s(boxed::<_, { key_scrub_words::<shake128s::SigningKey>() }>(
                    || Ok(shake128s::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::SlhDsaShake128f => {
                let seed: &[u8; shake128f::SEED_LEN] = seed.try_into().map_err(length)?;
                Self::SlhDsaShake128f(boxed::<_, { key_scrub_words::<shake128f::SigningKey>() }>(
                    || Ok(shake128f::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::SlhDsaShake192s => {
                let seed: &[u8; shake192s::SEED_LEN] = seed.try_into().map_err(length)?;
                Self::SlhDsaShake192s(boxed::<_, { key_scrub_words::<shake192s::SigningKey>() }>(
                    || Ok(shake192s::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::SlhDsaShake192f => {
                let seed: &[u8; shake192f::SEED_LEN] = seed.try_into().map_err(length)?;
                Self::SlhDsaShake192f(boxed::<_, { key_scrub_words::<shake192f::SigningKey>() }>(
                    || Ok(shake192f::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::SlhDsaShake256s => {
                let seed: &[u8; shake256s::SEED_LEN] = seed.try_into().map_err(length)?;
                Self::SlhDsaShake256s(boxed::<_, { key_scrub_words::<shake256s::SigningKey>() }>(
                    || Ok(shake256s::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::SlhDsaShake256f => {
                let seed: &[u8; shake256f::SEED_LEN] = seed.try_into().map_err(length)?;
                Self::SlhDsaShake256f(boxed::<_, { key_scrub_words::<shake256f::SigningKey>() }>(
                    || Ok(shake256f::SigningKey::from_seed(seed)),
                )?)
            }
            _ => unreachable!("ML-DSA seeds are handled by from_seed"),
        })
    }

    /// `bytes` has the expanded length of `algorithm` (checked by the
    /// caller).
    fn from_expanded_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        Ok(match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                Self::MlDsa44(boxed::<_, { key_scrub_words::<mldsa44::SigningKey>() }>(
                    || Ok(mldsa44::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            SignatureAlgorithm::MlDsa65 => {
                Self::MlDsa65(boxed::<_, { key_scrub_words::<mldsa65::SigningKey>() }>(
                    || Ok(mldsa65::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            SignatureAlgorithm::MlDsa87 => {
                Self::MlDsa87(boxed::<_, { key_scrub_words::<mldsa87::SigningKey>() }>(
                    || Ok(mldsa87::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake128s => {
                Self::SlhDsaShake128s(boxed::<_, { key_scrub_words::<shake128s::SigningKey>() }>(
                    || Ok(shake128s::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake128f => {
                Self::SlhDsaShake128f(boxed::<_, { key_scrub_words::<shake128f::SigningKey>() }>(
                    || Ok(shake128f::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake192s => {
                Self::SlhDsaShake192s(boxed::<_, { key_scrub_words::<shake192s::SigningKey>() }>(
                    || Ok(shake192s::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake192f => {
                Self::SlhDsaShake192f(boxed::<_, { key_scrub_words::<shake192f::SigningKey>() }>(
                    || Ok(shake192f::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                Self::SlhDsaShake256s(boxed::<_, { key_scrub_words::<shake256s::SigningKey>() }>(
                    || Ok(shake256s::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256f => {
                Self::SlhDsaShake256f(boxed::<_, { key_scrub_words::<shake256f::SigningKey>() }>(
                    || Ok(shake256f::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s(_) => SignatureAlgorithm::SlhDsaShake128s,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f(_) => SignatureAlgorithm::SlhDsaShake128f,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s(_) => SignatureAlgorithm::SlhDsaShake192s,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f(_) => SignatureAlgorithm::SlhDsaShake192f,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s(_) => SignatureAlgorithm::SlhDsaShake256s,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f(_) => SignatureAlgorithm::SlhDsaShake256f,
        }
    }

    fn to_seed(&self) -> Result<SecretBytes, Error> {
        with_signing_key!(
            self,
            ml_dsa | key | {
                key.to_seed()
                    .map(|seed| SecretBytes::copy_from(&seed[..]))
                    .ok_or(Error::SeedUnavailable)
            },
            slh_dsa | key | Ok(SecretBytes::copy_from(&key.to_seed()[..]))
        )
    }

    fn to_expanded_bytes(&self) -> Result<SecretBytes, Error> {
        with_signing_key!(self, |key| Ok(SecretBytes::copy_from(
            &key.to_expanded_bytes()[..]
        )))
    }

    fn verifying_key(&self) -> VerifyingInner {
        match self {
            Self::MlDsa44(key) => VerifyingInner::MlDsa44(Box::new(key.verifying_key())),
            Self::MlDsa65(key) => VerifyingInner::MlDsa65(Box::new(key.verifying_key())),
            Self::MlDsa87(key) => VerifyingInner::MlDsa87(Box::new(key.verifying_key())),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s(key) => {
                VerifyingInner::SlhDsaShake128s(Box::new(key.verifying_key()))
            }
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f(key) => {
                VerifyingInner::SlhDsaShake128f(Box::new(key.verifying_key()))
            }
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s(key) => {
                VerifyingInner::SlhDsaShake192s(Box::new(key.verifying_key()))
            }
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f(key) => {
                VerifyingInner::SlhDsaShake192f(Box::new(key.verifying_key()))
            }
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s(key) => {
                VerifyingInner::SlhDsaShake256s(Box::new(key.verifying_key()))
            }
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f(key) => {
                VerifyingInner::SlhDsaShake256f(Box::new(key.verifying_key()))
            }
        }
    }

    fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with_rng(&mut SystemRandom, message, context)
    }

    fn sign_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        with_signing_key!(self, |key| Ok(key.sign(rng, message, context)?.to_vec()))
    }

    fn sign_prehashed(
        &self,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.sign_prehashed_with_rng(&mut SystemRandom, prehash, digest, context)
    }

    /// `prehash` is strong enough and `digest` has its length (checked by
    /// the caller). The primitives check the strength again; their refusal
    /// is the caller's error ([`PreHashRefusal`]).
    fn sign_prehashed_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let algorithm = self.algorithm();
        with_signing_key!(
            self,
            ml_dsa
                | key
                | key
                    .sign_prehashed(rng, prehash, digest, context)
                    .map(|signature| signature.to_vec())
                    .map_err(|error| error.signing_error(algorithm)),
            slh_dsa
                | key
                | key
                    .sign_prehashed(rng, slh_prehash(prehash)?, digest, context)
                    .map(|signature| signature.to_vec())
                    .map_err(|error| error.signing_error(algorithm))
        )
    }

    fn sign_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
        self.sign_mu_with_rng(&mut SystemRandom, mu)
    }

    fn sign_mu_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        mu: &[u8; 64],
    ) -> Result<Vec<u8>, Error> {
        with_signing_key!(
            self,
            ml_dsa | key | Ok(key.sign_mu(rng, mu)?.to_vec()),
            slh_dsa | _key | no_external_mu(self.algorithm())
        )
    }
}

#[cfg(not(feature = "aws-lc"))]
impl VerifyingInner {
    /// `bytes` has the length of `algorithm` (checked by the caller).
    fn from_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        Ok(match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                Self::MlDsa44(Box::new(mldsa44::VerifyingKey::from_bytes(bytes)?))
            }
            SignatureAlgorithm::MlDsa65 => {
                Self::MlDsa65(Box::new(mldsa65::VerifyingKey::from_bytes(bytes)?))
            }
            SignatureAlgorithm::MlDsa87 => {
                Self::MlDsa87(Box::new(mldsa87::VerifyingKey::from_bytes(bytes)?))
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake128s => {
                Self::SlhDsaShake128s(Box::new(shake128s::VerifyingKey::from_bytes(bytes)?))
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake128f => {
                Self::SlhDsaShake128f(Box::new(shake128f::VerifyingKey::from_bytes(bytes)?))
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake192s => {
                Self::SlhDsaShake192s(Box::new(shake192s::VerifyingKey::from_bytes(bytes)?))
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake192f => {
                Self::SlhDsaShake192f(Box::new(shake192f::VerifyingKey::from_bytes(bytes)?))
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                Self::SlhDsaShake256s(Box::new(shake256s::VerifyingKey::from_bytes(bytes)?))
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256f => {
                Self::SlhDsaShake256f(Box::new(shake256f::VerifyingKey::from_bytes(bytes)?))
            }
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s(_) => SignatureAlgorithm::SlhDsaShake128s,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f(_) => SignatureAlgorithm::SlhDsaShake128f,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s(_) => SignatureAlgorithm::SlhDsaShake192s,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f(_) => SignatureAlgorithm::SlhDsaShake192f,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s(_) => SignatureAlgorithm::SlhDsaShake256s,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f(_) => SignatureAlgorithm::SlhDsaShake256f,
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        with_verifying_key!(self, |key| key.to_bytes().to_vec())
    }

    fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
        with_verifying_key!(self, |key| key
            .verify(message, context, signature)
            .map_err(|_| Error::InvalidSignature))
    }

    /// As [`SigningInner::sign_prehashed_with_rng`]: a weak `prehash` is
    /// refused by the caller first, and the primitives' refusal is the same
    /// error.
    fn verify_prehashed(
        &self,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let algorithm = self.algorithm();
        with_verifying_key!(
            self,
            ml_dsa
                | key
                | key
                    .verify_prehashed(prehash, digest, context, signature)
                    .map_err(|error| error.verifying_error(algorithm)),
            slh_dsa
                | key
                | key
                    .verify_prehashed(slh_prehash(prehash)?, digest, context, signature)
                    .map_err(|error| error.verifying_error(algorithm))
        )
    }

    fn verify_mu(&self, mu: &[u8; 64], signature: &[u8]) -> Result<(), Error> {
        with_verifying_key!(
            self,
            ml_dsa
                | key
                | key
                    .verify_mu(mu, signature)
                    .map_err(|_| Error::InvalidSignature),
            slh_dsa | _key | no_external_mu(self.algorithm())
        )
    }

    fn mu_hasher(&self, context: &[u8]) -> Result<MuHasher, Error> {
        with_verifying_key!(
            self,
            ml_dsa | key | Ok(key.mu_hasher(context)?),
            slh_dsa | _key | no_external_mu(self.algorithm())
        )
    }
}

/// A signing (private) key of a parameter set chosen at run time: ML-DSA,
/// or SLH-DSA with the `slh-dsa` feature.
///
/// Secret. Zeroized on drop; no `Clone`, no `PartialEq`, and `Debug` shows
/// only the algorithm. The private key is its seed
/// ([`SigningKey::to_seed`]: 32 bytes for ML-DSA, 3n for SLH-DSA); store the
/// algorithm with it, because the same seed gives an unrelated key under
/// another parameter set.
///
/// With the `aws-lc` feature the key lives in AWS-LC (decision record
/// 0016): the seed is the same, so is the verifying key it gives, and the
/// signatures verify under either backend. What AWS-LC cannot do exactly as
/// documented here is refused with [`Error::NotSupportedByBackend`]: a
/// non-empty context, HashML-DSA, external μ, caller-supplied signing
/// randomness, and SLH-DSA.
pub struct SigningKey {
    inner: SigningInner,
}

impl SigningKey {
    /// Generates a new key pair with randomness from the operating system:
    /// FIPS 204, Algorithm 1, or FIPS 205, Algorithm 21, followed by a
    /// pairwise-consistency test (for SLH-DSA the minimal one FIPS 140-3
    /// IG 10.3.A permits, which detects memory faults only).
    ///
    /// With the `aws-lc` feature the seed is drawn from the operating
    /// system here, as with the first-party backend, AWS-LC derives the key
    /// pair from it (FIPS 204, Algorithm 6), and this crate runs the
    /// pairwise-consistency test (AWS-LC compiles its own only into its FIPS
    /// build). The first key of a process also runs the backend's self-test
    /// ([`crate::backend::Backend::self_test_failures`]).
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if the operating system's generator fails,
    /// [`Error::PairwiseConsistency`] if the new key fails its self-test;
    /// with the `aws-lc` feature, [`Error::NotSupportedByBackend`] for
    /// SLH-DSA.
    pub fn generate(algorithm: SignatureAlgorithm) -> Result<Self, Error> {
        Ok(Self {
            inner: SigningInner::generate(algorithm)?,
        })
    }

    /// Like [`SigningKey::generate`], with randomness from `rng`.
    ///
    /// FIPS 204, Section 3.6.1 requires an approved random bit generator of
    /// at least 128 (ML-DSA-44), 192 (ML-DSA-65) or 256 (ML-DSA-87) bits of
    /// security strength; FIPS 205, Section 3.1, one of at least 8n bits
    /// (128, 192 or 256 for SLH-DSA). A predictable `rng` gives a
    /// predictable key.
    ///
    /// With the `aws-lc` feature, the 32-byte seed ξ is drawn from `rng` and
    /// AWS-LC derives the key pair from it (FIPS 204, Algorithm 6), so the
    /// same `rng` output gives the same key under either backend.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::generate`].
    pub fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: SignatureAlgorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: SigningInner::generate_with_rng(algorithm, rng)?,
        })
    }

    /// Re-creates a key pair from its seed, as stored by
    /// [`SigningKey::to_seed`]: the 32-byte ξ of ML-DSA (FIPS 204,
    /// Algorithm 6, ML-DSA.KeyGen_internal), or the 3n-byte SK.seed ‖ SK.prf
    /// ‖ PK.seed of SLH-DSA (FIPS 205, Algorithm 18, slh_keygen_internal).
    ///
    /// The seed must come from [`SigningKey::generate`] or another approved
    /// random bit generator; this is not a key-derivation function, and a
    /// predictable seed gives a predictable key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `seed` is exactly
    /// [`SignatureAlgorithm::seed_len`] bytes; with the `aws-lc` feature,
    /// [`Error::NotSupportedByBackend`] for SLH-DSA.
    pub fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        if seed.len() != algorithm.seed_len() {
            return Err(Error::InvalidLength {
                what: if algorithm.is_slh_dsa() {
                    "SLH-DSA seed"
                } else {
                    "ML-DSA seed"
                },
                expected: algorithm.seed_len(),
                actual: seed.len(),
            });
        }
        Ok(Self {
            inner: SigningInner::from_seed(algorithm, seed)?,
        })
    }

    /// Imports a private key in its expanded encoding, for
    /// interoperability with systems that do not keep seeds.
    ///
    /// ML-DSA (FIPS 204, Algorithm 25, skDecode): the import validates
    /// everything the encoding allows: the length, the coefficient ranges of
    /// s1 and s2, and that t0 and tr agree with ρ, s1 and s2 (which catches
    /// both inconsistent keys of RFC 9881, Appendix C.4). A key imported
    /// this way has no seed: [`SigningKey::to_seed`] and the PKCS#8 export
    /// fail for it. The signing seed K inside the encoding cannot be
    /// checked. With the `aws-lc` feature AWS-LC makes the same checks.
    ///
    /// SLH-DSA (the 4n-byte private key of FIPS 205, Section 9.1): the
    /// import recomputes PK.root from SK.seed and PK.seed and refuses a key
    /// whose PK.root differs (FIPS 205, Section 3.1). SK.prf cannot be
    /// checked: a key with a corrupted SK.prf is accepted, keeps its
    /// verifying key and still signs validly, with a different randomizer.
    /// The encoding begins with the seed, so the key keeps it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong length, [`Error::InvalidPrivateKey`]
    /// if validation fails; with the `aws-lc` feature,
    /// [`Error::NotSupportedByBackend`] for SLH-DSA.
    pub fn from_expanded_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != algorithm.expanded_signing_key_len() {
            return Err(Error::InvalidLength {
                what: if algorithm.is_slh_dsa() {
                    "SLH-DSA private key"
                } else {
                    "ML-DSA expanded private key"
                },
                expected: algorithm.expanded_signing_key_len(),
                actual: bytes.len(),
            });
        }
        Ok(Self {
            inner: SigningInner::from_expanded_bytes(algorithm, bytes)?,
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }

    /// The seed: the canonical, recommended form of the private key, 32
    /// bytes (ξ) for ML-DSA and 3n bytes (SK.seed ‖ SK.prf ‖ PK.seed) for
    /// SLH-DSA. Store it together with [`SigningKey::algorithm`].
    ///
    /// # Errors
    ///
    /// [`Error::SeedUnavailable`] if an ML-DSA key was imported in expanded
    /// form. An SLH-DSA key always has its seed.
    pub fn to_seed(&self) -> Result<SecretBytes, Error> {
        self.inner.to_seed()
    }

    /// The expanded private-key encoding: FIPS 204, Algorithm 24, for the
    /// "both" consistency check of RFC 9881 (crate-internal: ML-DSA keys are
    /// exported as seeds only); the 4n-byte FIPS 205 private key, which
    /// RFC 9909 puts in PKCS#8.
    pub(crate) fn to_expanded_bytes(&self) -> Result<SecretBytes, Error> {
        self.inner.to_expanded_bytes()
    }

    /// The matching verifying (public) key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// Signs `message` with pure ML-DSA (FIPS 204, Algorithm 2) or pure
    /// SLH-DSA (FIPS 205, Algorithm 22), hedged: fresh randomness from the
    /// operating system goes into every signature, so signing the same
    /// message twice gives two different, equally valid signatures. With
    /// the `aws-lc` feature AWS-LC signs, hedged, with randomness from its
    /// own generator.
    ///
    /// `context` is the context string of FIPS 204 and FIPS 205, at most 255
    /// bytes. Pass `b""` unless your protocol defines one: JOSE (RFC 9964),
    /// X.509 (RFC 9881, RFC 9909) and TLS all use the empty context, and a
    /// signature made with one context verifies under no other.
    ///
    /// An SLH-DSA signature takes 25 to 83 ms with the "f" sets and half a
    /// second to a second with the "s" sets
    /// ([`SignatureAlgorithm::is_slow_signer`]), and needs at least 40 KiB
    /// plus twice [`SignatureAlgorithm::signature_len`] of stack.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`], [`Error::RandomSource`]; with the `aws-lc`
    /// feature, [`Error::NotSupportedByBackend`] for a non-empty `context`.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        self.inner.sign(message, context)
    }

    /// Like [`SigningKey::sign`], with the per-signature randomness drawn
    /// from `rng`. A constant `rng` makes signing deterministic, which
    /// FIPS 204 Section 3.4 advises against where side channels matter.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign`]. With the `aws-lc` feature always
    /// [`Error::NotSupportedByBackend`]: AWS-LC draws the per-signature
    /// randomness itself and cannot take it from `rng`; use
    /// [`SigningKey::sign`].
    pub fn sign_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.inner.sign_with_rng(rng, message, context)
    }

    /// Signs a digest computed by the caller: HashML-DSA (FIPS 204,
    /// Algorithm 4) or HashSLH-DSA (FIPS 205, Algorithm 23), hedged.
    ///
    /// Prefer [`SigningKey::sign`]: FIPS 204 and FIPS 205 prefer the pure
    /// variants, and RFC 9881 forbids HashML-DSA in X.509. Use one key for
    /// one of the two only. `digest` must be `prehash`'s output for the
    /// message.
    ///
    /// This refuses pre-hash functions weaker than the parameter set
    /// ([`SignatureAlgorithm::lambda`]), as `latticegate-mldsa` and
    /// `latticegate-slhdsa` do, with one error, [`Error::WeakPreHash`], for
    /// both families under either backend. FIPS 204, Section 5.4: the
    /// digest "needs to be generated using" a function with at least λ
    /// bits of collision and second-preimage strength, so SHA-256 and
    /// SHAKE128 are enough for ML-DSA-44 only, SHA-384 for ML-DSA-44 and
    /// -65; ML-DSA-87 needs SHA-512, SHA3-512 or SHAKE256. FIPS 205,
    /// Section 10.2: at least 8n bits, so SHA-256 and SHAKE128 for the 128
    /// sets only, SHA-384 for the 128 and 192 sets, and SHA-512, SHA3-512 or
    /// SHAKE256 for every set.
    ///
    /// # Errors
    ///
    /// In this order, under either backend and as the primitives do (ADR
    /// 0018): [`Error::ContextTooLong`], [`Error::WeakPreHash`],
    /// [`Error::InvalidLength`] if `digest` has the wrong length for
    /// `prehash`; then [`Error::RandomSource`], or with the `aws-lc`
    /// feature [`Error::NotSupportedByBackend`] (aws-lc-rs has no
    /// HashML-DSA).
    pub fn sign_prehashed(
        &self,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check_prehashed(prehash, digest, context)?;
        self.inner.sign_prehashed(prehash, digest, context)
    }

    /// Like [`SigningKey::sign_prehashed`], with randomness from `rng`.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign_prehashed`].
    pub fn sign_prehashed_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check_prehashed(prehash, digest, context)?;
        self.inner
            .sign_prehashed_with_rng(rng, prehash, digest, context)
    }

    /// The checks of [`SigningKey::sign_prehashed`] that come before any
    /// signing, in the order of the primitives (ADR 0018), so that an input
    /// with several faults gets the same error under either backend: the
    /// length of `context` (FIPS 204, Algorithm 4, line 1; FIPS 205,
    /// Algorithm 23, line 1), the strength of `prehash`, the length of
    /// `digest`.
    fn check_prehashed(
        &self,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<(), Error> {
        if context.len() > 255 {
            return Err(Error::ContextTooLong);
        }
        self.algorithm().check_prehash(prehash)?;
        if digest.len() != prehash.digest_len() {
            return Err(Error::InvalidLength {
                what: "pre-hash digest",
                expected: prehash.digest_len(),
                actual: digest.len(),
            });
        }
        Ok(())
    }

    /// Signs an externally computed message representative μ (FIPS 204,
    /// Algorithm 7 from line 7; the "external μ" interface of the NIST FAQ
    /// of 2025-03-19), hedged. ML-DSA only: SLH-DSA has no message
    /// representative that can be computed apart from the signer.
    ///
    /// Compute μ with [`VerifyingKey::mu_hasher`] of this key. μ is opaque:
    /// this function cannot check how it was formed, and signs whatever it
    /// is given. A service that signs μ values on request must authorise
    /// them itself.
    ///
    /// # Errors
    ///
    /// [`Error::OperationNotSupported`] for an SLH-DSA key,
    /// [`Error::RandomSource`]; with the `aws-lc` feature,
    /// [`Error::NotSupportedByBackend`] (aws-lc-rs has no external-μ
    /// signing).
    pub fn sign_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
        self.inner.sign_mu(mu)
    }

    /// Like [`SigningKey::sign_mu`], with randomness from `rng`.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign_mu`].
    pub fn sign_mu_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        mu: &[u8; 64],
    ) -> Result<Vec<u8>, Error> {
        self.inner.sign_mu_with_rng(rng, mu)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey {{ algorithm: {}, .. }}", self.algorithm())
    }
}

/// A verifying (public) key of a parameter set chosen at run time: ML-DSA,
/// or SLH-DSA with the `slh-dsa` feature.
///
/// Public. `Clone`, and `==` compares the algorithm and the encoded key.
#[derive(Clone)]
pub struct VerifyingKey {
    inner: VerifyingInner,
}

impl VerifyingKey {
    /// Decodes a public key (FIPS 204, Algorithm 23; for SLH-DSA, PK.seed ‖
    /// PK.root, FIPS 205, Figure 16). Every byte string of the right length
    /// is a valid public key; the length is the only check FIPS 204 and
    /// FIPS 205 (Section 3.1) define.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` has exactly
    /// [`SignatureAlgorithm::verifying_key_len`] bytes; with the `aws-lc`
    /// feature, [`Error::NotSupportedByBackend`] for SLH-DSA.
    pub fn from_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != algorithm.verifying_key_len() {
            return Err(Error::InvalidLength {
                what: if algorithm.is_slh_dsa() {
                    "SLH-DSA verifying key"
                } else {
                    "ML-DSA verifying key"
                },
                expected: algorithm.verifying_key_len(),
                actual: bytes.len(),
            });
        }
        Ok(Self {
            inner: VerifyingInner::from_bytes(algorithm, bytes)?,
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }

    /// The encoded public key (FIPS 204, Algorithm 22; FIPS 205, PK.seed ‖
    /// PK.root): the raw bytes that go into a SubjectPublicKeyInfo or, for
    /// ML-DSA, a JWK `pub` member.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes()
    }

    /// Verifies a pure ML-DSA signature (FIPS 204, Algorithm 3) or a pure
    /// SLH-DSA signature (FIPS 205, Algorithm 24) on `message` with context
    /// string `context`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] for every failure: a wrong signature, a
    /// signature of the wrong length or encoding, or a context longer than
    /// 255 bytes. With the `aws-lc` feature, [`Error::NotSupportedByBackend`]
    /// for a non-empty `context` of at most 255 bytes: aws-lc-rs verifies
    /// with the empty context only.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.inner.verify(message, context, signature)
    }

    /// Verifies a HashML-DSA signature (FIPS 204, Algorithm 5) or a
    /// HashSLH-DSA signature (FIPS 205, Algorithm 25) on a digest computed by
    /// the caller with `prehash`.
    ///
    /// # Errors
    ///
    /// In this order, under either backend and as the primitives do (ADR
    /// 0018): [`Error::InvalidSignature`] for a context over 255 bytes (FIPS
    /// 204, Algorithm 5, and FIPS 205, Algorithm 25, line 1: return false);
    /// [`Error::WeakPreHash`] if `prehash` is weaker than the parameter set
    /// requires (see [`SigningKey::sign_prehashed`]); then
    /// [`Error::InvalidSignature`] for every other failure, or with the
    /// `aws-lc` feature [`Error::NotSupportedByBackend`].
    pub fn verify_prehashed(
        &self,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        // The context first, then the strength: the order of the primitives.
        if context.len() > 255 {
            return Err(Error::InvalidSignature);
        }
        self.algorithm().check_prehash(prehash)?;
        self.inner
            .verify_prehashed(prehash, digest, context, signature)
    }

    /// Verifies a signature against an externally computed message
    /// representative μ (FIPS 204, Algorithm 8 from line 8). ML-DSA only.
    ///
    /// # Errors
    ///
    /// [`Error::OperationNotSupported`] for an SLH-DSA key;
    /// [`Error::InvalidSignature`] for every other failure. With the
    /// `aws-lc` feature, [`Error::NotSupportedByBackend`].
    pub fn verify_mu(&self, mu: &[u8; 64], signature: &[u8]) -> Result<(), Error> {
        self.inner.verify_mu(mu, signature)
    }

    /// Starts a streaming computation of μ for pure ML-DSA under this key
    /// and `context`; feed the message with `update`, then pass `finalize()`
    /// to [`SigningKey::sign_mu`] or [`VerifyingKey::verify_mu`]. ML-DSA
    /// only.
    ///
    /// μ is a hash of public values (FIPS 204, Algorithm 7, line 6), so it
    /// is computed by `latticegate-mldsa` under either backend, for a
    /// signer that accepts μ (decision record 0016).
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`]; [`Error::OperationNotSupported`] for an
    /// SLH-DSA key.
    pub fn mu_hasher(&self, context: &[u8]) -> Result<MuHasher, Error> {
        self.inner.mu_hasher(context)
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for VerifyingKey {}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.to_bytes();
        let label = if self.algorithm().is_slh_dsa() {
            "pk_seed"
        } else {
            "rho"
        };
        write!(
            f,
            "VerifyingKey {{ algorithm: {}, {label}: ",
            self.algorithm()
        )?;
        for byte in &bytes[..8] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…, .. }")
    }
}
