//! The single error type of this crate.

use core::fmt;

/// Everything that can go wrong in this crate.
///
/// Each variant's message says what was wrong and, where there is one, what
/// to do about it. No variant carries secret data; [`Error::UnknownAlgorithm`]
/// carries (a truncated copy of) the name the caller passed in.
///
/// Matching on this enum is fine, but it is `#[non_exhaustive]`: new
/// variants may be added in minor releases.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The algorithm name is not one this crate knows.
    UnknownAlgorithm {
        /// The name that was passed in (truncated to 64 characters).
        name: String,
        /// A canonical name that differs from `name` only in case or
        /// punctuation, if there is one.
        did_you_mean: Option<&'static str>,
        /// The canonical names that are accepted in this build.
        expected: &'static str,
    },
    /// The algorithm exists but the Cargo feature that provides it is not
    /// enabled in this build.
    AlgorithmNotEnabled {
        /// The canonical name of the algorithm.
        algorithm: &'static str,
        /// The Cargo feature that enables it.
        feature: &'static str,
    },
    /// The name belongs to the other kind of algorithm (a key-encapsulation
    /// name where a signature algorithm was expected, or the reverse).
    WrongAlgorithmKind {
        /// The canonical name that was passed in.
        algorithm: &'static str,
        /// What was expected: `"signature"` or `"key-encapsulation"`.
        expected: &'static str,
    },
    /// An imported key belongs to a different algorithm or parameter set
    /// than the caller asked for (for example an ML-DSA-44 key where
    /// ML-DSA-87 is configured). The key was not loaded.
    UnexpectedAlgorithm {
        /// The canonical name the caller asked for.
        expected: &'static str,
        /// The canonical name the key carries.
        found: &'static str,
    },
    /// An input had the wrong length for the algorithm.
    InvalidLength {
        /// What the input was (for example `"ML-DSA-65 verifying key"`).
        what: &'static str,
        /// The length the algorithm requires, in bytes.
        expected: usize,
        /// The length that was passed in, in bytes.
        actual: usize,
    },
    /// An encapsulation (public) key failed validation: for ML-KEM, the
    /// modulus check of FIPS 203, Section 7.2. In TLS 1.3 the server aborts
    /// the handshake with an `illegal_parameter` alert (RFC 10024,
    /// Section 4.2).
    InvalidEncapsulationKey,
    /// A private key failed validation: out-of-range coefficients, a failed
    /// FIPS 203 Section 7.3 hash check, an inconsistency between the parts
    /// of an expanded key (for ML-KEM, a secret part that does not belong
    /// to its public part, which the import's relation check finds from
    /// the bytes alone), or a failed pairwise-consistency test on import.
    InvalidPrivateKey,
    /// A private key carried two representations that do not agree: the
    /// seed and the expanded key of a PKCS#8 `both` encoding (RFC 9881,
    /// Section 8.2; RFC 9935, Section 8), or a `publicKey` field that does
    /// not belong to the private key. The key was rejected, as the RFCs
    /// require. Also: an expanded ML-KEM key whose encapsulation key is not
    /// the one passed to `DecapsulationKey::from_expanded_bytes_expecting`.
    InconsistentPrivateKey,
    /// The signature did not verify. Every verification failure maps here,
    /// including malformed signatures and signatures of the wrong length,
    /// so that callers cannot distinguish (and leak) the reason.
    InvalidSignature,
    /// The context string is longer than 255 bytes (FIPS 204, Section 5.2).
    ContextTooLong,
    /// The pre-hash function is weaker than the parameter set requires: the
    /// digest "needs to be generated using" a function with at least λ
    /// (ML-DSA, FIPS 204, Section 5.4) or 8n (SLH-DSA, FIPS 205, Section
    /// 10.2) bits of collision and second-preimage strength. The one error
    /// for this, for both families, signing and verifying, under either
    /// backend.
    WeakPreHash {
        /// The parameter set.
        algorithm: &'static str,
        /// The minimum strength in bits (λ, or 8n for SLH-DSA).
        required_bits: u16,
    },
    /// The random source failed. Nothing was generated or signed; there is
    /// no fallback to weaker randomness.
    RandomSource,
    /// A newly generated key failed its pairwise-consistency test (FIPS
    /// 140-3 IG 10.3.A). This indicates a hardware or memory fault; the key
    /// was discarded.
    PairwiseConsistency,
    /// The key was imported in expanded form, which does not contain the
    /// seed; the seed cannot be recovered from it.
    SeedUnavailable,
    /// The algorithm defines no seed (or no private-key encoding at all):
    /// X25519MLKEM768 keys are ephemeral TLS 1.3 key shares.
    SeedNotDefined {
        /// The canonical name of the algorithm.
        algorithm: &'static str,
    },
    /// An X25519 computation produced the all-zero output, which RFC 10024
    /// (Section 4.3) and RFC 7748 (Section 6.1) require TLS to reject. In
    /// TLS 1.3 the handshake is aborted with `illegal_parameter`.
    NonContributoryX25519,
    /// The input is not a well-formed encoding (DER, PEM or Base64).
    InvalidEncoding {
        /// Which rule was broken.
        reason: &'static str,
    },
    /// The encoding is well-formed but uses a feature this crate does not
    /// support (for example an encrypted PKCS#8 key or PKCS#8 attributes).
    UnsupportedEncoding {
        /// What is not supported and what to do instead.
        reason: &'static str,
    },
    /// The algorithm has no encoding of the requested kind (for example,
    /// X25519MLKEM768 has no PKCS#8 or SubjectPublicKeyInfo form).
    NoEncoding {
        /// The canonical name of the algorithm.
        algorithm: &'static str,
        /// The encoding that was requested.
        encoding: &'static str,
    },
    /// The algorithm does not define the requested operation (for example,
    /// SLH-DSA has no external message representative μ).
    OperationNotSupported {
        /// The canonical name of the algorithm.
        algorithm: &'static str,
        /// What was asked for, and why it does not exist.
        operation: &'static str,
    },
    /// The backend this build selected cannot perform the operation exactly
    /// as this API defines it, and this crate does not substitute its own
    /// cryptography for the backend's (decision record 0016). With the
    /// `aws-lc` feature: a non-empty context string, HashML-DSA, external
    /// μ, caller-supplied signing or encapsulation randomness, ML-KEM keys
    /// from a seed, SLH-DSA and the hybrids. Nothing was computed.
    NotSupportedByBackend {
        /// The backend's name, as [`crate::backend::Backend::name`] gives
        /// it.
        backend: &'static str,
        /// The missing capability, and why the backend lacks it.
        capability: &'static str,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAlgorithm {
                name,
                did_you_mean,
                expected,
            } => {
                write!(f, "unknown algorithm {name:?}")?;
                if let Some(suggestion) = did_you_mean {
                    write!(f, "; did you mean {suggestion:?}? Names are exact")?;
                }
                write!(f, "; expected one of: {expected}")
            }
            Self::AlgorithmNotEnabled { algorithm, feature } => write!(
                f,
                "{algorithm} is not enabled in this build; enable the latticegate Cargo feature \
                 {feature:?}"
            ),
            Self::WrongAlgorithmKind {
                algorithm,
                expected,
            } => write!(
                f,
                "{algorithm} is not a {expected} algorithm; use the matching algorithm type \
                 (SignatureAlgorithm for ML-DSA, KemAlgorithm for ML-KEM and the hybrids)"
            ),
            Self::UnexpectedAlgorithm { expected, found } => write!(
                f,
                "the key is {found}, but {expected} was expected; load the key made for \
                 {expected}, or, if several algorithms are acceptable, import with the \
                 `*_any_algorithm` function and check `.algorithm()` against your allow-list"
            ),
            Self::InvalidLength {
                expected,
                actual,
                what,
            } => write!(
                f,
                "{what} must be exactly {expected} bytes, got {actual}; check that the input \
                 belongs to this algorithm and was not truncated or encoded twice"
            ),
            Self::InvalidEncapsulationKey => f.write_str(
                "encapsulation key failed validation (FIPS 203, Section 7.2 modulus check); \
                 the peer sent a malformed key",
            ),
            Self::InvalidPrivateKey => f.write_str(
                "private key failed validation; it is corrupt or not a key of this algorithm. \
                 Store private keys as seeds to avoid this class of error",
            ),
            Self::InconsistentPrivateKey => f.write_str(
                "private key rejected: its seed, expanded key or public key do not agree \
                 (RFC 9881 Section 8.2, RFC 9935 Section 8)",
            ),
            Self::InvalidSignature => f.write_str("signature verification failed"),
            Self::ContextTooLong => f.write_str(
                "context string is longer than 255 bytes (FIPS 204, Section 5.2; FIPS 205, \
                 Section 10.2)",
            ),
            Self::WeakPreHash {
                algorithm,
                required_bits,
            } => {
                let (section, pure) = if algorithm.starts_with("SLH-DSA") {
                    ("FIPS 205 Section 10.2", "SLH-DSA")
                } else {
                    ("FIPS 204 Section 5.4", "ML-DSA")
                };
                write!(
                    f,
                    "pre-hash function is too weak for {algorithm}: {section} needs at least \
                     {required_bits} bits of collision and second-preimage strength; use {}, \
                     or sign the message itself with pure {pure}",
                    adequate_prehash_functions(*required_bits)
                )
            }
            Self::RandomSource => f.write_str(
                "the random source failed; nothing was generated (there is no fallback)",
            ),
            Self::PairwiseConsistency => f.write_str(
                "new key failed its pairwise-consistency test, which indicates a hardware or \
                 memory fault; the key was discarded",
            ),
            Self::SeedUnavailable => f.write_str(
                "this key was imported in expanded form and has no seed; the seed cannot be \
                 recovered from an expanded key. Keep the original seed, or generate a new key",
            ),
            Self::SeedNotDefined { algorithm } => write!(
                f,
                "{algorithm} defines no seed or private-key encoding: its keys are ephemeral \
                 TLS 1.3 key shares. Generate a fresh key for every handshake"
            ),
            Self::NonContributoryX25519 => f.write_str(
                "X25519 produced the all-zero shared secret (RFC 7748 Section 6.1); the peer's \
                 key share is invalid and the exchange must be aborted",
            ),
            Self::InvalidEncoding { reason } => write!(f, "malformed encoding: {reason}"),
            Self::UnsupportedEncoding { reason } => write!(f, "unsupported encoding: {reason}"),
            Self::NoEncoding {
                algorithm,
                encoding,
            } => write!(f, "{algorithm} has no {encoding} encoding"),
            Self::OperationNotSupported {
                algorithm,
                operation,
            } => write!(
                f,
                "{algorithm} does not support {operation}; sign and verify the message itself \
                 with `sign` and `verify`"
            ),
            Self::NotSupportedByBackend {
                backend,
                capability,
            } => write!(
                f,
                "the {backend} backend of this build cannot do this: {capability}. Nothing was \
                 computed; build latticegate without the `{backend}` Cargo feature (the \
                 first-party backend) to use it"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The pre-hash functions with at least `required_bits` bits of collision
/// and second-preimage strength (`PreHash::security_strength`), for the
/// message of [`Error::WeakPreHash`]; `required_bits` is 128, 192 or 256.
fn adequate_prehash_functions(required_bits: u16) -> &'static str {
    match required_bits {
        0..=128 => {
            "SHA2-256, SHA2-384, SHA2-512, SHA2-512/256, SHA3-256, SHA3-384, SHA3-512, SHAKE128 \
             or SHAKE256"
        }
        129..=192 => "SHA2-384, SHA2-512, SHA3-384, SHA3-512 or SHAKE256",
        _ => "SHA2-512, SHA3-512 or SHAKE256",
    }
}

impl From<latticegate_rng::RandomError> for Error {
    fn from(_: latticegate_rng::RandomError) -> Self {
        Self::RandomSource
    }
}

impl From<latticegate_mlkem::Error> for Error {
    /// Maps the primitive's errors. Length errors are mapped by the callers,
    /// which know what the input was; this conversion is the fallback.
    fn from(error: latticegate_mlkem::Error) -> Self {
        match error {
            latticegate_mlkem::Error::RandomSource => Self::RandomSource,
            latticegate_mlkem::Error::InvalidEncapsulationKey => Self::InvalidEncapsulationKey,
            latticegate_mlkem::Error::PairwiseConsistency => Self::PairwiseConsistency,
            latticegate_mlkem::Error::EncapsulationKeyMismatch => Self::InconsistentPrivateKey,
            _ => Self::InvalidPrivateKey,
        }
    }
}

#[cfg(feature = "slh-dsa")]
impl From<latticegate_slhdsa::Error> for Error {
    /// Maps the primitive's errors. Length and pre-hash errors are checked
    /// by the callers first, which know what the input was (a refusal of a
    /// weak pre-hash by the primitive becomes `WeakPreHash` in `sig.rs`);
    /// this conversion is the fallback.
    fn from(error: latticegate_slhdsa::Error) -> Self {
        match error {
            latticegate_slhdsa::Error::Random => Self::RandomSource,
            latticegate_slhdsa::Error::ContextTooLong => Self::ContextTooLong,
            latticegate_slhdsa::Error::Verification => Self::InvalidSignature,
            latticegate_slhdsa::Error::PairwiseConsistency => Self::PairwiseConsistency,
            _ => Self::InvalidPrivateKey,
        }
    }
}

impl From<latticegate_mldsa::Error> for Error {
    /// Maps the primitive's errors. Length and pre-hash errors are checked
    /// by the callers first, which know what the input was (a refusal of a
    /// weak pre-hash by the primitive becomes `WeakPreHash` in `sig.rs`);
    /// this conversion is the fallback.
    fn from(error: latticegate_mldsa::Error) -> Self {
        match error {
            latticegate_mldsa::Error::Random => Self::RandomSource,
            latticegate_mldsa::Error::ContextTooLong => Self::ContextTooLong,
            latticegate_mldsa::Error::Verification => Self::InvalidSignature,
            latticegate_mldsa::Error::PairwiseConsistency => Self::PairwiseConsistency,
            _ => Self::InvalidPrivateKey,
        }
    }
}
