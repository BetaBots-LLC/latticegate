//! Key encapsulation: ML-KEM (FIPS 203) and, with the `hybrid` feature,
//! X25519MLKEM768 (RFC 10024) and X-Wing (draft-pinned), chosen at run time.
//!
//! ```
//! use latticegate::{DecapsulationKey, EncapsulationKey, KemAlgorithm};
//! # // The `aws-lc` backend cannot generate ML-KEM keys (decision record 0016).
//! # if cfg!(feature = "aws-lc") { return Ok(()); }
//!
//! // Receiver: generate a key pair and publish the encapsulation key.
//! let algorithm = KemAlgorithm::MlKem768;
//! let receiver = DecapsulationKey::generate(algorithm)?;
//! let public = receiver.encapsulation_key().to_bytes();
//!
//! // Sender: validate the key, encapsulate, send the ciphertext.
//! let key = EncapsulationKey::from_bytes(algorithm, &public)?;
//! let (ciphertext, sender_secret) = key.encapsulate()?;
//!
//! // Receiver: decapsulate. Both sides now hold the same 32 bytes.
//! let receiver_secret = receiver.decapsulate(&ciphertext)?;
//! assert!(receiver_secret.ct_eq(&sender_secret));
//! # Ok::<(), latticegate::Error>(())
//! ```

use core::fmt;
use core::str::FromStr;

use latticegate_mlkem::{mlkem512, mlkem768, mlkem1024};
use latticegate_rng::SecureRandom;
#[cfg(not(feature = "aws-lc"))]
use latticegate_rng::SystemRandom;

use crate::Error;
#[cfg(feature = "hybrid")]
use crate::hybrid::{self, HybridSpec};
#[cfg(all(feature = "hybrid", not(feature = "aws-lc")))]
use crate::hybrid::{HybridDecapsulationKey, HybridEncapsulationKey};
use crate::names::{self, Known};
use crate::secret::SecretBytes;
#[cfg(not(feature = "aws-lc"))]
use crate::secret::{boxed, key_scrub_words};

/// A key-encapsulation algorithm.
///
/// Canonical names: `"ML-KEM-512"`, `"ML-KEM-768"`, `"ML-KEM-1024"` (FIPS
/// 203), and with the `hybrid` feature `"X25519MLKEM768"` (the TLS 1.3
/// group name of RFC 10024) and `"X-Wing"`.
///
/// The default is ML-KEM-768, the parameter set FIPS 203 (Section 8)
/// recommends as the default. ML-KEM-1024 is the CNSA 2.0 parameter set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// ML-KEM-512 (FIPS 203): security category 1.
    MlKem512,
    /// ML-KEM-768 (FIPS 203): security category 3. The default.
    #[default]
    MlKem768,
    /// ML-KEM-1024 (FIPS 203): security category 5; CNSA 2.0.
    MlKem1024,
    /// X25519MLKEM768, the TLS 1.3 hybrid group 0x11EC of RFC 10024.
    ///
    /// For TLS key exchange **only**. Its "encapsulation key" is the
    /// client's key share (ML-KEM-768 encapsulation key ‖ X25519 public
    /// value, 1216 bytes), its "ciphertext" the server's key share (ML-KEM
    /// ciphertext ‖ X25519 public value, 1120 bytes), and its
    /// [`SharedSecret`] the 64-byte concatenation ML-KEM secret ‖ X25519
    /// secret. **That secret is not a key**: RFC 10024 defines it as the
    /// input to the TLS 1.3 key schedule (HKDF-Extract), whose security
    /// relies on the TLS transcript. Outside TLS use [`KemAlgorithm::XWing`]
    /// or plain ML-KEM. Keys are ephemeral (one handshake): there is no
    /// seed and no stored form.
    #[cfg(feature = "hybrid")]
    X25519MlKem768,
    /// X-Wing: ML-KEM-768 and X25519 with a SHA3-256 combiner, a
    /// general-purpose hybrid KEM with a 32-byte shared secret and a 32-byte
    /// private seed.
    ///
    /// **Draft-pinned** to draft-connolly-cfrg-xwing-kem-11 (2026-09-23), an
    /// Internet-Draft in the Independent Submission stream: the wire format
    /// may change in a later revision.
    #[cfg(feature = "hybrid")]
    XWing,
}

/// The canonical KEM names of this build, for error messages.
#[cfg(feature = "hybrid")]
const KEM_NAMES: &str = "ML-KEM-512, ML-KEM-768, ML-KEM-1024, X25519MLKEM768, X-Wing";
#[cfg(not(feature = "hybrid"))]
const KEM_NAMES: &str =
    "ML-KEM-512, ML-KEM-768, ML-KEM-1024 (X25519MLKEM768 and X-Wing need the \"hybrid\" feature)";

impl KemAlgorithm {
    /// Every KEM in this build.
    #[cfg(feature = "hybrid")]
    pub const ALL: &'static [Self] = &[
        Self::MlKem512,
        Self::MlKem768,
        Self::MlKem1024,
        Self::X25519MlKem768,
        Self::XWing,
    ];
    /// Every KEM in this build.
    #[cfg(not(feature = "hybrid"))]
    pub const ALL: &'static [Self] = &[Self::MlKem512, Self::MlKem768, Self::MlKem1024];

    /// The hybrid registry entry, for the hybrids.
    #[cfg(feature = "hybrid")]
    const fn hybrid(self) -> Option<&'static HybridSpec> {
        match self {
            Self::X25519MlKem768 => Some(&hybrid::X25519_MLKEM768),
            Self::XWing => Some(&hybrid::XWING),
            _ => None,
        }
    }

    /// The canonical name, for example `"ML-KEM-768"` or `"X25519MLKEM768"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            #[cfg(feature = "hybrid")]
            Self::X25519MlKem768 => "X25519MLKEM768",
            #[cfg(feature = "hybrid")]
            Self::XWing => "X-Wing",
        }
    }

    /// Parses a canonical name. `"XWing"` and `"MLKEM768-X25519"` (the CFRG
    /// name of the same construction) are accepted for X-Wing.
    ///
    /// Mind the word order: `"MLKEM768-X25519"` is **X-Wing** (SHA3-256
    /// combiner, 32-byte secret), while `"X25519MLKEM768"` is the TLS 1.3
    /// group of RFC 10024 (concatenated 64-byte key-schedule input). Both
    /// parse, and the two do not interoperate. The alias matches the
    /// latticegate policy registry and the CFRG, HPKE and WebCrypto name.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] (with a suggestion for near misses),
    /// [`Error::AlgorithmNotEnabled`] for a hybrid when the `hybrid`
    /// feature is off, [`Error::WrongAlgorithmKind`] for a signature name.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        match names::lookup(name, KEM_NAMES)? {
            Known::Kem(algorithm) => Ok(algorithm),
            Known::KemDisabled { name, feature } => Err(Error::AlgorithmNotEnabled {
                algorithm: name,
                feature,
            }),
            Known::Signature(algorithm) => Err(Error::WrongAlgorithmKind {
                algorithm: algorithm.name(),
                expected: "key-encapsulation",
            }),
            Known::SignatureDisabled { name, .. } => Err(Error::WrongAlgorithmKind {
                algorithm: name,
                expected: "key-encapsulation",
            }),
        }
    }

    /// Whether this is a post-quantum/traditional hybrid. A hybrid stays
    /// secure while either component does; its X25519 half is the part a
    /// quantum computer would break.
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => false,
            #[cfg(feature = "hybrid")]
            Self::X25519MlKem768 | Self::XWing => true,
        }
    }

    /// The NIST security category of the post-quantum part (FIPS 203,
    /// Table 2).
    #[must_use]
    pub const fn security_category(self) -> u8 {
        match self {
            Self::MlKem512 => 1,
            Self::MlKem768 => 3,
            Self::MlKem1024 => 5,
            #[cfg(feature = "hybrid")]
            Self::X25519MlKem768 | Self::XWing => 3,
        }
    }

    /// The document that defines the algorithm, with section.
    #[must_use]
    pub const fn specification(self) -> &'static str {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => "FIPS 203",
            #[cfg(feature = "hybrid")]
            _ => match self.hybrid() {
                Some(spec) => spec.specification,
                None => "",
            },
        }
    }

    /// The exact Internet-Draft revision for a draft-pinned algorithm
    /// (X-Wing), or `None` for an algorithm defined by a FIPS or an RFC.
    #[must_use]
    pub const fn draft(self) -> Option<&'static str> {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => None,
            #[cfg(feature = "hybrid")]
            _ => match self.hybrid() {
                Some(spec) => spec.draft,
                None => None,
            },
        }
    }

    /// Length of an encapsulation key (for X25519MLKEM768: the client key
    /// share), in bytes.
    #[must_use]
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem512 => mlkem512::ENCAPSULATION_KEY_LEN,
            Self::MlKem768 => mlkem768::ENCAPSULATION_KEY_LEN,
            Self::MlKem1024 => mlkem1024::ENCAPSULATION_KEY_LEN,
            #[cfg(feature = "hybrid")]
            _ => match self.hybrid() {
                Some(spec) => spec.encapsulation_key_len(),
                None => 0,
            },
        }
    }

    /// Length of a ciphertext (for X25519MLKEM768: the server key share), in
    /// bytes.
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem512 => mlkem512::CIPHERTEXT_LEN,
            Self::MlKem768 => mlkem768::CIPHERTEXT_LEN,
            Self::MlKem1024 => mlkem1024::CIPHERTEXT_LEN,
            #[cfg(feature = "hybrid")]
            _ => match self.hybrid() {
                Some(spec) => spec.ciphertext_len(),
                None => 0,
            },
        }
    }

    /// Length of the shared secret: 32 bytes, except 64 for X25519MLKEM768
    /// (a TLS key-schedule input, not a key).
    #[must_use]
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => {
                latticegate_mlkem::SHARED_SECRET_LEN
            }
            #[cfg(feature = "hybrid")]
            _ => match self.hybrid() {
                Some(spec) => spec.shared_secret_len(),
                None => 0,
            },
        }
    }

    /// Length of the private-key seed (64 bytes `d‖z` for ML-KEM, 32 for
    /// X-Wing), or `None` for X25519MLKEM768, which defines no seed.
    #[must_use]
    pub const fn seed_len(self) -> Option<usize> {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => Some(latticegate_mlkem::SEED_LEN),
            #[cfg(feature = "hybrid")]
            _ => match self.hybrid() {
                Some(spec) => spec.seed_len(),
                None => None,
            },
        }
    }

    /// Length of the expanded FIPS 203 decapsulation key, for the ML-KEM
    /// parameter sets.
    pub(crate) const fn expanded_decapsulation_key_len(self) -> Option<usize> {
        match self {
            Self::MlKem512 => Some(mlkem512::DECAPSULATION_KEY_LEN),
            Self::MlKem768 => Some(mlkem768::DECAPSULATION_KEY_LEN),
            Self::MlKem1024 => Some(mlkem1024::DECAPSULATION_KEY_LEN),
            #[cfg(feature = "hybrid")]
            _ => None,
        }
    }
}

impl fmt::Display for KemAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for KemAlgorithm {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        Self::from_name(name)
    }
}

/// A shared secret established by key encapsulation.
///
/// 32 bytes for ML-KEM and X-Wing; derive further keys from it with an
/// approved KDF (FIPS 203, Section 3.3). **64 bytes for X25519MLKEM768,
/// which is not a key at all** but the input that RFC 10024 feeds into the
/// TLS 1.3 key schedule; it must not be used as a key outside that
/// schedule.
///
/// Secret: overwritten with zeros on drop, no `Clone`, no `PartialEq`, and
/// `Debug` shows only the algorithm. Compare two secrets with
/// [`SharedSecret::ct_eq`].
pub struct SharedSecret {
    bytes: SecretBytes,
    algorithm: KemAlgorithm,
}

impl SharedSecret {
    /// The secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_bytes()
    }

    /// The number of bytes (32, or 64 for X25519MLKEM768).
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Always `false`; present for API completeness.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The algorithm that produced the secret.
    #[must_use]
    pub fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// Compares two secrets without stopping at the first difference.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        self.bytes.ct_eq(&other.bytes)
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedSecret {{ algorithm: {}, .. }}", self.algorithm)
    }
}

// ---- The keys of the backend this build uses -------------------------------
//
// As in `sig.rs`: the public key types hold the key of the backend this
// build selected, the typed first-party keys below or, with the `aws-lc`
// feature, the AWS-LC keys of `crate::aws_lc`, which refuse what AWS-LC
// cannot do (ML-KEM seeds, caller-supplied randomness, the hybrids).

#[cfg(feature = "aws-lc")]
use crate::aws_lc::{DecapsulationInner, EncapsulationInner};

/// The typed key behind a [`DecapsulationKey`] (4 to 12 KB, boxed).
#[cfg(not(feature = "aws-lc"))]
enum DecapsulationInner {
    MlKem512(Box<mlkem512::DecapsulationKey>),
    MlKem768(Box<mlkem768::DecapsulationKey>),
    MlKem1024(Box<mlkem1024::DecapsulationKey>),
    #[cfg(feature = "hybrid")]
    Hybrid(Box<HybridDecapsulationKey>),
}

/// The typed key behind an [`EncapsulationKey`] (3 to 10 KB, boxed).
#[cfg(not(feature = "aws-lc"))]
#[derive(Clone)]
enum EncapsulationInner {
    MlKem512(Box<mlkem512::EncapsulationKey>),
    MlKem768(Box<mlkem768::EncapsulationKey>),
    MlKem1024(Box<mlkem1024::EncapsulationKey>),
    #[cfg(feature = "hybrid")]
    Hybrid(Box<HybridEncapsulationKey>),
}

/// The ML-KEM algorithm whose seed or expanded key is being parsed: an
/// [`Error::NoEncoding`] for anything else.
fn require_mlkem(algorithm: KemAlgorithm, encoding: &'static str) -> Result<(), Error> {
    match algorithm.expanded_decapsulation_key_len() {
        Some(_) => Ok(()),
        None => Err(Error::NoEncoding {
            algorithm: algorithm.name(),
            encoding,
        }),
    }
}

#[cfg(not(feature = "aws-lc"))]
impl DecapsulationInner {
    fn generate(algorithm: KemAlgorithm) -> Result<Self, Error> {
        Self::generate_with_rng(algorithm, &mut SystemRandom)
    }

    fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        Ok(match algorithm {
            KemAlgorithm::MlKem512 => Self::MlKem512(boxed::<
                _,
                { key_scrub_words::<mlkem512::DecapsulationKey>() },
            >(|| {
                Ok(mlkem512::DecapsulationKey::generate(rng)?)
            })?),
            KemAlgorithm::MlKem768 => Self::MlKem768(boxed::<
                _,
                { key_scrub_words::<mlkem768::DecapsulationKey>() },
            >(|| {
                Ok(mlkem768::DecapsulationKey::generate(rng)?)
            })?),
            KemAlgorithm::MlKem1024 => Self::MlKem1024(boxed::<
                _,
                { key_scrub_words::<mlkem1024::DecapsulationKey>() },
            >(|| {
                Ok(mlkem1024::DecapsulationKey::generate(rng)?)
            })?),
            #[cfg(feature = "hybrid")]
            KemAlgorithm::X25519MlKem768 | KemAlgorithm::XWing => {
                let spec = algorithm.hybrid().ok_or(Error::InvalidPrivateKey)?;
                Self::Hybrid(Box::new(HybridDecapsulationKey::generate(spec, rng)?))
            }
        })
    }

    fn from_seed(algorithm: KemAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        let length_error = || Error::InvalidLength {
            what: "ML-KEM seed (d‖z)",
            expected: latticegate_mlkem::SEED_LEN,
            actual: seed.len(),
        };
        Ok(match algorithm {
            KemAlgorithm::MlKem512 => Self::MlKem512(boxed::<
                _,
                { key_scrub_words::<mlkem512::DecapsulationKey>() },
            >(|| {
                mlkem512::DecapsulationKey::from_seed_slice(seed).map_err(|_| length_error())
            })?),
            KemAlgorithm::MlKem768 => Self::MlKem768(boxed::<
                _,
                { key_scrub_words::<mlkem768::DecapsulationKey>() },
            >(|| {
                mlkem768::DecapsulationKey::from_seed_slice(seed).map_err(|_| length_error())
            })?),
            KemAlgorithm::MlKem1024 => Self::MlKem1024(boxed::<
                _,
                { key_scrub_words::<mlkem1024::DecapsulationKey>() },
            >(|| {
                mlkem1024::DecapsulationKey::from_seed_slice(seed).map_err(|_| length_error())
            })?),
            #[cfg(feature = "hybrid")]
            KemAlgorithm::X25519MlKem768 | KemAlgorithm::XWing => {
                let spec = algorithm.hybrid().ok_or(Error::InvalidPrivateKey)?;
                Self::Hybrid(Box::new(HybridDecapsulationKey::from_seed(spec, seed)?))
            }
        })
    }

    fn from_expanded_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        Self::from_expanded_bytes_with_rng(algorithm, bytes, &mut SystemRandom)
    }

    /// `algorithm` is ML-KEM and `bytes` has its expanded length (checked
    /// by the caller). The primitive's validating import makes the
    /// deterministic checks (FIPS 203 Sections 7.2 and 7.3, `ŝ` below `q`,
    /// the relation check); then one pairwise-consistency trial with `rng`.
    fn from_expanded_bytes_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Self, Error> {
        let key = match algorithm {
            KemAlgorithm::MlKem512 => Self::MlKem512(boxed::<
                _,
                { key_scrub_words::<mlkem512::DecapsulationKey>() },
            >(|| {
                Ok(mlkem512::DecapsulationKey::from_expanded_bytes(bytes)?)
            })?),
            KemAlgorithm::MlKem768 => Self::MlKem768(boxed::<
                _,
                { key_scrub_words::<mlkem768::DecapsulationKey>() },
            >(|| {
                Ok(mlkem768::DecapsulationKey::from_expanded_bytes(bytes)?)
            })?),
            KemAlgorithm::MlKem1024 => Self::MlKem1024(boxed::<
                _,
                { key_scrub_words::<mlkem1024::DecapsulationKey>() },
            >(|| {
                Ok(mlkem1024::DecapsulationKey::from_expanded_bytes(bytes)?)
            })?),
            #[cfg(feature = "hybrid")]
            _ => return Err(Error::InvalidPrivateKey),
        };
        let check = match &key {
            Self::MlKem512(k) => k.check_key_pair(rng),
            Self::MlKem768(k) => k.check_key_pair(rng),
            Self::MlKem1024(k) => k.check_key_pair(rng),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(_) => Ok(()),
        };
        match check {
            Ok(()) => Ok(key),
            Err(latticegate_mlkem::Error::RandomSource) => Err(Error::RandomSource),
            Err(_) => Err(Error::InvalidPrivateKey),
        }
    }

    fn algorithm(&self) -> KemAlgorithm {
        match self {
            Self::MlKem512(_) => KemAlgorithm::MlKem512,
            Self::MlKem768(_) => KemAlgorithm::MlKem768,
            Self::MlKem1024(_) => KemAlgorithm::MlKem1024,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(key) => hybrid_algorithm(key.spec()),
        }
    }

    fn to_seed(&self) -> Result<SecretBytes, Error> {
        let seed = match self {
            Self::MlKem512(key) => key.to_seed(),
            Self::MlKem768(key) => key.to_seed(),
            Self::MlKem1024(key) => key.to_seed(),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(key) => return key.to_seed(),
        };
        seed.map(|seed| SecretBytes::copy_from(&seed[..]))
            .ok_or(Error::SeedUnavailable)
    }

    fn to_expanded_bytes(&self) -> Option<SecretBytes> {
        match self {
            Self::MlKem512(key) => Some(SecretBytes::copy_from(&key.to_expanded_bytes()[..])),
            Self::MlKem768(key) => Some(SecretBytes::copy_from(&key.to_expanded_bytes()[..])),
            Self::MlKem1024(key) => Some(SecretBytes::copy_from(&key.to_expanded_bytes()[..])),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(_) => None,
        }
    }

    fn encapsulation_key(&self) -> EncapsulationInner {
        match self {
            Self::MlKem512(key) => EncapsulationInner::MlKem512(Box::new(key.encapsulation_key())),
            Self::MlKem768(key) => EncapsulationInner::MlKem768(Box::new(key.encapsulation_key())),
            Self::MlKem1024(key) => {
                EncapsulationInner::MlKem1024(Box::new(key.encapsulation_key()))
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(key) => EncapsulationInner::Hybrid(Box::new(key.encapsulation_key())),
        }
    }

    /// `ciphertext` has the algorithm's length (checked by the caller).
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, Error> {
        let algorithm = self.algorithm();
        let length_error = || Error::InvalidLength {
            what: "KEM ciphertext",
            expected: algorithm.ciphertext_len(),
            actual: ciphertext.len(),
        };
        Ok(match self {
            Self::MlKem512(key) => key
                .decapsulate_slice(ciphertext)
                .map(|ss| SecretBytes::copy_from(ss.as_bytes()))
                .map_err(|_| length_error())?,
            Self::MlKem768(key) => key
                .decapsulate_slice(ciphertext)
                .map(|ss| SecretBytes::copy_from(ss.as_bytes()))
                .map_err(|_| length_error())?,
            Self::MlKem1024(key) => key
                .decapsulate_slice(ciphertext)
                .map(|ss| SecretBytes::copy_from(ss.as_bytes()))
                .map_err(|_| length_error())?,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(key) => key.decapsulate(ciphertext)?,
        })
    }
}

#[cfg(not(feature = "aws-lc"))]
impl EncapsulationInner {
    /// `bytes` has the algorithm's length (checked by the caller).
    fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let invalid = |_| Error::InvalidEncapsulationKey;
        Ok(match algorithm {
            KemAlgorithm::MlKem512 => Self::MlKem512(Box::new(
                mlkem512::EncapsulationKey::from_bytes(bytes).map_err(invalid)?,
            )),
            KemAlgorithm::MlKem768 => Self::MlKem768(Box::new(
                mlkem768::EncapsulationKey::from_bytes(bytes).map_err(invalid)?,
            )),
            KemAlgorithm::MlKem1024 => Self::MlKem1024(Box::new(
                mlkem1024::EncapsulationKey::from_bytes(bytes).map_err(invalid)?,
            )),
            #[cfg(feature = "hybrid")]
            KemAlgorithm::X25519MlKem768 | KemAlgorithm::XWing => {
                let spec = algorithm.hybrid().ok_or(Error::InvalidEncapsulationKey)?;
                Self::Hybrid(Box::new(HybridEncapsulationKey::from_bytes(spec, bytes)?))
            }
        })
    }

    fn algorithm(&self) -> KemAlgorithm {
        match self {
            Self::MlKem512(_) => KemAlgorithm::MlKem512,
            Self::MlKem768(_) => KemAlgorithm::MlKem768,
            Self::MlKem1024(_) => KemAlgorithm::MlKem1024,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(key) => hybrid_algorithm(key.spec()),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::MlKem512(key) => key.to_bytes().to_vec(),
            Self::MlKem768(key) => key.to_bytes().to_vec(),
            Self::MlKem1024(key) => key.to_bytes().to_vec(),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(key) => key.to_bytes(),
        }
    }

    fn encapsulate(&self) -> Result<(Vec<u8>, SecretBytes), Error> {
        self.encapsulate_with_rng(&mut SystemRandom)
    }

    fn encapsulate_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(Vec<u8>, SecretBytes), Error> {
        Ok(match self {
            Self::MlKem512(key) => {
                let (ct, ss) = key.encapsulate(rng)?;
                (ct.to_vec(), SecretBytes::copy_from(ss.as_bytes()))
            }
            Self::MlKem768(key) => {
                let (ct, ss) = key.encapsulate(rng)?;
                (ct.to_vec(), SecretBytes::copy_from(ss.as_bytes()))
            }
            Self::MlKem1024(key) => {
                let (ct, ss) = key.encapsulate(rng)?;
                (ct.to_vec(), SecretBytes::copy_from(ss.as_bytes()))
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(key) => key.encapsulate(rng)?,
        })
    }
}

/// A decapsulation (private) key of an algorithm chosen at run time. For
/// X25519MLKEM768 it is the TLS client's ephemeral key-share secret.
///
/// Secret: zeroized on drop; no `Clone`, no `PartialEq`, and `Debug` shows
/// only the algorithm.
///
/// With the `aws-lc` feature (decision record 0016) an ML-KEM key lives in
/// AWS-LC and can only be imported in expanded form: aws-lc-rs 1.19 can
/// neither create an ML-KEM key from its seed nor export the seed, so key
/// generation, seeds and the hybrids are refused with
/// [`Error::NotSupportedByBackend`].
pub struct DecapsulationKey {
    inner: DecapsulationInner,
}

impl DecapsulationKey {
    /// Generates a new key pair with randomness from the operating system.
    ///
    /// For ML-KEM: FIPS 203, Algorithm 19, followed by a pairwise-consistency
    /// test. For X-Wing: a fresh 32-byte seed expanded as the draft
    /// specifies, then the same test of its ML-KEM half. For
    /// X25519MLKEM768: an ML-KEM-768 key pair and an X25519 key pair for one
    /// TLS handshake.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`], [`Error::PairwiseConsistency`]; with the
    /// `aws-lc` feature, [`Error::NotSupportedByBackend`]: the key could not
    /// be kept as its seed (decision record 0004).
    pub fn generate(algorithm: KemAlgorithm) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        Ok(Self {
            inner: DecapsulationInner::generate(algorithm)?,
        })
    }

    /// Like [`DecapsulationKey::generate`], with randomness from `rng`.
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::generate`].
    pub fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        Ok(Self {
            inner: DecapsulationInner::generate_with_rng(algorithm, rng)?,
        })
    }

    /// Re-creates a key from its stored seed: 64 bytes `d‖z` for ML-KEM
    /// (FIPS 203, Algorithm 16), 32 bytes for X-Wing (draft Section 5.2).
    ///
    /// The seed must come from [`DecapsulationKey::to_seed`] of a generated
    /// key (or another approved random bit generator); a predictable seed
    /// gives a predictable key. Store the algorithm with the seed: the same
    /// bytes give an unrelated key under another parameter set.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a seed of the wrong length,
    /// [`Error::SeedNotDefined`] for X25519MLKEM768; with the `aws-lc`
    /// feature, [`Error::NotSupportedByBackend`].
    pub fn from_seed(algorithm: KemAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        Ok(Self {
            inner: DecapsulationInner::from_seed(algorithm, seed)?,
        })
    }

    /// Imports an ML-KEM decapsulation key in the expanded encoding of
    /// FIPS 203 (`dk_PKE‖ek‖H(ek)‖z`), for interoperability with systems
    /// that do not keep seeds. A key imported this way has no seed; store
    /// keys as seeds where you can ([`DecapsulationKey::from_seed`], decision
    /// record 0004). When you know which encapsulation key the key must
    /// have, use [`DecapsulationKey::from_expanded_bytes_expecting`].
    ///
    /// Checks, in this order, the same under either backend:
    ///
    /// 1. the length, and the hash check of FIPS 203, Section 7.3 (`H(ek)`
    ///    as stored), with the Section 7.2 check of the embedded
    ///    encapsulation key: all on public data, refused at once;
    ///    then every coefficient of `ŝ` below `q`;
    /// 2. the relation check: `s = NTT⁻¹(ŝ)` and `e = NTT⁻¹(t̂ − Â ∘ ŝ)`
    ///    must have every coefficient in `[−η1, η1]`, as every key from
    ///    ML-KEM.KeyGen has (FIPS 203, Algorithm 13, lines 9–18). This is
    ///    computed from the bytes alone: the same bytes always give the same
    ///    answer;
    /// 3. one trial of the pairwise-consistency test of Section 7.1, item
    ///    4: one encapsulation with fresh randomness, decapsulated with the
    ///    imported key (a check of the implementation and the platform with
    ///    this key; it fails for a key that passed 2 only on a decryption
    ///    failure or a fault).
    ///
    /// Refused by 1 and 2 every time: all 36 NIST ACVP FIPS203-tr1 "m'
    /// mismatch" keys (an error vector sampled with η from 157 to 503), and
    /// any change of one stored coefficient of `ŝ` (or of the two of one
    /// NTT pair), by any amount (it moves at least 122 coefficients of `s`
    /// out of range). Refused except with negligible probability: a secret
    /// vector taken from another key, and a secret part of random bytes
    /// (accepted with probability at most `((2η1 + 1)/q)^(256k)`, below
    /// 2^-4553 for every parameter set).
    ///
    /// Not detected: a different secret that also satisfies the relation
    /// for the same encapsulation key. Such a second solution would
    /// decapsulate like the first; for a matrix derived from `ρ` modelled as
    /// uniformly random, a union bound puts the probability that one exists
    /// at most `((4η1 + 1)²/q)^(256k)`: 2^-2201.6, 2^-4117.3 and 2^-5489.7
    /// for ML-KEM-512, -768 and -1024 (rigorous when the difference of the
    /// two secrets is non-zero in every NTT slot, a heuristic otherwise).
    /// Nor do they say where a key came from, or anything about its
    /// quality: a key generated honestly by someone else, or chosen with
    /// `s` and `e` anywhere in `[−η1, η1]` (`s = 0` included), is accepted,
    /// and is that party's key. (A key with every coefficient of `s` and
    /// `e` at `±η1`, which KeyGen practically never produces, passes, and
    /// fails to decapsulate about one ciphertext in 2^22.5, 2^42.1 and
    /// 2^43.5 for ML-KEM-512, -768 and -1024, against FIPS 203 Table 1's
    /// 2^-138.8 to 2^-174.8 for generated keys; the trial of 3 then refuses
    /// it with about that probability.) `z`, the implicit-rejection value,
    /// has no check: any 32 bytes are valid.
    ///
    /// **The answer depends on the secret part when the public part has
    /// been altered.** Once `t̂` is not the one the key was made with,
    /// whether check 2 passes depends on `e`. Someone who can write a
    /// stored key but not read it (for example a key kept under encryption
    /// without integrity protection: `ek` and `H(ek)` are public, so the
    /// changes to make are known) can add `c·X^j` to one polynomial of `t`,
    /// recompute `H(ek)`, and learn from each import whether
    /// `e[i][j] + c` is within the range: on average 2.3 to 2.6 imports per
    /// coefficient give all of `e` (about 1 800 for ML-KEM-768), and then
    /// `ŝ`. Before this check the same write access already made
    /// decapsulation a decryption-failure oracle for someone who could also
    /// see whether decapsulations of their ciphertexts succeed; the import
    /// now answers more cheaply and without that (decision record 0021).
    /// Keep an expanded key only in storage with integrity protection (an
    /// AEAD or a MAC, not encryption alone), keep seeds where you can, or
    /// use [`DecapsulationKey::from_expanded_bytes_expecting`].
    ///
    /// With the `aws-lc` feature (decision record 0016) checks 1 and 2 run
    /// in `latticegate-mlkem` on the bytes before AWS-LC receives them
    /// (decision record 0021); AWS-LC then makes its own Section 7.2 and
    /// 7.3 checks and the trial of 3 with its own randomness, and holds the
    /// key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`], [`Error::InvalidPrivateKey`] (1, 2 or 3
    /// failed), [`Error::RandomSource`], [`Error::NoEncoding`] for a hybrid.
    pub fn from_expanded_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        Self::check_expanded_len(algorithm, bytes)?;
        Ok(Self {
            inner: DecapsulationInner::from_expanded_bytes(algorithm, bytes)?,
        })
    }

    /// Like [`DecapsulationKey::from_expanded_bytes`], for a key that must
    /// contain `expected`: the encapsulation key you know belongs to it,
    /// from a source that whoever could alter the stored private key cannot
    /// alter (your configuration, a certificate, the peer that holds it).
    /// The algorithm is `expected`'s.
    ///
    /// Before any other check, on public data only, the encapsulation key
    /// inside `bytes` must be byte for byte `expected`; otherwise the key
    /// is refused with [`Error::InconsistentPrivateKey`] before anything
    /// that depends on the secret part runs, so that answer says nothing
    /// about the secret. Then every check of
    /// [`DecapsulationKey::from_expanded_bytes`], under either backend.
    ///
    /// This closes the dependence of the answer on the secret part
    /// described there for every change of `t̂`, `ρ` or `H(ek)`. A change
    /// of `ŝ` alone is refused whatever `ŝ` was: within one NTT pair
    /// always, and in general unless a nonzero `x` exists with `x` and
    /// `Â·x` both in `[−2η1, 2η1]` (probability at most
    /// `((4η1 + 1)²/q)^(256k)` for a uniform `Â`), a property of `ρ` and
    /// not of the secret. `z` is not checked. The `publicKey` field of a
    /// PKCS#8 key travels with the private key and is no such source.
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::from_expanded_bytes`], and
    /// [`Error::InconsistentPrivateKey`] if the embedded encapsulation key
    /// is not `expected`.
    pub fn from_expanded_bytes_expecting(
        expected: &EncapsulationKey,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let algorithm = expected.algorithm();
        Self::check_expanded_len(algorithm, bytes)?;
        let expected_bytes = expected.to_bytes();
        // dk_PKE (384k bytes), then ek, H(ek) and z (32 bytes each).
        let embedded = bytes
            .len()
            .checked_sub(expected_bytes.len() + 64)
            .and_then(|start| bytes.get(start..start + expected_bytes.len()));
        if embedded != Some(&expected_bytes[..]) {
            return Err(Error::InconsistentPrivateKey);
        }
        Ok(Self {
            inner: DecapsulationInner::from_expanded_bytes(algorithm, bytes)?,
        })
    }

    /// Like [`DecapsulationKey::from_expanded_bytes`], with the randomness
    /// of the pairwise-consistency trial drawn from `rng`. The deterministic
    /// checks run first and draw nothing: a key they refuse is refused
    /// whatever `rng` does.
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::from_expanded_bytes`]. With the `aws-lc`
    /// feature, [`Error::NotSupportedByBackend`] for a key that passes the
    /// deterministic checks: AWS-LC draws the test's randomness itself; use
    /// [`DecapsulationKey::from_expanded_bytes`].
    pub fn from_expanded_bytes_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        Self::check_expanded_len(algorithm, bytes)?;
        Ok(Self {
            inner: DecapsulationInner::from_expanded_bytes_with_rng(algorithm, bytes, rng)?,
        })
    }

    /// The checks before an expanded import: an ML-KEM algorithm, and the
    /// length of its expanded key.
    fn check_expanded_len(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<(), Error> {
        require_mlkem(algorithm, "expanded private key")?;
        let expected = algorithm.expanded_decapsulation_key_len().unwrap_or(0);
        if bytes.len() != expected {
            return Err(Error::InvalidLength {
                what: "ML-KEM expanded decapsulation key",
                expected,
                actual: bytes.len(),
            });
        }
        Ok(())
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> KemAlgorithm {
        self.inner.algorithm()
    }

    /// The seed: the canonical, recommended form of the private key (64
    /// bytes for ML-KEM, 32 for X-Wing). Store it together with
    /// [`DecapsulationKey::algorithm`].
    ///
    /// # Errors
    ///
    /// [`Error::SeedUnavailable`] for an ML-KEM key imported in expanded
    /// form, [`Error::SeedNotDefined`] for X25519MLKEM768.
    pub fn to_seed(&self) -> Result<SecretBytes, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        self.inner.to_seed()
    }

    /// The expanded FIPS 203 encoding, for the PKCS#8 "both" consistency
    /// check. Crate-internal: this crate exports seeds only.
    pub(crate) fn to_expanded_bytes(&self) -> Option<SecretBytes> {
        self.inner.to_expanded_bytes()
    }

    /// The matching encapsulation (public) key; for X25519MLKEM768, the
    /// client key share to send in the ClientHello.
    #[must_use]
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        EncapsulationKey {
            inner: self.inner.encapsulation_key(),
        }
    }

    /// Decapsulates `ciphertext` (for X25519MLKEM768: processes the server
    /// key share).
    ///
    /// For ML-KEM (FIPS 203, Algorithm 21) a modified ciphertext of the
    /// right length does not fail: it yields an unrelated secret (implicit
    /// rejection), so a mismatch shows up only when the secrets are used.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `ciphertext` has exactly
    /// [`KemAlgorithm::ciphertext_len`] bytes (RFC 10024: the client MUST
    /// check it); [`Error::NonContributoryX25519`] if the X25519 part of an
    /// X25519MLKEM768 server share yields the all-zero secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let algorithm = self.algorithm();
        if ciphertext.len() != algorithm.ciphertext_len() {
            return Err(Error::InvalidLength {
                what: "KEM ciphertext",
                expected: algorithm.ciphertext_len(),
                actual: ciphertext.len(),
            });
        }
        Ok(SharedSecret {
            bytes: self.inner.decapsulate(ciphertext)?,
            algorithm,
        })
    }
}

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DecapsulationKey {{ algorithm: {}, .. }}",
            self.algorithm()
        )
    }
}

/// The algorithm for a hybrid registry entry.
#[cfg(all(feature = "hybrid", not(feature = "aws-lc")))]
fn hybrid_algorithm(spec: &'static HybridSpec) -> KemAlgorithm {
    if core::ptr::eq(spec, &hybrid::XWING) {
        KemAlgorithm::XWing
    } else {
        KemAlgorithm::X25519MlKem768
    }
}

/// An encapsulation (public) key of an algorithm chosen at run time; for
/// X25519MLKEM768, the TLS client's key share.
///
/// Every value of this type has passed validation (for ML-KEM, the FIPS 203
/// Section 7.2 check). `Clone`, and `==` compares algorithm and encoding.
#[derive(Clone)]
pub struct EncapsulationKey {
    inner: EncapsulationInner,
}

impl EncapsulationKey {
    /// Parses and validates an encapsulation key received from a peer:
    /// the exact length, and the modulus check of FIPS 203, Section 7.2 on
    /// the ML-KEM part (for X25519MLKEM768 this is the server's check of
    /// the client share, RFC 10024 Section 4.2).
    ///
    /// With the `aws-lc` feature AWS-LC makes the Section 7.2 check, which
    /// it runs when it encapsulates: the import encapsulates once to the
    /// key and discards the result.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`], [`Error::InvalidEncapsulationKey`]; with
    /// the `aws-lc` feature, [`Error::NotSupportedByBackend`] for a hybrid.
    pub fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != algorithm.encapsulation_key_len() {
            return Err(Error::InvalidLength {
                what: "KEM encapsulation key",
                expected: algorithm.encapsulation_key_len(),
                actual: bytes.len(),
            });
        }
        Ok(Self {
            inner: EncapsulationInner::from_bytes(algorithm, bytes)?,
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> KemAlgorithm {
        self.inner.algorithm()
    }

    /// The encoded key (for X25519MLKEM768: the client key share, ML-KEM
    /// part first as RFC 10024 specifies).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes()
    }

    /// Encapsulates a fresh shared secret with randomness from the operating
    /// system (with the `aws-lc` feature, from AWS-LC's generator). Returns
    /// the ciphertext to send (for X25519MLKEM768: the server key share) and
    /// the secret.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`]; for X25519MLKEM768,
    /// [`Error::NonContributoryX25519`] if the client's X25519 share yields
    /// the all-zero secret.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SharedSecret), Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let (ciphertext, bytes) = self.inner.encapsulate()?;
        Ok((
            ciphertext,
            SharedSecret {
                bytes,
                algorithm: self.algorithm(),
            },
        ))
    }

    /// Like [`EncapsulationKey::encapsulate`], with randomness from `rng`.
    /// For the hybrids, the ML-KEM message is drawn first and the X25519
    /// ephemeral key second (X-Wing's `eseed` order).
    ///
    /// ML-KEM's encapsulation randomness is recovered by the receiver
    /// (RFC 10024, Section 6): `rng` must not be a generator whose other
    /// outputs need to stay secret from the peer.
    ///
    /// # Errors
    ///
    /// As [`EncapsulationKey::encapsulate`]. With the `aws-lc` feature
    /// always [`Error::NotSupportedByBackend`]: AWS-LC draws the
    /// encapsulation randomness itself; use
    /// [`EncapsulationKey::encapsulate`].
    pub fn encapsulate_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(Vec<u8>, SharedSecret), Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let (ciphertext, bytes) = self.inner.encapsulate_with_rng(rng)?;
        Ok((
            ciphertext,
            SharedSecret {
                bytes,
                algorithm: self.algorithm(),
            },
        ))
    }
}

impl PartialEq for EncapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for EncapsulationKey {}

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.to_bytes();
        write!(
            f,
            "EncapsulationKey {{ algorithm: {}, bytes: ",
            self.algorithm()
        )?;
        for byte in bytes.iter().take(8) {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "… ({} bytes) }}", bytes.len())
    }
}
