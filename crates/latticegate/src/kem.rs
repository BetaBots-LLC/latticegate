//! Key encapsulation: ML-KEM (FIPS 203) and, with the `hybrid` feature,
//! X25519MLKEM768 (RFC 10024) and X-Wing (draft-pinned), chosen at run time.
//!
//! ```
//! use latticegate::{DecapsulationKey, EncapsulationKey, KemAlgorithm};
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
use latticegate_rng::{SecureRandom, SystemRandom};

use crate::Error;
#[cfg(feature = "hybrid")]
use crate::hybrid::{self, HybridDecapsulationKey, HybridEncapsulationKey, HybridSpec};
use crate::names::{self, Known};
use crate::secret::{SecretBytes, boxed, key_scrub_words};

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

/// The typed key behind a [`DecapsulationKey`] (4 to 12 KB, boxed).
enum DecapsulationInner {
    MlKem512(Box<mlkem512::DecapsulationKey>),
    MlKem768(Box<mlkem768::DecapsulationKey>),
    MlKem1024(Box<mlkem1024::DecapsulationKey>),
    #[cfg(feature = "hybrid")]
    Hybrid(Box<HybridDecapsulationKey>),
}

/// The typed key behind an [`EncapsulationKey`] (3 to 10 KB, boxed).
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

/// A decapsulation (private) key of an algorithm chosen at run time. For
/// X25519MLKEM768 it is the TLS client's ephemeral key-share secret.
///
/// Secret: zeroized on drop; no `Clone`, no `PartialEq`, and `Debug` shows
/// only the algorithm.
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
    /// [`Error::RandomSource`], [`Error::PairwiseConsistency`].
    pub fn generate(algorithm: KemAlgorithm) -> Result<Self, Error> {
        Self::generate_with_rng(algorithm, &mut SystemRandom)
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
        let inner = match algorithm {
            KemAlgorithm::MlKem512 => DecapsulationInner::MlKem512(boxed::<
                _,
                { key_scrub_words::<mlkem512::DecapsulationKey>() },
            >(|| {
                Ok(mlkem512::DecapsulationKey::generate(rng)?)
            })?),
            KemAlgorithm::MlKem768 => DecapsulationInner::MlKem768(boxed::<
                _,
                { key_scrub_words::<mlkem768::DecapsulationKey>() },
            >(|| {
                Ok(mlkem768::DecapsulationKey::generate(rng)?)
            })?),
            KemAlgorithm::MlKem1024 => DecapsulationInner::MlKem1024(boxed::<
                _,
                { key_scrub_words::<mlkem1024::DecapsulationKey>() },
            >(|| {
                Ok(mlkem1024::DecapsulationKey::generate(rng)?)
            })?),
            #[cfg(feature = "hybrid")]
            KemAlgorithm::X25519MlKem768 | KemAlgorithm::XWing => {
                let spec = algorithm.hybrid().ok_or(Error::InvalidPrivateKey)?;
                DecapsulationInner::Hybrid(Box::new(HybridDecapsulationKey::generate(spec, rng)?))
            }
        };
        Ok(Self { inner })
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
    /// [`Error::SeedNotDefined`] for X25519MLKEM768.
    pub fn from_seed(algorithm: KemAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let length_error = || Error::InvalidLength {
            what: "ML-KEM seed (d‖z)",
            expected: latticegate_mlkem::SEED_LEN,
            actual: seed.len(),
        };
        let inner = match algorithm {
            KemAlgorithm::MlKem512 => DecapsulationInner::MlKem512(boxed::<
                _,
                { key_scrub_words::<mlkem512::DecapsulationKey>() },
            >(|| {
                mlkem512::DecapsulationKey::from_seed_slice(seed).map_err(|_| length_error())
            })?),
            KemAlgorithm::MlKem768 => DecapsulationInner::MlKem768(boxed::<
                _,
                { key_scrub_words::<mlkem768::DecapsulationKey>() },
            >(|| {
                mlkem768::DecapsulationKey::from_seed_slice(seed).map_err(|_| length_error())
            })?),
            KemAlgorithm::MlKem1024 => DecapsulationInner::MlKem1024(boxed::<
                _,
                { key_scrub_words::<mlkem1024::DecapsulationKey>() },
            >(|| {
                mlkem1024::DecapsulationKey::from_seed_slice(seed).map_err(|_| length_error())
            })?),
            #[cfg(feature = "hybrid")]
            KemAlgorithm::X25519MlKem768 | KemAlgorithm::XWing => {
                let spec = algorithm.hybrid().ok_or(Error::InvalidPrivateKey)?;
                DecapsulationInner::Hybrid(Box::new(HybridDecapsulationKey::from_seed(spec, seed)?))
            }
        };
        Ok(Self { inner })
    }

    /// Imports an ML-KEM decapsulation key in the expanded encoding of
    /// FIPS 203 (`dk_PKE‖ek‖H(ek)‖z`), for interoperability with systems
    /// that do not keep seeds. Uses the operating system's random source for
    /// the consistency test below.
    ///
    /// Fails closed: besides the length and hash checks of FIPS 203,
    /// Section 7.3 (and the primitive's stricter range checks), it runs the
    /// pairwise-consistency test of Section 7.1, which detects a secret part
    /// that does not belong to the public part (RFC 9935, Appendix C.4,
    /// second example). A key imported this way has no seed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`], [`Error::InvalidPrivateKey`],
    /// [`Error::RandomSource`], [`Error::NoEncoding`] for a hybrid.
    pub fn from_expanded_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        Self::from_expanded_bytes_with_rng(algorithm, bytes, &mut SystemRandom)
    }

    /// Like [`DecapsulationKey::from_expanded_bytes`], with the randomness
    /// of the consistency test drawn from `rng`.
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::from_expanded_bytes`].
    pub fn from_expanded_bytes_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Self, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        require_mlkem(algorithm, "expanded private key")?;
        let expected = algorithm.expanded_decapsulation_key_len().unwrap_or(0);
        if bytes.len() != expected {
            return Err(Error::InvalidLength {
                what: "ML-KEM expanded decapsulation key",
                expected,
                actual: bytes.len(),
            });
        }
        let key = match algorithm {
            KemAlgorithm::MlKem512 => DecapsulationInner::MlKem512(boxed::<
                _,
                { key_scrub_words::<mlkem512::DecapsulationKey>() },
            >(|| {
                Ok(mlkem512::DecapsulationKey::from_expanded_bytes(bytes)?)
            })?),
            KemAlgorithm::MlKem768 => DecapsulationInner::MlKem768(boxed::<
                _,
                { key_scrub_words::<mlkem768::DecapsulationKey>() },
            >(|| {
                Ok(mlkem768::DecapsulationKey::from_expanded_bytes(bytes)?)
            })?),
            KemAlgorithm::MlKem1024 => DecapsulationInner::MlKem1024(boxed::<
                _,
                { key_scrub_words::<mlkem1024::DecapsulationKey>() },
            >(|| {
                Ok(mlkem1024::DecapsulationKey::from_expanded_bytes(bytes)?)
            })?),
            #[cfg(feature = "hybrid")]
            _ => return Err(Error::InvalidPrivateKey),
        };
        let check = match &key {
            DecapsulationInner::MlKem512(k) => k.check_key_pair(rng),
            DecapsulationInner::MlKem768(k) => k.check_key_pair(rng),
            DecapsulationInner::MlKem1024(k) => k.check_key_pair(rng),
            #[cfg(feature = "hybrid")]
            DecapsulationInner::Hybrid(_) => Ok(()),
        };
        match check {
            Ok(()) => Ok(Self { inner: key }),
            Err(latticegate_mlkem::Error::RandomSource) => Err(Error::RandomSource),
            Err(_) => Err(Error::InvalidPrivateKey),
        }
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> KemAlgorithm {
        match &self.inner {
            DecapsulationInner::MlKem512(_) => KemAlgorithm::MlKem512,
            DecapsulationInner::MlKem768(_) => KemAlgorithm::MlKem768,
            DecapsulationInner::MlKem1024(_) => KemAlgorithm::MlKem1024,
            #[cfg(feature = "hybrid")]
            DecapsulationInner::Hybrid(key) => hybrid_algorithm(key.spec()),
        }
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
        let seed = match &self.inner {
            DecapsulationInner::MlKem512(key) => key.to_seed(),
            DecapsulationInner::MlKem768(key) => key.to_seed(),
            DecapsulationInner::MlKem1024(key) => key.to_seed(),
            #[cfg(feature = "hybrid")]
            DecapsulationInner::Hybrid(key) => return key.to_seed(),
        };
        seed.map(|seed| SecretBytes::copy_from(&seed[..]))
            .ok_or(Error::SeedUnavailable)
    }

    /// The expanded FIPS 203 encoding, for the PKCS#8 "both" consistency
    /// check. Crate-internal: this crate exports seeds only.
    pub(crate) fn to_expanded_bytes(&self) -> Option<SecretBytes> {
        match &self.inner {
            DecapsulationInner::MlKem512(key) => {
                Some(SecretBytes::copy_from(&key.to_expanded_bytes()[..]))
            }
            DecapsulationInner::MlKem768(key) => {
                Some(SecretBytes::copy_from(&key.to_expanded_bytes()[..]))
            }
            DecapsulationInner::MlKem1024(key) => {
                Some(SecretBytes::copy_from(&key.to_expanded_bytes()[..]))
            }
            #[cfg(feature = "hybrid")]
            DecapsulationInner::Hybrid(_) => None,
        }
    }

    /// The matching encapsulation (public) key; for X25519MLKEM768, the
    /// client key share to send in the ClientHello.
    #[must_use]
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let inner = match &self.inner {
            DecapsulationInner::MlKem512(key) => {
                EncapsulationInner::MlKem512(Box::new(key.encapsulation_key()))
            }
            DecapsulationInner::MlKem768(key) => {
                EncapsulationInner::MlKem768(Box::new(key.encapsulation_key()))
            }
            DecapsulationInner::MlKem1024(key) => {
                EncapsulationInner::MlKem1024(Box::new(key.encapsulation_key()))
            }
            #[cfg(feature = "hybrid")]
            DecapsulationInner::Hybrid(key) => {
                EncapsulationInner::Hybrid(Box::new(key.encapsulation_key()))
            }
        };
        EncapsulationKey { inner }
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
        let length_error = || Error::InvalidLength {
            what: "KEM ciphertext",
            expected: algorithm.ciphertext_len(),
            actual: ciphertext.len(),
        };
        let bytes = match &self.inner {
            DecapsulationInner::MlKem512(key) => key
                .decapsulate_slice(ciphertext)
                .map(|ss| SecretBytes::copy_from(ss.as_bytes()))
                .map_err(|_| length_error())?,
            DecapsulationInner::MlKem768(key) => key
                .decapsulate_slice(ciphertext)
                .map(|ss| SecretBytes::copy_from(ss.as_bytes()))
                .map_err(|_| length_error())?,
            DecapsulationInner::MlKem1024(key) => key
                .decapsulate_slice(ciphertext)
                .map(|ss| SecretBytes::copy_from(ss.as_bytes()))
                .map_err(|_| length_error())?,
            #[cfg(feature = "hybrid")]
            DecapsulationInner::Hybrid(key) => key.decapsulate(ciphertext)?,
        };
        Ok(SharedSecret { bytes, algorithm })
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
#[cfg(feature = "hybrid")]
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
    /// # Errors
    ///
    /// [`Error::InvalidLength`], [`Error::InvalidEncapsulationKey`].
    pub fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != algorithm.encapsulation_key_len() {
            return Err(Error::InvalidLength {
                what: "KEM encapsulation key",
                expected: algorithm.encapsulation_key_len(),
                actual: bytes.len(),
            });
        }
        let invalid = |_| Error::InvalidEncapsulationKey;
        let inner = match algorithm {
            KemAlgorithm::MlKem512 => EncapsulationInner::MlKem512(Box::new(
                mlkem512::EncapsulationKey::from_bytes(bytes).map_err(invalid)?,
            )),
            KemAlgorithm::MlKem768 => EncapsulationInner::MlKem768(Box::new(
                mlkem768::EncapsulationKey::from_bytes(bytes).map_err(invalid)?,
            )),
            KemAlgorithm::MlKem1024 => EncapsulationInner::MlKem1024(Box::new(
                mlkem1024::EncapsulationKey::from_bytes(bytes).map_err(invalid)?,
            )),
            #[cfg(feature = "hybrid")]
            KemAlgorithm::X25519MlKem768 | KemAlgorithm::XWing => {
                let spec = algorithm.hybrid().ok_or(Error::InvalidEncapsulationKey)?;
                EncapsulationInner::Hybrid(Box::new(HybridEncapsulationKey::from_bytes(
                    spec, bytes,
                )?))
            }
        };
        Ok(Self { inner })
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> KemAlgorithm {
        match &self.inner {
            EncapsulationInner::MlKem512(_) => KemAlgorithm::MlKem512,
            EncapsulationInner::MlKem768(_) => KemAlgorithm::MlKem768,
            EncapsulationInner::MlKem1024(_) => KemAlgorithm::MlKem1024,
            #[cfg(feature = "hybrid")]
            EncapsulationInner::Hybrid(key) => hybrid_algorithm(key.spec()),
        }
    }

    /// The encoded key (for X25519MLKEM768: the client key share, ML-KEM
    /// part first as RFC 10024 specifies).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.inner {
            EncapsulationInner::MlKem512(key) => key.to_bytes().to_vec(),
            EncapsulationInner::MlKem768(key) => key.to_bytes().to_vec(),
            EncapsulationInner::MlKem1024(key) => key.to_bytes().to_vec(),
            #[cfg(feature = "hybrid")]
            EncapsulationInner::Hybrid(key) => key.to_bytes(),
        }
    }

    /// Encapsulates a fresh shared secret with randomness from the operating
    /// system. Returns the ciphertext to send (for X25519MLKEM768: the
    /// server key share) and the secret.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`]; for X25519MLKEM768,
    /// [`Error::NonContributoryX25519`] if the client's X25519 share yields
    /// the all-zero secret.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SharedSecret), Error> {
        self.encapsulate_with_rng(&mut SystemRandom)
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
    /// As [`EncapsulationKey::encapsulate`].
    pub fn encapsulate_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(Vec<u8>, SharedSecret), Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let algorithm = self.algorithm();
        let (ciphertext, bytes) = match &self.inner {
            EncapsulationInner::MlKem512(key) => {
                let (ct, ss) = key.encapsulate(rng)?;
                (ct.to_vec(), SecretBytes::copy_from(ss.as_bytes()))
            }
            EncapsulationInner::MlKem768(key) => {
                let (ct, ss) = key.encapsulate(rng)?;
                (ct.to_vec(), SecretBytes::copy_from(ss.as_bytes()))
            }
            EncapsulationInner::MlKem1024(key) => {
                let (ct, ss) = key.encapsulate(rng)?;
                (ct.to_vec(), SecretBytes::copy_from(ss.as_bytes()))
            }
            #[cfg(feature = "hybrid")]
            EncapsulationInner::Hybrid(key) => key.encapsulate(rng)?,
        };
        Ok((ciphertext, SharedSecret { bytes, algorithm }))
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
