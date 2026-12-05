//! Signatures: ML-DSA (FIPS 204) chosen at run time.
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
use latticegate_rng::{SecureRandom, SystemRandom};

use crate::Error;
use crate::names::{self, Known};
use crate::secret::{SecretBytes, boxed, key_scrub_words};

/// A signature algorithm: one of the three ML-DSA parameter sets of
/// FIPS 204, pure (not pre-hash) variant.
///
/// The canonical names are the JOSE and COSE algorithm identifiers of
/// RFC 9964: `"ML-DSA-44"`, `"ML-DSA-65"`, `"ML-DSA-87"`. Parse them with
/// [`SignatureAlgorithm::from_name`] or `str::parse`; names are exact.
///
/// The default is ML-DSA-65 (security category 3). FIPS 204 recommends no
/// default; ML-DSA-65 is this project's choice for general use (see
/// `docs/research/G3-hybrid-and-parameter-default-interop.md`). ML-DSA-87 is
/// the CNSA 2.0 parameter set.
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
}

/// The canonical signature algorithm names, for error messages.
const SIGNATURE_NAMES: &str = "ML-DSA-44, ML-DSA-65, ML-DSA-87";

impl SignatureAlgorithm {
    /// Every signature algorithm, weakest first.
    pub const ALL: &'static [Self] = &[Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The canonical name (RFC 9964 identifier), for example `"ML-DSA-65"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Parses a canonical name.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for a name this crate does not know (with
    /// a suggestion when the name differs only in case or punctuation), and
    /// [`Error::WrongAlgorithmKind`] for a key-encapsulation name.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        match names::lookup(name, SIGNATURE_NAMES)? {
            Known::Signature(algorithm) => Ok(algorithm),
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

    /// The NIST security category (FIPS 204, Table 1).
    #[must_use]
    pub const fn security_category(self) -> u8 {
        match self {
            Self::MlDsa44 => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 5,
        }
    }

    /// The length of an encoded verifying (public) key, in bytes.
    #[must_use]
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => mldsa44::VERIFYING_KEY_LEN,
            Self::MlDsa65 => mldsa65::VERIFYING_KEY_LEN,
            Self::MlDsa87 => mldsa87::VERIFYING_KEY_LEN,
        }
    }

    /// The length of a signature, in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => mldsa44::SIGNATURE_LEN,
            Self::MlDsa65 => mldsa65::SIGNATURE_LEN,
            Self::MlDsa87 => mldsa87::SIGNATURE_LEN,
        }
    }

    /// The length of the private-key seed ξ, in bytes (32 for every
    /// parameter set).
    #[must_use]
    pub const fn seed_len(self) -> usize {
        latticegate_mldsa::SEED_LEN
    }

    /// The length of the expanded private-key encoding of FIPS 204
    /// (Algorithm 24), in bytes. This crate stores seeds; the expanded form
    /// exists only for import.
    #[must_use]
    pub const fn expanded_signing_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => mldsa44::SIGNING_KEY_LEN,
            Self::MlDsa65 => mldsa65::SIGNING_KEY_LEN,
            Self::MlDsa87 => mldsa87::SIGNING_KEY_LEN,
        }
    }

    /// λ, the collision strength in bits that a HashML-DSA pre-hash must
    /// have for this parameter set (FIPS 204, Table 1 and Section 5.4).
    #[must_use]
    pub const fn lambda(self) -> u16 {
        match self {
            Self::MlDsa44 => mldsa44::LAMBDA,
            Self::MlDsa65 => mldsa65::LAMBDA,
            Self::MlDsa87 => mldsa87::LAMBDA,
        }
    }

    /// The specification that defines the algorithm.
    #[must_use]
    pub const fn specification(self) -> &'static str {
        "FIPS 204"
    }

    /// Fails with [`Error::WeakPreHash`] if `prehash` is weaker than this
    /// parameter set requires.
    fn check_prehash(self, prehash: PreHash) -> Result<(), Error> {
        if prehash.is_adequate_for(self.lambda()) {
            Ok(())
        } else {
            Err(Error::WeakPreHash {
                algorithm: self.name(),
                required_bits: self.lambda(),
            })
        }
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

/// The typed primitive key behind a [`SigningKey`]. Boxed: the key objects
/// cache the expanded matrix and are 37 to 97 KB.
enum SigningInner {
    MlDsa44(Box<mldsa44::SigningKey>),
    MlDsa65(Box<mldsa65::SigningKey>),
    MlDsa87(Box<mldsa87::SigningKey>),
}

/// The typed primitive key behind a [`VerifyingKey`] (22 to 68 KB, boxed).
#[derive(Clone)]
enum VerifyingInner {
    MlDsa44(Box<mldsa44::VerifyingKey>),
    MlDsa65(Box<mldsa65::VerifyingKey>),
    MlDsa87(Box<mldsa87::VerifyingKey>),
}

/// Runs `$body` with `$key` bound to the typed key of whichever parameter
/// set `$inner` holds.
macro_rules! with_signing_key {
    ($inner:expr, |$key:ident| $body:expr) => {
        match $inner {
            SigningInner::MlDsa44($key) => $body,
            SigningInner::MlDsa65($key) => $body,
            SigningInner::MlDsa87($key) => $body,
        }
    };
}

/// As [`with_signing_key`], for verifying keys.
macro_rules! with_verifying_key {
    ($inner:expr, |$key:ident| $body:expr) => {
        match $inner {
            VerifyingInner::MlDsa44($key) => $body,
            VerifyingInner::MlDsa65($key) => $body,
            VerifyingInner::MlDsa87($key) => $body,
        }
    };
}

/// An ML-DSA signing (private) key of a parameter set chosen at run time.
///
/// Secret. Zeroized on drop; no `Clone`, no `PartialEq`, and `Debug` shows
/// only the algorithm. The private key is its 32-byte seed
/// ([`SigningKey::to_seed`]); store the algorithm with it, because the same
/// seed gives an unrelated key under another parameter set.
pub struct SigningKey {
    inner: SigningInner,
}

impl SigningKey {
    /// Generates a new key pair with randomness from the operating system:
    /// FIPS 204, Algorithm 1, followed by a pairwise-consistency test.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if the operating system's generator fails,
    /// [`Error::PairwiseConsistency`] if the new key fails its self-test.
    pub fn generate(algorithm: SignatureAlgorithm) -> Result<Self, Error> {
        Self::generate_with_rng(algorithm, &mut SystemRandom)
    }

    /// Like [`SigningKey::generate`], with randomness from `rng`.
    ///
    /// FIPS 204, Section 3.6.1 requires an approved random bit generator of
    /// at least 128 (ML-DSA-44), 192 (ML-DSA-65) or 256 (ML-DSA-87) bits of
    /// security strength. A predictable `rng` gives a predictable key.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::generate`].
    pub fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: SignatureAlgorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let inner = match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                SigningInner::MlDsa44(boxed::<_, { key_scrub_words::<mldsa44::SigningKey>() }>(
                    || Ok(mldsa44::SigningKey::generate(rng)?),
                )?)
            }
            SignatureAlgorithm::MlDsa65 => {
                SigningInner::MlDsa65(boxed::<_, { key_scrub_words::<mldsa65::SigningKey>() }>(
                    || Ok(mldsa65::SigningKey::generate(rng)?),
                )?)
            }
            SignatureAlgorithm::MlDsa87 => {
                SigningInner::MlDsa87(boxed::<_, { key_scrub_words::<mldsa87::SigningKey>() }>(
                    || Ok(mldsa87::SigningKey::generate(rng)?),
                )?)
            }
        };
        Ok(Self { inner })
    }

    /// Re-creates a key pair from its 32-byte seed ξ (FIPS 204,
    /// Algorithm 6, ML-DSA.KeyGen_internal), as stored by
    /// [`SigningKey::to_seed`].
    ///
    /// The seed must come from [`SigningKey::generate`] or another approved
    /// random bit generator; this is not a key-derivation function, and a
    /// predictable seed gives a predictable key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `seed` is exactly 32 bytes.
    pub fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        let seed: &[u8; latticegate_mldsa::SEED_LEN] =
            seed.try_into().map_err(|_| Error::InvalidLength {
                what: "ML-DSA seed",
                expected: latticegate_mldsa::SEED_LEN,
                actual: seed.len(),
            })?;
        let inner = match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                SigningInner::MlDsa44(boxed::<_, { key_scrub_words::<mldsa44::SigningKey>() }>(
                    || Ok(mldsa44::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::MlDsa65 => {
                SigningInner::MlDsa65(boxed::<_, { key_scrub_words::<mldsa65::SigningKey>() }>(
                    || Ok(mldsa65::SigningKey::from_seed(seed)),
                )?)
            }
            SignatureAlgorithm::MlDsa87 => {
                SigningInner::MlDsa87(boxed::<_, { key_scrub_words::<mldsa87::SigningKey>() }>(
                    || Ok(mldsa87::SigningKey::from_seed(seed)),
                )?)
            }
        };
        Ok(Self { inner })
    }

    /// Imports a private key in the expanded encoding of FIPS 204
    /// (Algorithm 25, skDecode), for interoperability with systems that do
    /// not keep seeds.
    ///
    /// The import validates everything the encoding allows: the length,
    /// the coefficient ranges of s1 and s2, and that t0 and tr agree with
    /// ρ, s1 and s2 (which catches both inconsistent keys of RFC 9881,
    /// Appendix C.4). A key imported this way has no seed:
    /// [`SigningKey::to_seed`] and the PKCS#8 export fail for it. The
    /// signing seed K inside the encoding cannot be checked.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong length, [`Error::InvalidPrivateKey`]
    /// if validation fails.
    pub fn from_expanded_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != algorithm.expanded_signing_key_len() {
            return Err(Error::InvalidLength {
                what: "ML-DSA expanded private key",
                expected: algorithm.expanded_signing_key_len(),
                actual: bytes.len(),
            });
        }
        let inner = match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                SigningInner::MlDsa44(boxed::<_, { key_scrub_words::<mldsa44::SigningKey>() }>(
                    || Ok(mldsa44::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            SignatureAlgorithm::MlDsa65 => {
                SigningInner::MlDsa65(boxed::<_, { key_scrub_words::<mldsa65::SigningKey>() }>(
                    || Ok(mldsa65::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
            SignatureAlgorithm::MlDsa87 => {
                SigningInner::MlDsa87(boxed::<_, { key_scrub_words::<mldsa87::SigningKey>() }>(
                    || Ok(mldsa87::SigningKey::from_expanded_bytes(bytes)?),
                )?)
            }
        };
        Ok(Self { inner })
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self.inner {
            SigningInner::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            SigningInner::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            SigningInner::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
        }
    }

    /// The 32-byte seed ξ: the canonical, recommended form of the private
    /// key. Store it together with [`SigningKey::algorithm`].
    ///
    /// # Errors
    ///
    /// [`Error::SeedUnavailable`] if the key was imported in expanded form.
    pub fn to_seed(&self) -> Result<SecretBytes, Error> {
        with_signing_key!(&self.inner, |key| {
            key.to_seed()
                .map(|seed| SecretBytes::copy_from(&seed[..]))
                .ok_or(Error::SeedUnavailable)
        })
    }

    /// The expanded private-key encoding of FIPS 204 (Algorithm 24), for
    /// the "both" consistency check of RFC 9881. Crate-internal: this crate
    /// exports seeds only.
    pub(crate) fn to_expanded_bytes(&self) -> SecretBytes {
        with_signing_key!(&self.inner, |key| {
            SecretBytes::copy_from(&key.to_expanded_bytes()[..])
        })
    }

    /// The matching verifying (public) key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        let inner = match &self.inner {
            SigningInner::MlDsa44(key) => VerifyingInner::MlDsa44(Box::new(key.verifying_key())),
            SigningInner::MlDsa65(key) => VerifyingInner::MlDsa65(Box::new(key.verifying_key())),
            SigningInner::MlDsa87(key) => VerifyingInner::MlDsa87(Box::new(key.verifying_key())),
        };
        VerifyingKey { inner }
    }

    /// Signs `message` with pure ML-DSA (FIPS 204, Algorithm 2), hedged:
    /// fresh randomness from the operating system goes into every
    /// signature, so signing the same message twice gives two different,
    /// equally valid signatures.
    ///
    /// `context` is FIPS 204's context string, at most 255 bytes. Pass `b""`
    /// unless your protocol defines one: JOSE (RFC 9964), X.509 (RFC 9881)
    /// and TLS all use the empty context, and a signature made with one
    /// context verifies under no other.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`], [`Error::RandomSource`].
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with_rng(&mut SystemRandom, message, context)
    }

    /// Like [`SigningKey::sign`], with the per-signature randomness drawn
    /// from `rng`. A constant `rng` makes signing deterministic, which
    /// FIPS 204 Section 3.4 advises against where side channels matter.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign`].
    pub fn sign_with_rng<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        with_signing_key!(&self.inner, |key| {
            Ok(key.sign(rng, message, context)?.to_vec())
        })
    }

    /// Signs a digest computed by the caller: HashML-DSA (FIPS 204,
    /// Algorithm 4), hedged.
    ///
    /// Prefer [`SigningKey::sign`]: FIPS 204 prefers pure ML-DSA, and
    /// RFC 9881 forbids HashML-DSA in X.509. Use one key for one of the
    /// two only. `digest` must be `prehash`'s output for the message.
    ///
    /// Unlike the primitive, this refuses pre-hash functions weaker than
    /// the parameter set (FIPS 204, Section 5.4): SHA-256 and SHAKE128 are
    /// enough for ML-DSA-44 only, SHA-384 for ML-DSA-65; ML-DSA-87 needs
    /// SHA-512, SHA3-512 or SHAKE256.
    ///
    /// # Errors
    ///
    /// [`Error::WeakPreHash`], [`Error::InvalidLength`] if `digest` has the
    /// wrong length for `prehash`, [`Error::ContextTooLong`],
    /// [`Error::RandomSource`].
    pub fn sign_prehashed(
        &self,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.sign_prehashed_with_rng(&mut SystemRandom, prehash, digest, context)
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
        self.algorithm().check_prehash(prehash)?;
        if digest.len() != prehash.digest_len() {
            return Err(Error::InvalidLength {
                what: "pre-hash digest",
                expected: prehash.digest_len(),
                actual: digest.len(),
            });
        }
        with_signing_key!(&self.inner, |key| {
            Ok(key.sign_prehashed(rng, prehash, digest, context)?.to_vec())
        })
    }

    /// Signs an externally computed message representative μ (FIPS 204,
    /// Algorithm 7 from line 7; the "external μ" interface of the NIST FAQ
    /// of 2025-03-19), hedged.
    ///
    /// Compute μ with [`VerifyingKey::mu_hasher`] of this key. μ is opaque:
    /// this function cannot check how it was formed, and signs whatever it
    /// is given. A service that signs μ values on request must authorise
    /// them itself.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`].
    pub fn sign_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
        self.sign_mu_with_rng(&mut SystemRandom, mu)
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
        with_signing_key!(&self.inner, |key| Ok(key.sign_mu(rng, mu)?.to_vec()))
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey {{ algorithm: {}, .. }}", self.algorithm())
    }
}

/// An ML-DSA verifying (public) key of a parameter set chosen at run time.
///
/// Public. `Clone`, and `==` compares the algorithm and the encoded key.
#[derive(Clone)]
pub struct VerifyingKey {
    inner: VerifyingInner,
}

impl VerifyingKey {
    /// Decodes a public key (FIPS 204, Algorithm 23). Every byte string of
    /// the right length is a valid ML-DSA public key; the length is the
    /// only check FIPS 204 defines.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` has exactly
    /// [`SignatureAlgorithm::verifying_key_len`] bytes.
    pub fn from_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != algorithm.verifying_key_len() {
            return Err(Error::InvalidLength {
                what: "ML-DSA verifying key",
                expected: algorithm.verifying_key_len(),
                actual: bytes.len(),
            });
        }
        let inner = match algorithm {
            SignatureAlgorithm::MlDsa44 => {
                VerifyingInner::MlDsa44(Box::new(mldsa44::VerifyingKey::from_bytes(bytes)?))
            }
            SignatureAlgorithm::MlDsa65 => {
                VerifyingInner::MlDsa65(Box::new(mldsa65::VerifyingKey::from_bytes(bytes)?))
            }
            SignatureAlgorithm::MlDsa87 => {
                VerifyingInner::MlDsa87(Box::new(mldsa87::VerifyingKey::from_bytes(bytes)?))
            }
        };
        Ok(Self { inner })
    }

    /// The algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self.inner {
            VerifyingInner::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            VerifyingInner::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            VerifyingInner::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
        }
    }

    /// The encoded public key (FIPS 204, Algorithm 22): the raw bytes that
    /// go into a JWK `pub` member or a SubjectPublicKeyInfo.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        with_verifying_key!(&self.inner, |key| key.to_bytes().to_vec())
    }

    /// Verifies a pure ML-DSA signature (FIPS 204, Algorithm 3) on
    /// `message` with context string `context`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] for every failure: a wrong signature, a
    /// signature of the wrong length or encoding, or a context longer than
    /// 255 bytes.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
        with_verifying_key!(&self.inner, |key| key
            .verify(message, context, signature)
            .map_err(|_| Error::InvalidSignature))
    }

    /// Verifies a HashML-DSA signature (FIPS 204, Algorithm 5) on a digest
    /// computed by the caller with `prehash`.
    ///
    /// # Errors
    ///
    /// [`Error::WeakPreHash`] if `prehash` is weaker than the parameter set
    /// requires (see [`SigningKey::sign_prehashed`]); otherwise
    /// [`Error::InvalidSignature`] for every failure.
    pub fn verify_prehashed(
        &self,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.algorithm().check_prehash(prehash)?;
        with_verifying_key!(&self.inner, |key| key
            .verify_prehashed(prehash, digest, context, signature)
            .map_err(|_| Error::InvalidSignature))
    }

    /// Verifies a signature against an externally computed message
    /// representative μ (FIPS 204, Algorithm 8 from line 8).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] for every failure.
    pub fn verify_mu(&self, mu: &[u8; 64], signature: &[u8]) -> Result<(), Error> {
        with_verifying_key!(&self.inner, |key| key
            .verify_mu(mu, signature)
            .map_err(|_| Error::InvalidSignature))
    }

    /// Starts a streaming computation of μ for pure ML-DSA under this key
    /// and `context`; feed the message with `update`, then pass `finalize()`
    /// to [`SigningKey::sign_mu`] or [`VerifyingKey::verify_mu`].
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`].
    pub fn mu_hasher(&self, context: &[u8]) -> Result<MuHasher, Error> {
        with_verifying_key!(&self.inner, |key| Ok(key.mu_hasher(context)?))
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
        write!(f, "VerifyingKey {{ algorithm: {}, rho: ", self.algorithm())?;
        for byte in &bytes[..8] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…, .. }")
    }
}
