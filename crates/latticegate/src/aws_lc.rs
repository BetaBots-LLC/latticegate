//! The AWS-LC backend: the `aws-lc` feature, decision record 0016.
//!
//! ML-DSA (FIPS 204) and ML-KEM (FIPS 203) run in AWS-LC, through
//! `aws-lc-rs` (non-FIPS `aws-lc-sys` build). The types here are the inner
//! keys of [`crate::SigningKey`], [`crate::VerifyingKey`],
//! [`crate::DecapsulationKey`] and [`crate::EncapsulationKey`] in such a
//! build; they have the same crate-internal methods as the first-party
//! inner keys in `sig.rs` and `kem.rs`.
//!
//! No silent fallback: what AWS-LC cannot do exactly as this crate's API
//! defines it is refused with [`Error::NotSupportedByBackend`], and the
//! first-party primitives never do it instead. The only first-party code on
//! these paths handles no secret and makes no signature decision: the
//! external-μ hash of public values ([`VerifyingInner::mu_hasher`]), PKCS#8
//! parsing (the seed of a key AWS-LC generated is read from the PKCS#8 that
//! aws-lc-rs writes), and the byte comparison of a pairwise-consistency
//! test. The facts behind every refusal (aws-lc-rs 1.19.0) are in the
//! decision record.

use std::sync::Arc;

use aws_lc_rs::encoding::AsRawBytes as _;
use aws_lc_rs::kem;
use aws_lc_rs::signature::{
    self, KeyPair as _, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm,
};
use latticegate_mldsa::{MuHasher, PreHash, mldsa44, mldsa65, mldsa87};
use latticegate_rng::SecureRandom;

use crate::secret::{SecretBytes, ct_eq};
use crate::{Error, KemAlgorithm, SignatureAlgorithm};

/// The backend's name, as [`crate::backend::Backend::name`] reports it.
pub(crate) const NAME: &str = "aws-lc";

/// The version of AWS-LC linked into this build, as aws-lc-rs reports it
/// (`aws_lc_rs::awslc_version`, for example `"5.12.0"`).
pub(crate) fn awslc_version() -> &'static str {
    aws_lc_rs::awslc_version()
}

/// What this backend refuses, one line per capability: the rows of the
/// table in decision record 0016 that say "refused".
pub(crate) const REFUSED: &[&str] = &[
    CONTEXT,
    PRE_HASH,
    EXTERNAL_MU,
    SIGNING_RANDOMNESS,
    ML_KEM_SEED,
    ENCAPSULATION_RANDOMNESS,
    KEY_CHECK_RANDOMNESS,
    SLH_DSA,
    X_WING,
    X25519_MLKEM768,
];

/// A refused capability: ML-DSA with a context string.
pub(crate) const CONTEXT: &str = "ML-DSA with a non-empty context string (aws-lc-rs 1.19 signs and \
                                  verifies pure ML-DSA with the empty context only)";
/// A refused capability: HashML-DSA.
pub(crate) const PRE_HASH: &str = "HashML-DSA, signing or verifying a pre-hashed message (aws-lc-rs \
                                   1.19 has no pre-hash ML-DSA)";
/// A refused capability: external μ.
pub(crate) const EXTERNAL_MU: &str = "signing or verifying an external message representative μ \
                                      (aws-lc-rs 1.19 has no external-μ API)";
/// A refused capability: signing randomness from the caller.
pub(crate) const SIGNING_RANDOMNESS: &str = "ML-DSA signing with randomness from the caller (AWS-LC \
                                             draws the per-signature randomness itself; `sign` \
                                             signs, hedged, with it)";
/// A refused capability: ML-KEM keys as seeds.
pub(crate) const ML_KEM_SEED: &str = "ML-KEM key generation and ML-KEM keys from or to a seed \
                                      (aws-lc-rs 1.19 can neither create an ML-KEM key from its \
                                      64-byte seed nor export the seed, and decision record 0004 \
                                      keeps private keys as seeds; expanded keys import)";
/// A refused capability: encapsulation randomness from the caller.
pub(crate) const ENCAPSULATION_RANDOMNESS: &str = "ML-KEM encapsulation with randomness from the \
                                                   caller (AWS-LC draws it itself; `encapsulate` \
                                                   uses it)";
/// A refused capability: the import's consistency test with the caller's
/// randomness.
pub(crate) const KEY_CHECK_RANDOMNESS: &str = "the pairwise-consistency test of an expanded ML-KEM \
                                               key with randomness from the caller (AWS-LC draws \
                                               it itself; `from_expanded_bytes` runs the test)";
/// A refused capability: SLH-DSA.
pub(crate) const SLH_DSA: &str = "SLH-DSA (aws-lc-rs 1.19 has no SLH-DSA)";
/// A refused capability: X-Wing.
pub(crate) const X_WING: &str = "X-Wing (its private key is a seed that expands into an ML-KEM-768 \
                                 key pair, which aws-lc-rs 1.19 cannot create from a seed)";
/// A refused capability: X25519MLKEM768.
pub(crate) const X25519_MLKEM768: &str = "X25519MLKEM768 (not built on AWS-LC: its X25519 half \
                                          would have to come from AWS-LC as well, so that one \
                                          algorithm does not mix two backends)";

/// [`Error::NotSupportedByBackend`] for `capability`.
pub(crate) fn refuse<T>(capability: &'static str) -> Result<T, Error> {
    Err(Error::NotSupportedByBackend {
        backend: NAME,
        capability,
    })
}

// ---- ML-DSA ----------------------------------------------------------------

/// The aws-lc-rs signing algorithm for an ML-DSA parameter set; SLH-DSA is
/// refused.
fn signing_algorithm(
    algorithm: SignatureAlgorithm,
) -> Result<&'static PqdsaSigningAlgorithm, Error> {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => Ok(&signature::ML_DSA_44_SIGNING),
        SignatureAlgorithm::MlDsa65 => Ok(&signature::ML_DSA_65_SIGNING),
        SignatureAlgorithm::MlDsa87 => Ok(&signature::ML_DSA_87_SIGNING),
        #[cfg(feature = "slh-dsa")]
        _ => refuse(SLH_DSA),
    }
}

/// The aws-lc-rs verification algorithm for an ML-DSA parameter set;
/// SLH-DSA is refused.
fn verification_algorithm(
    algorithm: SignatureAlgorithm,
) -> Result<&'static PqdsaVerificationAlgorithm, Error> {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => Ok(&signature::ML_DSA_44),
        SignatureAlgorithm::MlDsa65 => Ok(&signature::ML_DSA_65),
        SignatureAlgorithm::MlDsa87 => Ok(&signature::ML_DSA_87),
        #[cfg(feature = "slh-dsa")]
        _ => refuse(SLH_DSA),
    }
}

/// The checks on a context string before AWS-LC signs: longer than 255
/// bytes is [`Error::ContextTooLong`], as with the first-party backend;
/// any other non-empty context is refused.
fn signing_context(context: &[u8]) -> Result<(), Error> {
    if context.len() > 255 {
        Err(Error::ContextTooLong)
    } else if context.is_empty() {
        Ok(())
    } else {
        refuse(CONTEXT)
    }
}

/// An ML-DSA signing key in AWS-LC, with its seed when it has one.
///
/// Secret. AWS-LC frees the key with `OPENSSL_free`, which overwrites the
/// allocation first; the seed copy is a [`SecretBytes`]. No `Clone`, no
/// `Debug` (the public type prints only the algorithm).
pub(crate) struct SigningInner {
    algorithm: SignatureAlgorithm,
    pair: PqdsaKeyPair,
    /// ξ (FIPS 204, Algorithm 1), unless the key was imported expanded.
    seed: Option<SecretBytes>,
    public: VerifyingInner,
}

impl SigningInner {
    /// AWS-LC's key generation (FIPS 204, Algorithm 1, with AWS-LC's random
    /// generator). aws-lc-rs 1.19 has no accessor for the seed: the seed is
    /// read back from the seed-form PKCS#8 (RFC 9881) that `to_pkcs8v1`
    /// writes.
    pub(crate) fn generate(algorithm: SignatureAlgorithm) -> Result<Self, Error> {
        let signing = signing_algorithm(algorithm)?;
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        // AWS-LC fails key generation only if its random generator or its
        // pairwise-consistency self-test fails.
        let pair = PqdsaKeyPair::generate(signing).map_err(|_| Error::RandomSource)?;
        let document = pair.to_pkcs8v1().map_err(|_| Error::SeedUnavailable)?;
        let seed = crate::pkix::ml_dsa_seed_from_pkcs8(algorithm, document.as_ref())?;
        Self::assemble(algorithm, pair, Some(seed))
    }

    /// ξ from `rng`, expanded by AWS-LC (FIPS 204, Algorithm 6): exactly
    /// the key the first-party backend makes from the same `rng` output.
    pub(crate) fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: SignatureAlgorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        signing_algorithm(algorithm)?;
        let mut seed = SecretBytes::copy_from(&[0u8; latticegate_mldsa::SEED_LEN]);
        rng.fill(seed.as_mut_bytes())?;
        Self::from_seed(algorithm, seed.as_bytes())
    }

    /// `PqdsaKeyPair::from_seed`: ML-DSA.KeyGen_internal (FIPS 204,
    /// Algorithm 6) in AWS-LC.
    pub(crate) fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        let signing = signing_algorithm(algorithm)?;
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let pair = PqdsaKeyPair::from_seed(signing, seed).map_err(|_| Error::InvalidLength {
            what: "ML-DSA seed",
            expected: latticegate_mldsa::SEED_LEN,
            actual: seed.len(),
        })?;
        Self::assemble(algorithm, pair, Some(SecretBytes::copy_from(seed)))
    }

    /// `PqdsaKeyPair::from_raw_private_key`. AWS-LC (mldsa-native's
    /// `pk_from_sk`) checks the coefficient ranges of s1 and s2 and that t0
    /// and tr agree with ρ, s1 and s2, as the first-party import does.
    pub(crate) fn from_expanded_bytes(
        algorithm: SignatureAlgorithm,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        let signing = signing_algorithm(algorithm)?;
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let pair = PqdsaKeyPair::from_raw_private_key(signing, bytes)
            .map_err(|_| Error::InvalidPrivateKey)?;
        Self::assemble(algorithm, pair, None)
    }

    fn assemble(
        algorithm: SignatureAlgorithm,
        pair: PqdsaKeyPair,
        seed: Option<SecretBytes>,
    ) -> Result<Self, Error> {
        let public = VerifyingInner::from_bytes(algorithm, pair.public_key().as_ref())?;
        Ok(Self {
            algorithm,
            pair,
            seed,
            public,
        })
    }

    pub(crate) fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    pub(crate) fn to_seed(&self) -> Result<SecretBytes, Error> {
        self.seed
            .as_ref()
            .map(|seed| SecretBytes::copy_from(seed.as_bytes()))
            .ok_or(Error::SeedUnavailable)
    }

    /// The expanded private key (FIPS 204, Algorithm 24) that AWS-LC holds.
    pub(crate) fn to_expanded_bytes(&self) -> Result<SecretBytes, Error> {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let raw = self
            .pair
            .private_key()
            .as_raw_bytes()
            .map_err(|_| Error::InvalidPrivateKey)?;
        Ok(SecretBytes::copy_from(raw.as_ref()))
    }

    pub(crate) fn verifying_key(&self) -> VerifyingInner {
        self.public.clone()
    }

    /// Pure ML-DSA, empty context, hedged with AWS-LC's randomness
    /// (mldsa-native draws rnd for every signature).
    pub(crate) fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        signing_context(context)?;
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        let mut signature = vec![0u8; self.algorithm.signature_len()];
        // AWS-LC fails to sign only if its random generator fails.
        let written = self
            .pair
            .sign(message, &mut signature)
            .map_err(|_| Error::RandomSource)?;
        signature.truncate(written);
        Ok(signature)
    }

    pub(crate) fn sign_with_rng<R: SecureRandom + ?Sized>(
        &self,
        _rng: &mut R,
        _message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if context.len() > 255 {
            return Err(Error::ContextTooLong);
        }
        refuse(SIGNING_RANDOMNESS)
    }

    pub(crate) fn sign_prehashed(
        &self,
        _prehash: PreHash,
        _digest: &[u8],
        _context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        refuse(PRE_HASH)
    }

    pub(crate) fn sign_prehashed_with_rng<R: SecureRandom + ?Sized>(
        &self,
        _rng: &mut R,
        _prehash: PreHash,
        _digest: &[u8],
        _context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        refuse(PRE_HASH)
    }

    pub(crate) fn sign_mu(&self, _mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
        refuse(EXTERNAL_MU)
    }

    pub(crate) fn sign_mu_with_rng<R: SecureRandom + ?Sized>(
        &self,
        _rng: &mut R,
        _mu: &[u8; 64],
    ) -> Result<Vec<u8>, Error> {
        refuse(EXTERNAL_MU)
    }
}

/// An ML-DSA public key, parsed by AWS-LC once.
#[derive(Clone)]
pub(crate) struct VerifyingInner {
    algorithm: SignatureAlgorithm,
    bytes: Box<[u8]>,
    key: ParsedPublicKey,
}

impl VerifyingInner {
    /// `bytes` has the algorithm's length (checked by the caller), so
    /// aws-lc-rs parses them as a raw key, never as a SubjectPublicKeyInfo.
    pub(crate) fn from_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let verification = verification_algorithm(algorithm)?;
        let key =
            ParsedPublicKey::new(verification, bytes).map_err(|_| Error::InvalidEncoding {
                reason: "AWS-LC did not accept the ML-DSA public key",
            })?;
        Ok(Self {
            algorithm,
            bytes: bytes.into(),
            key,
        })
    }

    pub(crate) fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    /// Pure ML-DSA verification with the empty context, in AWS-LC. A
    /// context longer than 255 bytes fails as it does with the first-party
    /// backend; any other non-empty context is refused.
    pub(crate) fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        if context.len() > 255 {
            return Err(Error::InvalidSignature);
        }
        if !context.is_empty() {
            return refuse(CONTEXT);
        }
        self.key
            .verify_sig(message, signature)
            .map_err(|_| Error::InvalidSignature)
    }

    pub(crate) fn verify_prehashed(
        &self,
        _prehash: PreHash,
        _digest: &[u8],
        _context: &[u8],
        _signature: &[u8],
    ) -> Result<(), Error> {
        refuse(PRE_HASH)
    }

    pub(crate) fn verify_mu(&self, _mu: &[u8; 64], _signature: &[u8]) -> Result<(), Error> {
        refuse(EXTERNAL_MU)
    }

    /// μ = H(H(pk, 64) ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64) is a hash of public values
    /// (FIPS 204, Algorithm 7, line 6), so `latticegate-mldsa` computes it,
    /// for a signer that accepts μ; decision record 0016.
    pub(crate) fn mu_hasher(&self, context: &[u8]) -> Result<MuHasher, Error> {
        Ok(match self.algorithm {
            SignatureAlgorithm::MlDsa44 => {
                mldsa44::VerifyingKey::from_bytes(&self.bytes)?.mu_hasher(context)?
            }
            SignatureAlgorithm::MlDsa65 => {
                mldsa65::VerifyingKey::from_bytes(&self.bytes)?.mu_hasher(context)?
            }
            SignatureAlgorithm::MlDsa87 => {
                mldsa87::VerifyingKey::from_bytes(&self.bytes)?.mu_hasher(context)?
            }
            #[cfg(feature = "slh-dsa")]
            _ => return refuse(SLH_DSA),
        })
    }
}

// ---- ML-KEM ----------------------------------------------------------------

/// The aws-lc-rs algorithm for an ML-KEM parameter set; the hybrids are
/// refused.
fn kem_algorithm(algorithm: KemAlgorithm) -> Result<&'static kem::Algorithm, Error> {
    match algorithm {
        KemAlgorithm::MlKem512 => Ok(&kem::ML_KEM_512),
        KemAlgorithm::MlKem768 => Ok(&kem::ML_KEM_768),
        KemAlgorithm::MlKem1024 => Ok(&kem::ML_KEM_1024),
        #[cfg(feature = "hybrid")]
        KemAlgorithm::XWing => refuse(X_WING),
        #[cfg(feature = "hybrid")]
        KemAlgorithm::X25519MlKem768 => refuse(X25519_MLKEM768),
    }
}

/// An ML-KEM encapsulation key in AWS-LC that has passed AWS-LC's FIPS 203
/// Section 7.2 check.
#[derive(Clone)]
pub(crate) struct EncapsulationInner {
    algorithm: KemAlgorithm,
    key: Arc<kem::EncapsulationKey>,
    bytes: Box<[u8]>,
}

impl EncapsulationInner {
    /// `kem::EncapsulationKey::new` checks only the length; AWS-LC makes
    /// the modulus check of FIPS 203, Section 7.2 when it encapsulates. So
    /// the import encapsulates once, to have AWS-LC's verdict now, and
    /// discards the result (aws-lc-rs zeroizes it).
    pub(crate) fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let kem_algorithm = kem_algorithm(algorithm)?;
        let key = kem::EncapsulationKey::new(kem_algorithm, bytes)
            .map_err(|_| Error::InvalidEncapsulationKey)?;
        {
            #[cfg(feature = "dit")]
            let _dit = latticegate_dit::Guard::enable();
            key.encapsulate()
                .map_err(|_| Error::InvalidEncapsulationKey)?;
        }
        Ok(Self {
            algorithm,
            key: Arc::new(key),
            bytes: bytes.into(),
        })
    }

    pub(crate) fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    /// FIPS 203, Algorithm 20, with AWS-LC's randomness.
    pub(crate) fn encapsulate(&self) -> Result<(Vec<u8>, SecretBytes), Error> {
        // The key passed AWS-LC's check on import: a failure here is
        // AWS-LC's random generator.
        let (ciphertext, secret) = self.key.encapsulate().map_err(|_| Error::RandomSource)?;
        Ok((
            ciphertext.as_ref().to_vec(),
            SecretBytes::copy_from(secret.as_ref()),
        ))
    }

    pub(crate) fn encapsulate_with_rng<R: SecureRandom + ?Sized>(
        &self,
        _rng: &mut R,
    ) -> Result<(Vec<u8>, SecretBytes), Error> {
        refuse(ENCAPSULATION_RANDOMNESS)
    }
}

/// An ML-KEM decapsulation key in AWS-LC, imported in expanded form (the
/// only way to make one with aws-lc-rs 1.19 and keep decision record 0004).
pub(crate) struct DecapsulationInner {
    algorithm: KemAlgorithm,
    key: kem::DecapsulationKey,
    public: EncapsulationInner,
}

impl DecapsulationInner {
    pub(crate) fn generate(algorithm: KemAlgorithm) -> Result<Self, Error> {
        kem_algorithm(algorithm)?;
        refuse(ML_KEM_SEED)
    }

    pub(crate) fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        _rng: &mut R,
    ) -> Result<Self, Error> {
        kem_algorithm(algorithm)?;
        refuse(ML_KEM_SEED)
    }

    pub(crate) fn from_seed(algorithm: KemAlgorithm, _seed: &[u8]) -> Result<Self, Error> {
        kem_algorithm(algorithm)?;
        refuse(ML_KEM_SEED)
    }

    /// `bytes` is an expanded ML-KEM key of the algorithm's length
    /// (checked by the caller): `dk_PKE ‖ ek ‖ H(ek) ‖ z`. AWS-LC checks
    /// the embedded `ek` (Section 7.2, through [`EncapsulationInner`]),
    /// `H(ek)` (Section 7.3, inside every decapsulation) and, with one
    /// encapsulation and decapsulation, that `dk_PKE` belongs to `ek` (the
    /// pairwise-consistency test of Section 7.1).
    pub(crate) fn from_expanded_bytes(
        algorithm: KemAlgorithm,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        let kem_algorithm = kem_algorithm(algorithm)?;
        let ek_len = algorithm.encapsulation_key_len();
        // dk_PKE is 384k bytes; then ek, then H(ek) and z (32 bytes each).
        let ek_start = bytes
            .len()
            .checked_sub(ek_len + 64)
            .ok_or(Error::InvalidPrivateKey)?;
        let public = EncapsulationInner::from_bytes(algorithm, &bytes[ek_start..ek_start + ek_len])
            .map_err(|_| Error::InvalidPrivateKey)?;
        let key = kem::DecapsulationKey::new(kem_algorithm, bytes)
            .map_err(|_| Error::InvalidPrivateKey)?;
        let (ciphertext, expected) = public.key.encapsulate().map_err(|_| Error::RandomSource)?;
        let found = key
            .decapsulate(kem::Ciphertext::from(ciphertext.as_ref()))
            .map_err(|_| Error::InvalidPrivateKey)?;
        if !ct_eq(expected.as_ref(), found.as_ref()) {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(Self {
            algorithm,
            key,
            public,
        })
    }

    pub(crate) fn from_expanded_bytes_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        _bytes: &[u8],
        _rng: &mut R,
    ) -> Result<Self, Error> {
        kem_algorithm(algorithm)?;
        refuse(KEY_CHECK_RANDOMNESS)
    }

    pub(crate) fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// Keys of this backend are imported in expanded form only.
    pub(crate) fn to_seed(&self) -> Result<SecretBytes, Error> {
        Err(Error::SeedUnavailable)
    }

    pub(crate) fn to_expanded_bytes(&self) -> Option<SecretBytes> {
        let bytes = self.key.key_bytes().ok()?;
        Some(SecretBytes::copy_from(bytes.as_ref()))
    }

    pub(crate) fn encapsulation_key(&self) -> EncapsulationInner {
        self.public.clone()
    }

    /// FIPS 203, Algorithm 21, in AWS-LC: implicit rejection for a
    /// modified ciphertext of the right length (checked by the caller).
    pub(crate) fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, Error> {
        let secret = self
            .key
            .decapsulate(kem::Ciphertext::from(ciphertext))
            .map_err(|_| Error::InvalidPrivateKey)?;
        Ok(SecretBytes::copy_from(secret.as_ref()))
    }
}
