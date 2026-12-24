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
//! first-party primitives never do it instead. The first-party code on
//! these paths: the external-μ hash of public values
//! ([`VerifyingInner::mu_hasher`]), the SubjectPublicKeyInfo wrapping of a
//! raw public key, the byte comparisons of the pairwise-consistency tests,
//! the inputs of the self-test (`selftest.rs`), and one key decision, the
//! same under either backend: an expanded ML-KEM key must pass the
//! validating import of `latticegate-mlkem` (FIPS 203 Section 7.3 and the
//! relation check of `ŝ` with the encapsulation key, which AWS-LC does not
//! make) before AWS-LC receives it ([`DecapsulationInner::from_expanded_bytes`],
//! decision record 0021). AWS-LC then imports the same bytes and makes every
//! ML-KEM operation itself. The facts behind every refusal (aws-lc-rs
//! 1.19.0) are in the decision record.
//!
//! The import checks this crate documents rely on how AWS-LC behaves, which
//! was established for `aws-lc-sys` 0.47.0 (AWS-LC 5.12.0); the tests run
//! with 0.48.0 (AWS-LC 5.16.0). Before the first
//! ML-DSA or ML-KEM key of a process, a self-test per family
//! (`selftest.rs`) runs known answers and known-bad keys through this
//! module; if the linked AWS-LC fails it, every operation of that family is
//! refused, and [`crate::backend::Backend::self_test_failures`] says why.

use std::sync::{Arc, OnceLock};

use aws_lc_rs::encoding::AsRawBytes as _;
use aws_lc_rs::kem;
use aws_lc_rs::signature::{
    self, KeyPair as _, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm,
};
use latticegate_mldsa::{MuHasher, PreHash, mldsa44, mldsa65, mldsa87};
use latticegate_mlkem::{mlkem512, mlkem768, mlkem1024};
use latticegate_rng::{SecureRandom, SystemRandom};

use crate::secret::{SecretBytes, boxed, ct_eq, key_scrub_words};
use crate::{Error, KemAlgorithm, SignatureAlgorithm};

/// The backend's name, as [`crate::backend::Backend::name`] reports it.
pub(crate) const NAME: &str = "aws-lc";

mod selftest;

/// The version of AWS-LC linked into this build, as aws-lc-rs reports it
/// (`aws_lc_rs::awslc_version`, for example `"5.12.0"`).
pub(crate) fn awslc_version() -> &'static str {
    aws_lc_rs::awslc_version()
}

/// Whether the linked AWS-LC reports that it runs in FIPS mode
/// (`aws_lc_rs::try_fips_mode`, AWS-LC's `FIPS_mode()`): true only for the
/// AWS-LC-FIPS build (`aws-lc-fips-sys`) that the `fips` feature of
/// aws-lc-rs selects, which any crate of the build can enable (for example
/// `rustls/fips`). A mode of the library; it says nothing about validation,
/// and this crate was tested only with the non-FIPS `aws-lc-sys` (0.47.0
/// and 0.48.0).
pub(crate) fn fips_mode() -> bool {
    aws_lc_rs::try_fips_mode().is_ok()
}

static ML_DSA_SELF_TEST: OnceLock<Result<(), &'static str>> = OnceLock::new();
static ML_KEM_SELF_TEST: OnceLock<Result<(), &'static str>> = OnceLock::new();

/// The verdict of the ML-DSA self-test, run once per process.
pub(crate) fn ml_dsa_self_test() -> Result<(), &'static str> {
    *ML_DSA_SELF_TEST.get_or_init(selftest::ml_dsa)
}

/// The verdict of the ML-KEM self-test, run once per process.
pub(crate) fn ml_kem_self_test() -> Result<(), &'static str> {
    *ML_KEM_SELF_TEST.get_or_init(selftest::ml_kem)
}

/// Runs the ML-DSA self-test if it has not run, and refuses every ML-DSA
/// key of this backend if the linked AWS-LC failed it.
fn ml_dsa_ready() -> Result<(), Error> {
    ml_dsa_self_test().or_else(refuse)
}

/// As [`ml_dsa_ready`], for ML-KEM.
fn ml_kem_ready() -> Result<(), Error> {
    ml_kem_self_test().or_else(refuse)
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
                                               it itself; `from_expanded_bytes` runs the test, \
                                               after the same deterministic checks as the native \
                                               backend)";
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
pub(crate) fn signing_context(context: &[u8]) -> Result<(), Error> {
    if context.len() > 255 {
        Err(Error::ContextTooLong)
    } else if context.is_empty() {
        Ok(())
    } else {
        refuse(CONTEXT)
    }
}

/// The message every pairwise-consistency test of this module signs.
const PCT_MESSAGE: &[u8] = b"latticegate pairwise-consistency test";

/// Counts the pairwise-consistency tests on this thread, and corrupts the
/// signature when a test asked for a fault (tests only).
#[cfg(test)]
fn pct_hook(mut signature: Vec<u8>) -> Vec<u8> {
    PCT_RUNS.with(|runs| runs.set(runs.get() + 1));
    if PCT_FAULT.with(core::cell::Cell::get) {
        signature[0] ^= 1;
    }
    signature
}

#[cfg(test)]
thread_local! {
    /// How many pairwise-consistency tests ran on this thread (tests only).
    static PCT_RUNS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Corrupts the next signatures of the test on this thread (tests only).
    static PCT_FAULT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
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
    /// ξ from the operating system, expanded by AWS-LC: as
    /// [`SigningInner::generate_with_rng`] with [`SystemRandom`]. The seed
    /// is drawn here, not by AWS-LC, so that this crate holds it (decision
    /// record 0004) without reading it back from an encoding.
    pub(crate) fn generate(algorithm: SignatureAlgorithm) -> Result<Self, Error> {
        Self::generate_with_rng(algorithm, &mut SystemRandom)
    }

    /// ξ from `rng`, expanded by AWS-LC (FIPS 204, Algorithm 6): exactly
    /// the key the first-party backend makes from the same `rng` output;
    /// then the pairwise-consistency test.
    pub(crate) fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: SignatureAlgorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        signing_algorithm(algorithm)?;
        ml_dsa_ready()?;
        let mut seed = SecretBytes::copy_from(&[0u8; latticegate_mldsa::SEED_LEN]);
        rng.fill(seed.as_mut_bytes())?;
        let key = Self::from_seed_unchecked(algorithm, seed)?;
        key.pairwise_consistency()?;
        Ok(key)
    }

    /// `PqdsaKeyPair::from_seed`: ML-DSA.KeyGen_internal (FIPS 204,
    /// Algorithm 6) in AWS-LC.
    pub(crate) fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<Self, Error> {
        signing_algorithm(algorithm)?;
        ml_dsa_ready()?;
        Self::from_seed_unchecked(algorithm, SecretBytes::copy_from(seed))
    }

    /// [`SigningInner::from_seed`] without the self-test (which uses it).
    /// The key keeps `seed`, the seed it was made from.
    fn from_seed_unchecked(
        algorithm: SignatureAlgorithm,
        seed: SecretBytes,
    ) -> Result<Self, Error> {
        let signing = signing_algorithm(algorithm)?;
        let pair = {
            #[cfg(feature = "dit")]
            let _dit = latticegate_dit::Guard::enable();
            PqdsaKeyPair::from_seed(signing, seed.as_bytes()).map_err(|_| Error::InvalidLength {
                what: "ML-DSA seed",
                expected: latticegate_mldsa::SEED_LEN,
                actual: seed.len(),
            })?
        };
        Self::assemble(algorithm, pair, Some(seed))
    }

    /// `PqdsaKeyPair::from_raw_private_key`. AWS-LC (mldsa-native's
    /// `pk_from_sk`) checks the coefficient ranges of s1 and s2 and that t0
    /// and tr agree with ρ, s1 and s2, as the first-party import does (the
    /// self-test checks that the linked AWS-LC does).
    pub(crate) fn from_expanded_bytes(
        algorithm: SignatureAlgorithm,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        signing_algorithm(algorithm)?;
        ml_dsa_ready()?;
        Self::from_expanded_bytes_unchecked(algorithm, bytes)
    }

    /// [`SigningInner::from_expanded_bytes`] without the self-test.
    fn from_expanded_bytes_unchecked(
        algorithm: SignatureAlgorithm,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        let signing = signing_algorithm(algorithm)?;
        let pair = {
            #[cfg(feature = "dit")]
            let _dit = latticegate_dit::Guard::enable();
            PqdsaKeyPair::from_raw_private_key(signing, bytes)
                .map_err(|_| Error::InvalidPrivateKey)?
        };
        Self::assemble(algorithm, pair, None)
    }

    /// The pairwise-consistency test of key generation (FIPS 140-3 IG
    /// 10.3.A): a signature of a fixed message must verify under the new
    /// public key. AWS-LC runs its own only in its FIPS build
    /// (`MLD_CONFIG_KEYGEN_PCT`, defined under `AWSLC_FIPS`); this one runs
    /// in every build.
    fn pairwise_consistency(&self) -> Result<(), Error> {
        let signature = self
            .sign(PCT_MESSAGE, b"")
            .map_err(|_| Error::PairwiseConsistency)?;
        #[cfg(test)]
        let signature = pct_hook(signature);
        self.public
            .verify(PCT_MESSAGE, b"", &signature)
            .map_err(|_| Error::PairwiseConsistency)
    }

    fn assemble(
        algorithm: SignatureAlgorithm,
        pair: PqdsaKeyPair,
        seed: Option<SecretBytes>,
    ) -> Result<Self, Error> {
        let public = VerifyingInner::parse(algorithm, pair.public_key().as_ref())?;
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

    /// Refused, after the context-length check every signing function
    /// makes first ([`Error::ContextTooLong`], as with the first-party
    /// backend).
    pub(crate) fn sign_prehashed(
        &self,
        _prehash: PreHash,
        _digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if context.len() > 255 {
            return Err(Error::ContextTooLong);
        }
        refuse(PRE_HASH)
    }

    /// As [`SigningInner::sign_prehashed`].
    pub(crate) fn sign_prehashed_with_rng<R: SecureRandom + ?Sized>(
        &self,
        _rng: &mut R,
        _prehash: PreHash,
        _digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if context.len() > 255 {
            return Err(Error::ContextTooLong);
        }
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
    /// `bytes` is a raw public key of the algorithm's length (checked by
    /// the caller).
    pub(crate) fn from_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        verification_algorithm(algorithm)?;
        ml_dsa_ready()?;
        Self::parse(algorithm, bytes)
    }

    /// [`VerifyingInner::from_bytes`] without the self-test. aws-lc-rs's
    /// parser tries a SubjectPublicKeyInfo first and accepts trailing data,
    /// so a raw key whose first bytes happen to parse as another parameter
    /// set's SubjectPublicKeyInfo would be refused (or misread). The raw key
    /// is therefore handed over wrapped in this crate's own
    /// SubjectPublicKeyInfo (RFC 9881) for exactly `algorithm`, and every
    /// byte string of the right length is a valid public key, as FIPS 204
    /// (Algorithm 23, pkDecode) and the first-party backend have it.
    fn parse(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let verification = verification_algorithm(algorithm)?;
        let spki = crate::pkix::ml_dsa_spki(algorithm, bytes)?;
        let key =
            ParsedPublicKey::new(verification, &spki).map_err(|_| Error::InvalidEncoding {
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

    /// Refused, after the context-length check (a context over 255 bytes
    /// is [`Error::InvalidSignature`], as with the first-party backend).
    pub(crate) fn verify_prehashed(
        &self,
        _prehash: PreHash,
        _digest: &[u8],
        context: &[u8],
        _signature: &[u8],
    ) -> Result<(), Error> {
        if context.len() > 255 {
            return Err(Error::InvalidSignature);
        }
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
        kem_algorithm(algorithm)?;
        ml_kem_ready()?;
        Self::from_bytes_unchecked(algorithm, bytes)
    }

    /// [`EncapsulationInner::from_bytes`] without the self-test.
    fn from_bytes_unchecked(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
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
    /// (checked by the caller): `dk_PKE ‖ ek ‖ H(ek) ‖ z`.
    ///
    /// First the checks of the native backend, on the bytes, in
    /// `latticegate-mlkem` ([`first_party_import_check`]): the Section 7.2
    /// check of the embedded `ek`, the Section 7.3 hash check, every
    /// coefficient of `ŝ` below `q`, and the relation check (`s` and
    /// `e = NTT⁻¹(t̂ − Â ∘ ŝ)` within `[−η1, η1]`), which AWS-LC does not
    /// make. A key the native backend refuses is refused here, with the same
    /// error, before AWS-LC sees it. Then AWS-LC imports the bytes and
    /// checks, again, the embedded `ek` (Section 7.2, through
    /// [`EncapsulationInner`]), `H(ek)` (Section 7.3, inside every
    /// decapsulation) and, with one encapsulation and decapsulation, the
    /// pairwise-consistency test of Section 7.1.
    pub(crate) fn from_expanded_bytes(
        algorithm: KemAlgorithm,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        kem_algorithm(algorithm)?;
        ml_kem_ready()?;
        first_party_import_check(algorithm, bytes)?;
        Self::from_expanded_bytes_unchecked(algorithm, bytes)
    }

    /// [`DecapsulationInner::from_expanded_bytes`] without the self-test.
    fn from_expanded_bytes_unchecked(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        let kem_algorithm = kem_algorithm(algorithm)?;
        let ek_len = algorithm.encapsulation_key_len();
        // dk_PKE is 384k bytes; then ek, then H(ek) and z (32 bytes each).
        let ek_start = bytes
            .len()
            .checked_sub(ek_len + 64)
            .ok_or(Error::InvalidPrivateKey)?;
        let public = EncapsulationInner::from_bytes_unchecked(
            algorithm,
            &bytes[ek_start..ek_start + ek_len],
        )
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

    /// The deterministic checks of [`DecapsulationInner::from_expanded_bytes`]
    /// (a key they refuse is [`Error::InvalidPrivateKey`], as with the
    /// native backend), then refused: AWS-LC draws the randomness of the
    /// pairwise-consistency test itself.
    pub(crate) fn from_expanded_bytes_with_rng<R: SecureRandom + ?Sized>(
        algorithm: KemAlgorithm,
        bytes: &[u8],
        _rng: &mut R,
    ) -> Result<Self, Error> {
        kem_algorithm(algorithm)?;
        ml_kem_ready()?;
        first_party_import_check(algorithm, bytes)?;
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

/// The validating import of `latticegate-mlkem` on an expanded ML-KEM key
/// (FIPS 203 Sections 7.2 and 7.3, `ŝ` below `q`, and the relation check of
/// `ŝ` with the encapsulation key): the checks the native backend makes,
/// run on the same bytes so that both backends refuse the same keys. The
/// key it builds is dropped (and zeroized) here; AWS-LC imports the bytes.
/// `bytes` has the algorithm's expanded length (checked by the caller).
fn first_party_import_check(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<(), Error> {
    match algorithm {
        KemAlgorithm::MlKem512 => {
            boxed::<_, { key_scrub_words::<mlkem512::DecapsulationKey>() }>(|| {
                Ok(mlkem512::DecapsulationKey::from_expanded_bytes(bytes)?)
            })
            .map(drop)
        }
        KemAlgorithm::MlKem768 => {
            boxed::<_, { key_scrub_words::<mlkem768::DecapsulationKey>() }>(|| {
                Ok(mlkem768::DecapsulationKey::from_expanded_bytes(bytes)?)
            })
            .map(drop)
        }
        KemAlgorithm::MlKem1024 => {
            boxed::<_, { key_scrub_words::<mlkem1024::DecapsulationKey>() }>(|| {
                Ok(mlkem1024::DecapsulationKey::from_expanded_bytes(bytes)?)
            })
            .map(drop)
        }
        #[cfg(feature = "hybrid")]
        _ => kem_algorithm(algorithm).map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs() -> usize {
        PCT_RUNS.with(core::cell::Cell::get)
    }

    /// Key generation runs the pairwise-consistency test (AWS-LC's own is
    /// compiled only into its FIPS build); making a key from a stored seed
    /// does not, as with the first-party backend.
    #[test]
    fn generation_runs_the_pairwise_consistency_test() {
        for algorithm in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let before = runs();
            SigningInner::generate(algorithm).unwrap();
            assert_eq!(runs(), before + 1);
            SigningInner::generate_with_rng(algorithm, &mut SystemRandom).unwrap();
            assert_eq!(runs(), before + 2);
            SigningInner::from_seed(algorithm, &[7; 32]).unwrap();
            assert_eq!(runs(), before + 2);
        }
    }

    /// A key whose signature does not verify under its own public key is
    /// not returned: the error is `PairwiseConsistency`.
    #[test]
    fn a_failed_test_is_reported_and_no_key_is_returned() {
        PCT_FAULT.with(|fault| fault.set(true));
        let generated = SigningInner::generate(SignatureAlgorithm::MlDsa65).map(|_| ());
        let with_rng =
            SigningInner::generate_with_rng(SignatureAlgorithm::MlDsa44, &mut SystemRandom)
                .map(|_| ());
        PCT_FAULT.with(|fault| fault.set(false));
        assert_eq!(generated, Err(Error::PairwiseConsistency));
        assert_eq!(with_rng, Err(Error::PairwiseConsistency));
        SigningInner::generate(SignatureAlgorithm::MlDsa65).unwrap();
    }

    /// The seed this crate keeps is the one the key was made from: the key
    /// made again from it in AWS-LC has the same public key.
    #[test]
    fn the_seed_kept_is_the_seed_of_the_key() {
        let key = SigningInner::generate(SignatureAlgorithm::MlDsa87).unwrap();
        let seed = key.to_seed().unwrap();
        let again = SigningInner::from_seed(SignatureAlgorithm::MlDsa87, seed.as_bytes()).unwrap();
        assert_eq!(again.public.to_bytes(), key.public.to_bytes());
    }
}

#[cfg(test)]
mod spki_tests {
    use super::*;

    /// Why raw keys are wrapped: handed to aws-lc-rs as they are, a raw
    /// ML-DSA-87 key whose first bytes are a complete ML-DSA-44
    /// SubjectPublicKeyInfo is not read as the raw ML-DSA-87 key it is.
    #[test]
    fn aws_lc_rs_alone_does_not_read_such_a_key_as_raw() {
        let small = SigningInner::from_seed(SignatureAlgorithm::MlDsa44, &[1; 32]).unwrap();
        let mut raw =
            crate::pkix::ml_dsa_spki(SignatureAlgorithm::MlDsa44, &small.public.to_bytes())
                .unwrap();
        raw.resize(SignatureAlgorithm::MlDsa87.verifying_key_len(), 0x5a);
        let direct = ParsedPublicKey::new(&signature::ML_DSA_87, &raw);
        assert!(direct.is_err());
        let wrapped = VerifyingInner::from_bytes(SignatureAlgorithm::MlDsa87, &raw).unwrap();
        assert_eq!(wrapped.to_bytes(), raw);
    }
}
