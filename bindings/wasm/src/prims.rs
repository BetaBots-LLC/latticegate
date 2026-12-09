//! ML-DSA (FIPS 204) and ML-KEM (FIPS 203) over `latticegate`, the
//! algorithm-agile core. Private keys cross the boundary as seeds only
//! (ADR 0004): 32 bytes (ξ) for ML-DSA, 64 bytes (d‖z) for ML-KEM.

use latticegate::{
    DecapsulationKey, EncapsulationKey, KemAlgorithm, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use zeroize::Zeroizing;

use crate::BindingError;

/// A key pair as it crosses into JavaScript: the public key and the seed.
pub struct KeyPair {
    /// The canonical algorithm name.
    pub algorithm: &'static str,
    /// The encoded public key (FIPS 204 `pk`, FIPS 203 `ek`).
    pub public_key: Vec<u8>,
    /// The seed, zeroized when dropped.
    pub seed: Zeroizing<Vec<u8>>,
}

/// The result of encapsulation.
pub struct Encapsulated {
    /// The ciphertext to send to the holder of the private key.
    pub ciphertext: Vec<u8>,
    /// The 32-byte shared secret, zeroized when dropped.
    pub shared_secret: Zeroizing<Vec<u8>>,
}

/// Parses an ML-DSA parameter-set name (`"ML-DSA-44"`, `"ML-DSA-65"`,
/// `"ML-DSA-87"`).
///
/// # Errors
///
/// `ERR_UNKNOWN_ALGORITHM` (with a suggestion for near misses) or
/// `ERR_WRONG_ALGORITHM_KIND` for an ML-KEM name.
pub fn signature_algorithm(name: &str) -> Result<SignatureAlgorithm, BindingError> {
    Ok(SignatureAlgorithm::from_name(name)?)
}

/// Parses an ML-KEM parameter-set name. Hybrids are not part of this build.
///
/// # Errors
///
/// `ERR_UNKNOWN_ALGORITHM`, `ERR_WRONG_ALGORITHM_KIND`, or
/// `ERR_ALGORITHM_NOT_ENABLED` for X25519MLKEM768 and X-Wing.
pub fn kem_algorithm(name: &str) -> Result<KemAlgorithm, BindingError> {
    Ok(KemAlgorithm::from_name(name)?)
}

fn signing_key(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<SigningKey, BindingError> {
    if seed.len() == algorithm.seed_len() {
        return Ok(SigningKey::from_seed(algorithm, seed)?);
    }
    let hint = if seed.len() == algorithm.expanded_signing_key_len() {
        format!(
            "; {} bytes is the expanded {algorithm} private key that some libraries export, \
             but latticegate takes only the 32-byte seed (the private-key format of RFC 9964 \
             and the WebCrypto raw-seed format)",
            seed.len()
        )
    } else {
        String::new()
    };
    Err(BindingError::new(
        "ERR_INVALID_LENGTH",
        "argument",
        format!(
            "an {algorithm} private key is its {}-byte seed, got {} bytes{hint}",
            algorithm.seed_len(),
            seed.len()
        ),
    ))
}

fn decapsulation_key(
    algorithm: KemAlgorithm,
    seed: &[u8],
) -> Result<DecapsulationKey, BindingError> {
    let seed_len = algorithm
        .seed_len()
        .ok_or_else(|| BindingError::argument(format!("{algorithm} has no seed")))?;
    if seed.len() == seed_len {
        return Ok(DecapsulationKey::from_seed(algorithm, seed)?);
    }
    Err(BindingError::new(
        "ERR_INVALID_LENGTH",
        "argument",
        format!(
            "an {algorithm} private key is its {seed_len}-byte seed (d‖z), got {} bytes; \
             latticegate does not take the expanded decapsulation key",
            seed.len()
        ),
    ))
}

fn verifying_key(
    algorithm: SignatureAlgorithm,
    public_key: &[u8],
) -> Result<VerifyingKey, BindingError> {
    VerifyingKey::from_bytes(algorithm, public_key).map_err(|error| match error {
        latticegate::Error::InvalidLength {
            expected, actual, ..
        } => BindingError::new(
            "ERR_INVALID_LENGTH",
            "argument",
            format!(
                "an {algorithm} public key is {expected} bytes, got {actual}; check that the key \
                 belongs to {algorithm}"
            ),
        ),
        other => other.into(),
    })
}

/// Generates an ML-DSA key pair with the runtime's random source
/// (`crypto.getRandomValues` in WebAssembly).
///
/// # Errors
///
/// An unknown algorithm name, or `ERR_RANDOM_SOURCE`.
pub fn mldsa_generate(algorithm: &str) -> Result<KeyPair, BindingError> {
    let algorithm = signature_algorithm(algorithm)?;
    let key = SigningKey::generate(algorithm)?;
    let seed = key.to_seed()?;
    Ok(KeyPair {
        algorithm: algorithm.name(),
        public_key: key.verifying_key().to_bytes(),
        seed: Zeroizing::new(seed.as_bytes().to_vec()),
    })
}

/// The public key of an ML-DSA seed (FIPS 204, Algorithm 6).
///
/// # Errors
///
/// An unknown algorithm, or a seed that is not 32 bytes.
pub fn mldsa_public_key(algorithm: &str, seed: &[u8]) -> Result<Vec<u8>, BindingError> {
    let algorithm = signature_algorithm(algorithm)?;
    Ok(signing_key(algorithm, seed)?.verifying_key().to_bytes())
}

/// Hedged ML-DSA signature (FIPS 204, Algorithm 2) with an optional context
/// of at most 255 bytes.
///
/// # Errors
///
/// An unknown algorithm, a seed of the wrong length, a context over 255
/// bytes, or `ERR_RANDOM_SOURCE`.
pub fn mldsa_sign(
    algorithm: &str,
    seed: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, BindingError> {
    let algorithm = signature_algorithm(algorithm)?;
    check_context(context)?;
    Ok(signing_key(algorithm, seed)?.sign(message, context)?)
}

/// ML-DSA verification (FIPS 204, Algorithm 3). A signature that does not
/// verify, whatever the reason (wrong bytes, wrong length, wrong context),
/// is `Ok(false)`; a public key that cannot be one is an error.
///
/// # Errors
///
/// An unknown algorithm, a public key of the wrong length, or a context
/// over 255 bytes.
pub fn mldsa_verify(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, BindingError> {
    let algorithm = signature_algorithm(algorithm)?;
    check_context(context)?;
    let key = verifying_key(algorithm, public_key)?;
    Ok(key.verify(message, context, signature).is_ok())
}

fn check_context(context: &[u8]) -> Result<(), BindingError> {
    if context.len() > 255 {
        return Err(BindingError::new(
            "ERR_CONTEXT_TOO_LONG",
            "argument",
            format!(
                "the context is {} bytes; FIPS 204 (Section 5.2) allows at most 255",
                context.len()
            ),
        ));
    }
    Ok(())
}

/// Generates an ML-KEM key pair (FIPS 203, Algorithm 19, with the
/// pairwise-consistency test).
///
/// # Errors
///
/// An unknown algorithm, or `ERR_RANDOM_SOURCE`.
pub fn mlkem_generate(algorithm: &str) -> Result<KeyPair, BindingError> {
    let algorithm = kem_algorithm(algorithm)?;
    let key = DecapsulationKey::generate(algorithm)?;
    let seed = key.to_seed()?;
    Ok(KeyPair {
        algorithm: algorithm.name(),
        public_key: key.encapsulation_key().to_bytes(),
        seed: Zeroizing::new(seed.as_bytes().to_vec()),
    })
}

/// The encapsulation key of an ML-KEM seed.
///
/// # Errors
///
/// An unknown algorithm, or a seed that is not 64 bytes.
pub fn mlkem_public_key(algorithm: &str, seed: &[u8]) -> Result<Vec<u8>, BindingError> {
    let algorithm = kem_algorithm(algorithm)?;
    Ok(decapsulation_key(algorithm, seed)?
        .encapsulation_key()
        .to_bytes())
}

/// Encapsulates to an encapsulation key after the modulus check of
/// FIPS 203, Section 7.2.
///
/// # Errors
///
/// An unknown algorithm, a key of the wrong length, a key that fails the
/// modulus check (`ERR_INVALID_PUBLIC_KEY`), or `ERR_RANDOM_SOURCE`.
pub fn mlkem_encapsulate(algorithm: &str, public_key: &[u8]) -> Result<Encapsulated, BindingError> {
    let key = encapsulation_key(algorithm, public_key)?;
    let (ciphertext, secret) = key.encapsulate()?;
    Ok(Encapsulated {
        ciphertext,
        shared_secret: Zeroizing::new(secret.as_bytes().to_vec()),
    })
}

/// Every check [`mlkem_encapsulate`] makes before encapsulating: the
/// algorithm, the key's length and the modulus check of FIPS 203, Section
/// 7.2. For the runtime path, which encapsulates in the runtime only to keys
/// this accepts (decision record 0014).
///
/// # Errors
///
/// As [`mlkem_encapsulate`]'s, except `ERR_RANDOM_SOURCE`.
pub fn mlkem_check_public_key(algorithm: &str, public_key: &[u8]) -> Result<(), BindingError> {
    encapsulation_key(algorithm, public_key).map(|_| ())
}

fn encapsulation_key(algorithm: &str, public_key: &[u8]) -> Result<EncapsulationKey, BindingError> {
    let algorithm = kem_algorithm(algorithm)?;
    EncapsulationKey::from_bytes(algorithm, public_key).map_err(|error| match error {
        latticegate::Error::InvalidLength {
            expected, actual, ..
        } => BindingError::new(
            "ERR_INVALID_LENGTH",
            "argument",
            format!(
                "an {algorithm} public (encapsulation) key is {expected} bytes, got {actual}; \
                 check that the key belongs to {algorithm}"
            ),
        ),
        other => other.into(),
    })
}

/// Decapsulates (FIPS 203, Algorithm 21). A modified ciphertext of the
/// right length yields an unrelated secret (implicit rejection), never an
/// error.
///
/// # Errors
///
/// An unknown algorithm, a seed of the wrong length, or a ciphertext of
/// the wrong length.
pub fn mlkem_decapsulate(
    algorithm: &str,
    seed: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BindingError> {
    let algorithm = kem_algorithm(algorithm)?;
    let key = decapsulation_key(algorithm, seed)?;
    if ciphertext.len() != algorithm.ciphertext_len() {
        return Err(BindingError::new(
            "ERR_INVALID_LENGTH",
            "argument",
            format!(
                "an {algorithm} ciphertext is {} bytes, got {}",
                algorithm.ciphertext_len(),
                ciphertext.len()
            ),
        ));
    }
    let secret = key.decapsulate(ciphertext)?;
    Ok(Zeroizing::new(secret.as_bytes().to_vec()))
}
