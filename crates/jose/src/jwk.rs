//! ML-DSA keys as `AKP` JSON Web Keys (RFC 9964), JWK thumbprints
//! (RFC 7638) and JWK Sets (RFC 7517, Section 5).

use core::fmt;
use std::sync::{Arc, OnceLock};

use latticegate_mldsa::{SEED_LEN, mldsa44, mldsa65, mldsa87};
use latticegate_rng::SecureRandom;
#[cfg(not(feature = "aws-lc"))]
use latticegate_rng::SystemRandom;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::classical::ClassicalVerifier;
use crate::json::{self, JsonError};
use crate::{Algorithm, Error, b64};

/// Members that belong to other key types (RFC 7518, Section 6; RFC 8037,
/// Section 2). Their presence in an `AKP` key means the key was assembled
/// wrongly, so the key is rejected rather than half-understood.
const FOREIGN_MEMBERS: [&str; 13] = [
    "crv", "x", "y", "d", "n", "e", "p", "q", "dp", "dq", "qi", "oth", "k",
];

// ---------------------------------------------------------------------------
// Verifying keys
// ---------------------------------------------------------------------------

/// An ML-DSA public key: its encoding, and the expanded form the primitive
/// verifies with (the matrix A, 22 to 68 KB), built at the first
/// verification. Parsing a key or a JWK Set therefore costs no expansion
/// until a key is used, which matters where the verification itself runs
/// elsewhere (decision record 0014) and for sets of several keys.
#[derive(Clone)]
struct PublicInner {
    algorithm: Algorithm,
    bytes: Vec<u8>,
    expanded: OnceLock<Expanded>,
}

#[cfg(not(feature = "aws-lc"))]
#[derive(Clone)]
enum Expanded {
    MlDsa44(Box<mldsa44::VerifyingKey>),
    MlDsa65(Box<mldsa65::VerifyingKey>),
    MlDsa87(Box<mldsa87::VerifyingKey>),
}

/// With the `aws-lc` feature: the key as `latticegate`'s AWS-LC backend
/// holds it (parsed by AWS-LC once).
#[cfg(feature = "aws-lc")]
type Expanded = latticegate::VerifyingKey;

/// The `latticegate` algorithm of an ML-DSA [`Algorithm`].
#[cfg(feature = "aws-lc")]
fn backend_algorithm(algorithm: Algorithm) -> Option<latticegate::SignatureAlgorithm> {
    match algorithm {
        Algorithm::MlDsa44 => Some(latticegate::SignatureAlgorithm::MlDsa44),
        Algorithm::MlDsa65 => Some(latticegate::SignatureAlgorithm::MlDsa65),
        Algorithm::MlDsa87 => Some(latticegate::SignatureAlgorithm::MlDsa87),
        _ => None,
    }
}

impl PublicInner {
    /// The expanded key, built on first use (FIPS 204, Algorithm 23, and the
    /// precomputation of Algorithm 8). `None` cannot happen for a key that
    /// passed [`VerifyingKey::from_bytes`].
    fn expanded(&self) -> Option<&Expanded> {
        if let Some(expanded) = self.expanded.get() {
            return Some(expanded);
        }
        #[cfg(not(feature = "aws-lc"))]
        let built = match self.algorithm {
            Algorithm::MlDsa44 => Expanded::MlDsa44(Box::new(
                mldsa44::VerifyingKey::from_bytes(&self.bytes).ok()?,
            )),
            Algorithm::MlDsa65 => Expanded::MlDsa65(Box::new(
                mldsa65::VerifyingKey::from_bytes(&self.bytes).ok()?,
            )),
            Algorithm::MlDsa87 => Expanded::MlDsa87(Box::new(
                mldsa87::VerifyingKey::from_bytes(&self.bytes).ok()?,
            )),
            _ => return None,
        };
        #[cfg(feature = "aws-lc")]
        let built =
            latticegate::VerifyingKey::from_bytes(backend_algorithm(self.algorithm)?, &self.bytes)
                .ok()?;
        // Another thread may have set it meanwhile; both values are the same.
        let _ = self.expanded.set(built);
        self.expanded.get()
    }
}

/// An ML-DSA public key bound to one algorithm: the public half of an `AKP`
/// JWK (RFC 9964, Section 3).
///
/// A verifying key verifies signatures for its own algorithm only (RFC 8725,
/// Section 3.1: "each key MUST be used with exactly one algorithm").
///
/// ```
/// use latticegate_jose::{Algorithm, SigningKey, VerifyingKey};
///
/// let signing_key = SigningKey::generate(Algorithm::MlDsa44)?;
/// let public_jwk = signing_key.verifying_key().to_jwk();
///
/// let key = VerifyingKey::from_jwk(&public_jwk)?;
/// assert_eq!(key.algorithm(), Algorithm::MlDsa44);
/// assert_eq!(key.thumbprint(), signing_key.verifying_key().thumbprint());
/// # Ok::<(), latticegate_jose::Error>(())
/// ```
#[derive(Clone)]
pub struct VerifyingKey {
    inner: PublicInner,
    kid: String,
}

impl VerifyingKey {
    /// Imports a public key from an `AKP` JWK.
    ///
    /// Checks, in this order: the text is a JSON object without duplicate
    /// members; `kty` is `"AKP"`; `alg` is present and is `ML-DSA-44`,
    /// `ML-DSA-65` or `ML-DSA-87` (RFC 9964, Section 3: `alg` is REQUIRED);
    /// `pub` is canonical base64url of exactly the FIPS 204 public-key
    /// length for that algorithm; no `priv` member (use
    /// [`SigningKey::from_jwk`] for private keys); no member of another key
    /// type (`crv`, `x`, `n`, `d` …); `use`, if present, is `"sig"`; and
    /// `key_ops`, if present, includes `"verify"`. Other members are ignored
    /// (RFC 7517, Section 4). The `kid`, if present, is kept; otherwise the
    /// key's [`thumbprint`](Self::thumbprint) is its key ID.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] naming the first rule that failed.
    pub fn from_jwk(jwk: &str) -> Result<Self, Error> {
        let map = parse_jwk_text(jwk)?;
        Self::from_jwk_map(map)
    }

    pub(crate) fn from_jwk_map(mut map: Map<String, Value>) -> Result<Self, Error> {
        if map.contains_key("priv") {
            return Err(Error::InvalidKey(
                "this JWK contains a private key (priv); publish and import only the public JWK, \
                 or use SigningKey::from_jwk",
            ));
        }
        let parsed = parse_akp_common(&mut map, KeyUse::Verify)?;
        let mut key = Self::from_bytes(parsed.alg, &parsed.public)?;
        if let Some(kid) = parsed.kid {
            key.kid = kid;
        }
        Ok(key)
    }

    /// Imports an encoded ML-DSA public key (FIPS 204, Algorithm 23) for
    /// the given algorithm. Its key ID is its thumbprint.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] if `algorithm` is not an ML-DSA algorithm or
    /// `bytes` does not have the length FIPS 204 prescribes for it.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        let expected = match algorithm {
            Algorithm::MlDsa44 => mldsa44::VERIFYING_KEY_LEN,
            Algorithm::MlDsa65 => mldsa65::VERIFYING_KEY_LEN,
            Algorithm::MlDsa87 => mldsa87::VERIFYING_KEY_LEN,
            _ => {
                return Err(Error::InvalidKey(
                    "AKP keys in this crate are ML-DSA keys; classical keys need the classical module",
                ));
            }
        };
        // FIPS 204, Algorithm 23 (pkDecode) accepts every encoding of the
        // right length: the length is the whole check.
        if bytes.len() != expected {
            return Err(Error::InvalidKey(
                "pub has the wrong length for the key's alg",
            ));
        }
        let mut key = Self {
            inner: PublicInner {
                algorithm,
                bytes: bytes.to_vec(),
                expanded: OnceLock::new(),
            },
            kid: String::new(),
        };
        key.kid = key.thumbprint();
        Ok(key)
    }

    /// The one algorithm this key verifies.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.inner.algorithm
    }

    /// The key ID: the JWK's `kid` if it had one, otherwise the
    /// [`thumbprint`](Self::thumbprint).
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Returns this key with a different key ID.
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = kid.into();
        self
    }

    /// The encoded public key (`pub`), FIPS 204, Algorithm 22.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.bytes.clone()
    }

    /// The JWK thumbprint (RFC 7638) with the member set RFC 9964, Section 6
    /// defines for `AKP`: SHA-256 over `{"alg":…,"kty":"AKP","pub":…}`,
    /// base64url-encoded. The same value for the public and the private JWK.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        let canonical = format!(
            r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
            self.algorithm().name(),
            b64::encode(&self.to_bytes())
        );
        b64::encode(Sha256::digest(canonical.as_bytes()).as_slice())
    }

    /// The public JWK: `{"alg","kid","kty":"AKP","pub"}`.
    #[must_use]
    pub fn to_jwk(&self) -> String {
        Value::Object(self.to_jwk_map()).to_string()
    }

    pub(crate) fn to_jwk_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("kty".into(), "AKP".into());
        map.insert("alg".into(), self.algorithm().name().into());
        map.insert("kid".into(), self.kid.clone().into());
        map.insert("pub".into(), b64::encode(&self.to_bytes()).into());
        map
    }

    /// Verifies an ML-DSA signature over `message` with the empty context
    /// string (RFC 9964, Section 5).
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        #[cfg(not(feature = "aws-lc"))]
        let outcome = match self.inner.expanded() {
            Some(Expanded::MlDsa44(key)) => key.verify(message, b"", signature).is_ok(),
            Some(Expanded::MlDsa65(key)) => key.verify(message, b"", signature).is_ok(),
            Some(Expanded::MlDsa87(key)) => key.verify(message, b"", signature).is_ok(),
            None => false,
        };
        // In AWS-LC: pure ML-DSA with the empty context, which is all that
        // RFC 9964 uses.
        #[cfg(feature = "aws-lc")]
        let outcome = self
            .inner
            .expanded()
            .is_some_and(|key| key.verify(message, b"", signature).is_ok());
        if outcome {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl PartialEq for VerifyingKey {
    /// Two keys are equal when they have the same algorithm and the same
    /// public key; the key ID is not compared.
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for VerifyingKey {}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("algorithm", &self.algorithm().name())
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------

#[cfg(not(feature = "aws-lc"))]
enum SecretInner {
    MlDsa44(Box<mldsa44::SigningKey>),
    MlDsa65(Box<mldsa65::SigningKey>),
    MlDsa87(Box<mldsa87::SigningKey>),
}

/// With the `aws-lc` feature: the key as `latticegate`'s AWS-LC backend
/// holds it, with its seed (ADR 0004).
#[cfg(feature = "aws-lc")]
struct SecretInner(latticegate::SigningKey);

/// A `latticegate` error from the AWS-LC backend, as this crate reports it.
/// A refused capability (signing with the caller's randomness) is a
/// configuration problem of the build, and its message says so.
#[cfg(feature = "aws-lc")]
fn backend_error(error: latticegate::Error) -> Error {
    match error {
        latticegate::Error::RandomSource | latticegate::Error::PairwiseConsistency => Error::Random,
        latticegate::Error::InvalidSignature => Error::InvalidSignature,
        refused @ latticegate::Error::NotSupportedByBackend { .. } => {
            Error::Configuration(refused.to_string())
        }
        _ => Error::InvalidKey("the AWS-LC backend rejected the key"),
    }
}

/// An ML-DSA private key bound to one algorithm: an `AKP` JWK with `priv`.
///
/// The private key is the 32-byte seed (RFC 9964, Section 4; this project's
/// ADR 0004). The key is zeroized when dropped, cannot be cloned or compared,
/// and its `Debug` output shows only the algorithm and key ID. Signing is
/// always hedged: every signature draws fresh randomness from the operating
/// system (FIPS 204, Section 3.4).
///
/// ```
/// use latticegate_jose::{Algorithm, SigningKey};
///
/// let key = SigningKey::generate(Algorithm::MlDsa65)?;
/// // Store the private JWK in your secret manager ...
/// let private_jwk = key.to_jwk();
/// // ... and load it at start-up.
/// let loaded = SigningKey::from_jwk(&private_jwk)?;
/// assert_eq!(loaded.verifying_key(), key.verifying_key());
/// # Ok::<(), latticegate_jose::Error>(())
/// ```
pub struct SigningKey {
    inner: SecretInner,
    kid: String,
}

impl SigningKey {
    /// Generates a new key pair with the operating system's random source
    /// (FIPS 204, Algorithm 1, with the pairwise consistency test of
    /// `latticegate-mldsa`).
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] if `algorithm` is not an ML-DSA algorithm;
    /// [`Error::Random`] if the random source fails.
    pub fn generate(algorithm: Algorithm) -> Result<Self, Error> {
        // With the `aws-lc` feature AWS-LC generates the key, with its own
        // random generator.
        #[cfg(feature = "aws-lc")]
        {
            let backend =
                backend_algorithm(algorithm).ok_or_else(|| not_post_quantum(algorithm))?;
            let key = latticegate::SigningKey::generate(backend).map_err(backend_error)?;
            Ok(Self::with_default_kid(SecretInner(key)))
        }
        #[cfg(not(feature = "aws-lc"))]
        Self::generate_with_rng(algorithm, &mut SystemRandom)
    }

    /// As [`generate`](Self::generate), with a caller-supplied random
    /// source. Use an approved random bit generator: a predictable source
    /// gives a key anyone can recompute.
    ///
    /// # Errors
    ///
    /// As [`generate`](Self::generate).
    pub fn generate_with_rng<R: SecureRandom + ?Sized>(
        algorithm: Algorithm,
        rng: &mut R,
    ) -> Result<Self, Error> {
        #[cfg(not(feature = "aws-lc"))]
        let inner = crate::scrub::build_then_scrub(algorithm, || -> Result<SecretInner, Error> {
            Ok(match algorithm {
                Algorithm::MlDsa44 => {
                    SecretInner::MlDsa44(Box::new(mldsa44::SigningKey::generate(rng)?))
                }
                Algorithm::MlDsa65 => {
                    SecretInner::MlDsa65(Box::new(mldsa65::SigningKey::generate(rng)?))
                }
                Algorithm::MlDsa87 => {
                    SecretInner::MlDsa87(Box::new(mldsa87::SigningKey::generate(rng)?))
                }
                _ => return Err(not_post_quantum(algorithm)),
            })
        })?;
        // AWS-LC: the seed from `rng`, expanded by AWS-LC (the same key as
        // the first-party backend makes from the same `rng` output).
        #[cfg(feature = "aws-lc")]
        let inner = {
            let backend =
                backend_algorithm(algorithm).ok_or_else(|| not_post_quantum(algorithm))?;
            SecretInner(
                latticegate::SigningKey::generate_with_rng(backend, rng).map_err(backend_error)?,
            )
        };
        Ok(Self::with_default_kid(inner))
    }

    /// Derives the key pair from its 32-byte seed (FIPS 204, Algorithm 6).
    /// The seed must come from [`generate`](Self::generate) (through
    /// [`to_jwk`](Self::to_jwk)) or another approved random bit generator;
    /// this is not a key-derivation function.
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] if `algorithm` is not an ML-DSA algorithm.
    pub fn from_seed(algorithm: Algorithm, seed: &[u8; SEED_LEN]) -> Result<Self, Error> {
        let inner = Self::inner_from_seed(algorithm, seed)?;
        Ok(Self::with_default_kid(inner))
    }

    #[cfg(feature = "aws-lc")]
    fn inner_from_seed(algorithm: Algorithm, seed: &[u8; SEED_LEN]) -> Result<SecretInner, Error> {
        let backend = backend_algorithm(algorithm).ok_or_else(|| not_post_quantum(algorithm))?;
        let key = latticegate::SigningKey::from_seed(backend, seed).map_err(backend_error)?;
        Ok(SecretInner(key))
    }

    #[cfg(not(feature = "aws-lc"))]
    fn inner_from_seed(algorithm: Algorithm, seed: &[u8; SEED_LEN]) -> Result<SecretInner, Error> {
        crate::scrub::build_then_scrub(algorithm, || {
            Ok(match algorithm {
                Algorithm::MlDsa44 => {
                    SecretInner::MlDsa44(Box::new(mldsa44::SigningKey::from_seed(seed)))
                }
                Algorithm::MlDsa65 => {
                    SecretInner::MlDsa65(Box::new(mldsa65::SigningKey::from_seed(seed)))
                }
                Algorithm::MlDsa87 => {
                    SecretInner::MlDsa87(Box::new(mldsa87::SigningKey::from_seed(seed)))
                }
                _ => return Err(not_post_quantum(algorithm)),
            })
        })
    }

    fn with_default_kid(inner: SecretInner) -> Self {
        let mut key = Self {
            inner,
            kid: String::new(),
        };
        key.kid = key.verifying_key().thumbprint();
        key
    }

    /// Imports a private key from an `AKP` JWK (RFC 9964, Sections 3 and 4).
    ///
    /// Applies every check of [`VerifyingKey::from_jwk`] (except that `priv`
    /// is required, and `key_ops`, if present, must include `"sign"`), then:
    /// `priv` is canonical base64url of exactly 32 bytes (the seed length
    /// check RFC 9964, Section 7.3 requires), and the public key derived from
    /// the seed equals `pub` (RFC 9964, Section 7.4: mismatched parameters).
    ///
    /// The decoded seed and the `priv` text this crate copies are zeroized.
    /// The JSON text you pass in, and any copy you keep, are yours to
    /// protect.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] naming the first rule that failed.
    pub fn from_jwk(jwk: &str) -> Result<Self, Error> {
        let (parsed, private_text) = parse_private_jwk(jwk)?;
        let seed = b64::decode_secret::<SEED_LEN>(&private_text).ok_or(SEED_ERROR)?;
        let inner = Self::inner_from_seed(parsed.alg, &seed)?;
        let mut key = Self::with_default_kid(inner);
        if key.verifying_key().to_bytes() != parsed.public {
            return Err(MISMATCH_ERROR);
        }
        if let Some(kid) = parsed.kid {
            key.kid = kid;
        }
        Ok(key)
    }

    /// The private JWK: `{"alg","kid","kty":"AKP","priv","pub"}`, in a
    /// string that is zeroized when dropped. Store it as you would any
    /// private key.
    #[must_use]
    pub fn to_jwk(&self) -> Zeroizing<String> {
        let public = self.verifying_key();
        let seed = self.seed();
        let encoded_seed = Zeroizing::new(b64::encode(&seed[..]));
        let kid = Value::String(self.kid.clone()).to_string();
        let encoded_public = b64::encode(&public.to_bytes());
        let parts = [
            r#"{"alg":""#,
            self.algorithm().name(),
            r#"","kid":"#,
            kid.as_str(),
            r#","kty":"AKP","priv":""#,
            encoded_seed.as_str(),
            r#"","pub":""#,
            encoded_public.as_str(),
            r#""}"#,
        ];
        // Sized up front so that the buffer holding the seed is never
        // reallocated (a reallocation would free an unwiped copy).
        let mut text = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len()).sum()));
        for part in parts {
            text.push_str(part);
        }
        text
    }

    fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        #[cfg(not(feature = "aws-lc"))]
        let seed = match &self.inner {
            SecretInner::MlDsa44(key) => key.to_seed(),
            SecretInner::MlDsa65(key) => key.to_seed(),
            SecretInner::MlDsa87(key) => key.to_seed(),
        };
        #[cfg(feature = "aws-lc")]
        let seed = self.inner.0.to_seed().ok().and_then(|seed| {
            let mut out = Zeroizing::new([0u8; SEED_LEN]);
            (seed.len() == SEED_LEN).then(|| {
                out.copy_from_slice(seed.as_bytes());
                out
            })
        });
        // Every key of this crate is built from a seed (generate, from_seed
        // and from_jwk are the only constructors), so it is always there.
        seed.expect("signing keys of this crate are always built from a seed")
    }

    /// The matching public key, with the same key ID.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        #[cfg(feature = "aws-lc")]
        let (bytes, expanded) = {
            let public = self.inner.0.verifying_key();
            (public.to_bytes(), public)
        };
        #[cfg(not(feature = "aws-lc"))]
        let (bytes, expanded) = match &self.inner {
            SecretInner::MlDsa44(key) => {
                let public = key.verifying_key();
                (
                    public.to_bytes().to_vec(),
                    Expanded::MlDsa44(Box::new(public)),
                )
            }
            SecretInner::MlDsa65(key) => {
                let public = key.verifying_key();
                (
                    public.to_bytes().to_vec(),
                    Expanded::MlDsa65(Box::new(public)),
                )
            }
            SecretInner::MlDsa87(key) => {
                let public = key.verifying_key();
                (
                    public.to_bytes().to_vec(),
                    Expanded::MlDsa87(Box::new(public)),
                )
            }
        };
        let inner = PublicInner {
            algorithm: self.algorithm(),
            bytes,
            expanded: OnceLock::from(expanded),
        };
        // The key ID is copied verbatim, even when empty, so that the `kid`
        // this key puts in its tokens always selects its own verifying key.
        VerifyingKey {
            inner,
            kid: self.kid.clone(),
        }
    }

    /// The one algorithm this key signs with.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        #[cfg(feature = "aws-lc")]
        return match self.inner.0.algorithm() {
            latticegate::SignatureAlgorithm::MlDsa44 => Algorithm::MlDsa44,
            latticegate::SignatureAlgorithm::MlDsa65 => Algorithm::MlDsa65,
            _ => Algorithm::MlDsa87,
        };
        #[cfg(not(feature = "aws-lc"))]
        match self.inner {
            SecretInner::MlDsa44(_) => Algorithm::MlDsa44,
            SecretInner::MlDsa65(_) => Algorithm::MlDsa65,
            SecretInner::MlDsa87(_) => Algorithm::MlDsa87,
        }
    }

    /// The key ID put in the `kid` header of every token this key signs:
    /// the JWK's `kid` if it had one, otherwise the thumbprint.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Returns this key with a different key ID.
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = kid.into();
        self
    }

    /// Hedged ML-DSA signature over `message` with the empty context string
    /// (RFC 9964, Section 5; FIPS 204, Algorithm 2), with the per-signature
    /// randomness from `rng`. With the `aws-lc` feature:
    /// [`Error::Configuration`], since AWS-LC draws that randomness itself
    /// ([`SigningKey::sign_bytes_hedged`] signs).
    pub(crate) fn sign_bytes<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        #[cfg(feature = "aws-lc")]
        return self
            .inner
            .0
            .sign_with_rng(rng, message, b"")
            .map_err(backend_error);
        #[cfg(not(feature = "aws-lc"))]
        Ok(match &self.inner {
            SecretInner::MlDsa44(key) => key.sign(rng, message, b"")?.to_vec(),
            SecretInner::MlDsa65(key) => key.sign(rng, message, b"")?.to_vec(),
            SecretInner::MlDsa87(key) => key.sign(rng, message, b"")?.to_vec(),
        })
    }

    /// Hedged ML-DSA signature over `message` with the empty context string
    /// and fresh randomness from the backend: the operating system's random
    /// source for the first-party backend, AWS-LC's own generator with the
    /// `aws-lc` feature.
    pub(crate) fn sign_bytes_hedged(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        #[cfg(feature = "aws-lc")]
        return self.inner.0.sign(message, b"").map_err(backend_error);
        #[cfg(not(feature = "aws-lc"))]
        self.sign_bytes(&mut SystemRandom, message)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm().name())
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

fn not_post_quantum(algorithm: Algorithm) -> Error {
    Error::Configuration(format!(
        "{algorithm} is not an ML-DSA algorithm; this crate signs with ML-DSA-44, ML-DSA-65 or \
         ML-DSA-87 only"
    ))
}

// ---------------------------------------------------------------------------
// Shared AKP parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyUse {
    Sign,
    Verify,
}

struct ParsedAkp {
    alg: Algorithm,
    public: Vec<u8>,
    kid: Option<String>,
}

/// [`SigningKey::from_jwk`]'s refusal of a `priv` that is not canonical
/// base64url of 32 bytes (RFC 9964, Section 7.3).
const SEED_ERROR: Error = Error::InvalidKey(
    "priv must be the 32-byte ML-DSA seed, base64url-encoded without padding \
     (RFC 9964, Section 4); expanded private keys are not supported",
);

/// [`SigningKey::from_jwk`]'s refusal of a seed whose public key is not `pub`
/// (RFC 9964, Section 7.4).
const MISMATCH_ERROR: Error = Error::InvalidKey(
    "pub does not match the public key derived from priv (RFC 9964, Section 7.4)",
);

/// The checks of [`SigningKey::from_jwk`] before the seed is decoded, in its
/// order: the parsed key and the `priv` text, zeroized when dropped.
fn parse_private_jwk(jwk: &str) -> Result<(ParsedAkp, Zeroizing<String>), Error> {
    let mut map = parse_jwk_text(jwk)?;
    // Take the secret out first, so that it is zeroized on every path.
    let private_text = match map.remove("priv") {
        Some(Value::String(text)) => Some(Zeroizing::new(text)),
        Some(_) => return Err(Error::InvalidKey("priv must be a base64url string")),
        None => None,
    };
    let parsed = parse_akp_common(&mut map, KeyUse::Sign)?;
    let private_text = private_text.ok_or(Error::InvalidKey(
        "this is a public JWK (no priv member); use VerifyingKey::from_jwk",
    ))?;
    Ok((parsed, private_text))
}

/// A private `AKP` JWK whose seed is held by someone else: for language
/// bindings that sign in another implementation and keep the seed out of
/// this crate's memory (decision record 0014). Not for applications: use
/// [`SigningKey`].
///
/// [`from_jwk`](Self::from_jwk) applies every check of
/// [`SigningKey::from_jwk`] that does not need the seed, in the same order,
/// and leaves two to the caller, who must make both before signing: that
/// `priv` is canonical base64url of exactly 32 bytes, and that the public
/// key derived from that seed equals [`public_key`](Self::public_key)
/// (RFC 9964, Sections 7.3 and 7.4). [`prepare_jwt`](Self::prepare_jwt)
/// then builds the exact bytes to sign, and [`UnsignedJws::finish`](crate::jws::UnsignedJws::finish)
/// appends the signature.
#[cfg(feature = "hazmat-external-signature")]
#[derive(Clone, Debug)]
#[must_use = "the caller must check priv and its public key before signing with this key"]
pub struct DetachedSigningKey {
    public: VerifyingKey,
}

#[cfg(feature = "hazmat-external-signature")]
impl DetachedSigningKey {
    /// Imports a private `AKP` JWK without decoding its seed. `priv` must be
    /// present and a string; its content is not examined (a binding may
    /// pass the JWK with the seed replaced, so that it never crosses).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] naming the first rule that failed.
    pub fn from_jwk(jwk: &str) -> Result<Self, Error> {
        let (parsed, _private_text) = parse_private_jwk(jwk)?;
        let mut public = VerifyingKey::from_bytes(parsed.alg, &parsed.public)?;
        if let Some(kid) = parsed.kid {
            public.kid = kid;
        }
        Ok(Self { public })
    }

    /// The error [`SigningKey::from_jwk`] gives where `priv` is not
    /// canonical base64url of 32 bytes: the caller's to report when its own
    /// check of `priv` fails.
    #[must_use]
    pub fn seed_error() -> Error {
        SEED_ERROR
    }

    /// The error [`SigningKey::from_jwk`] gives where the public key of the
    /// seed is not `pub`: the caller's to report when its own check fails.
    #[must_use]
    pub fn mismatch_error() -> Error {
        MISMATCH_ERROR
    }

    /// The public key the JWK names (`pub`), with the key ID its tokens
    /// carry: the JWK's `kid`, or its RFC 9964 thumbprint.
    #[must_use]
    pub fn public_key(&self) -> &VerifyingKey {
        &self.public
    }

    /// The JWS signing input [`SigningKey::sign_jwt_with_header`] would sign
    /// for these claims, header and key, byte for byte.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign_jwt_with_header`], except that no randomness is
    /// used.
    pub fn prepare_jwt<C: serde::Serialize + ?Sized>(
        &self,
        header: &crate::jws::Header,
        claims: &C,
    ) -> Result<crate::jws::UnsignedJws, Error> {
        let payload = crate::jwt::serialize_claims(claims)?;
        Ok(crate::jws::UnsignedJws::new(
            header,
            self.public.algorithm(),
            self.public.kid(),
            &payload,
        ))
    }
}

fn parse_jwk_text(jwk: &str) -> Result<Map<String, Value>, Error> {
    json::parse_object(jwk.as_bytes()).map_err(|error| {
        Error::InvalidKey(match error {
            JsonError::Duplicate => "the JWK has a duplicate member name",
            JsonError::NotObject => "a JWK is a JSON object",
            JsonError::Syntax => "the JWK is not valid JSON",
            JsonError::TooDeep => "the JWK is nested more than 127 levels deep",
        })
    })
}

fn parse_akp_common(map: &mut Map<String, Value>, key_use: KeyUse) -> Result<ParsedAkp, Error> {
    match map.get("kty") {
        Some(Value::String(kty)) if kty == "AKP" => {}
        Some(Value::String(_)) => {
            return Err(Error::InvalidKey(
                "kty is not AKP; ML-DSA keys are AKP keys (RFC 9964), and classical keys are \
                 imported with the classical module",
            ));
        }
        Some(_) => return Err(Error::InvalidKey("kty must be a string")),
        None => return Err(Error::InvalidKey("the JWK has no kty member")),
    }
    let alg = match map.get("alg") {
        Some(Value::String(name)) => match Algorithm::from_name(name) {
            Some(alg) if alg.is_post_quantum() => alg,
            _ => {
                return Err(Error::InvalidKey(
                    "alg is not ML-DSA-44, ML-DSA-65 or ML-DSA-87",
                ));
            }
        },
        Some(_) => return Err(Error::InvalidKey("alg must be a string")),
        None => {
            return Err(Error::InvalidKey(
                "alg is required on AKP keys (RFC 9964, Section 3); it binds the key to one \
                 algorithm",
            ));
        }
    };
    if FOREIGN_MEMBERS.iter().any(|name| map.contains_key(*name)) {
        return Err(Error::InvalidKey(
            "the JWK has a member of another key type (crv, x, y, d, n, e, …); AKP keys have only \
             alg, pub and priv",
        ));
    }
    let public = match map.get("pub") {
        Some(Value::String(text)) => b64::decode(text).ok_or(Error::InvalidKey(
            "pub is not canonical base64url without padding",
        ))?,
        Some(_) => return Err(Error::InvalidKey("pub must be a base64url string")),
        None => {
            return Err(Error::InvalidKey(
                "the JWK has no pub member (RFC 9964, Section 3)",
            ));
        }
    };
    if Some(public.len()) != alg.public_key_len() {
        return Err(Error::InvalidKey(
            "pub has the wrong length for the key's alg (FIPS 204, Table 2)",
        ));
    }
    match map.get("use") {
        None => {}
        Some(Value::String(value)) if value == "sig" => {}
        Some(_) => return Err(Error::InvalidKey("use must be \"sig\" for a signature key")),
    }
    if let Some(ops) = map.get("key_ops") {
        let Value::Array(ops) = ops else {
            return Err(Error::InvalidKey("key_ops must be an array of strings"));
        };
        let mut names: Vec<&str> = Vec::with_capacity(ops.len());
        for op in ops {
            let Value::String(op) = op else {
                return Err(Error::InvalidKey("key_ops must be an array of strings"));
            };
            if names.contains(&op.as_str()) {
                return Err(Error::InvalidKey(
                    "key_ops has a duplicate value (RFC 7517, Section 4.3)",
                ));
            }
            names.push(op);
        }
        let needed = match key_use {
            KeyUse::Sign => "sign",
            KeyUse::Verify => "verify",
        };
        if !names.contains(&needed) {
            return Err(Error::InvalidKey(
                "key_ops does not permit this use of the key (sign or verify)",
            ));
        }
    }
    let kid = match map.get("kid") {
        None => None,
        Some(Value::String(kid)) => Some(kid.clone()),
        Some(_) => return Err(Error::InvalidKey("kid must be a string")),
    };
    Ok(ParsedAkp { alg, public, kid })
}

// ---------------------------------------------------------------------------
// JWK Sets
// ---------------------------------------------------------------------------

/// A key a [`JwkSet`] or an [`Issuer`](crate::Issuer) trusts.
#[derive(Clone)]
pub(crate) enum TrustedKey {
    PostQuantum(VerifyingKey),
    Classical(Arc<dyn ClassicalVerifier>),
}

impl TrustedKey {
    pub(crate) fn algorithm(&self) -> Algorithm {
        match self {
            Self::PostQuantum(key) => key.algorithm(),
            Self::Classical(key) => key.algorithm(),
        }
    }

    pub(crate) fn kid(&self) -> Option<&str> {
        match self {
            Self::PostQuantum(key) => Some(key.kid()),
            Self::Classical(key) => key.key_id(),
        }
    }
}

/// A key of a JWK Set that was not imported, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedKey {
    /// Position of the key in the set's `keys` array.
    pub index: usize,
    /// The key's `kid`, if it had a string one.
    pub kid: Option<String>,
    /// Why it was skipped.
    pub reason: &'static str,
}

/// A JWK Set (RFC 7517, Section 5): the keys an issuer publishes.
///
/// Parsing follows RFC 7517, Section 5: keys this crate cannot use (an
/// unknown `kty`, missing members, values out of range) are skipped, not
/// fatal, and listed in [`skipped`](Self::skipped) so that you can log them.
/// OpenID certification requires relying parties to tolerate such keys
/// since August 2026. A key that contains private material is always
/// skipped: a published key set must not contain one.
///
/// Classical keys (`EC` P-256, `OKP` Ed25519, `RSA`) are imported only with
/// the `classical` feature, and only when they carry an `alg` member that
/// binds them to one algorithm (or when you name a default with
/// [`from_json_with_default_algorithm`](Self::from_json_with_default_algorithm)).
#[derive(Clone, Default)]
pub struct JwkSet {
    pub(crate) keys: Vec<TrustedKey>,
    skipped: Vec<SkippedKey>,
}

impl JwkSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a JWK Set document.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] if the text is not a JSON object with a `keys`
    /// array, or has duplicate member names at any depth. Individual keys
    /// never make this fail; see [`skipped`](Self::skipped).
    pub fn from_json(json: &str) -> Result<Self, Error> {
        Self::parse(json, None)
    }

    /// As [`from_json`](Self::from_json), but classical keys without an
    /// `alg` member are bound to `default` when their key type fits it (for
    /// example an `RSA` key without `alg` to `RS256`). Many existing issuers
    /// publish RSA keys without `alg`. Has no effect on `AKP` keys, which
    /// always carry `alg`.
    ///
    /// # Errors
    ///
    /// As [`from_json`](Self::from_json).
    pub fn from_json_with_default_algorithm(json: &str, default: Algorithm) -> Result<Self, Error> {
        Self::parse(json, Some(default))
    }

    fn parse(json: &str, default: Option<Algorithm>) -> Result<Self, Error> {
        let mut document = json::parse_object(json.as_bytes()).map_err(|error| {
            Error::InvalidKey(match error {
                JsonError::Duplicate => "the JWK Set has a duplicate member name",
                JsonError::NotObject => "a JWK Set is a JSON object with a keys array",
                JsonError::Syntax => "the JWK Set is not valid JSON",
                JsonError::TooDeep => "the JWK Set is nested more than 127 levels deep",
            })
        })?;
        let Some(Value::Array(entries)) = document.remove("keys") else {
            return Err(Error::InvalidKey(
                "a JWK Set has a keys member whose value is an array (RFC 7517, Section 5)",
            ));
        };
        let mut set = Self::new();
        for (index, entry) in entries.into_iter().enumerate() {
            let Value::Object(map) = entry else {
                set.skipped.push(SkippedKey {
                    index,
                    kid: None,
                    reason: "not a JSON object",
                });
                continue;
            };
            let kid = match map.get("kid") {
                Some(Value::String(kid)) => Some(kid.clone()),
                _ => None,
            };
            match import_set_entry(map, default) {
                Ok(key) => set.keys.push(key),
                Err(reason) => set.skipped.push(SkippedKey { index, kid, reason }),
            }
        }
        Ok(set)
    }

    /// Adds an ML-DSA public key.
    #[must_use]
    pub fn with_key(mut self, key: VerifyingKey) -> Self {
        self.keys.push(TrustedKey::PostQuantum(key));
        self
    }

    /// The ML-DSA keys in the set.
    pub fn post_quantum_keys(&self) -> impl Iterator<Item = &VerifyingKey> {
        self.keys.iter().filter_map(|key| match key {
            TrustedKey::PostQuantum(key) => Some(key),
            TrustedKey::Classical(_) => None,
        })
    }

    /// How many classical keys were imported (with the `classical`
    /// feature). Each is quantum-vulnerable.
    #[must_use]
    pub fn classical_key_count(&self) -> usize {
        self.keys
            .iter()
            .filter(|key| matches!(key, TrustedKey::Classical(_)))
            .count()
    }

    /// Number of keys imported.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// `true` if no key was imported.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The keys that were not imported, with the reason for each.
    #[must_use]
    pub fn skipped(&self) -> &[SkippedKey] {
        &self.skipped
    }

    /// The set as a JWK Set document containing the ML-DSA public keys, for
    /// publishing at a `jwks_uri`. Classical keys are not re-serialized.
    #[must_use]
    pub fn to_json(&self) -> String {
        let keys: Vec<Value> = self
            .post_quantum_keys()
            .map(|key| Value::Object(key.to_jwk_map()))
            .collect();
        let mut document = Map::new();
        document.insert("keys".into(), Value::Array(keys));
        Value::Object(document).to_string()
    }
}

impl fmt::Debug for JwkSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<(Algorithm, Option<&str>)> = self
            .keys
            .iter()
            .map(|key| (key.algorithm(), key.kid()))
            .collect();
        f.debug_struct("JwkSet")
            .field("keys", &kids)
            .field("skipped", &self.skipped)
            .finish()
    }
}

/// Members whose presence marks a JWK as private (RFC 7518, Section 6;
/// RFC 8037; RFC 9964).
const PRIVATE_MEMBERS: [&str; 8] = ["priv", "d", "p", "q", "dp", "dq", "qi", "k"];

fn import_set_entry(
    mut map: Map<String, Value>,
    default: Option<Algorithm>,
) -> Result<TrustedKey, &'static str> {
    if PRIVATE_MEMBERS.iter().any(|name| map.contains_key(*name)) {
        // Remove a private seed before the map is dropped (best effort).
        if let Some(Value::String(text)) = map.remove("priv") {
            drop(Zeroizing::new(text));
        }
        return Err("contains private key material; a published key set must not");
    }
    match map.get("kty") {
        Some(Value::String(kty)) if kty == "AKP" => VerifyingKey::from_jwk_map(map)
            .map(TrustedKey::PostQuantum)
            .map_err(|error| match error {
                Error::InvalidKey(reason) => reason,
                _ => "invalid AKP key",
            }),
        Some(Value::String(_)) => import_classical(map, default),
        _ => Err("missing or non-string kty"),
    }
}

#[cfg(feature = "classical")]
fn import_classical(
    map: Map<String, Value>,
    default: Option<Algorithm>,
) -> Result<TrustedKey, &'static str> {
    crate::classical::from_jwk_map(map, default)
        .map(TrustedKey::Classical)
        .map_err(|error| match error {
            Error::InvalidKey(reason) => reason,
            _ => "invalid classical key",
        })
}

#[cfg(not(feature = "classical"))]
fn import_classical(
    _map: Map<String, Value>,
    _default: Option<Algorithm>,
) -> Result<TrustedKey, &'static str> {
    Err("not an AKP key; classical keys are imported only with the `classical` feature")
}
