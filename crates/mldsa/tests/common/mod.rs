//! Shared helpers for the integration tests: a uniform, byte-oriented view
//! of the three parameter-set modules, vector-file loading, and test random
//! sources.

#![allow(
    dead_code,
    unreachable_pub,
    missing_docs,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

use std::path::PathBuf;

use latticegate_keccak::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
use latticegate_mldsa::{Error, PreHash, RandomError, SecureRandom};
use sha2::Digest;

/// Path of a file under `vectors/` at the workspace root.
pub fn vector_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(relative)
}

/// Reads and parses a JSON vector file.
pub fn load_json<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = vector_path(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

pub fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("invalid hex in vector file: {e}"))
}

pub fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes, got {}", bytes.len()))
}

/// A random source that returns predetermined bytes, then fails. Used to
/// drive the hedged public API with the `rnd` values of the vector files
/// (and to prove that exactly the expected bytes are drawn).
pub struct FixedRandom {
    bytes: Vec<u8>,
    position: usize,
}

impl FixedRandom {
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            position: 0,
        }
    }

    pub fn fully_consumed(&self) -> bool {
        self.position == self.bytes.len()
    }
}

impl SecureRandom for FixedRandom {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        let end = self.position + destination.len();
        if end > self.bytes.len() {
            return Err(RandomError);
        }
        destination.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}

/// A random source that always fails.
pub struct FailingRandom;

impl SecureRandom for FailingRandom {
    fn fill(&mut self, _destination: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

/// Maps an ACVP `hashAlg` name to a [`PreHash`].
pub fn prehash_from_acvp(name: &str) -> PreHash {
    match name {
        "SHA2-224" => PreHash::Sha2_224,
        "SHA2-256" => PreHash::Sha2_256,
        "SHA2-384" => PreHash::Sha2_384,
        "SHA2-512" => PreHash::Sha2_512,
        "SHA2-512/224" => PreHash::Sha2_512_224,
        "SHA2-512/256" => PreHash::Sha2_512_256,
        "SHA3-224" => PreHash::Sha3_224,
        "SHA3-256" => PreHash::Sha3_256,
        "SHA3-384" => PreHash::Sha3_384,
        "SHA3-512" => PreHash::Sha3_512,
        "SHAKE-128" => PreHash::Shake128,
        "SHAKE-256" => PreHash::Shake256,
        other => panic!("unknown hashAlg {other}"),
    }
}

/// PH(M) for HashML-DSA (FIPS 204, Algorithm 4, lines 10–22). SHA-2 comes
/// from the `sha2` crate, SHA-3 and SHAKE from `latticegate-keccak`.
pub fn prehash_digest(prehash: PreHash, message: &[u8]) -> Vec<u8> {
    let digest = match prehash {
        PreHash::Sha2_224 => sha2::Sha224::digest(message).to_vec(),
        PreHash::Sha2_256 => sha2::Sha256::digest(message).to_vec(),
        PreHash::Sha2_384 => sha2::Sha384::digest(message).to_vec(),
        PreHash::Sha2_512 => sha2::Sha512::digest(message).to_vec(),
        PreHash::Sha2_512_224 => sha2::Sha512_224::digest(message).to_vec(),
        PreHash::Sha2_512_256 => sha2::Sha512_256::digest(message).to_vec(),
        PreHash::Sha3_224 => Sha3_224::digest(message).to_vec(),
        PreHash::Sha3_256 => Sha3_256::digest(message).to_vec(),
        PreHash::Sha3_384 => Sha3_384::digest(message).to_vec(),
        PreHash::Sha3_512 => Sha3_512::digest(message).to_vec(),
        PreHash::Shake128 => {
            let mut out = vec![0u8; 32];
            Shake128::digest(message, &mut out);
            out
        }
        PreHash::Shake256 => {
            let mut out = vec![0u8; 64];
            Shake256::digest(message, &mut out);
            out
        }
        _ => panic!("unhandled pre-hash"),
    };
    assert_eq!(digest.len(), prehash.digest_len());
    digest
}

/// A private key in either of the two formats ACVP vectors give it.
#[derive(Clone, Copy)]
pub enum PrivateKey<'a> {
    /// The 32-byte seed `ξ` of ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6),
    /// imported with `SigningKey::from_seed`.
    Seed(&'a [u8; 32]),
    /// The expanded encoding `skEncode` (FIPS 204, Algorithm 24), imported
    /// with `SigningKey::from_expanded_bytes`.
    Expanded(&'a [u8]),
}

/// A byte-oriented view of one parameter-set module, so that one test body
/// can run against all three.
pub trait Scheme {
    const NAME: &'static str;
    const PK_LEN: usize;
    const SK_LEN: usize;
    const SIG_LEN: usize;
    /// λ: the strength a pre-hash needs for this set (FIPS 204, Section 5.4).
    const LAMBDA: u16;

    /// (pk, expanded sk) from a seed, via `SigningKey::from_seed`.
    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>);
    /// The public key of an expanded private key, or the import error.
    fn import_expanded(sk: &[u8]) -> Result<Vec<u8>, Error>;
    fn sign_deterministic(
        key: PrivateKey<'_>,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn sign(
        key: PrivateKey<'_>,
        rng: &mut dyn SecureRandom,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn sign_prehashed(
        key: PrivateKey<'_>,
        rng: &mut dyn SecureRandom,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    /// The hazmat `sign_prehashed_unchecked`: any function, any set.
    fn sign_prehashed_unchecked(
        key: PrivateKey<'_>,
        rng: &mut dyn SecureRandom,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn sign_mu(
        key: PrivateKey<'_>,
        rng: &mut dyn SecureRandom,
        mu: &[u8; 64],
    ) -> Result<Vec<u8>, Error>;
    fn sign_internal(key: PrivateKey<'_>, m_prime: &[u8], rnd: &[u8; 32]) -> Vec<u8>;
    fn sign_mu_internal(key: PrivateKey<'_>, mu: &[u8; 64], rnd: &[u8; 32]) -> Vec<u8>;
    fn sign_seed_deterministic(
        seed: &[u8; 32],
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn mu(pk: &[u8], message: &[u8], context: &[u8]) -> Result<[u8; 64], Error>;
    fn verify(pk: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error>;
    fn verify_prehashed(
        pk: &[u8],
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;
    /// The hazmat `verify_prehashed_unchecked`: any function, any set.
    fn verify_prehashed_unchecked(
        pk: &[u8],
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;
    fn verify_internal(pk: &[u8], m_prime: &[u8], signature: &[u8]) -> Result<(), Error>;
    fn verify_mu(pk: &[u8], mu: &[u8; 64], signature: &[u8]) -> Result<(), Error>;
}

macro_rules! scheme {
    ($ty:ident, $module:ident, $name:literal) => {
        pub struct $ty;

        impl $ty {
            fn signing_key(key: PrivateKey<'_>) -> latticegate_mldsa::$module::SigningKey {
                match key {
                    PrivateKey::Seed(seed) => {
                        latticegate_mldsa::$module::SigningKey::from_seed(seed)
                    }
                    PrivateKey::Expanded(sk) => {
                        latticegate_mldsa::$module::SigningKey::from_expanded_bytes(sk)
                            .expect("vector private key imports")
                    }
                }
            }

            fn verifying_key(pk: &[u8]) -> Result<latticegate_mldsa::$module::VerifyingKey, Error> {
                latticegate_mldsa::$module::VerifyingKey::from_bytes(pk)
            }
        }

        impl Scheme for $ty {
            const NAME: &'static str = $name;
            const PK_LEN: usize = latticegate_mldsa::$module::VERIFYING_KEY_LEN;
            const SK_LEN: usize = latticegate_mldsa::$module::SIGNING_KEY_LEN;
            const SIG_LEN: usize = latticegate_mldsa::$module::SIGNATURE_LEN;
            const LAMBDA: u16 = latticegate_mldsa::$module::LAMBDA;

            fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
                let key = latticegate_mldsa::$module::SigningKey::from_seed(seed);
                (
                    key.verifying_key().to_bytes().to_vec(),
                    key.to_expanded_bytes().to_vec(),
                )
            }

            fn import_expanded(sk: &[u8]) -> Result<Vec<u8>, Error> {
                latticegate_mldsa::$module::SigningKey::from_expanded_bytes(sk)
                    .map(|key| key.verifying_key().to_bytes().to_vec())
            }

            fn sign_deterministic(
                key: PrivateKey<'_>,
                message: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                Self::signing_key(key)
                    .sign_deterministic(message, context)
                    .map(|s| s.to_vec())
            }

            fn sign(
                key: PrivateKey<'_>,
                rng: &mut dyn SecureRandom,
                message: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                Self::signing_key(key)
                    .sign(rng, message, context)
                    .map(|s| s.to_vec())
            }

            fn sign_prehashed(
                key: PrivateKey<'_>,
                rng: &mut dyn SecureRandom,
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                Self::signing_key(key)
                    .sign_prehashed(rng, prehash, digest, context)
                    .map(|s| s.to_vec())
            }

            fn sign_prehashed_unchecked(
                key: PrivateKey<'_>,
                rng: &mut dyn SecureRandom,
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                Self::signing_key(key)
                    .sign_prehashed_unchecked(rng, prehash, digest, context)
                    .map(|s| s.to_vec())
            }

            fn sign_mu(
                key: PrivateKey<'_>,
                rng: &mut dyn SecureRandom,
                mu: &[u8; 64],
            ) -> Result<Vec<u8>, Error> {
                Self::signing_key(key).sign_mu(rng, mu).map(|s| s.to_vec())
            }

            fn sign_internal(key: PrivateKey<'_>, m_prime: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
                Self::signing_key(key).sign_internal(m_prime, rnd).to_vec()
            }

            fn sign_mu_internal(key: PrivateKey<'_>, mu: &[u8; 64], rnd: &[u8; 32]) -> Vec<u8> {
                Self::signing_key(key).sign_mu_internal(mu, rnd).to_vec()
            }

            fn sign_seed_deterministic(
                seed: &[u8; 32],
                message: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                latticegate_mldsa::$module::SigningKey::from_seed(seed)
                    .sign_deterministic(message, context)
                    .map(|s| s.to_vec())
            }

            fn mu(pk: &[u8], message: &[u8], context: &[u8]) -> Result<[u8; 64], Error> {
                let mut hasher = Self::verifying_key(pk)?.mu_hasher(context)?;
                hasher.update(message);
                Ok(hasher.finalize())
            }

            fn verify(
                pk: &[u8],
                message: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<(), Error> {
                Self::verifying_key(pk)?.verify(message, context, signature)
            }

            fn verify_prehashed(
                pk: &[u8],
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<(), Error> {
                Self::verifying_key(pk)?.verify_prehashed(prehash, digest, context, signature)
            }

            fn verify_prehashed_unchecked(
                pk: &[u8],
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<(), Error> {
                Self::verifying_key(pk)?
                    .verify_prehashed_unchecked(prehash, digest, context, signature)
            }

            fn verify_internal(pk: &[u8], m_prime: &[u8], signature: &[u8]) -> Result<(), Error> {
                Self::verifying_key(pk)?.verify_internal(m_prime, signature)
            }

            fn verify_mu(pk: &[u8], mu: &[u8; 64], signature: &[u8]) -> Result<(), Error> {
                Self::verifying_key(pk)?.verify_mu(mu, signature)
            }
        }
    };
}

scheme!(MlDsa44, mldsa44, "ML-DSA-44");
scheme!(MlDsa65, mldsa65, "ML-DSA-65");
scheme!(MlDsa87, mldsa87, "ML-DSA-87");
