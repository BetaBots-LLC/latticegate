//! Shared helpers for the integration tests: a uniform, byte-oriented view
//! of the six parameter-set modules, vector-file loading, test random
//! sources, and a parallel runner for the slow parameter sets.

#![allow(
    dead_code,
    unreachable_pub,
    missing_docs,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

use std::path::PathBuf;

use latticegate_keccak::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
use latticegate_slhdsa::{Error, PreHash, RandomError, SecureRandom};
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

/// A random source that returns predetermined bytes, then fails. Used to
/// drive the hedged public API with the `additionalRandomness` values of
/// the vector files (and to prove that exactly the expected bytes are
/// drawn).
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

/// A deterministic stream of test bytes (SHAKE128 of a label), for inputs
/// that need not be random but should not be structured.
pub fn test_bytes(label: &str, length: usize) -> Vec<u8> {
    let mut out = vec![0u8; length];
    Shake128::digest(label.as_bytes(), &mut out);
    out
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

/// PH(M) for HashSLH-DSA (FIPS 205, Algorithm 23, lines 8–23). SHA-2 comes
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

/// A byte-oriented view of one parameter-set module, so that one test body
/// can run against all six.
pub trait Scheme {
    type Key: Send + Sync;
    const NAME: &'static str;
    const N: usize;
    const PK_LEN: usize;
    const SK_LEN: usize;
    const SEED_LEN: usize;
    const SIG_LEN: usize;
    const PREHASH_STRENGTH: u16;
    const SECURITY_CATEGORY: u8;

    /// The key of a seed, via `SigningKey::from_seed`.
    fn from_seed(seed: &[u8]) -> Self::Key;
    /// `SigningKey::generate`.
    fn generate(rng: &mut dyn SecureRandom) -> Result<Self::Key, Error>;
    /// A private key in the FIPS 205 encoding, via `from_expanded_bytes`.
    fn import(sk: &[u8]) -> Result<Self::Key, Error>;
    fn public_key(key: &Self::Key) -> Vec<u8>;
    fn private_key(key: &Self::Key) -> Vec<u8>;
    fn seed(key: &Self::Key) -> Vec<u8>;
    fn sign(
        key: &Self::Key,
        rng: &mut dyn SecureRandom,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn sign_prehashed(
        key: &Self::Key,
        rng: &mut dyn SecureRandom,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    /// The hazmat `sign_prehashed_unchecked`: any function, any set.
    fn sign_prehashed_unchecked(
        key: &Self::Key,
        rng: &mut dyn SecureRandom,
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn sign_deterministic(
        key: &Self::Key,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn sign_internal(key: &Self::Key, m_prime: &[u8], addrnd: Option<&[u8]>) -> Vec<u8>;
    fn verify(pk: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error>;
    fn verify_prehashed(
        pk: &[u8],
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;
    fn verify_internal(pk: &[u8], m_prime: &[u8], signature: &[u8]) -> Result<(), Error>;
    /// The hazmat `verify_prehashed_unchecked`: any function, any set.
    fn verify_prehashed_unchecked(
        pk: &[u8],
        prehash: PreHash,
        digest: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;
}

macro_rules! scheme {
    ($ty:ident, $module:ident, $name:literal) => {
        pub struct $ty;

        impl Scheme for $ty {
            type Key = Box<latticegate_slhdsa::$module::SigningKey>;
            const NAME: &'static str = $name;
            const N: usize = latticegate_slhdsa::$module::SEED_LEN / 3;
            const PK_LEN: usize = latticegate_slhdsa::$module::VERIFYING_KEY_LEN;
            const SK_LEN: usize = latticegate_slhdsa::$module::SIGNING_KEY_LEN;
            const SEED_LEN: usize = latticegate_slhdsa::$module::SEED_LEN;
            const SIG_LEN: usize = latticegate_slhdsa::$module::SIGNATURE_LEN;
            const PREHASH_STRENGTH: u16 = latticegate_slhdsa::$module::PREHASH_STRENGTH;
            const SECURITY_CATEGORY: u8 = latticegate_slhdsa::$module::SECURITY_CATEGORY;

            fn from_seed(seed: &[u8]) -> Self::Key {
                let seed = seed.try_into().expect("seed length");
                Box::new(latticegate_slhdsa::$module::SigningKey::from_seed(seed))
            }

            fn generate(rng: &mut dyn SecureRandom) -> Result<Self::Key, Error> {
                latticegate_slhdsa::$module::SigningKey::generate(rng).map(Box::new)
            }

            fn import(sk: &[u8]) -> Result<Self::Key, Error> {
                latticegate_slhdsa::$module::SigningKey::from_expanded_bytes(sk).map(Box::new)
            }

            fn public_key(key: &Self::Key) -> Vec<u8> {
                key.verifying_key().to_bytes().to_vec()
            }

            fn private_key(key: &Self::Key) -> Vec<u8> {
                key.to_expanded_bytes().to_vec()
            }

            fn seed(key: &Self::Key) -> Vec<u8> {
                key.to_seed().to_vec()
            }

            fn sign(
                key: &Self::Key,
                rng: &mut dyn SecureRandom,
                message: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                key.sign(rng, message, context).map(|s| s.to_vec())
            }

            fn sign_prehashed(
                key: &Self::Key,
                rng: &mut dyn SecureRandom,
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                key.sign_prehashed(rng, prehash, digest, context)
                    .map(|s| s.to_vec())
            }

            fn sign_prehashed_unchecked(
                key: &Self::Key,
                rng: &mut dyn SecureRandom,
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                key.sign_prehashed_unchecked(rng, prehash, digest, context)
                    .map(|s| s.to_vec())
            }

            fn sign_deterministic(
                key: &Self::Key,
                message: &[u8],
                context: &[u8],
            ) -> Result<Vec<u8>, Error> {
                key.sign_deterministic(message, context).map(|s| s.to_vec())
            }

            fn sign_internal(key: &Self::Key, m_prime: &[u8], addrnd: Option<&[u8]>) -> Vec<u8> {
                let addrnd = addrnd.map(|bytes| bytes.try_into().expect("addrnd length"));
                key.sign_internal(m_prime, addrnd).to_vec()
            }

            fn verify(
                pk: &[u8],
                message: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<(), Error> {
                latticegate_slhdsa::$module::VerifyingKey::from_bytes(pk)?
                    .verify(message, context, signature)
            }

            fn verify_prehashed(
                pk: &[u8],
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<(), Error> {
                latticegate_slhdsa::$module::VerifyingKey::from_bytes(pk)?
                    .verify_prehashed(prehash, digest, context, signature)
            }

            fn verify_internal(pk: &[u8], m_prime: &[u8], signature: &[u8]) -> Result<(), Error> {
                latticegate_slhdsa::$module::VerifyingKey::from_bytes(pk)?
                    .verify_internal(m_prime, signature)
            }

            fn verify_prehashed_unchecked(
                pk: &[u8],
                prehash: PreHash,
                digest: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<(), Error> {
                latticegate_slhdsa::$module::VerifyingKey::from_bytes(pk)?
                    .verify_prehashed_unchecked(prehash, digest, context, signature)
            }
        }
    };
}

scheme!(Shake128s, shake128s, "SLH-DSA-SHAKE-128s");
scheme!(Shake128f, shake128f, "SLH-DSA-SHAKE-128f");
scheme!(Shake192s, shake192s, "SLH-DSA-SHAKE-192s");
scheme!(Shake192f, shake192f, "SLH-DSA-SHAKE-192f");
scheme!(Shake256s, shake256s, "SLH-DSA-SHAKE-256s");
scheme!(Shake256f, shake256f, "SLH-DSA-SHAKE-256f");

/// Runs `work` on every item, spread over the available cores (the "s"
/// parameter sets sign for about a second per case). Panics in a worker
/// fail the caller.
pub fn par_for_each<T: Sync>(items: &[T], work: impl Fn(&T) + Sync) {
    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, 32);
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    work(item);
                }
            });
        }
    });
}
