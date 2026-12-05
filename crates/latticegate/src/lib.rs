//! The algorithm-agile core of latticegate: post-quantum signatures and key
//! establishment with the algorithm chosen at run time, hybrid key
//! establishment implemented as specified, standard key encodings, and a
//! truthful description of what is running.
//!
//! > **Status: experimental — unaudited.** The cryptography underneath
//! > (`latticegate-mldsa`, `latticegate-mlkem`) implements FIPS 204 and FIPS
//! > 203 and is tested against NIST ACVP, Wycheproof and C2SP CCTV vectors.
//! > It has not been independently audited and is not FIPS 140-3 validated.
//! > [`backend::active`] reports this at run time.
//!
//! # Sign and verify (ML-DSA, FIPS 204)
//!
//! ```
//! use latticegate::{SignatureAlgorithm, SigningKey, VerifyingKey};
//!
//! let algorithm = SignatureAlgorithm::default(); // ML-DSA-65
//! let key = SigningKey::generate(algorithm)?;
//! let signature = key.sign(b"message", b"")?;
//!
//! // Importers take the algorithm you expect and refuse any other.
//! let public_pem = key.verifying_key().to_public_key_pem();
//! let verifier = VerifyingKey::from_public_key_pem(algorithm, &public_pem)?;
//! verifier.verify(b"message", b"", &signature)?;
//!
//! // Store the private key in the recommended seed form (PKCS#8, RFC 9881).
//! let private_pem = key.to_pkcs8_pem()?;
//! let restored = SigningKey::from_pkcs8_pem(algorithm, private_pem.as_str())?;
//! assert_eq!(restored.verifying_key(), verifier);
//! # Ok::<(), latticegate::Error>(())
//! ```
//!
//! # Establish a shared secret (ML-KEM, FIPS 203)
//!
//! See [`DecapsulationKey`] and [`EncapsulationKey`]; with the `hybrid`
//! feature, the same types run X25519MLKEM768 (RFC 10024, for TLS 1.3) and
//! X-Wing (draft-pinned).
//!
//! # Defaults
//!
//! - [`SignatureAlgorithm::default`] is ML-DSA-65 and
//!   [`KemAlgorithm::default`] is ML-KEM-768.
//! - Randomness comes from the operating system ([`SystemRandom`]); every
//!   `*_with_rng` function accepts another [`SecureRandom`].
//! - Signing is hedged (fresh randomness in every signature).
//! - Key import names the expected algorithm: `from_public_key_pem(ML-DSA-65,
//!   …)` refuses an ML-DSA-44 key with [`Error::UnexpectedAlgorithm`]. The
//!   `*_any_algorithm` importers, one level down, accept any parameter set
//!   and leave the check to the caller.
//! - Private keys are seeds (ADR 0004): `to_seed`, and PKCS#8 export in seed
//!   form. Expanded keys can be imported, with full validation, but not
//!   exported.
//! - Secret values ([`SigningKey`], [`DecapsulationKey`], [`SharedSecret`],
//!   [`SecretBytes`], [`SecretString`]) are zeroized on drop, cannot be
//!   cloned or compared with `==`, and do not print their contents.
//!
//! # Features
//!
//! - `hybrid` (off by default): X25519MLKEM768 (RFC 10024) and X-Wing
//!   (draft-connolly-cfrg-xwing-kem-11, **draft-pinned**: the wire format may
//!   change with a later revision of the draft). Adds `x25519-dalek`.

pub mod backend;
mod error;
#[cfg(feature = "hybrid")]
mod hybrid;
mod kem;
mod names;
mod pkix;
mod secret;
mod sig;

pub use error::Error;
pub use kem::{DecapsulationKey, EncapsulationKey, KemAlgorithm, SharedSecret};
pub use latticegate_mldsa::{MuHasher, PreHash};
pub use latticegate_rng::{RandomError, SecureRandom, SystemRandom};
pub use secret::{SecretBytes, SecretString};
pub use sig::{SignatureAlgorithm, SigningKey, VerifyingKey};

/// Compiles and runs the README examples as doctests (they include the
/// hybrid example, so only with the `hybrid` feature).
#[cfg(all(doctest, feature = "hybrid"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
