//! Classical (quantum-vulnerable) signature verification, for migration
//! only.
//!
//! A deployment that moves to ML-DSA has to keep accepting the tokens it
//! already issues until they expire, and often has to accept tokens from
//! issuers that have not moved yet. [`ClassicalVerifier`] is the seam for
//! that: a public key bound to exactly one classical JWS algorithm. A
//! [`Verifier`](crate::Verifier) uses classical keys only when you both
//! allow a classical algorithm and set
//! [`MigrationPhase::AcceptClassicalAndPostQuantum`](crate::MigrationPhase),
//! and it reports every token they verify as not post-quantum.
//!
//! With the `classical` Cargo feature (off by default) this module also
//! provides verification-only implementations built on RustCrypto and dalek
//! crates: [`Es256Key`] (`p256`), [`Ed25519Key`] (`ed25519-dalek`, for
//! `Ed25519` and the deprecated `EdDSA`), and [`RsaKey`] (`rsa`, for `RS256`
//! and `PS256`). Nothing here signs.

use crate::Algorithm;

/// The signature did not verify. Carries no detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureRejected;

/// A public key bound to one classical JWS algorithm.
///
/// Implement this to verify a classical algorithm this crate does not
/// provide (for example `ES384` from a hardware module), or use the
/// built-in implementations of the `classical` feature.
///
/// ```
/// use latticegate_jose::Algorithm;
/// use latticegate_jose::classical::{ClassicalVerifier, SignatureRejected};
///
/// struct MyEs384Key { /* your key */ }
///
/// impl ClassicalVerifier for MyEs384Key {
///     fn algorithm(&self) -> Algorithm {
///         Algorithm::Es384
///     }
///     fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected> {
///         // Verify `signature` (raw r || s for ECDSA, RFC 7518 Section 3.4)
///         // over `message` (the JWS signing input) with your library.
///         # let _ = (message, signature);
///         Err(SignatureRejected)
///     }
/// }
/// ```
pub trait ClassicalVerifier: Send + Sync {
    /// The one JWS algorithm this key verifies. Must be a classical
    /// algorithm: a [`Verifier`](crate::Verifier) refuses to be built with
    /// a classical key that claims to be post-quantum.
    fn algorithm(&self) -> Algorithm;

    /// The key ID, matched against the token's `kid` header.
    fn key_id(&self) -> Option<&str> {
        None
    }

    /// Verifies `signature` (the decoded JWS signature) over `message` (the
    /// JWS signing input, `BASE64URL(header) || '.' || BASE64URL(payload)`).
    ///
    /// # Errors
    ///
    /// [`SignatureRejected`] if the signature is not valid for this key.
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected>;
}

impl<T: ClassicalVerifier + ?Sized> ClassicalVerifier for std::sync::Arc<T> {
    fn algorithm(&self) -> Algorithm {
        (**self).algorithm()
    }

    fn key_id(&self) -> Option<&str> {
        (**self).key_id()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected> {
        (**self).verify(message, signature)
    }
}

impl<T: ClassicalVerifier + ?Sized> ClassicalVerifier for Box<T> {
    fn algorithm(&self) -> Algorithm {
        (**self).algorithm()
    }

    fn key_id(&self) -> Option<&str> {
        (**self).key_id()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected> {
        (**self).verify(message, signature)
    }
}

#[cfg(feature = "classical")]
mod builtin;

#[cfg(feature = "classical")]
pub use builtin::{Ed25519Key, Es256Key, RsaKey, from_jwk, from_jwk_as};

#[cfg(feature = "classical")]
pub(crate) use builtin::from_jwk_map;
