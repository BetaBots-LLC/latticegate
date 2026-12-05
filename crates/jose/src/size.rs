//! Exact token sizes, so that you can check limits before you issue.
//!
//! Post-quantum signatures break deployments by size before anything else:
//! an ML-DSA-65 JWT does not fit in a 4096-byte cookie, and an ML-DSA-65
//! DPoP proof does not fit in nginx's default 8 KiB header buffer. These
//! functions compute the length of a compact JWS from its parts, the same
//! way [`jws::sign`](crate::jws::sign) builds it.
//!
//! ```
//! use latticegate_jose::{Algorithm, Claims, jws::Header, size};
//!
//! let claims = Claims::new("https://id.example.com", "user-123", "orders-api");
//! let header = Header::jwt().with_key_id("k1");
//! let ml_dsa_65 = size::jwt_len(Algorithm::MlDsa65, &header, &claims)?;
//! let es256 = size::jwt_len(Algorithm::Es256, &header, &claims)?;
//! assert!(ml_dsa_65 > 4096, "too large for a cookie");
//! assert!(es256 < 1024);
//! # Ok::<(), latticegate_jose::Error>(())
//! ```

use serde::Serialize;

use crate::jws::Header;
use crate::{Algorithm, Error, b64};

/// Length of a compact JWS whose header JSON is `header_json_len` bytes,
/// payload is `payload_len` bytes and signature is `signature_len` bytes:
/// three unpadded base64url parts and two dots (RFC 7515, Section 7.1).
///
/// `None` if the length does not fit in a `usize`, so that an absurd input
/// can never wrap around to a small length that passes a limit check.
#[must_use]
pub const fn compact_len(
    header_json_len: usize,
    payload_len: usize,
    signature_len: usize,
) -> Option<usize> {
    let (Some(header), Some(payload), Some(signature)) = (
        b64::checked_encoded_len(header_json_len),
        b64::checked_encoded_len(payload_len),
        b64::checked_encoded_len(signature_len),
    ) else {
        return None;
    };
    match header.checked_add(payload) {
        Some(sum) => match sum.checked_add(signature) {
            Some(sum) => sum.checked_add(2),
            None => None,
        },
        None => None,
    }
}

/// Length in bytes of an RSA signature with a modulus of `modulus_bits`
/// bits (RFC 8017: k = ⌈modBits / 8⌉).
#[must_use]
pub const fn rsa_signature_len(modulus_bits: usize) -> usize {
    modulus_bits.div_ceil(8)
}

/// The exact length of a JWT with this header and claims, signed with
/// `algorithm`, as this crate serializes it.
///
/// The header's `kid` must be set explicitly ([`Header::with_key_id`]) or
/// left out ([`Header::without_key_id`]), because the key that would fill
/// it in is not known here; [`SigningKey::jwt_len`](crate::SigningKey::jwt_len)
/// does that for you. For RSA, whose signature length depends on the key,
/// use [`compact_len`] with [`rsa_signature_len`].
///
/// # Errors
///
/// [`Error::Configuration`] if the header's `kid` is left to the key, if
/// `algorithm` is RSA, if `claims` does not serialize to a JSON object
/// without duplicate names, or if the length does not fit in a `usize`.
pub fn jwt_len<C: Serialize + ?Sized>(
    algorithm: Algorithm,
    header: &Header,
    claims: &C,
) -> Result<usize, Error> {
    let payload = crate::jwt::serialize_claims(claims)?;
    jws_len(algorithm, header, payload.len())
}

/// The exact length of a compact JWS with this header and a payload of
/// `payload_len` bytes, signed with `algorithm`.
///
/// # Errors
///
/// As [`jwt_len`], except for the claims.
pub fn jws_len(algorithm: Algorithm, header: &Header, payload_len: usize) -> Result<usize, Error> {
    let signature_len = algorithm.signature_len().ok_or_else(|| {
        Error::Configuration(format!(
            "{algorithm} signatures are as long as the RSA modulus; use size::compact_len with \
             size::rsa_signature_len"
        ))
    })?;
    if header.key_id().is_none() && header.kid_from_key() {
        return Err(Error::Configuration(
            "set the header's kid (with_key_id) or leave it out (without_key_id): the size \
             depends on it; SigningKey::jwt_len fills it in from the key"
                .to_owned(),
        ));
    }
    let header_json = header.to_json(algorithm, "");
    compact_len(header_json.len(), payload_len, signature_len).ok_or_else(|| {
        Error::Configuration(
            "the token length does not fit in a usize; the payload length is not realistic"
                .to_owned(),
        )
    })
}
