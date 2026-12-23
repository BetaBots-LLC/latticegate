//! Built-in classical verifiers (feature `classical`).
//!
//! Crates used, and what was checked against the RustSec advisory database
//! on 2026-12-04:
//!
//! * `p256` 0.14 / `ecdsa` 0.17 (RustCrypto) for `ES256`. `crypto-bigint`
//!   had timing advisory RUSTSEC-2026-0387 (fixed in 0.7.6); the version
//!   resolved here is later. Verification handles only public data.
//! * `ed25519-dalek` 3.0 for `Ed25519` and `EdDSA`, using `verify_strict`
//!   (rejects small-order keys and non-canonical signatures).
//!   RUSTSEC-2022-0093 affects versions before 2. `curve25519-dalek` before
//!   5.1.0 computes wrong results in its AVX-512 backend
//!   (RUSTSEC-2026-0620; worst case a valid signature is rejected); this
//!   crate requires 5.1 or later.
//! * `rsa` 0.10 (RustCrypto) for `RS256` and `PS256`. The Marvin timing
//!   attack (RUSTSEC-2023-0071) concerns private-key operations and is
//!   fixed in 0.10.0; only public-key verification is used here. `rsa`
//!   0.10 needs Rust 1.87, above this workspace's minimum of 1.85.

use std::sync::Arc;

use rsa::signature::Verifier as _;
use serde_json::{Map, Value};
use sha2::Sha256;

use super::{ClassicalVerifier, SignatureRejected};
use crate::json::{self, JsonError};
use crate::{Algorithm, Error, b64};

/// RSA modulus sizes accepted, in bits. RFC 7518, Sections 3.3 and 3.5: "A
/// key of size 2048 bits or larger MUST be used".
const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=8192;

/// Imports a classical public JWK whose `alg` member names its algorithm.
///
/// Supported: `EC` keys on `P-256` with `alg` `ES256`; `OKP` keys on
/// `Ed25519` with `alg` `Ed25519` or `EdDSA`; `RSA` keys of 2048 to 8192
/// bits with `alg` `RS256` or `PS256`.
///
/// # Errors
///
/// [`Error::InvalidKey`] if the JWK has no `alg` (use
/// [`from_jwk_as`]), contains private key material, has the wrong key type
/// or curve for its `alg`, or has malformed or out-of-range members.
pub fn from_jwk(jwk: &str) -> Result<Arc<dyn ClassicalVerifier>, Error> {
    from_jwk_map(parse(jwk)?, None)
}

/// As [`from_jwk`], binding a JWK without `alg` to `algorithm` (RFC 8725,
/// Section 3.1: each key is used with exactly one algorithm). If the JWK
/// has an `alg`, it must equal `algorithm`.
///
/// # Errors
///
/// As [`from_jwk`].
pub fn from_jwk_as(jwk: &str, algorithm: Algorithm) -> Result<Arc<dyn ClassicalVerifier>, Error> {
    let mut map = parse(jwk)?;
    if let Some(Value::String(alg)) = map.get("alg") {
        if alg != algorithm.name() {
            json::wipe_members(&mut map);
            return Err(Error::InvalidKey(
                "the JWK's alg differs from the algorithm it is being imported for",
            ));
        }
    }
    from_jwk_map(map, Some(algorithm))
}

fn parse(jwk: &str) -> Result<Map<String, Value>, Error> {
    json::parse_object(jwk.as_bytes()).map_err(|error| {
        Error::InvalidKey(match error {
            JsonError::Duplicate => "the JWK has a duplicate member name",
            JsonError::NotObject => "a JWK is a JSON object",
            JsonError::Syntax => "the JWK is not valid JSON",
            JsonError::TooDeep => "the JWK is nested more than 127 levels deep",
        })
    })
}

pub(crate) fn from_jwk_map(
    mut map: Map<String, Value>,
    default: Option<Algorithm>,
) -> Result<Arc<dyn ClassicalVerifier>, Error> {
    if ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"]
        .iter()
        .any(|name| map.contains_key(*name))
    {
        json::wipe_members(&mut map);
        return Err(Error::InvalidKey(
            "this JWK contains private key material; import only the public key",
        ));
    }
    let kty = string_member(&map, "kty")?.ok_or(Error::InvalidKey("the JWK has no kty member"))?;
    let algorithm = match string_member(&map, "alg")? {
        Some(name) => Algorithm::from_name(name)
            .filter(|alg| !alg.is_post_quantum())
            .ok_or(Error::InvalidKey(
                "alg is not a classical JWS algorithm this crate knows",
            ))?,
        None => default.ok_or(Error::InvalidKey(
            "the classical JWK has no alg; bind it to one algorithm with \
             classical::from_jwk_as or JwkSet::from_json_with_default_algorithm",
        ))?,
    };
    match string_member(&map, "use")? {
        None | Some("sig") => {}
        Some(_) => return Err(Error::InvalidKey("use must be \"sig\" for a signature key")),
    }
    if let Some(ops) = map.get("key_ops") {
        let permits_verify = matches!(ops, Value::Array(ops)
            if ops.iter().all(Value::is_string) && ops.iter().any(|op| op == "verify"));
        if !permits_verify {
            return Err(Error::InvalidKey("key_ops does not include \"verify\""));
        }
    }
    let kid = string_member(&map, "kid")?.map(str::to_owned);

    match (kty, algorithm) {
        ("EC", Algorithm::Es256) => Ok(Arc::new(Es256Key::from_map(&map, kid)?)),
        ("OKP", Algorithm::Ed25519 | Algorithm::EdDsa) => {
            Ok(Arc::new(Ed25519Key::from_map(&map, algorithm, kid)?))
        }
        ("RSA", Algorithm::Rs256 | Algorithm::Ps256) => {
            Ok(Arc::new(RsaKey::from_map(&map, algorithm, kid)?))
        }
        ("EC" | "OKP" | "RSA", Algorithm::Es384 | Algorithm::Es512 | Algorithm::Rs384)
        | ("EC" | "OKP" | "RSA", Algorithm::Rs512 | Algorithm::Ps384 | Algorithm::Ps512) => {
            Err(Error::InvalidKey(
                "no built-in verifier for this algorithm; implement classical::ClassicalVerifier",
            ))
        }
        ("EC" | "OKP" | "RSA", _) => Err(Error::InvalidKey(
            "the key type does not match the key's alg (RFC 7518, Section 3.1)",
        )),
        _ => Err(Error::InvalidKey("unsupported kty")),
    }
}

fn string_member<'a>(
    map: &'a Map<String, Value>,
    name: &'static str,
) -> Result<Option<&'a str>, Error> {
    match map.get(name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(Error::InvalidKey(
            "a JWK member that must be a string is not",
        )),
    }
}

fn bytes_member(map: &Map<String, Value>, name: &'static str) -> Result<Vec<u8>, Error> {
    let text = string_member(map, name)?.ok_or(Error::InvalidKey(
        "the JWK is missing a member its key type requires",
    ))?;
    b64::decode(text).ok_or(Error::InvalidKey(
        "a key member is not canonical base64url without padding",
    ))
}

// ---------------------------------------------------------------------------

/// An ECDSA P-256 public key for `ES256` (RFC 7518, Section 3.4).
/// Quantum-vulnerable; verification only.
///
/// ECDSA signatures are malleable: if `(r, s)` verifies, so does
/// `(r, n − s)`. RFC 7518 does not require low-S signatures and common
/// issuers (OpenSSL, Node.js, Go, Java) do not produce them, so both forms
/// are accepted, as other JOSE libraries do. Anyone holding an `ES256` token
/// can therefore make a second, different token string with the same
/// claims. Key replay detection, revocation and audit records on the `jti`
/// claim, never on the token or signature bytes. (ML-DSA tokens do not have
/// this property.)
#[derive(Clone)]
pub struct Es256Key {
    key: p256::ecdsa::VerifyingKey,
    kid: Option<String>,
}

impl Es256Key {
    fn from_map(map: &Map<String, Value>, kid: Option<String>) -> Result<Self, Error> {
        if string_member(map, "crv")? != Some("P-256") {
            return Err(Error::InvalidKey("ES256 keys must have crv \"P-256\""));
        }
        let x = bytes_member(map, "x")?;
        let y = bytes_member(map, "y")?;
        // RFC 7518, Section 6.2.1.2: the full 32-byte coordinate, even with
        // leading zeros.
        if x.len() != 32 || y.len() != 32 {
            return Err(Error::InvalidKey(
                "P-256 coordinates must be exactly 32 bytes",
            ));
        }
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        // Rejects points that are not on the curve (RFC 8725, Section 3.4).
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| Error::InvalidKey("the point is not on the P-256 curve"))?;
        Ok(Self { key, kid })
    }
}

impl ClassicalVerifier for Es256Key {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Es256
    }

    fn key_id(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected> {
        // RFC 7518, Section 3.4: R || S, 64 bytes, not DER.
        if signature.len() != 64 {
            return Err(SignatureRejected);
        }
        let signature =
            p256::ecdsa::Signature::from_slice(signature).map_err(|_| SignatureRejected)?;
        self.key
            .verify(message, &signature)
            .map_err(|_| SignatureRejected)
    }
}

// ---------------------------------------------------------------------------

/// An Ed25519 public key for `Ed25519` (RFC 9864) or the deprecated
/// polymorphic `EdDSA` (RFC 8037). Quantum-vulnerable; verification only.
#[derive(Clone)]
pub struct Ed25519Key {
    key: ed25519_dalek::VerifyingKey,
    algorithm: Algorithm,
    kid: Option<String>,
}

impl Ed25519Key {
    fn from_map(
        map: &Map<String, Value>,
        algorithm: Algorithm,
        kid: Option<String>,
    ) -> Result<Self, Error> {
        if string_member(map, "crv")? != Some("Ed25519") {
            return Err(Error::InvalidKey(
                "only crv \"Ed25519\" is supported for OKP signature keys",
            ));
        }
        let x: [u8; 32] = bytes_member(map, "x")?
            .try_into()
            .map_err(|_| Error::InvalidKey("Ed25519 public keys are 32 bytes"))?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&x)
            .map_err(|_| Error::InvalidKey("not a valid Ed25519 public key"))?;
        if key.is_weak() {
            return Err(Error::InvalidKey("Ed25519 public key has small order"));
        }
        Ok(Self {
            key,
            algorithm,
            kid,
        })
    }
}

impl ClassicalVerifier for Ed25519Key {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn key_id(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected> {
        let bytes: [u8; 64] = signature.try_into().map_err(|_| SignatureRejected)?;
        let signature = ed25519_dalek::Signature::from_bytes(&bytes);
        self.key
            .verify_strict(message, &signature)
            .map_err(|_| SignatureRejected)
    }
}

// ---------------------------------------------------------------------------

#[derive(Clone)]
enum RsaScheme {
    Pkcs1(rsa::pkcs1v15::VerifyingKey<Sha256>),
    Pss(rsa::pss::VerifyingKey<Sha256>),
}

/// An RSA public key for `RS256` (RSASSA-PKCS1-v1_5) or `PS256` (RSASSA-PSS
/// with a 32-byte salt), RFC 7518, Sections 3.3 and 3.5. Quantum-vulnerable;
/// verification only.
#[derive(Clone)]
pub struct RsaKey {
    scheme: RsaScheme,
    signature_len: usize,
    algorithm: Algorithm,
    kid: Option<String>,
}

impl RsaKey {
    fn from_map(
        map: &Map<String, Value>,
        algorithm: Algorithm,
        kid: Option<String>,
    ) -> Result<Self, Error> {
        let n = bytes_member(map, "n")?;
        let e = bytes_member(map, "e")?;
        // RFC 7518, Section 6.3.1: minimal big-endian encodings.
        if n.first() == Some(&0) || e.first() == Some(&0) || e.is_empty() || e.len() > 8 {
            return Err(Error::InvalidKey(
                "RSA n and e must be minimal big-endian encodings (RFC 7518, Section 6.3.1)",
            ));
        }
        let modulus = rsa::BoxedUint::from_be_slice_vartime(&n);
        let exponent = rsa::BoxedUint::from_be_slice_vartime(&e);
        let key =
            rsa::PublicKey::new_with_size_limits(modulus, exponent, RSA_BITS).map_err(|_| {
                Error::InvalidKey("RSA keys must be 2048 to 8192 bits with a valid public exponent")
            })?;
        let scheme = match algorithm {
            Algorithm::Rs256 => RsaScheme::Pkcs1(rsa::pkcs1v15::VerifyingKey::new(key)),
            // RFC 7518, Section 3.5: the salt is as long as the hash.
            _ => RsaScheme::Pss(rsa::pss::VerifyingKey::new(key)),
        };
        Ok(Self {
            scheme,
            signature_len: n.len(),
            algorithm,
            kid,
        })
    }
}

impl ClassicalVerifier for RsaKey {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn key_id(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected> {
        // RFC 8017, Sections 8.1.2 and 8.2.2: the signature is exactly k
        // bytes long.
        if signature.len() != self.signature_len {
            return Err(SignatureRejected);
        }
        match &self.scheme {
            RsaScheme::Pkcs1(key) => {
                let signature =
                    rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| SignatureRejected)?;
                key.verify(message, &signature)
                    .map_err(|_| SignatureRejected)
            }
            RsaScheme::Pss(key) => {
                let signature =
                    rsa::pss::Signature::try_from(signature).map_err(|_| SignatureRejected)?;
                key.verify(message, &signature)
                    .map_err(|_| SignatureRejected)
            }
        }
    }
}
