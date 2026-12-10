//! JWS Compact Serialization (RFC 7515, Section 7.1) with ML-DSA.
//!
//! Most applications use [`SigningKey::sign_jwt`] and [`Verifier`]
//! instead. This module is for signing and verifying payloads that are not
//! JWT claims sets (the RFC 9964 examples sign plain text), and for building
//! headers.
//!
//! [`Verifier`]: crate::Verifier

use latticegate_rng::SecureRandom;
use serde_json::{Map, Value};

use crate::json::{self, JsonError};
use crate::{Algorithm, Error, SigningKey, VerifyingKey, b64};

/// The default limit on the length of a token accepted for verification:
/// 16 KiB, Node.js's default limit for all HTTP headers together. The
/// largest ML-DSA-87 token with a typical OIDC payload is under 7 KB.
pub const DEFAULT_MAX_TOKEN_LEN: usize = 16 * 1024;

/// Header parameter names registered by RFC 7515, Section 4.1. RFC 7515,
/// Section 4.1.11: these must not appear in `crit`.
const REGISTERED_HEADER_NAMES: [&str; 11] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];

/// Critical header extensions this crate understands. `b64` (RFC 7797) is
/// understood in the sense that `"b64": true` (the default) is accepted and
/// `"b64": false` is rejected.
const UNDERSTOOD_CRITICAL: [&str; 1] = ["b64"];

#[derive(Clone, Debug, PartialEq, Eq)]
enum KeyIdChoice {
    /// Use the signing key's `kid` (default when signing).
    FromKey,
    /// Use this value.
    Value(String),
    /// No `kid` header.
    Omit,
}

/// A JOSE header (RFC 7515, Section 4).
///
/// When signing, `alg` always comes from the key and cannot be set, and
/// `kid` defaults to the key's ID. When verifying, the parsed header is
/// returned with the verified token.
///
/// ```
/// use latticegate_jose::jws::Header;
///
/// // A token of an application-specific type (RFC 8725, Section 3.11).
/// // Access tokens ("at+jwt") come from AccessTokenIssuer, which sets it.
/// let header = Header::jwt().with_type("example+jwt");
/// assert_eq!(header.typ(), Some("example+jwt"));
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    alg: Option<Algorithm>,
    kid: KeyIdChoice,
    typ: Option<String>,
    cty: Option<String>,
    other: Map<String, Value>,
}

impl Default for Header {
    fn default() -> Self {
        Self::new()
    }
}

impl Header {
    /// A header with only `alg` and `kid`, both filled in from the signing
    /// key. This is the header of the RFC 9964 examples.
    #[must_use]
    pub fn new() -> Self {
        Self {
            alg: None,
            kid: KeyIdChoice::FromKey,
            typ: None,
            cty: None,
            other: Map::new(),
        }
    }

    /// The default JWT header: `alg`, `kid` and `"typ": "JWT"`.
    #[must_use]
    pub fn jwt() -> Self {
        Self::new().with_type("JWT")
    }

    /// Sets `typ` (RFC 7515, Section 4.1.9; RFC 8725, Section 3.11).
    #[must_use]
    pub fn with_type(mut self, typ: impl Into<String>) -> Self {
        self.typ = Some(typ.into());
        self
    }

    /// Sets `cty` (RFC 7515, Section 4.1.10).
    #[must_use]
    pub fn with_content_type(mut self, cty: impl Into<String>) -> Self {
        self.cty = Some(cty.into());
        self
    }

    /// Uses `kid` instead of the signing key's ID.
    #[must_use]
    pub fn with_key_id(mut self, kid: impl Into<String>) -> Self {
        self.kid = KeyIdChoice::Value(kid.into());
        self
    }

    /// Leaves out the `kid` header. Verifiers then have to try the issuer's
    /// keys for the algorithm; a [`Verifier`](crate::Verifier) accepts such
    /// tokens only if the issuer has exactly one key for the algorithm.
    #[must_use]
    pub fn without_key_id(mut self) -> Self {
        self.kid = KeyIdChoice::Omit;
        self
    }

    /// Adds another header parameter (for example `jwk` in a DPoP proof,
    /// RFC 9449).
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] for `alg`, `kid`, `typ` and `cty` (use the
    /// dedicated methods), and for `crit` and `b64`, which this crate does
    /// not produce.
    pub fn with_member(mut self, name: &str, value: impl Into<Value>) -> Result<Self, Error> {
        if matches!(name, "alg" | "kid" | "typ" | "cty" | "crit" | "b64") {
            return Err(Error::Configuration(format!(
                "header member \"{name}\" cannot be set with with_member: alg comes from the key, \
                 kid/typ/cty have their own methods, and crit/b64 are not produced by this crate"
            )));
        }
        self.other.insert(name.to_owned(), value.into());
        Ok(self)
    }

    /// The algorithm. `None` only for a header built for signing, before
    /// the key fills it in.
    #[must_use]
    pub fn algorithm(&self) -> Option<Algorithm> {
        self.alg
    }

    /// The `kid`, if set explicitly or parsed from a token.
    #[must_use]
    pub fn key_id(&self) -> Option<&str> {
        match &self.kid {
            KeyIdChoice::Value(kid) => Some(kid),
            KeyIdChoice::FromKey | KeyIdChoice::Omit => None,
        }
    }

    /// `true` when signing will take the `kid` from the key.
    pub(crate) fn kid_from_key(&self) -> bool {
        self.kid == KeyIdChoice::FromKey
    }

    /// The `typ`, if any.
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// The `cty`, if any.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.cty.as_deref()
    }

    /// Any other header member, by name (for example `jwk` or `crit`).
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Value> {
        self.other.get(name)
    }

    /// The header as it is serialized for `algorithm` and key ID `key_kid`.
    pub(crate) fn to_json(&self, algorithm: Algorithm, key_kid: &str) -> Vec<u8> {
        let mut map = Map::new();
        map.insert("alg".into(), algorithm.name().into());
        match &self.kid {
            KeyIdChoice::FromKey => {
                map.insert("kid".into(), key_kid.into());
            }
            KeyIdChoice::Value(kid) => {
                map.insert("kid".into(), kid.as_str().into());
            }
            KeyIdChoice::Omit => {}
        }
        if let Some(typ) = &self.typ {
            map.insert("typ".into(), typ.as_str().into());
        }
        if let Some(cty) = &self.cty {
            map.insert("cty".into(), cty.as_str().into());
        }
        for (name, value) in &self.other {
            map.insert(name.clone(), value.clone());
        }
        // Serializing a Map of strings and caller-supplied JSON values
        // cannot fail.
        serde_json::to_vec(&Value::Object(map)).unwrap_or_default()
    }

    /// Parses and checks a received header (RFC 7515, Sections 4 and 5.2;
    /// RFC 7797; RFC 8725, Section 3.1).
    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut map = json::parse_object(bytes).map_err(|error| {
            Error::Malformed(match error {
                JsonError::Duplicate => "the header has a duplicate member name",
                JsonError::NotObject => "the header is not a JSON object",
                JsonError::Syntax => "the header is not valid UTF-8 JSON",
                JsonError::TooDeep => "the header is nested more than 127 levels deep",
            })
        })?;
        let alg = match map.remove("alg") {
            Some(Value::String(name)) => {
                Algorithm::from_name(&name).ok_or_else(|| Error::AlgorithmNotAllowed {
                    algorithm: crate::error::sanitize(&name),
                })?
            }
            Some(_) => return Err(Error::Malformed("the header's alg is not a string")),
            None => return Err(Error::Malformed("the header has no alg")),
        };
        let kid = match map.remove("kid") {
            None => KeyIdChoice::Omit,
            Some(Value::String(kid)) => KeyIdChoice::Value(kid),
            Some(_) => return Err(Error::Malformed("the header's kid is not a string")),
        };
        let typ = optional_string(&mut map, "typ", "the header's typ is not a string")?;
        let cty = optional_string(&mut map, "cty", "the header's cty is not a string")?;
        check_critical(&map)?;
        match map.get("b64") {
            None | Some(Value::Bool(true)) => {}
            Some(Value::Bool(false)) => return Err(Error::UnencodedPayloadNotSupported),
            Some(_) => return Err(Error::Malformed("the header's b64 is not a boolean")),
        }
        Ok(Self {
            alg: Some(alg),
            kid,
            typ,
            cty,
            other: map,
        })
    }
}

fn optional_string(
    map: &mut Map<String, Value>,
    name: &str,
    message: &'static str,
) -> Result<Option<String>, Error> {
    match map.remove(name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(Error::Malformed(message)),
    }
}

/// RFC 7515, Section 4.1.11: `crit` is a non-empty array of distinct names
/// of header parameters that are present, are not registered by RFC 7515
/// or RFC 7518, and must all be understood.
fn check_critical(map: &Map<String, Value>) -> Result<(), Error> {
    let Some(crit) = map.get("crit") else {
        return Ok(());
    };
    let Value::Array(names) = crit else {
        return Err(Error::Malformed("crit is not an array"));
    };
    if names.is_empty() {
        return Err(Error::Malformed(
            "crit is an empty array (RFC 7515, Section 4.1.11)",
        ));
    }
    let mut seen: Vec<&str> = Vec::with_capacity(names.len());
    for name in names {
        let Value::String(name) = name else {
            return Err(Error::Malformed(
                "crit contains a value that is not a string",
            ));
        };
        if seen.contains(&name.as_str()) {
            return Err(Error::Malformed("crit lists a name twice"));
        }
        seen.push(name);
        if REGISTERED_HEADER_NAMES.contains(&name.as_str()) {
            return Err(Error::Malformed(
                "crit lists a header parameter registered by RFC 7515",
            ));
        }
        if !UNDERSTOOD_CRITICAL.contains(&name.as_str()) {
            return Err(Error::CriticalHeaderNotSupported {
                name: crate::error::sanitize(name),
            });
        }
        if !map.contains_key(name.as_str()) {
            return Err(Error::Malformed(
                "crit lists a header parameter that is not present",
            ));
        }
    }
    Ok(())
}

/// A token split and decoded, with its header checked but nothing verified.
pub(crate) struct Compact<'a> {
    pub(crate) header: Header,
    pub(crate) signing_input: &'a str,
    pub(crate) payload: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

/// Splits and decodes a compact JWS. Checks the length limit first, then the
/// structure, then the header; never touches a key.
pub(crate) fn parse_compact(token: &str, max_len: usize) -> Result<Compact<'_>, Error> {
    if token.len() > max_len {
        return Err(Error::TokenTooLarge {
            len: token.len(),
            max: max_len,
        });
    }
    let dots = token.bytes().filter(|byte| *byte == b'.').count();
    if dots == 4 {
        return Err(Error::Malformed(
            "this has five parts: it looks like an encrypted JWE, not a signed JWS",
        ));
    }
    if dots != 2 {
        return Err(Error::Malformed(
            "a compact JWS has exactly three base64url parts separated by '.'",
        ));
    }
    let mut parts = token.splitn(3, '.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Malformed("a compact JWS has exactly three parts"));
    };
    let header_bytes = b64::decode(header_b64).ok_or(Error::Malformed(
        "the header is not canonical base64url without padding",
    ))?;
    let header = Header::parse(&header_bytes)?;
    let payload = b64::decode(payload_b64).ok_or(Error::Malformed(
        "the payload is not canonical base64url without padding",
    ))?;
    let signature = b64::decode(signature_b64).ok_or(Error::Malformed(
        "the signature is not canonical base64url without padding",
    ))?;
    let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
    Ok(Compact {
        header,
        signing_input,
        payload,
        signature,
    })
}

/// A JWS whose signature verified.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedJws {
    /// The protected header.
    pub header: Header,
    /// The decoded payload.
    pub payload: Vec<u8>,
}

/// Signs `payload` and returns the compact serialization
/// `BASE64URL(header) '.' BASE64URL(payload) '.' BASE64URL(signature)`
/// (RFC 7515, Section 7.1).
///
/// The signature is hedged ML-DSA with the empty context string over the
/// ASCII signing input (RFC 9964, Section 5; RFC 7515, Section 5.1). `alg`
/// is the key's algorithm and `kid` the key's ID unless the header says
/// otherwise.
///
/// ```
/// use latticegate_jose::{Algorithm, SigningKey, jws};
///
/// let key = SigningKey::generate(Algorithm::MlDsa44)?;
/// let token = jws::sign(&key, &jws::Header::new(), b"hello")?;
/// let verified = jws::verify(&token, &key.verifying_key())?;
/// assert_eq!(verified.payload, b"hello");
/// # Ok::<(), latticegate_jose::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Random`] if the operating system's random source fails.
pub fn sign(key: &SigningKey, header: &Header, payload: &[u8]) -> Result<String, Error> {
    let mut token = signing_input(header, key.algorithm(), key.kid(), payload);
    let signature = key.sign_bytes_hedged(token.as_bytes())?;
    token.push('.');
    token.push_str(&b64::encode(&signature));
    Ok(token)
}

/// As [`sign`], with a caller-supplied random source for the hedge. Use an
/// approved random bit generator; a constant source makes signing
/// deterministic, which FIPS 204, Section 3.4 advises against where side
/// channels are a concern.
///
/// # Errors
///
/// [`Error::Random`] if `rng` fails. With the `aws-lc` feature always
/// [`Error::Configuration`]: AWS-LC draws the signing randomness itself and
/// cannot take it from `rng` (decision record 0016); use [`sign`].
pub fn sign_with_rng<R: SecureRandom + ?Sized>(
    key: &SigningKey,
    header: &Header,
    payload: &[u8],
    rng: &mut R,
) -> Result<String, Error> {
    let mut token = signing_input(header, key.algorithm(), key.kid(), payload);
    let signature = key.sign_bytes(rng, token.as_bytes())?;
    token.push('.');
    token.push_str(&b64::encode(&signature));
    Ok(token)
}

/// `BASE64URL(header) || '.' || BASE64URL(payload)` (RFC 7515, Section
/// 5.1), in a string with room for the signature.
pub(crate) fn signing_input(
    header: &Header,
    algorithm: Algorithm,
    kid: &str,
    payload: &[u8],
) -> String {
    let header_json = header.to_json(algorithm, kid);
    let mut token = String::with_capacity(
        crate::size::compact_len(
            header_json.len(),
            payload.len(),
            algorithm.signature_len().unwrap_or(0),
        )
        .unwrap_or(0),
    );
    token.push_str(&b64::encode(&header_json));
    token.push('.');
    token.push_str(&b64::encode(payload));
    token
}

/// A JWS whose signature is made elsewhere: what
/// [`DetachedSigningKey::prepare_jwt`](crate::DetachedSigningKey::prepare_jwt)
/// returns (decision record 0014). Sign [`signing_input`](Self::signing_input)
/// with hedged ML-DSA and the empty context (RFC 9964, Section 5), then
/// [`finish`](Self::finish).
#[cfg(feature = "hazmat-external-signature")]
#[derive(Clone, Debug)]
#[must_use = "an unsigned JWS is not a token: sign it and call finish"]
pub struct UnsignedJws {
    algorithm: Algorithm,
    text: String,
}

#[cfg(feature = "hazmat-external-signature")]
impl UnsignedJws {
    pub(crate) fn new(header: &Header, algorithm: Algorithm, kid: &str, payload: &[u8]) -> Self {
        Self {
            algorithm,
            text: signing_input(header, algorithm, kid, payload),
        }
    }

    /// The ML-DSA parameter set to sign with.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The exact bytes to sign.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        self.text.as_bytes()
    }

    /// The compact JWS: the signing input, `.`, and the base64url signature.
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] if `signature` does not have the length
    /// FIPS 204 prescribes for the algorithm (a bug in the signer).
    pub fn finish(mut self, signature: &[u8]) -> Result<String, Error> {
        if Some(signature.len()) != self.algorithm.signature_len() {
            return Err(Error::Configuration(format!(
                "the external signer returned {} bytes, but an {} signature is {}; it is not an \
                 {} signer",
                signature.len(),
                self.algorithm,
                self.algorithm.signature_len().unwrap_or(0),
                self.algorithm
            )));
        }
        self.text.push('.');
        self.text.push_str(&b64::encode(signature));
        Ok(self.text)
    }
}

/// Verifies a compact JWS with one key that you chose.
///
/// The header's `alg` must be the key's algorithm (RFC 8725, Section 3.1),
/// `crit` may list only `b64`, `"b64": false` is rejected, and tokens longer
/// than [`DEFAULT_MAX_TOKEN_LEN`] are rejected before anything is decoded.
/// The `kid` header is not consulted: you chose the key.
///
/// # Errors
///
/// [`Error::TokenTooLarge`], [`Error::Malformed`],
/// [`Error::AlgorithmNotAllowed`], [`Error::CriticalHeaderNotSupported`],
/// [`Error::UnencodedPayloadNotSupported`] or [`Error::InvalidSignature`].
pub fn verify(token: &str, key: &VerifyingKey) -> Result<VerifiedJws, Error> {
    verify_with_limit(token, key, DEFAULT_MAX_TOKEN_LEN)
}

/// As [`verify`], with a different length limit.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_with_limit(
    token: &str,
    key: &VerifyingKey,
    max_len: usize,
) -> Result<VerifiedJws, Error> {
    let compact = parse_compact(token, max_len)?;
    let alg = compact
        .header
        .alg
        .ok_or(Error::Malformed("the header has no alg"))?;
    if alg != key.algorithm() {
        return Err(Error::AlgorithmNotAllowed {
            algorithm: alg.name().to_owned(),
        });
    }
    key.verify(compact.signing_input.as_bytes(), &compact.signature)?;
    Ok(VerifiedJws {
        header: compact.header,
        payload: compact.payload,
    })
}
