//! JWK and JWT over `latticegate-jose` (RFC 9964: `AKP` keys, `ML-DSA-*`
//! JWS algorithms).
//!
//! The JavaScript side passes JSON text and receives JSON text. Every
//! function here validates its options itself, so that a mistake is
//! reported in the vocabulary of the npm package's options rather than in
//! that of the Rust builder underneath.

use base64ct::{Base64UrlUnpadded, Encoding};
use latticegate_jose::jws::Header;
use latticegate_jose::{
    Algorithm, DetachedSigningKey, FixedClock, Issuer, JwkSet, MAX_LEEWAY_SECS, SigningKey,
    Verified, Verifier, VerifyingKey,
};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::BindingError;
use crate::error::truncate;

/// Default lifetime of a token whose claims carry no `exp`: five minutes,
/// as in `latticegate-jose` (`DEFAULT_LIFETIME_SECS`).
pub const DEFAULT_EXPIRES_IN_SECS: i64 = latticegate_jose::DEFAULT_LIFETIME_SECS;

/// Largest `expiresIn` accepted: 24 hours. A larger value is far more often
/// a unit mistake (milliseconds) or a session that should be a refresh
/// token than a deliberate choice; a caller who means it sets `exp` in the
/// claims.
pub const MAX_EXPIRES_IN_SECS: i64 = 86_400;

/// A private key as it leaves a private JWK: algorithm, public key, seed
/// and key ID.
pub struct ImportedKeyPair {
    /// The canonical algorithm name.
    pub algorithm: &'static str,
    /// The encoded public key.
    pub public_key: Vec<u8>,
    /// The 32-byte seed, zeroized when dropped.
    pub seed: Zeroizing<Vec<u8>>,
    /// The key ID.
    pub kid: String,
}

/// A public key as it leaves a public JWK.
pub struct ImportedPublicKey {
    /// The canonical algorithm name.
    pub algorithm: &'static str,
    /// The encoded public key.
    pub public_key: Vec<u8>,
    /// The key ID.
    pub kid: String,
}

fn jose_algorithm(name: &str) -> Result<Algorithm, BindingError> {
    match Algorithm::from_name(name) {
        Some(alg) if alg.is_post_quantum() => Ok(alg),
        Some(alg) => Err(BindingError::new(
            "ERR_ALGORITHM_NOT_ENABLED",
            "argument",
            format!(
                "{alg} is a classical, quantum-vulnerable algorithm; this build of the latticegate \
                 npm package signs and verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 only"
            ),
        )),
        None => {
            let lower = name.to_ascii_lowercase();
            let message = if lower == "none" || lower.starts_with("hs") {
                format!(
                    "\"{}\" is never accepted: unsigned and HMAC tokens are not post-quantum \
                     signatures; use ML-DSA-65",
                    truncate(name)
                )
            } else {
                // The registry's rule (the same suggestion as `policy.check`, the Rust API and the
                // CLI), kept only when it names an algorithm this build signs and verifies.
                let suggestion = latticegate_policy::registry::suggest(name)
                    .and_then(Algorithm::from_name)
                    .filter(|alg| alg.is_post_quantum())
                    .map(|alg| alg.name());
                format!(
                    "unknown JWS algorithm \"{}\"{}; expected ML-DSA-44, ML-DSA-65 or ML-DSA-87",
                    truncate(name),
                    suggestion
                        .map(|alg| format!(" (did you mean \"{alg}\"? names are exact)"))
                        .unwrap_or_default()
                )
            };
            Err(BindingError::new(
                "ERR_UNKNOWN_ALGORITHM",
                "argument",
                message,
            ))
        }
    }
}

fn parse_object(text: &str, what: &str) -> Result<Map<String, Value>, BindingError> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(BindingError::argument(format!(
            "{what} must be a JSON object"
        ))),
        Err(_) => Err(BindingError::argument(format!("{what} is not valid JSON"))),
    }
}

fn is_private(map: &Map<String, Value>) -> bool {
    ["priv", "d", "p", "q", "dp", "dq", "qi", "k"]
        .iter()
        .any(|name| map.contains_key(*name))
}

fn kid_option(kid: Option<&str>) -> Result<Option<&str>, BindingError> {
    match kid {
        Some("") => Err(BindingError::argument(
            "kid must not be empty; leave it out to use the RFC 9964 thumbprint",
        )),
        other => Ok(other),
    }
}

/// Imports a private `AKP` JWK, with every check of
/// `SigningKey::from_jwk` (RFC 9964, Sections 3, 4 and 7.4).
///
/// # Errors
///
/// `ERR_JWK_INVALID` naming the first rule that failed.
pub fn signing_key_from_jwk(jwk: &str) -> Result<SigningKey, BindingError> {
    if let Ok(map) = parse_jwk_map(jwk) {
        let has_private = map.contains_key("priv");
        scrub(map);
        if !has_private {
            return Err(BindingError::new(
                "ERR_JWK_INVALID",
                "key",
                "this is a public JWK (no priv member); signing needs the private JWK from \
                 jwk.generate()",
            ));
        }
    }
    Ok(SigningKey::from_jwk(jwk)?)
}

/// Drops a parsed JWK after zeroizing its `priv` text (best effort: the
/// JSON parser's own temporary copies are out of reach).
fn scrub(mut map: Map<String, Value>) {
    if let Some(Value::String(text)) = map.remove("priv") {
        drop(Zeroizing::new(text));
    }
}

fn verifying_key_from_jwk_map(map: Map<String, Value>) -> Result<VerifyingKey, BindingError> {
    if is_private(&map) {
        scrub(map);
        return Err(BindingError::new(
            "ERR_JWK_INVALID",
            "key",
            "this JWK contains a private key; verifiers take the public JWK only (jwk.toPublic \
             returns it), so that private keys never reach the services that verify",
        ));
    }
    Ok(VerifyingKey::from_jwk(&Value::Object(map).to_string())?)
}

/// Generates an ML-DSA key and returns its private JWK
/// (`{"alg","kid","kty":"AKP","priv","pub"}`), `kid` being the RFC 9964
/// thumbprint.
///
/// # Errors
///
/// An unknown or classical algorithm, or `ERR_RANDOM_SOURCE`.
pub fn jwk_generate(algorithm: &str) -> Result<Zeroizing<String>, BindingError> {
    let alg = jose_algorithm(algorithm)?;
    Ok(SigningKey::generate(alg)?.to_jwk())
}

/// The private JWK of a raw key pair. If `public_key` is given, it must be
/// the public key of `seed`.
///
/// # Errors
///
/// An unknown algorithm, a seed that is not 32 bytes, a mismatched public
/// key, or an empty `kid`.
pub fn jwk_from_key_pair(
    algorithm: &str,
    seed: &[u8],
    public_key: Option<&[u8]>,
    kid: Option<&str>,
) -> Result<Zeroizing<String>, BindingError> {
    let alg = jose_algorithm(algorithm)?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(seed.try_into().map_err(|_| {
        BindingError::new(
            "ERR_INVALID_LENGTH",
            "argument",
            format!(
                "an {alg} private key is its 32-byte seed, got {} bytes",
                seed.len()
            ),
        )
    })?);
    let mut key = SigningKey::from_seed(alg, &seed)?;
    if let Some(public_key) = public_key {
        if key.verifying_key().to_bytes() != public_key {
            return Err(key_pair_mismatch_error());
        }
    }
    if let Some(kid) = kid_option(kid)? {
        key = key.with_kid(kid);
    }
    Ok(key.to_jwk())
}

/// The public JWK of a raw public key.
///
/// # Errors
///
/// An unknown algorithm, a key of the wrong length, or an empty `kid`.
pub fn jwk_from_public_key(
    algorithm: &str,
    public_key: &[u8],
    kid: Option<&str>,
) -> Result<String, BindingError> {
    let alg = jose_algorithm(algorithm)?;
    let mut key = VerifyingKey::from_bytes(alg, public_key).map_err(|_| {
        BindingError::new(
            "ERR_INVALID_LENGTH",
            "argument",
            format!(
                "an {alg} public key is {} bytes, got {}",
                alg.public_key_len().unwrap_or(0),
                public_key.len()
            ),
        )
    })?;
    if let Some(kid) = kid_option(kid)? {
        key = key.with_kid(kid);
    }
    Ok(key.to_jwk())
}

/// The public JWK of a private JWK, after checking that its `pub` matches
/// its seed.
///
/// # Errors
///
/// `ERR_JWK_INVALID`.
pub fn jwk_to_public(private_jwk: &str) -> Result<String, BindingError> {
    Ok(signing_key_from_jwk(private_jwk)?.verifying_key().to_jwk())
}

/// Takes a private JWK apart into algorithm, public key, seed and key ID.
///
/// # Errors
///
/// `ERR_JWK_INVALID`.
pub fn jwk_to_key_pair(private_jwk: &str) -> Result<ImportedKeyPair, BindingError> {
    let key = signing_key_from_jwk(private_jwk)?;
    // `latticegate-jose` validated `priv` (canonical base64url, 32 bytes,
    // matching `pub`) but does not hand the seed back; decode it here.
    let map = parse_object(private_jwk, "the JWK")?;
    let seed = match map.get("priv") {
        Some(Value::String(text)) => {
            let text = Zeroizing::new(text.clone());
            Zeroizing::new(Base64UrlUnpadded::decode_vec(&text).map_err(|_| {
                BindingError::new("ERR_JWK_INVALID", "key", "priv is not base64url")
            })?)
        }
        _ => {
            return Err(BindingError::new(
                "ERR_JWK_INVALID",
                "key",
                "priv must be a string",
            ));
        }
    };
    scrub(map);
    let public = key.verifying_key();
    Ok(ImportedKeyPair {
        algorithm: public.algorithm().name(),
        public_key: public.to_bytes(),
        seed,
        kid: key.kid().to_owned(),
    })
}

/// Takes a public JWK apart into algorithm, public key and key ID.
///
/// # Errors
///
/// `ERR_JWK_INVALID`, including for a private JWK.
pub fn jwk_to_public_key(public_jwk: &str) -> Result<ImportedPublicKey, BindingError> {
    let map = parse_jwk_map(public_jwk)?;
    let key = verifying_key_from_jwk_map(map)?;
    Ok(ImportedPublicKey {
        algorithm: key.algorithm().name(),
        public_key: key.to_bytes(),
        kid: key.kid().to_owned(),
    })
}

fn parse_jwk_map(text: &str) -> Result<Map<String, Value>, BindingError> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(BindingError::new(
            "ERR_JWK_INVALID",
            "key",
            "a JWK is a JSON object (RFC 7517, Section 4)",
        )),
    }
}

/// The RFC 7638 thumbprint of an `AKP` JWK, public or private (RFC 9964,
/// Section 6: over `alg`, `kty` and `pub`).
///
/// # Errors
///
/// `ERR_JWK_INVALID`.
pub fn jwk_thumbprint(jwk: &str) -> Result<String, BindingError> {
    let map = parse_jwk_map(jwk)?;
    if map.contains_key("priv") {
        scrub(map);
        Ok(signing_key_from_jwk(jwk)?.verifying_key().thumbprint())
    } else {
        Ok(verifying_key_from_jwk_map(map)?.thumbprint())
    }
}

/// A JWK Set document (`{"keys":[…]}`) for a `jwks_uri`, from a JSON array
/// of public JWKs. Each key is fully validated; private keys are refused.
///
/// # Errors
///
/// `ERR_INVALID_ARGUMENT` if the input is not an array; `ERR_JWK_INVALID`
/// for the first invalid key.
pub fn jwk_set(public_jwks: &str) -> Result<String, BindingError> {
    let Ok(Value::Array(entries)) = serde_json::from_str::<Value>(public_jwks) else {
        return Err(BindingError::argument(
            "jwk.keySet takes an array of public JWKs",
        ));
    };
    let mut set = JwkSet::new();
    for (index, entry) in entries.into_iter().enumerate() {
        let Value::Object(map) = entry else {
            return Err(BindingError::argument(format!(
                "keys[{index}] is not a JWK object"
            )));
        };
        let key = verifying_key_from_jwk_map(map).map_err(|mut error| {
            error.message = format!("keys[{index}]: {}", error.message);
            error
        })?;
        set = set.with_key(key);
    }
    Ok(set.to_json())
}

fn integer_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, BindingError> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or_else(|| {
            BindingError::argument(format!(
                "the {name} claim must be an integer number of seconds since 1970-01-01 \
                 (NumericDate, RFC 7519, Section 2), not milliseconds or a string"
            ))
        }),
    }
}

fn check_claim_types(claims: &Map<String, Value>) -> Result<(), BindingError> {
    for name in ["iss", "sub", "jti"] {
        if let Some(value) = claims.get(name) {
            if !value.is_string() {
                return Err(BindingError::argument(format!(
                    "the {name} claim must be a string"
                )));
            }
        }
    }
    if let Some(aud) = claims.get("aud") {
        let valid = match aud {
            Value::String(_) => true,
            Value::Array(items) => !items.is_empty() && items.iter().all(Value::is_string),
            _ => false,
        };
        if !valid {
            return Err(BindingError::argument(
                "the aud claim must be a string or a non-empty array of strings",
            ));
        }
    }
    for name in ["exp", "nbf", "iat"] {
        let value = integer_claim(claims, name)?;
        // Milliseconds since 1970 are above 10^11 for any date after 1973;
        // seconds stay below that until the year 5138.
        if value.is_some_and(|v| v > 99_999_999_999) {
            return Err(BindingError::argument(format!(
                "the {name} claim looks like milliseconds; JWT times are seconds since \
                 1970-01-01 (use Math.floor(Date.now() / 1000))"
            )));
        }
    }
    Ok(())
}

/// Signs a JWT with hedged ML-DSA and the header
/// `{"alg","kid","typ":"JWT"}` (or the given `typ`).
///
/// If the claims have no `exp`, `iat` is set to `now` (unless present) and
/// `exp` to `iat + expires_in` (default five minutes, at most 24 hours).
///
/// # Errors
///
/// `ERR_JWK_INVALID` for the key; `ERR_INVALID_ARGUMENT` for claims that
/// are not an object, have registered claims of the wrong type, or set
/// `exp` together with `expires_in`; `ERR_RANDOM_SOURCE`.
pub fn jwt_sign(
    private_jwk: &str,
    claims_json: &str,
    now: i64,
    expires_in: Option<i64>,
    typ: Option<&str>,
) -> Result<String, BindingError> {
    let key = signing_key_from_jwk(private_jwk)?;
    let (header, claims) = jwt_header_and_claims(claims_json, now, expires_in, typ)?;
    Ok(key.sign_jwt_with_header(&header, &claims)?)
}

/// The claims as [`jwt_sign`] signs them and its header, after every check
/// of the claims and options, in [`jwt_sign`]'s order.
fn jwt_header_and_claims(
    claims_json: &str,
    now: i64,
    expires_in: Option<i64>,
    typ: Option<&str>,
) -> Result<(Header, Map<String, Value>), BindingError> {
    let mut claims = parse_object(claims_json, "the claims")?;
    check_claim_types(&claims)?;
    if claims.contains_key("exp") {
        if expires_in.is_some() {
            return Err(BindingError::argument(
                "the claims set exp and the expiresIn option is given; use one of them",
            ));
        }
    } else {
        let lifetime = expires_in.unwrap_or(DEFAULT_EXPIRES_IN_SECS);
        if !(1..=MAX_EXPIRES_IN_SECS).contains(&lifetime) {
            return Err(BindingError::argument(format!(
                "expiresIn is {lifetime}; it is in seconds and must be between 1 and \
                 {MAX_EXPIRES_IN_SECS} (24 hours). Keep tokens short-lived and use refresh \
                 tokens for long sessions, or set exp in the claims yourself"
            )));
        }
        let iat = match integer_claim(&claims, "iat")? {
            Some(iat) => iat,
            None => {
                claims.insert("iat".into(), now.into());
                now
            }
        };
        claims.insert("exp".into(), iat.saturating_add(lifetime).into());
    }
    let mut header = Header::jwt();
    if let Some(typ) = typ {
        if typ.is_empty() {
            return Err(BindingError::argument(
                "typ must not be empty; leave it out for \"JWT\"",
            ));
        }
        header = header.with_type(typ);
    }
    Ok((header, claims))
}

/// A JWT whose ML-DSA signature is to be made elsewhere (the JavaScript
/// runtime's own implementation; decision record 0014).
pub struct PreparedSignature {
    /// The canonical algorithm name.
    pub algorithm: &'static str,
    /// The public key the private JWK names (`pub`), which the signer must
    /// derive from its seed before signing (RFC 9964, Section 7.4).
    pub public_key: Vec<u8>,
    /// The exact bytes to sign, with the empty context; or the first check
    /// of the claims and options that failed, which [`jwt_sign`] reports
    /// only after the checks of the seed.
    pub signing_input: Result<String, BindingError>,
    /// [`jwt_sign`]'s error where `priv` is not canonical base64url of 32
    /// bytes.
    pub seed_error: BindingError,
    /// [`jwt_sign`]'s error where the seed's public key is not `pub`.
    pub mismatch_error: BindingError,
}

/// Every check of [`jwt_sign`] that does not need the seed, and the bytes to
/// sign. `private_jwk` is the private JWK with the value of `priv` replaced
/// (by the empty string): the seed never crosses. The checks of the key
/// that need no seed fail here, as in [`jwt_sign`]; then the caller checks,
/// in this order, that the real `priv` is canonical base64url of 32 bytes
/// (else [`PreparedSignature::seed_error`]) and that its public key is
/// [`PreparedSignature::public_key`] (else
/// [`PreparedSignature::mismatch_error`]); then a failed check of the claims
/// is [`PreparedSignature::signing_input`]'s error; otherwise the caller
/// signs it with hedged ML-DSA and the empty context and passes the
/// signature to [`jws_finish`]. That is [`jwt_sign`]'s order, so a bad
/// request gets [`jwt_sign`]'s error without the seed.
///
/// # Errors
///
/// As [`jwt_sign`], for the checks of the key that need no seed.
pub fn jwt_sign_prepare(
    private_jwk: &str,
    claims_json: &str,
    now: i64,
    expires_in: Option<i64>,
    typ: Option<&str>,
) -> Result<PreparedSignature, BindingError> {
    let key = detached_signing_key_from_jwk(private_jwk)?;
    let signing_input =
        jwt_header_and_claims(claims_json, now, expires_in, typ).and_then(|(header, claims)| {
            let unsigned = key.prepare_jwt(&header, &claims)?;
            Ok(String::from_utf8_lossy(unsigned.signing_input()).into_owned())
        });
    let public = key.public_key();
    Ok(PreparedSignature {
        algorithm: public.algorithm().name(),
        public_key: public.to_bytes(),
        signing_input,
        seed_error: DetachedSigningKey::seed_error().into(),
        mismatch_error: DetachedSigningKey::mismatch_error().into(),
    })
}

/// A private JWK checked without its seed, for the JWK functions of the
/// runtime path (decision record 0014).
pub struct DetachedKeyInfo {
    /// The canonical algorithm name.
    pub algorithm: &'static str,
    /// The public key the JWK names (`pub`).
    pub public_key: Vec<u8>,
    /// The key ID: the JWK's `kid`, or its RFC 9964 thumbprint.
    pub kid: String,
    /// [`jwk_to_public`]'s result.
    pub public_jwk: String,
    /// [`jwk_thumbprint`]'s result.
    pub thumbprint: String,
    /// The error where `priv` is not canonical base64url of 32 bytes.
    pub seed_error: BindingError,
    /// The error where the seed's public key is not `pub`.
    pub mismatch_error: BindingError,
}

/// [`jwk_to_public`], [`jwk_to_key_pair`] and [`jwk_thumbprint`] of a private
/// JWK without its seed: every check that needs no seed, in their order,
/// and their results. `private_jwk` has the value of `priv` replaced; the
/// caller checks the seed (else [`DetachedKeyInfo::seed_error`]) and its
/// public key (else [`DetachedKeyInfo::mismatch_error`]), as those
/// functions do next.
///
/// # Errors
///
/// As those functions, for the checks that need no seed.
pub fn jwk_private_prepare(private_jwk: &str) -> Result<DetachedKeyInfo, BindingError> {
    let key = detached_signing_key_from_jwk(private_jwk)?;
    let public = key.public_key();
    Ok(DetachedKeyInfo {
        algorithm: public.algorithm().name(),
        public_key: public.to_bytes(),
        kid: public.kid().to_owned(),
        public_jwk: public.to_jwk(),
        thumbprint: public.thumbprint(),
        seed_error: DetachedSigningKey::seed_error().into(),
        mismatch_error: DetachedSigningKey::mismatch_error().into(),
    })
}

/// [`jwk_from_key_pair`]'s error where the public key given is not the
/// seed's.
#[must_use]
pub fn key_pair_mismatch_error() -> BindingError {
    BindingError::new(
        "ERR_INVALID_PRIVATE_KEY",
        "key",
        "publicKey is not the public key of privateKey; pass the pair returned by \
         mldsa.generateKeyPair, or leave publicKey out",
    )
}

/// [`signing_key_from_jwk`] without the seed: the binding's own refusal of
/// a public JWK, then every check of `DetachedSigningKey::from_jwk`.
fn detached_signing_key_from_jwk(jwk: &str) -> Result<DetachedSigningKey, BindingError> {
    if let Ok(map) = parse_jwk_map(jwk) {
        if !map.contains_key("priv") {
            return Err(BindingError::new(
                "ERR_JWK_INVALID",
                "key",
                "this is a public JWK (no priv member); signing needs the private JWK from \
                 jwk.generate()",
            ));
        }
    }
    Ok(DetachedSigningKey::from_jwk(jwk)?)
}

/// The compact JWS for a signing input from [`jwt_sign_prepare`] and the
/// signature made over it: `signing_input || '.' || BASE64URL(signature)`.
///
/// # Errors
///
/// `ERR_UNKNOWN_ALGORITHM` for an algorithm that is not ML-DSA;
/// `ERR_INTERNAL` if the signature does not have the length FIPS 204
/// prescribes (a bug in the signer).
pub fn jws_finish(
    algorithm: &str,
    signing_input: &str,
    signature: &[u8],
) -> Result<String, BindingError> {
    let alg = jose_algorithm(algorithm)?;
    let expected = alg.signature_len().unwrap_or(0);
    if signature.len() != expected {
        return Err(BindingError::new(
            "ERR_INTERNAL",
            "internal",
            format!(
                "the signer returned {} bytes for an {alg} signature of {expected}; this is a bug \
                 in latticegate or in the runtime's cryptography, please report it",
                signature.len()
            ),
        ));
    }
    let encoded = Base64UrlUnpadded::encode_string(signature);
    let mut token = String::with_capacity(signing_input.len() + 1 + encoded.len());
    token.push_str(signing_input);
    token.push('.');
    token.push_str(&encoded);
    Ok(token)
}

/// Options of [`jwt_verify`], as JSON from the JavaScript wrapper.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifyOptions {
    algorithms: Option<Vec<String>>,
    issuer: Option<String>,
    #[serde(default)]
    audience: Option<Vec<String>>,
    #[serde(default)]
    any_audience: bool,
    clock_tolerance: Option<i64>,
    max_token_length: Option<usize>,
    typ: Option<String>,
    now: i64,
}

fn verifier_for(keys_json: &str, options: &VerifyOptions) -> Result<Verifier, BindingError> {
    let algorithms = match &options.algorithms {
        Some(list) if !list.is_empty() => list
            .iter()
            .map(|name| jose_algorithm(name))
            .collect::<Result<Vec<_>, _>>()?,
        _ => {
            return Err(BindingError::configuration(
                "the algorithms option is required and has no default: name the algorithms you \
                 accept, for example algorithms: [\"ML-DSA-65\"]",
            ));
        }
    };
    let issuer_name = match &options.issuer {
        Some(issuer) if !issuer.is_empty() => issuer.clone(),
        _ => {
            return Err(BindingError::configuration(
                "the issuer option is required: the iss value your identity provider puts in its \
                 tokens, for example issuer: \"https://id.example.com\"",
            ));
        }
    };
    let audiences = options.audience.clone().unwrap_or_default();
    if audiences.is_empty() && !options.any_audience {
        return Err(BindingError::configuration(
            "the audience option is required: the aud value that names this service, so that \
             tokens issued for other services are rejected (RFC 8725, Section 3.9). Only if the \
             issuer issues tokens for this service alone, pass anyAudience: true instead",
        ));
    }
    if !audiences.is_empty() && options.any_audience {
        return Err(BindingError::configuration(
            "both audience and anyAudience are set; choose one",
        ));
    }
    if audiences.iter().any(String::is_empty) {
        return Err(BindingError::configuration(
            "audience values must not be empty",
        ));
    }
    let leeway = options
        .clock_tolerance
        .unwrap_or(latticegate_jose::DEFAULT_LEEWAY_SECS);
    if !(0..=MAX_LEEWAY_SECS).contains(&leeway) {
        return Err(BindingError::configuration(format!(
            "clockTolerance is {leeway}; it is in seconds (not milliseconds), covers clock skew \
             only, and must be between 0 and {MAX_LEEWAY_SECS}"
        )));
    }
    let max_len = options
        .max_token_length
        .unwrap_or(latticegate_jose::jws::DEFAULT_MAX_TOKEN_LEN);
    if max_len == 0 {
        return Err(BindingError::configuration(
            "maxTokenLength must be a positive number of bytes",
        ));
    }

    let keys = trusted_keys(keys_json)?;
    let usable: Vec<&VerifyingKey> = keys
        .iter()
        .filter(|key| algorithms.contains(&key.algorithm()))
        .collect();
    if usable.is_empty() {
        let found: Vec<&str> = keys.iter().map(|key| key.algorithm().name()).collect();
        return Err(BindingError::configuration(format!(
            "none of the keys is for an allowed algorithm: the keys are {}, the algorithms option \
             allows {}; pass the issuer's keys of an allowed algorithm (the issuer must sign with \
             one). Add the keys' algorithm to algorithms only if this service's configuration is \
             the mistake",
            if found.is_empty() {
                "none".to_owned()
            } else {
                found.join(", ")
            },
            algorithms
                .iter()
                .map(|alg| alg.name())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    for (index, key) in usable.iter().enumerate() {
        if usable[..index]
            .iter()
            .any(|earlier| earlier.algorithm() == key.algorithm() && earlier.kid() == key.kid())
        {
            return Err(BindingError::configuration(format!(
                "two {} keys have the same kid \"{}\"; key IDs must pick exactly one key",
                key.algorithm(),
                truncate(key.kid())
            )));
        }
    }

    let mut issuer = Issuer::new(issuer_name);
    for key in keys {
        issuer = issuer.key(key);
    }
    let mut builder = Verifier::builder()
        .allow(&algorithms)
        .issuer(issuer)
        .leeway(leeway)
        .clock(FixedClock(options.now))
        .max_token_len(max_len);
    if options.any_audience {
        builder = builder.any_audience();
    }
    for audience in audiences {
        builder = builder.audience(audience);
    }
    if let Some(typ) = &options.typ {
        if typ.is_empty() {
            return Err(BindingError::configuration("typ must not be empty"));
        }
        builder = builder.require_type(typ.clone());
    }
    Ok(builder.build()?)
}

/// Parses the verification keys: one public JWK, a JWK Set
/// (`{"keys":[…]}`), or an array of public JWKs.
fn trusted_keys(keys_json: &str) -> Result<Vec<VerifyingKey>, BindingError> {
    let value: Value = serde_json::from_str(keys_json).map_err(|_| {
        BindingError::argument("the verification key is not valid JSON (pass a public JWK)")
    })?;
    match value {
        Value::Object(map) if map.contains_key("keys") => {
            let set = JwkSet::from_json(keys_json)?;
            let keys: Vec<VerifyingKey> = set.post_quantum_keys().cloned().collect();
            if keys.is_empty() {
                let reasons: Vec<String> = set
                    .skipped()
                    .iter()
                    .take(3)
                    .map(|skipped| format!("keys[{}]: {}", skipped.index, skipped.reason))
                    .collect();
                return Err(BindingError::new(
                    "ERR_JWK_INVALID",
                    "key",
                    format!(
                        "the JWK Set has no usable ML-DSA key{}",
                        if reasons.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", reasons.join("; "))
                        }
                    ),
                ));
            }
            Ok(keys)
        }
        Value::Object(map) => Ok(vec![verifying_key_from_jwk_map(map)?]),
        Value::Array(entries) => {
            if entries.is_empty() {
                return Err(BindingError::argument(
                    "the array of verification keys is empty",
                ));
            }
            entries
                .into_iter()
                .enumerate()
                .map(|(index, entry)| match entry {
                    Value::Object(map) => verifying_key_from_jwk_map(map).map_err(|mut error| {
                        error.message = format!("keys[{index}]: {}", error.message);
                        error
                    }),
                    _ => Err(BindingError::argument(format!(
                        "keys[{index}] is not a JWK object"
                    ))),
                })
                .collect()
        }
        _ => Err(BindingError::argument(
            "the verification key must be a public JWK, an array of public JWKs, or a JWK Set",
        )),
    }
}

/// Verifies a JWT and returns, as JSON, `{"claims","header","algorithm",
/// "postQuantum","issuer","keyId"}`.
///
/// Every check of `latticegate_jose::Verifier` applies, in its order:
/// length, compact form, header (`alg` allow-list, `crit`, `b64`, `typ`),
/// claims JSON, issuer, key selection, signature, `exp`/`nbf`/`iat`/`aud`.
///
/// # Errors
///
/// `ERR_CONFIGURATION` for options; otherwise the code of the first check
/// that failed (`ERR_JWT_*`).
pub fn jwt_verify(
    token: &str,
    keys_json: &str,
    options_json: &str,
) -> Result<String, BindingError> {
    let options: VerifyOptions = serde_json::from_str(options_json)
        .map_err(|error| BindingError::configuration(format!("invalid verify options: {error}")))?;
    let verifier = verifier_for(keys_json, &options)?;
    let verified = verifier.verify_as::<Map<String, Value>>(token)?;
    Ok(verified_json(token, verified))
}

/// The JSON [`jwt_verify`] returns for a token that passed.
fn verified_json(token: &str, verified: Verified<Map<String, Value>>) -> String {
    // The header was parsed and checked by the verifier; decode the
    // (canonical, verified) first part again to hand all of it back.
    let header = token
        .split('.')
        .next()
        .and_then(|part| Base64UrlUnpadded::decode_vec(part).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or(Value::Null);
    json!({
        "claims": Value::Object(verified.claims),
        "header": header,
        "algorithm": verified.algorithm.name(),
        "postQuantum": verified.post_quantum,
        "issuer": verified.issuer,
        "keyId": verified.key_id,
    })
    .to_string()
}

/// The ML-DSA verification [`jwt_verify_prepare`] leaves to the caller:
/// `ML-DSA.Verify(public_key, message, signature, ctx = "")`.
pub struct PendingCheck {
    /// The canonical algorithm name: the header's `alg`, which is the key's.
    pub algorithm: &'static str,
    /// The public key the verifier selected.
    pub public_key: Vec<u8>,
    /// The JWS signing input.
    pub message: Vec<u8>,
    /// The decoded signature.
    pub signature: Vec<u8>,
}

/// What [`jwt_verify_prepare`] returns: the check to perform and what
/// [`jwt_verify`] would return for either verdict.
pub struct PreparedVerification {
    /// The signature check, or `None` if the core has already checked the
    /// signature (a classical key; never in this build), as
    /// `signature_checked` says.
    pub check: Option<PendingCheck>,
    /// `true` only when the core itself checked the signature and no check
    /// is left: the one case in which `if_valid` holds without a verdict.
    pub signature_checked: bool,
    /// [`jwt_verify`]'s result if the signature verifies: the JSON, or the
    /// first check after the signature that failed.
    pub if_valid: Result<String, BindingError>,
    /// [`jwt_verify`]'s error if the signature does not verify
    /// (`ERR_JWT_SIGNATURE_INVALID`).
    pub if_invalid: BindingError,
}

/// [`jwt_verify`] with the ML-DSA verification of the signature left to the
/// caller (the JavaScript runtime's own implementation; decision record
/// 0014). The checks before the signature run here and fail as in
/// [`jwt_verify`]; the checks after it run here too, and their outcome is
/// returned for the caller to use only if the signature verifies. So the
/// one thing decided outside is the verdict of the primitive, and the order
/// of the checks, and which error a bad token gets, are [`jwt_verify`]'s.
///
/// # Errors
///
/// As [`jwt_verify`], for the options and the checks before the signature.
pub fn jwt_verify_prepare(
    token: &str,
    keys_json: &str,
    options_json: &str,
) -> Result<PreparedVerification, BindingError> {
    let options: VerifyOptions = serde_json::from_str(options_json)
        .map_err(|error| BindingError::configuration(format!("invalid verify options: {error}")))?;
    let verifier = verifier_for(keys_json, &options)?;
    let pending = verifier.verify_external::<Map<String, Value>>(token)?;
    let check = pending.signature_check().map(|check| PendingCheck {
        algorithm: check.algorithm().name(),
        public_key: check.public_key().to_vec(),
        message: check.message().to_vec(),
        signature: check.signature().to_vec(),
    });
    let if_valid = pending
        .finish(true)
        .map(|verified| verified_json(token, verified))
        .map_err(BindingError::from);
    Ok(PreparedVerification {
        signature_checked: check.is_none(),
        check,
        if_valid,
        if_invalid: latticegate_jose::Error::InvalidSignature.into(),
    })
}
