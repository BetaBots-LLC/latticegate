//! Verification of an identity provider's classical token (RS256, ES256,
//! EdDSA): the one place in this crate where a quantum-vulnerable signature
//! is accepted, so that it can be exchanged for a post-quantum one
//! (ADR 0006). The checks, their order and their codes are those of the
//! npm package's `latticegate/exchange` (`src/classical.ts`).
//!
//! Signatures are verified by the verification-only keys of
//! `latticegate-jose`'s `classical` feature (RustCrypto `rsa` and `p256`,
//! `ed25519-dalek`); nothing here signs. The JOSE envelope is checked here,
//! strictly: exactly three canonical base64url parts, a size limit before
//! any work, `alg` from the preset's list only (`none` and HMAC never), no
//! `crit`, no `b64`, keys from the provider's JWK Set only (a `jwk`, `jku`,
//! `x5u` or `x5c` in the header is never used), duplicate JSON member names
//! refused.
//!
//! The provider's keys live in a [`RemoteJwks`](crate::RemoteJwks) built
//! for classical documents, whose snapshots hold [`ClassicalKeys`] and no
//! `JwkSet`: no [`AuthLayer`](crate::AuthLayer) or `Verifier` can use them.

use std::sync::Arc;

use latticegate_jose::Algorithm;
use latticegate_jose::classical::{ClassicalVerifier, from_jwk_as};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::decimal::Decimal;
use super::error::{ErrorCode, ExchangeError, refuse};
use super::json::{Object, from_base64url, js_length, json_string, parse_object, quote};
use crate::remote::{KeySetError, RemoteJwks};

/// The longest provider token accepted, in characters, checked before any
/// other work.
pub(crate) const MAX_UPSTREAM_TOKEN_LENGTH: usize = 16_384;
/// RSA moduli under 2048 bits are too weak (NIST SP 800-131A); over 8192
/// too slow.
const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 8192;
/// The longest `sub` (and `act.sub`) copied into a minted token, in
/// UTF-16 code units as JavaScript counts.
const MAX_SUBJECT_LENGTH: usize = 512;
/// The most entries an `aud` array may have.
const MAX_AUDIENCES: usize = 64;
/// The most keys a provider's JWK Set may hold.
pub(crate) const MAX_JWKS_KEYS: usize = 32;
/// Members whose presence marks a JWK as private or symmetric.
const PRIVATE_MEMBERS: [&str; 9] = ["priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// The claim a preset's audience rule reads: `aud`, `azp` (Clerk), or
/// `client_id` (Amazon Cognito and WorkOS access tokens, which have no
/// `aud`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub(crate) enum AudienceClaim {
    #[serde(rename = "aud")]
    Aud,
    #[serde(rename = "azp")]
    Azp,
    #[serde(rename = "client_id")]
    ClientId,
}

impl AudienceClaim {
    fn name(self) -> &'static str {
        match self {
            Self::Aud => "aud",
            Self::Azp => "azp",
            Self::ClientId => "client_id",
        }
    }
}

/// What a preset says about a token's audience.
#[derive(Clone, Debug)]
pub(crate) struct AudienceRule {
    pub(crate) claim: AudienceClaim,
    pub(crate) values: Vec<String>,
    /// Added to the message that refuses a token without the claim.
    pub(crate) missing_hint: Option<String>,
    /// Added to the message that refuses a token for another audience.
    pub(crate) mismatch_hint: Option<String>,
}

/// The rules a provider token is verified against.
#[derive(Clone, Debug)]
pub(crate) struct Policy {
    /// The exact `iss`.
    pub(crate) issuer: String,
    pub(crate) algorithms: Vec<Algorithm>,
    /// Accepted `typ` values, lower case, without an `application/` prefix.
    pub(crate) types: Vec<String>,
    /// Whether a token without `typ` is accepted.
    pub(crate) type_optional: bool,
    pub(crate) audience: AudienceRule,
    /// Seconds of clock skew allowed for `exp`, `nbf` and `iat`.
    pub(crate) clock_tolerance: i64,
    /// Added to the message that refuses an HMAC (`HS*`) token.
    pub(crate) hmac_hint: Option<String>,
    /// Other issuers of the same provider, each with what to add to the
    /// message that refuses a token whose `iss` is exactly that issuer.
    pub(crate) issuer_hints: Vec<(String, String)>,
    /// Time claims the provider's tokens must carry, each a NumericDate not
    /// later than now plus the clock tolerance (Firebase's `auth_time`).
    pub(crate) past_times: Vec<PastTime>,
    /// What the provider is called in messages ("Clerk", "OIDC").
    pub(crate) provider: String,
}

/// A time claim a preset requires to be present and not in the future.
#[derive(Clone, Debug)]
pub(crate) struct PastTime {
    /// The claim, such as `auth_time`.
    pub(crate) claim: String,
    /// The message that refuses a token without it.
    pub(crate) missing: String,
}

/// `message`, with `. hint` after it when there is a hint.
fn hinted(message: String, hint: Option<&String>) -> String {
    match hint {
        Some(hint) => format!("{message}. {hint}"),
        None => message,
    }
}

/// One usable key of a provider's set.
struct ClassicalKey {
    kid: Option<String>,
    alg: Algorithm,
    key: Arc<dyn ClassicalVerifier>,
    /// The length of a valid signature in bytes (the modulus length for
    /// RSA, 64 otherwise).
    signature_len: usize,
}

/// A provider's validated key set.
pub(crate) struct ClassicalKeys {
    keys: Vec<ClassicalKey>,
}

/// A `typ` value as compared: ASCII lower case, without an `application/`
/// prefix (RFC 7515, Section 4.1.9).
pub(crate) fn media_type(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    match lower.strip_prefix("application/") {
        Some(rest) => rest.to_owned(),
        None => lower,
    }
}

fn name(algorithm: Algorithm) -> &'static str {
    algorithm.name()
}

fn names(algorithms: &[Algorithm], separator: &str) -> String {
    algorithms
        .iter()
        .map(|a| name(*a))
        .collect::<Vec<_>>()
        .join(separator)
}

/// The first private member of a JWK-shaped object, as the npm package's
/// `privateMember`.
fn private_member(entry: &Value) -> Option<String> {
    let object = entry.as_object()?;
    if object.get("kty").and_then(Value::as_str) == Some("oct") {
        return Some("kty: oct".to_owned());
    }
    PRIVATE_MEMBERS
        .iter()
        .find(|member| object.contains_key(**member))
        .map(|member| (*member).to_owned())
}

/// Validates a provider's JWK Set document: refused whole if it is not a
/// JSON object with a `keys` array of at most 32 entries, has duplicate
/// member names, contains private or symmetric key material anywhere, or
/// two usable keys with one `kid`. Entries that do not fit (another `kty`,
/// curve or `alg`, `use` other than `sig`, `key_ops` without `verify`, an
/// RSA modulus outside 2048 to 8192 bits, an exponent other than 65537, a
/// coordinate of the wrong length, an encoding that is not canonical
/// base64url, a point off its curve, an Ed25519 key of small order) are
/// skipped, and a set left without a usable key is refused. The messages
/// are `what` in "the JWK Set at <url> <what>".
pub(crate) fn validate_set(
    text: &str,
    algorithms: &[Algorithm],
    empty_hint: &str,
) -> Result<ClassicalKeys, KeySetError> {
    let invalid = |what: String| KeySetError::InvalidDocument(what);
    let parsed = parse_object(text).ok_or_else(|| {
        invalid(
            "is not a JSON object (or repeats a member name, or nests deeper than 32 levels)"
                .to_owned(),
        )
    })?;
    let Some(Value::Array(entries)) = parsed.map.get("keys") else {
        return Err(invalid("has no \"keys\" array".to_owned()));
    };
    if entries.len() > MAX_JWKS_KEYS {
        return Err(invalid(format!(
            "has {} keys, more than the {MAX_JWKS_KEYS} accepted",
            entries.len()
        )));
    }
    for (index, entry) in entries.iter().enumerate() {
        if let Some(secret) = private_member(entry) {
            return Err(invalid(format!(
                "contains private or symmetric key material (keys[{index}], {secret}). The \
                 provider is publishing a secret: treat that key as compromised and report it to \
                 the provider. The whole set is refused"
            )));
        }
    }
    let mut keys: Vec<ClassicalKey> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        match import_key(entry, algorithms) {
            Ok(key) => keys.push(key),
            Err(why) => skipped.push(format!("keys[{index}]: {why}")),
        }
    }
    for (index, key) in keys.iter().enumerate() {
        let Some(kid) = &key.kid else { continue };
        if keys[..index]
            .iter()
            .any(|other| other.kid.as_ref() == Some(kid))
        {
            return Err(invalid(format!(
                "has two usable keys with the kid {}; a key ID must name one key",
                quote(Some(&Value::String(kid.clone())))
            )));
        }
    }
    if keys.is_empty() {
        let reasons = if entries.is_empty() {
            "it is empty".to_owned()
        } else {
            skipped.join("; ")
        };
        return Err(invalid(format!(
            "has no usable {} public key ({reasons}). {empty_hint}",
            names(algorithms, " or ")
        )));
    }
    Ok(ClassicalKeys { keys })
}

/// The canonical base64url bytes of member `member` of `jwk`.
fn bytes(jwk: &Map<String, Value>, member: &str) -> Option<Vec<u8>> {
    jwk.get(member)
        .and_then(Value::as_str)
        .and_then(from_base64url)
}

/// Ed25519's p = 2^255 - 19, little-endian.
const ED25519_P: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// The y coordinates (little-endian, sign bit cleared) of the eight
/// Ed25519 points of small order: 1, p - 1, 0, and the two of order 8 (the
/// other four have the sign bit set): libsodium's blocklist.
const ED25519_SMALL_ORDER_Y: [[u8; 32]; 5] = [
    le_hex(b"0100000000000000000000000000000000000000000000000000000000000000"),
    le_hex(b"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    le_hex(b"0000000000000000000000000000000000000000000000000000000000000000"),
    le_hex(b"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    le_hex(b"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
];

const fn le_hex(text: &[u8; 64]) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not lower-case hexadecimal"),
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(text[2 * i]) << 4) | nibble(text[2 * i + 1]);
        i += 1;
    }
    out
}

/// Why an Ed25519 public key is refused before import, as the npm
/// package's `ed25519KeyProblem`: a y coordinate that is not below p (a
/// non-canonical encoding), or one of the points of small order (under
/// which a signature with R = identity and S = 0 verifies for every message
/// on some runtimes). A y with no point is refused at import.
fn ed25519_key_problem(x: &[u8; 32]) -> Option<&'static str> {
    let mut y = *x;
    y[31] &= 0x7f;
    // y >= p, compared from the most significant byte.
    let mut at_least_p = true;
    for i in (0..32).rev() {
        if y[i] != ED25519_P[i] {
            at_least_p = y[i] > ED25519_P[i];
            break;
        }
    }
    if at_least_p {
        return Some("an Ed25519 key with a non-canonical encoding (y not below p)");
    }
    if ED25519_SMALL_ORDER_Y.contains(&y) {
        return Some("an Ed25519 key of small order");
    }
    None
}

/// Imports one entry of a provider's set as a verification key, or says
/// why it is skipped. Only the public members checked here are imported,
/// never the entry as it is.
fn import_key(entry: &Value, algorithms: &[Algorithm]) -> Result<ClassicalKey, String> {
    let Some(jwk) = entry.as_object() else {
        return Err("not a JSON object".to_owned());
    };
    let kid = match jwk.get("kid") {
        None => None,
        Some(Value::String(kid)) if !kid.is_empty() => Some(kid.clone()),
        Some(_) => return Err("a kid that is not a non-empty string".to_owned()),
    };
    if let Some(usage) = jwk.get("use") {
        if usage.as_str() != Some("sig") {
            return Err(format!("use {}, not \"sig\"", quote(Some(usage))));
        }
    }
    if let Some(ops) = jwk.get("key_ops") {
        let verifies = ops
            .as_array()
            .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some("verify")));
        if !verifies {
            return Err("key_ops without \"verify\"".to_owned());
        }
    }
    let declared = match jwk.get("alg") {
        None => None,
        Some(Value::String(alg)) => Some(alg.as_str()),
        Some(_) => return Err("an alg that is not a string".to_owned()),
    };
    let declared_value = jwk.get("alg");
    let (alg, public, signature_len) = match jwk.get("kty").and_then(Value::as_str) {
        Some("RSA") => {
            if declared.is_some_and(|alg| alg != "RS256") {
                return Err(format!(
                    "an RSA key for {}, not RS256",
                    quote(declared_value)
                ));
            }
            let n = bytes(jwk, "n")
                .filter(|n| !n.is_empty())
                .ok_or("an RSA key whose n is not canonical base64url")?;
            if n[0] == 0 {
                return Err(
                    "an RSA key whose n has a leading zero byte (RFC 7518, Section 6.3.1.1)"
                        .to_owned(),
                );
            }
            let bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
            if bits < MIN_RSA_BITS {
                return Err(format!(
                    "an RSA key of {bits} bits; at least {MIN_RSA_BITS} are required"
                ));
            }
            if bits > MAX_RSA_BITS {
                return Err(format!(
                    "an RSA key of {bits} bits; at most {MAX_RSA_BITS} are accepted"
                ));
            }
            if jwk.get("e").and_then(Value::as_str) != Some("AQAB") {
                return Err("an RSA key whose exponent is not 65537 (AQAB)".to_owned());
            }
            let public = json!({ "kty": "RSA", "n": jwk["n"], "e": "AQAB" });
            (Algorithm::Rs256, public, n.len())
        }
        Some("EC") => {
            if jwk.get("crv").and_then(Value::as_str) != Some("P-256") {
                return Err(format!("an EC key on {}, not P-256", quote(jwk.get("crv"))));
            }
            if declared.is_some_and(|alg| alg != "ES256") {
                return Err(format!(
                    "a P-256 key for {}, not ES256",
                    quote(declared_value)
                ));
            }
            let x = bytes(jwk, "x");
            let y = bytes(jwk, "y");
            if x.as_ref().map(Vec::len) != Some(32) || y.as_ref().map(Vec::len) != Some(32) {
                return Err(
                    "a P-256 key whose x or y is not 32 bytes of canonical base64url".to_owned(),
                );
            }
            let public = json!({ "kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"] });
            (Algorithm::Es256, public, 64)
        }
        Some("OKP") => {
            if jwk.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                return Err(format!(
                    "an OKP key on {}, not Ed25519",
                    quote(jwk.get("crv"))
                ));
            }
            if declared.is_some_and(|alg| alg != "EdDSA" && alg != "Ed25519") {
                return Err(format!(
                    "an Ed25519 key for {}, not EdDSA",
                    quote(declared_value)
                ));
            }
            let x: [u8; 32] = bytes(jwk, "x")
                .and_then(|x| x.try_into().ok())
                .ok_or("an Ed25519 key whose x is not 32 bytes of canonical base64url")?;
            if let Some(problem) = ed25519_key_problem(&x) {
                return Err(problem.to_owned());
            }
            let public = json!({ "kty": "OKP", "crv": "Ed25519", "x": jwk["x"] });
            (Algorithm::EdDsa, public, 64)
        }
        _ => {
            return Err(format!("kty {}, not RSA, EC or OKP", quote(jwk.get("kty"))));
        }
    };
    if !algorithms.contains(&alg) {
        return Err(format!(
            "a key for {}, which this provider's tokens may not use",
            name(alg)
        ));
    }
    let key = from_jwk_as(&public.to_string(), alg).map_err(|_| match alg {
        Algorithm::Es256 => "a P-256 key that is not a point of the curve".to_owned(),
        Algorithm::EdDsa => "an Ed25519 key that is not a point of the curve".to_owned(),
        _ => format!("a {} key that cannot be imported", name(alg)),
    })?;
    Ok(ClassicalKey {
        kid,
        alg,
        key,
        signature_len,
    })
}

/// The parts of a compact JWS, decoded and checked, before any key is
/// looked up.
struct Envelope {
    claims: Object,
    algorithm: Algorithm,
    kid: Option<String>,
    signing_input: String,
    signature: Vec<u8>,
}

fn malformed<T>(message: String) -> Result<T, ExchangeError> {
    refuse(ErrorCode::JwtMalformed, message)
}

/// Splits, decodes and checks the envelope: size, form, header, claims.
fn envelope(token: &str, policy: &Policy) -> Result<Envelope, ExchangeError> {
    let provider = &policy.provider;
    let length = if token.len() <= MAX_UPSTREAM_TOKEN_LENGTH {
        token.len().min(js_length(token))
    } else {
        js_length(token)
    };
    if length > MAX_UPSTREAM_TOKEN_LENGTH {
        return refuse(
            ErrorCode::JwtTooLarge,
            format!(
                "the {provider} token is {length} characters, more than the \
                 {MAX_UPSTREAM_TOKEN_LENGTH} accepted; send the compact token as the provider \
                 issued it"
            ),
        );
    }
    let mut parts = token.splitn(3, '.');
    let (Some(header_part), Some(payload_part), Some(signature_part)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return malformed(format!(
            "the {provider} token is not a compact JWS (three base64url parts separated by dots)"
        ));
    };
    if signature_part.contains('.') {
        return malformed(format!(
            "the {provider} token has more than three parts: an encrypted token (JWE) or \
             something else; only signed tokens (JWS) are exchanged"
        ));
    }
    let decode = |part: &str| {
        if part.is_empty() {
            None
        } else {
            from_base64url(part)
        }
    };
    let (Some(header_bytes), Some(payload_bytes), Some(signature)) = (
        decode(header_part),
        decode(payload_part),
        decode(signature_part),
    ) else {
        return malformed(format!(
            "a part of the {provider} token is empty or not canonical base64url (no padding, no \
             other characters, unused bits zero)"
        ));
    };
    let header = json_part(&header_bytes, "header", provider)?;
    let alg = match header.map.get("alg") {
        Some(Value::String(alg)) => alg.clone(),
        _ => return malformed(format!("the {provider} token's header has no alg string")),
    };
    let Some(algorithm) = policy
        .algorithms
        .iter()
        .copied()
        .find(|allowed| name(*allowed) == alg)
    else {
        let why = if alg == "none" {
            "an unsigned token (alg none) is never accepted".to_owned()
        } else if alg.starts_with("HS") {
            let hint = policy
                .hmac_hint
                .as_ref()
                .map(|hint| format!(". {hint}"))
                .unwrap_or_default();
            format!(
                "a token signed with a shared secret ({}) is never accepted: anyone who can \
                 verify it could forge it{hint}",
                quote(Some(&Value::String(alg.clone())))
            )
        } else {
            format!(
                "{} is not one of the algorithms configured for {provider} ({})",
                quote(Some(&Value::String(alg.clone()))),
                names(&policy.algorithms, ", ")
            )
        };
        return refuse(
            ErrorCode::JwtAlgorithmNotAllowed,
            format!("the {provider} token's alg is refused: {why}"),
        );
    };
    if header.map.contains_key("crit") {
        return refuse(
            ErrorCode::JwtCriticalHeader,
            format!(
                "the {provider} token has a crit header; no critical extension is implemented \
                 here, so it is refused (RFC 7515, Section 4.1.11)"
            ),
        );
    }
    if header.map.contains_key("b64") {
        return refuse(
            ErrorCode::JwtUnencodedPayload,
            format!(
                "the {provider} token has a b64 header (RFC 7797); only tokens with a \
                 base64url-encoded payload are exchanged"
            ),
        );
    }
    let expected = || {
        policy
            .types
            .iter()
            .map(|t| json_string(t))
            .collect::<Vec<_>>()
            .join(" or ")
    };
    match header.map.get("typ") {
        None => {
            if !policy.type_optional {
                return refuse(
                    ErrorCode::JwtTypeMismatch,
                    format!(
                        "the {provider} token has no typ header; {provider} access tokens carry {}",
                        expected()
                    ),
                );
            }
        }
        Some(typ) => {
            let accepted = typ
                .as_str()
                .is_some_and(|typ| policy.types.contains(&media_type(typ)));
            if !accepted {
                return refuse(
                    ErrorCode::JwtTypeMismatch,
                    format!(
                        "the {provider} token's typ is {}, not {}: it is another kind of token \
                         (an ID token, a logout or event token, ...), which is not exchanged",
                        quote(Some(typ)),
                        expected()
                    ),
                );
            }
        }
    }
    let kid = match header.map.get("kid") {
        None => None,
        Some(Value::String(kid)) if !kid.is_empty() => Some(kid.clone()),
        Some(_) => {
            return malformed(format!(
                "the {provider} token's kid is not a non-empty string"
            ));
        }
    };
    let claims = json_part(&payload_bytes, "payload", provider)?;
    Ok(Envelope {
        claims,
        algorithm,
        kid,
        signing_input: format!("{header_part}.{payload_part}"),
        signature,
    })
}

fn json_part(bytes: &[u8], what: &str, provider: &str) -> Result<Object, ExchangeError> {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return malformed(format!("the {provider} token's {what} is not UTF-8"));
    };
    parse_object(text).ok_or_else(|| {
        ExchangeError::new(
            ErrorCode::JwtMalformed,
            format!(
                "the {provider} token's {what} is not a JSON object, repeats a member name, or \
                 nests deeper than 32 levels"
            ),
        )
    })
}

/// The key for `envelope` in `keys`: by `kid` when the token names one,
/// else the only key of its algorithm.
enum Selected<'a> {
    Key(&'a ClassicalKey),
    Ambiguous,
    None,
}

fn select<'a>(keys: &'a ClassicalKeys, envelope: &Envelope) -> Selected<'a> {
    let mut candidates = keys.keys.iter().filter(|key| key.alg == envelope.algorithm);
    if let Some(kid) = &envelope.kid {
        return candidates
            .find(|key| key.kid.as_ref() == Some(kid))
            .map_or(Selected::None, Selected::Key);
    }
    match (candidates.next(), candidates.next()) {
        (Some(_), Some(_)) => Selected::Ambiguous,
        (Some(key), None) => Selected::Key(key),
        _ => Selected::None,
    }
}

/// A NumericDate as the checks need it: the whole seconds at or below and
/// at or above it. JavaScript compares the double; for an integer now,
/// `now >= t` is `now >= ceil(t)` and `now < t` is `now < ceil(t)`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Time {
    pub(crate) floor: i64,
    pub(crate) ceil: i64,
}

/// A fraction of a time claim is compared exactly only when the double
/// JavaScript reads it as has the same floor and ceiling: with at most six
/// decimal places and a whole part below 2^32 (until the year 2106), the
/// nearest double (within 2^-21) never reaches the next whole second.
const MAX_FRACTION_DIGITS: i64 = 6;
const MAX_FRACTIONAL_SECONDS: u128 = 1 << 32;

fn time(claims: &Object, member: &str, provider: &str) -> Result<Option<Time>, ExchangeError> {
    let Some(value) = claims.map.get(member) else {
        return Ok(None);
    };
    let invalid = |what: &str| {
        refuse(
            ErrorCode::JwtInvalidClaim,
            format!(
                "the {provider} token's {member} is {what}; it must be a number of seconds since \
                 1970"
            ),
        )
    };
    if claims.is_infinite(member) {
        return invalid("not finite (10^308 or more)");
    }
    let (Value::Number(_), Some(number)) = (value, claims.number(member).and_then(Decimal::parse))
    else {
        return invalid(match value {
            Value::String(_) => "a string",
            Value::Bool(_) => "a boolean",
            _ => "a object",
        });
    };
    if !number.is_integer()
        && (number.fraction_digits() > MAX_FRACTION_DIGITS
            || !number.integer_part_below(MAX_FRACTIONAL_SECONDS))
    {
        return invalid(
            "a fraction this exchange does not compare (more than six decimal places, or beyond \
             2^32 seconds); whole seconds are what RFC 7519 issuers send",
        );
    }
    let (floor, ceil) = number.floor_ceil();
    Ok(Some(Time { floor, ceil }))
}

/// A verified provider token.
pub(crate) struct Verified {
    pub(crate) claims: Map<String, Value>,
    pub(crate) algorithm: Algorithm,
    pub(crate) subject: String,
    pub(crate) expires_at: Time,
    /// The `sub` of the party acting for the subject (`act`), if any.
    pub(crate) actor: Option<String>,
    /// The token's signing input (header and payload), for its identifier.
    pub(crate) signing_input: String,
    /// The decimal text of the claims that are numbers.
    pub(crate) numbers: Vec<(String, String)>,
}

/// The error of a key set that cannot be had.
pub(crate) fn key_set_error(error: &KeySetError, shown: &str) -> ExchangeError {
    if let KeySetError::Fetch(fetch) = error {
        let repeated = std::error::Error::source(fetch)
            .and_then(|source| source.downcast_ref::<crate::remote::Repeated>());
        if let Some(repeated) = repeated {
            let seconds = repeated.wait.as_secs() + u64::from(repeated.wait.subsec_nanos() > 0);
            return ExchangeError::new(
                ErrorCode::JwksUnavailable,
                format!(
                    "{} (not retried for another {seconds} s)",
                    key_set_error(&repeated.error, shown).message()
                ),
            );
        }
    }
    match error {
        KeySetError::InvalidDocument(what) => ExchangeError::new(
            ErrorCode::JwksInvalid,
            format!(
                "the JWK Set at {shown} {what}. Requests are refused (HTTP 503) until the issuer \
                 serves a valid set"
            ),
        ),
        KeySetError::BodyTooLarge { max } => ExchangeError::new(
            ErrorCode::JwksInvalid,
            format!(
                "the JWK Set at {shown} is more than the {max} bytes accepted. Requests are \
                 refused (HTTP 503) until the issuer serves a valid set"
            ),
        ),
        KeySetError::TooManyKeys { .. }
        | KeySetError::PrivateKeyMaterial { .. }
        | KeySetError::NoPostQuantumKey { .. }
        | KeySetError::Unusable(_) => ExchangeError::new(ErrorCode::JwksInvalid, error.to_string()),
        _ => ExchangeError::new(
            ErrorCode::JwksUnavailable,
            format!("the provider's JWK Set at {shown} cannot be had: {error}"),
        ),
    }
}

/// Verifies a provider token with the keys of `jwks` against `policy` at
/// `now`. Checks, in the order of the npm package: length; compact form;
/// header (`alg` in the allow-list, `crit`, `b64`, `typ`, `kid`); claims
/// JSON; `iss`; key selection among the provider's keys (one rate-limited
/// refetch for an unknown key); signature; `exp` (required), `nbf`, `iat`,
/// the preset's required past times (Firebase's `auth_time`);
/// the audience rule (`aud`, or `azp` for Clerk); `sub` (required); the
/// claims that restrict a token; `act`. Refuses with the code of the first
/// check that failed.
pub(crate) async fn verify(
    token: &str,
    jwks: &RemoteJwks,
    shown: &str,
    policy: &Policy,
    now: i64,
) -> Result<Verified, ExchangeError> {
    let provider = policy.provider.as_str();
    let parsed = envelope(token, policy)?;
    let claims = &parsed.claims;
    match claims.map.get("iss") {
        None => {
            return refuse(
                ErrorCode::JwtMissingClaim,
                format!("the {provider} token has no iss claim"),
            );
        }
        Some(iss) if iss.as_str() == Some(policy.issuer.as_str()) => {}
        Some(iss) => {
            let hint = policy
                .issuer_hints
                .iter()
                .find(|(other, _)| iss.as_str() == Some(other.as_str()))
                .map(|(_, hint)| hint);
            return refuse(
                ErrorCode::JwtUnknownIssuer,
                hinted(
                    format!(
                        "the token's iss is {}, not {}: it was issued by another issuer, not the \
                         configured {provider} instance, and is not exchanged. Change the \
                         preset's options only if this service's configuration is the mistake \
                         (the comparison is exact, trailing slash included)",
                        quote(Some(iss)),
                        json_string(&policy.issuer)
                    ),
                    hint,
                ),
            );
        }
    }
    let snapshot = jwks
        .current()
        .await
        .map_err(|error| key_set_error(&error, shown))?;
    let empty = ClassicalKeys { keys: Vec::new() };
    let keys = snapshot.classical.as_deref().unwrap_or(&empty);
    let mut fresh = None;
    if matches!(select(keys, &parsed), Selected::None) {
        // The provider may have rotated its key: ask for the set again, at
        // most once per cool-down. A failed refetch leaves the key unknown.
        if let Ok(newer) = jwks.refresh(snapshot.generation).await {
            if newer.generation != snapshot.generation {
                fresh = Some(newer);
            }
        }
    }
    let keys = fresh
        .as_ref()
        .and_then(|newer| newer.classical.as_deref())
        .unwrap_or(keys);
    let key = match select(keys, &parsed) {
        Selected::Key(key) => key,
        Selected::Ambiguous => {
            return refuse(
                ErrorCode::JwtAmbiguousKey,
                format!(
                    "the {provider} token has no kid and the provider publishes several {} keys; \
                     tokens must name their key",
                    name(parsed.algorithm)
                ),
            );
        }
        Selected::None => {
            let kid = parsed
                .kid
                .as_ref()
                .map(|kid| format!("with kid {} ", quote(Some(&Value::String(kid.clone())))))
                .unwrap_or_default();
            return refuse(
                ErrorCode::JwtKeyNotFound,
                format!(
                    "no {} key {kid}in the {provider} JWK Set (refetched at most once per \
                     cool-down); the token was not signed by a current key of the configured \
                     provider",
                    name(parsed.algorithm)
                ),
            );
        }
    };
    let problem = if parsed.signature.len() == key.signature_len {
        key.key
            .verify(parsed.signing_input.as_bytes(), &parsed.signature)
            .err()
            .map(|_| "does not verify")
    } else {
        Some("has the wrong length")
    };
    if let Some(problem) = problem {
        let kid = key
            .kid
            .as_ref()
            .map(|kid| quote(Some(&Value::String(kid.clone()))))
            .unwrap_or_default();
        return refuse(
            ErrorCode::JwtSignatureInvalid,
            format!(
                "the {provider} token's {} signature {problem} with the provider's key {kid}: it \
                 was altered or forged",
                name(parsed.algorithm)
            ),
        );
    }
    let exp = time(claims, "exp", provider)?;
    let nbf = time(claims, "nbf", provider)?;
    let iat = time(claims, "iat", provider)?;
    let leeway = policy.clock_tolerance;
    let Some(exp) = exp else {
        return refuse(
            ErrorCode::JwtMissingClaim,
            format!("the {provider} token has no exp claim; tokens without an expiry are refused"),
        );
    };
    if now.saturating_sub(leeway) >= exp.ceil {
        return refuse(
            ErrorCode::JwtExpired,
            format!(
                "the {provider} token expired at {} (now {now}, tolerance {leeway} s); the client \
                 must get a fresh token from {provider}",
                exp.floor
            ),
        );
    }
    if let Some(nbf) = nbf {
        if now.saturating_add(leeway) < nbf.ceil {
            return refuse(
                ErrorCode::JwtNotYetValid,
                format!(
                    "the {provider} token is not valid before {} (now {now}); check the clocks",
                    nbf.floor
                ),
            );
        }
    }
    if let Some(iat) = iat {
        if now.saturating_add(leeway) < iat.ceil {
            return refuse(
                ErrorCode::JwtIssuedInFuture,
                format!(
                    "the {provider} token was issued at {}, in the future (now {now}); check the \
                     clocks",
                    iat.floor
                ),
            );
        }
    }
    for past in &policy.past_times {
        let Some(at) = time(claims, &past.claim, provider)? else {
            return refuse(ErrorCode::JwtMissingClaim, past.missing.clone());
        };
        if now.saturating_add(leeway) < at.ceil {
            return refuse(
                ErrorCode::JwtIssuedInFuture,
                format!(
                    "the {provider} token's {} is {}, in the future (now {now}, tolerance {leeway} \
                     s); check the clocks",
                    past.claim, at.floor
                ),
            );
        }
    }
    check_audience(&claims.map, policy)?;
    let subject = match claims.map.get("sub") {
        None => {
            return refuse(
                ErrorCode::JwtMissingClaim,
                format!("the {provider} token has no sub claim, so it names no one"),
            );
        }
        Some(Value::String(sub)) if !sub.is_empty() && js_length(sub) <= MAX_SUBJECT_LENGTH => {
            sub.clone()
        }
        Some(_) => {
            return refuse(
                ErrorCode::JwtInvalidClaim,
                format!(
                    "the {provider} token's sub must be a string of 1 to {MAX_SUBJECT_LENGTH} \
                     characters"
                ),
            );
        }
    };
    check_restrictions(&claims.map, provider)?;
    let actor = actor_of(&claims.map, provider)?;
    Ok(Verified {
        claims: parsed.claims.map,
        algorithm: parsed.algorithm,
        subject,
        expires_at: exp,
        actor,
        signing_input: parsed.signing_input,
        numbers: parsed.claims.numbers,
    })
}

/// Refuses the claims whose action in [`RESTRICTING_CLAIMS`](super::RESTRICTING_CLAIMS)
/// is "refused".
fn check_restrictions(claims: &Map<String, Value>, provider: &str) -> Result<(), ExchangeError> {
    if claims.contains_key("cnf") {
        return refuse(
            ErrorCode::ExchangeTokenKind,
            format!(
                "the {provider} token is sender-constrained (cnf: bound to a DPoP or mutual-TLS \
                 key its holder must prove). The exchange cannot check that proof, so it will not \
                 turn the token into an unbound bearer token"
            ),
        );
    }
    if claims.contains_key("authorization_details") {
        return refuse(
            ErrorCode::ExchangeTokenKind,
            format!(
                "the {provider} token carries authorization_details (RFC 9396), which restrict \
                 its use in a way the exchange cannot carry or enforce"
            ),
        );
    }
    for member in ["nonce", "at_hash", "c_hash", "s_hash"] {
        if claims.contains_key(member) {
            return refuse(
                ErrorCode::ExchangeTokenKind,
                format!(
                    "the {provider} token has {member}, which only ID tokens carry: ID tokens \
                     identify a user to a client and are never exchanged; send an access token"
                ),
            );
        }
    }
    Ok(())
}

/// The validated current actor of an `act` claim (RFC 8693, Section 4.1):
/// its `sub`, and nothing else.
fn actor_of(claims: &Map<String, Value>, provider: &str) -> Result<Option<String>, ExchangeError> {
    let Some(act) = claims.get("act") else {
        return Ok(None);
    };
    match act.get("sub") {
        Some(Value::String(sub))
            if act.is_object() && !sub.is_empty() && js_length(sub) <= MAX_SUBJECT_LENGTH =>
        {
            Ok(Some(sub.clone()))
        }
        _ => refuse(
            ErrorCode::JwtInvalidClaim,
            format!(
                "the {provider} token's act claim must be an object whose sub (the acting party) \
                 is a string of 1 to {MAX_SUBJECT_LENGTH} characters"
            ),
        ),
    }
}

fn check_audience(claims: &Map<String, Value>, policy: &Policy) -> Result<(), ExchangeError> {
    let provider = &policy.provider;
    let rule = &policy.audience;
    let claim = rule.claim.name();
    let Some(value) = claims.get(claim) else {
        return refuse(
            ErrorCode::JwtMissingClaim,
            hinted(
                match rule.claim {
                    AudienceClaim::Azp => format!(
                        "the {provider} token has no azp claim (the origin that requested it), so \
                         it cannot be matched against authorizedParties; tokens without one are \
                         refused"
                    ),
                    AudienceClaim::ClientId => format!(
                        "the {provider} token has no client_id claim (the client it was issued \
                         to), so it cannot be matched against the configured client IDs"
                    ),
                    AudienceClaim::Aud => format!(
                        "the {provider} token has no aud claim; it is not an access token for an \
                         API"
                    ),
                },
                rule.missing_hint.as_ref(),
            ),
        );
    };
    let values: Vec<&str> = match value {
        Value::String(one) => vec![one.as_str()],
        Value::Array(many)
            if rule.claim == AudienceClaim::Aud
                && !many.is_empty()
                && many.len() <= MAX_AUDIENCES
                && many.iter().all(Value::is_string) =>
        {
            many.iter().filter_map(Value::as_str).collect()
        }
        _ => {
            return refuse(
                ErrorCode::JwtInvalidClaim,
                format!(
                    "the {provider} token's {claim} must be {}",
                    if rule.claim == AudienceClaim::Aud {
                        format!("a string or an array of 1 to {MAX_AUDIENCES} strings")
                    } else {
                        "a string".to_owned()
                    }
                ),
            );
        }
    };
    if values.iter().any(|v| rule.values.iter().any(|w| w == v)) {
        return Ok(());
    }
    let show = |v: &&str| quote(Some(&Value::String((*v).to_owned())));
    let configured = || {
        rule.values
            .iter()
            .map(|v| json_string(v))
            .collect::<Vec<_>>()
            .join(" or ")
    };
    refuse(
        ErrorCode::JwtAudienceMismatch,
        hinted(
            match rule.claim {
                AudienceClaim::Azp => format!(
                    "the {provider} token's azp {} is not in authorizedParties: it was requested \
                     by another origin",
                    values.first().map(show).unwrap_or_default()
                ),
                AudienceClaim::ClientId => format!(
                    "the {provider} token was issued to the client {}, not {}: it belongs to \
                     another app; the client must send a token issued to yours. Change the \
                     preset's client ID only if this service's configuration is the mistake",
                    values.first().map(show).unwrap_or_default(),
                    configured()
                ),
                AudienceClaim::Aud => format!(
                    "the {provider} token is for {}, not {}: it was issued for another API (or it \
                     is an ID token, whose aud is a client ID); the client must send a token for \
                     your API. Change the preset's audience only if this service's configuration \
                     is the mistake",
                    values
                        .iter()
                        .take(3)
                        .map(show)
                        .collect::<Vec<_>>()
                        .join(", "),
                    configured()
                ),
            },
            rule.mismatch_hint.as_ref(),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        ED25519_SMALL_ORDER_Y, ed25519_key_problem, le_hex, media_type, parse_object, time,
    };

    #[test]
    fn small_order_and_non_canonical_ed25519_keys_are_refused() {
        let small_order = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        ];
        let non_canonical = [
            "0100000000000000000000000000000000000000000000000000000000000080",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for hex in small_order.iter().chain(&non_canonical) {
            let mut bytes = [0u8; 64];
            bytes.copy_from_slice(hex.as_bytes());
            let x = le_hex(&bytes);
            let problem = ed25519_key_problem(&x).unwrap_or_default();
            assert!(
                problem.contains("small order") || problem.contains("non-canonical"),
                "{hex}"
            );
        }
        assert_eq!(ED25519_SMALL_ORDER_Y.len(), 5);
        // RFC 8037, Appendix A.2: a real key.
        let mut rfc = [0u8; 64];
        rfc.copy_from_slice(b"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert!(ed25519_key_problem(&le_hex(&rfc)).is_none());
    }

    #[test]
    fn time_claims_are_compared_from_their_decimal_text() {
        let time_of = |json: &str| {
            let claims = parse_object(json).expect("object");
            time(&claims, "exp", "OIDC").map(|time| time.map(|time| (time.floor, time.ceil)))
        };
        let accepted = [
            (r#"{"exp":1767225600}"#, (1_767_225_600, 1_767_225_600)),
            (r#"{"exp":1767225600.5}"#, (1_767_225_600, 1_767_225_601)),
            (
                r#"{"exp":1767225600.123456}"#,
                (1_767_225_600, 1_767_225_601),
            ),
            (r#"{"exp":1.7672256005e9}"#, (1_767_225_600, 1_767_225_601)),
            (r#"{"exp":-0}"#, (0, 0)),
            (
                r#"{"exp":9007199254740993}"#,
                (9_007_199_254_740_993, 9_007_199_254_740_993),
            ),
            (r#"{"exp":1e300}"#, (i64::MAX, i64::MAX)),
        ];
        for (json, expected) in accepted {
            let outcome = time_of(json).unwrap_or_else(|error| panic!("{json}: {error}"));
            assert_eq!(outcome, Some(expected), "{json}");
        }
        // Where the double JavaScript reads could round to another second,
        // or is not finite (from 10^308 here), the claim is refused.
        for json in [
            r#"{"exp":1767225600.1234567}"#,
            r#"{"exp":5000000000.5}"#,
            r#"{"exp":1e-400}"#,
            r#"{"exp":1e308}"#,
            r#"{"exp":1e400}"#,
        ] {
            let error = time_of(json).expect_err(json);
            assert_eq!(error.code(), super::ErrorCode::JwtInvalidClaim, "{json}");
        }
        assert_eq!(time_of(r#"{"nbf":1}"#).expect("absent"), None);
    }

    #[test]
    fn media_types_compare_without_case_or_prefix() {
        assert_eq!(media_type("application/AT+JWT"), "at+jwt");
        assert_eq!(media_type("JWT"), "jwt");
    }
}
