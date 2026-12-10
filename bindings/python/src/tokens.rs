//! `jwt.sign` and `jwt.verify` over `latticegate-jose`. The Python side
//! passes JSON text and receives JSON text; the options are checked here in
//! the vocabulary of the Python API. The GIL is released while a signature
//! is made or checked.

use base64ct::{Base64UrlUnpadded, Encoding};
use latticegate_jose::jws::Header;
use latticegate_jose::{
    FixedClock, Issuer, MAX_LEEWAY_SECS, TEST_TOKEN_CLAIM, Verifier, VerifyingKey,
};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{BindingError, truncate};
use crate::keys::{PrivateJwk, jose_algorithm, parse_object, trusted_keys};

/// Default lifetime of a token whose claims have no `exp`: five minutes.
const DEFAULT_EXPIRES_IN_SECS: i64 = latticegate_jose::DEFAULT_LIFETIME_SECS;

/// Largest `expires_in` accepted: 24 hours.
const MAX_EXPIRES_IN_SECS: i64 = 86_400;

fn integer_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, BindingError> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or_else(|| {
            BindingError::argument(format!(
                "the {name} claim must be an integer number of seconds since 1970-01-01 \
                 (NumericDate, RFC 7519, Section 2), not milliseconds, a float or a string"
            ))
        }),
    }
}

fn check_claim_types(claims: &Map<String, Value>) -> Result<(), BindingError> {
    for name in ["iss", "sub", "jti"] {
        if claims.get(name).is_some_and(|value| !value.is_string()) {
            return Err(BindingError::argument(format!(
                "the {name} claim must be a string"
            )));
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
                "the aud claim must be a string or a non-empty list of strings",
            ));
        }
    }
    for name in ["exp", "nbf", "iat"] {
        if integer_claim(claims, name)?.is_some_and(|v| v > 99_999_999_999) {
            return Err(BindingError::argument(format!(
                "the {name} claim looks like milliseconds; JWT times are seconds since 1970-01-01 \
                 (use int(time.time()))"
            )));
        }
    }
    Ok(())
}

/// Signs `claims_json` as a JWT with hedged ML-DSA: header
/// `{"alg","kid","typ":"JWT"}` (or `typ`); `iat` (now) and `exp` (`iat` plus
/// `expires_in`, default 300 s, at most 86,400 s) unless the claims set `exp`.
#[pyfunction]
#[pyo3(signature = (key, claims_json, now, expires_in=None, typ=None))]
pub(crate) fn jwt_sign(
    py: Python<'_>,
    key: &PrivateJwk,
    claims_json: &str,
    now: i64,
    expires_in: Option<i64>,
    typ: Option<String>,
) -> PyResult<String> {
    let mut claims = parse_object(claims_json, "the claims")?;
    check_claim_types(&claims)?;
    if claims.contains_key("exp") {
        if expires_in.is_some() {
            return Err(BindingError::argument(
                "the claims set exp and expires_in is given; use one of them",
            )
            .into());
        }
    } else {
        let lifetime = expires_in.unwrap_or(DEFAULT_EXPIRES_IN_SECS);
        if !(1..=MAX_EXPIRES_IN_SECS).contains(&lifetime) {
            return Err(BindingError::argument(format!(
                "expires_in is {lifetime}; it is in seconds and must be between 1 and \
                 {MAX_EXPIRES_IN_SECS} (24 hours). Keep tokens short-lived and use refresh tokens \
                 for long sessions, or set exp in the claims yourself"
            ))
            .into());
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
            return Err(
                BindingError::argument("type must not be empty; leave it out for \"JWT\"").into(),
            );
        }
        header = header.with_type(typ);
    }
    let signer = &key.key;
    py.detach(|| signer.sign_jwt_with_header(&header, &claims))
        .map_err(|error| BindingError::from(error).into())
}

/// What `jwt_verify` returns: `(claims_json, header_json, algorithm,
/// post_quantum, issuer, key_id)`.
type VerifiedParts = (String, String, &'static str, bool, String, Option<String>);

/// Verifies a JWT with every check of `latticegate_jose::Verifier`, in its
/// order: length, compact form, header (`alg` allow-list, `crit`, `b64`,
/// `typ`), claims JSON, issuer, key selection, signature, `exp`, `nbf`,
/// `iat`, `aud`; then the test-token marker, refused unless
/// `accept_test_tokens` (keys made by `latticegate.testing`).
#[pyfunction]
#[pyo3(signature = (token, keys_json, algorithms, issuer, audience, any_audience, clock_tolerance, max_token_length, typ, now, accept_test_tokens))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn jwt_verify(
    py: Python<'_>,
    token: String,
    keys_json: &str,
    algorithms: Vec<String>,
    issuer: String,
    audience: Vec<String>,
    any_audience: bool,
    clock_tolerance: Option<i64>,
    max_token_length: Option<usize>,
    typ: Option<String>,
    now: i64,
    accept_test_tokens: bool,
) -> PyResult<VerifiedParts> {
    let algorithms = algorithms
        .iter()
        .map(|name| jose_algorithm(name))
        .collect::<Result<Vec<_>, _>>()?;
    if algorithms.is_empty() {
        return Err(BindingError::configuration(
            "algorithms is required and has no default: name the algorithms you accept, for \
             example algorithms=[\"ML-DSA-65\"]",
        )
        .into());
    }
    if issuer.is_empty() {
        return Err(BindingError::configuration(
            "issuer is required: the iss your identity provider puts in its tokens, for example \
             issuer=\"https://id.example.com\"",
        )
        .into());
    }
    if audience.is_empty() && !any_audience {
        return Err(BindingError::configuration(
            "audience is required: the aud value that names this service, so that tokens issued \
             for other services are refused (RFC 8725, Section 3.9). Only if the issuer issues \
             tokens for this service alone, pass any_audience=True instead",
        )
        .into());
    }
    if !audience.is_empty() && any_audience {
        return Err(BindingError::configuration(
            "both audience and any_audience=True are given; name the audience",
        )
        .into());
    }
    if audience.iter().any(String::is_empty) {
        return Err(BindingError::configuration("audience values must not be empty").into());
    }
    let leeway = clock_tolerance.unwrap_or(latticegate_jose::DEFAULT_LEEWAY_SECS);
    if !(0..=MAX_LEEWAY_SECS).contains(&leeway) {
        return Err(BindingError::configuration(format!(
            "clock_tolerance is {leeway}; it is in seconds (not milliseconds), covers clock skew \
             only, and must be between 0 and {MAX_LEEWAY_SECS}"
        ))
        .into());
    }
    let max_len = max_token_length.unwrap_or(latticegate_jose::jws::DEFAULT_MAX_TOKEN_LEN);
    if max_len == 0 {
        return Err(BindingError::configuration(
            "max_token_length must be a positive number of bytes",
        )
        .into());
    }
    let keys = trusted_keys(keys_json)?;
    let usable: Vec<&VerifyingKey> = keys
        .iter()
        .filter(|key| algorithms.contains(&key.algorithm()))
        .collect();
    if usable.is_empty() {
        let found: Vec<&str> = keys.iter().map(|key| key.algorithm().name()).collect();
        return Err(BindingError::configuration(format!(
            "none of the keys is for an allowed algorithm: the keys are for {}, algorithms allows \
             {}; pass the issuer's keys of an allowed algorithm (the issuer must sign with one). \
             Add the keys' algorithm to algorithms only if this service's configuration is the \
             mistake",
            found.join(", "),
            algorithms
                .iter()
                .map(|alg| alg.name())
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .into());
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
            ))
            .into());
        }
    }
    let mut trusted = Issuer::new(issuer);
    for key in keys {
        trusted = trusted.key(key);
    }
    let mut builder = Verifier::builder()
        .allow(&algorithms)
        .issuer(trusted)
        .leeway(leeway)
        .clock(FixedClock(now))
        .max_token_len(max_len);
    if any_audience {
        builder = builder.any_audience();
    }
    for name in audience {
        builder = builder.audience(name);
    }
    if let Some(typ) = typ {
        if typ.is_empty() {
            return Err(BindingError::configuration("typ must not be empty").into());
        }
        builder = builder.require_type(typ);
    }
    let verifier = builder.build().map_err(BindingError::from)?;
    let verified = py
        .detach(|| verifier.verify_as::<Map<String, Value>>(&token))
        .map_err(BindingError::from)?;
    // After every other check, so that only a token a trusted key really
    // signed is reported as a test token.
    if verified.claims.contains_key(TEST_TOKEN_CLAIM) && !accept_test_tokens {
        return Err(BindingError::new(
            "ERR_JWT_TEST_TOKEN",
            "policy",
            format!(
                "the token carries {TEST_TOKEN_CLAIM}: a test issuer (latticegate.testing) made it, \
                 and a test token reached a real verifier, which never accepts one. A test issuer \
                 is wired into code that verifies real requests, or its key is trusted there: \
                 remove it. In tests, build the verifier from the test issuer's \
                 authenticator_options()"
            ),
        )
        .into());
    }
    // The header was parsed and checked by the verifier; decode the
    // (canonical, verified) first part again to hand all of it back.
    let header = token
        .split('.')
        .next()
        .and_then(|part| Base64UrlUnpadded::decode_vec(part).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or(Value::Null);
    Ok((
        Value::Object(verified.claims).to_string(),
        header.to_string(),
        verified.algorithm.name(),
        verified.post_quantum,
        verified.issuer,
        verified.key_id,
    ))
}

/// Hedged ML-DSA with the empty context over `data` with `key`, as RFC 9964,
/// Section 5 signs a JWS signing input. Not part of the public API: the test
/// helpers use it to make tokens with any header (as a forger would), and
/// `interop/python` to make the signed mutations of the token interop.
#[pyfunction]
pub(crate) fn sign_signing_input<'py>(
    py: Python<'py>,
    key: &PrivateJwk,
    data: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    use latticegate_mldsa::{SystemRandom, mldsa44, mldsa65, mldsa87};
    let jwk = key.key.to_jwk();
    let map = parse_object(&jwk, "the private JWK")?;
    let decoded = match map.get("priv") {
        Some(Value::String(text)) => {
            let text = Zeroizing::new(text.clone());
            Base64UrlUnpadded::decode_vec(&text)
                .map(Zeroizing::new)
                .ok()
        }
        _ => None,
    };
    // Wiped on every path, before any error is returned.
    crate::keys::scrub(map);
    let seed: Zeroizing<[u8; 32]> =
        match decoded.as_deref().map(|bytes| bytes.as_slice().try_into()) {
            Some(Ok(seed)) => Zeroizing::new(seed),
            _ => return Err(BindingError::key("priv is not 32 bytes of base64url").into()),
        };
    let algorithm = key.key.algorithm().name();
    let data = data.to_vec();
    let signature = py
        .detach(|| {
            let mut rng = SystemRandom;
            match algorithm {
                "ML-DSA-44" => mldsa44::SigningKey::from_seed(&seed)
                    .sign(&mut rng, &data, b"")
                    .map(|s| s.to_vec()),
                "ML-DSA-65" => mldsa65::SigningKey::from_seed(&seed)
                    .sign(&mut rng, &data, b"")
                    .map(|s| s.to_vec()),
                _ => mldsa87::SigningKey::from_seed(&seed)
                    .sign(&mut rng, &data, b"")
                    .map(|s| s.to_vec()),
            }
        })
        .map_err(|_| {
            BindingError::new(
                "ERR_RANDOM_SOURCE",
                "random",
                "the random source failed; nothing was signed",
            )
        })?;
    Ok(PyBytes::new(py, &signature))
}
