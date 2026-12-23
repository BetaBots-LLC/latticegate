//! The check of a fetched JWK Set document, for the Python cache
//! (`latticegate.jwks`): the rules of `latticegate-tower`'s `RemoteJwks`
//! and of the npm package's, with the strict parse and the per-key checks
//! of `latticegate-jose`.

use latticegate_jose::{JwkSet, VerifyingKey};
use pyo3::prelude::*;
use serde_json::Value;

use crate::error::{BindingError, truncate};
use crate::keys::{SECRET_MEMBERS, repeated_kid};

fn invalid(shown: &str, why: impl AsRef<str>) -> BindingError {
    BindingError::new(
        "ERR_JWKS_INVALID",
        "unavailable",
        format!("the JWK Set at {shown} {}", why.as_ref()),
    )
}

/// Checks a fetched JWK Set document and returns its usable keys as a JWK
/// Set (JSON text): UTF-8 JSON with a `keys` array (duplicate member names
/// refused), at most `max_keys` entries, no private or symmetric key
/// material anywhere (the whole set is refused), no two usable keys with
/// one `kid` (whatever their algorithms), and at least one ML-DSA key; keys of other algorithms are
/// skipped. `shown` is the URL as messages show it.
#[pyfunction]
pub(crate) fn parse_jwk_set(body: &[u8], max_keys: usize, shown: &str) -> PyResult<String> {
    let text = core::str::from_utf8(body).map_err(|_| invalid(shown, "is not UTF-8"))?;
    let document: Value = serde_json::from_str(text).map_err(|_| {
        invalid(
            shown,
            "is not JSON; check that the URL is the issuer's jwks_uri",
        )
    })?;
    let Some(keys) = document.get("keys").and_then(Value::as_array) else {
        return Err(invalid(
            shown,
            "has no \"keys\" array (RFC 7517, Section 5); check that the URL is the issuer's jwks_uri",
        )
        .into());
    };
    if keys.len() > max_keys {
        return Err(invalid(
            shown,
            format!(
                "has {} keys, more than the {max_keys} accepted; the issuer must publish fewer \
                 (retire keys whose tokens have expired)",
                keys.len()
            ),
        )
        .into());
    }
    for (index, key) in keys.iter().enumerate() {
        let Some(key) = key.as_object() else { continue };
        if let Some(member) = SECRET_MEMBERS.iter().find(|name| key.contains_key(**name)) {
            return Err(invalid(
                shown,
                format!(
                    "contains private or symmetric key material (keys[{index}], {member}). The \
                     issuer is publishing a secret: treat that key as compromised and have it \
                     replaced. The whole set is refused"
                ),
            )
            .into());
        }
    }
    // The strict parse (duplicate members anywhere are refused) and the
    // per-key checks are latticegate-jose's.
    let set = JwkSet::from_json(text).map_err(|error| {
        invalid(
            shown,
            format!(
                "is not a usable JWK Set ({}); check that the URL is the issuer's jwks_uri",
                BindingError::from(error).message
            ),
        )
    })?;
    let usable: Vec<VerifyingKey> = set.post_quantum_keys().cloned().collect();
    if let Some(index) = repeated_kid(&usable) {
        return Err(invalid(
            shown,
            format!(
                "has two keys with the kid \"{}\"; a key ID must name one key, so the issuer must \
                 publish each key under its own kid",
                truncate(usable[index].kid())
            ),
        )
        .into());
    }
    if usable.is_empty() {
        return Err(invalid(
            shown,
            format!(
                "has no usable ML-DSA signing key ({}); latticegate verifies post-quantum tokens \
                 only, so the issuer must publish its ML-DSA public key there",
                if keys.is_empty() {
                    "it is empty".to_owned()
                } else {
                    format!(
                        "{} keys skipped",
                        set.skipped().len() + set.classical_key_count()
                    )
                }
            ),
        )
        .into());
    }
    Ok(usable
        .into_iter()
        .fold(JwkSet::new(), JwkSet::with_key)
        .to_json())
}
