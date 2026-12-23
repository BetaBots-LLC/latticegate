//! AKP JWKs (RFC 9964): the private key type, public JWKs, thumbprints and
//! JWK Sets, all through `latticegate-jose`.

use latticegate_jose::{Algorithm, JwkSet, SigningKey, VerifyingKey};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyString};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{BindingError, truncate};

/// Members whose presence marks a JWK as private or symmetric (RFC 7518,
/// Section 6; RFC 9964, Section 4).
pub(crate) const SECRET_MEMBERS: [&str; 9] = ["priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// An ML-DSA algorithm by its JOSE name; classical algorithms, HMAC and
/// `none` are refused with what to use instead.
pub(crate) fn jose_algorithm(name: &str) -> Result<Algorithm, BindingError> {
    match Algorithm::from_name(name) {
        Some(alg) if alg.is_post_quantum() => Ok(alg),
        Some(alg) => Err(BindingError::new(
            "ERR_ALGORITHM_NOT_ENABLED",
            "argument",
            format!(
                "{alg} is a classical, quantum-vulnerable algorithm; the latticegate Python package \
                 signs and verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 only"
            ),
        )),
        None => {
            let lower = name.to_ascii_lowercase();
            let message = if lower == "none" || lower.starts_with("hs") {
                format!(
                    "\"{}\" is never accepted: unsigned and HMAC tokens are not post-quantum \
                     signatures; use \"ML-DSA-65\"",
                    truncate(name)
                )
            } else {
                format!(
                    "unknown JWS algorithm \"{}\"; expected \"ML-DSA-44\", \"ML-DSA-65\" or \
                     \"ML-DSA-87\" (names are exact)",
                    truncate(name)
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

pub(crate) fn parse_object(text: &str, what: &str) -> Result<Map<String, Value>, BindingError> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(BindingError::argument(format!(
            "{what} must be a JSON object"
        ))),
        Err(_) => Err(BindingError::argument(format!("{what} is not valid JSON"))),
    }
}

/// Drops a parsed JWK after zeroizing its secret member texts (best effort:
/// the JSON parser's own temporary copies are out of reach).
pub(crate) fn scrub(mut map: Map<String, Value>) {
    for name in SECRET_MEMBERS {
        if let Some(Value::String(text)) = map.remove(name) {
            drop(Zeroizing::new(text));
        }
    }
}

fn jwk_map(text: &str) -> Result<Map<String, Value>, BindingError> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(BindingError::key(
            "a JWK is a JSON object (RFC 7517, Section 4)",
        )),
    }
}

/// Imports a public JWK; a JWK with private material is refused. The text
/// goes to `latticegate-jose` as it was given: a `serde_json::Value` keeps
/// the last of two members of one name, where the strict parse refuses them.
pub(crate) fn verifying_key(text: &str) -> Result<VerifyingKey, BindingError> {
    let map = jwk_map(text)?;
    if SECRET_MEMBERS.iter().any(|name| map.contains_key(*name)) {
        scrub(map);
        return Err(BindingError::key(
            "this JWK contains a private key; verifiers take the public JWK only \
             (latticegate.jwk.to_public returns it), so that private keys never reach the \
             services that verify",
        ));
    }
    Ok(VerifyingKey::from_jwk(text)?)
}

/// The index of the first key whose `kid` an earlier key has. In a set that
/// is published or fetched, a key ID must name one key, whatever the
/// algorithms: the rule of the npm package's and the Go module's remote sets.
pub(crate) fn repeated_kid(keys: &[VerifyingKey]) -> Option<usize> {
    (1..keys.len()).find(|&index| {
        keys[..index]
            .iter()
            .any(|earlier| earlier.kid() == keys[index].kid())
    })
}

fn signing_key(text: &str) -> Result<SigningKey, BindingError> {
    if let Ok(map) = jwk_map(text) {
        let private = map.contains_key("priv");
        scrub(map);
        if !private {
            return Err(BindingError::key(
                "this is a public JWK (no priv member); signing needs the private JWK that \
                 latticegate.jwk.generate() makes",
            ));
        }
    }
    Ok(SigningKey::from_jwk(text)?)
}

/// An ML-DSA private key as an AKP JWK, held in Rust memory and zeroized
/// when collected. It never shows its seed: not in `repr` or `str`, not
/// through pickling or copying, which it refuses. `export_private_jwk()` is
/// the one way to get the private JWK out, for a secret store.
#[pyclass(frozen, module = "latticegate.jwk", name = "PrivateJwk")]
pub(crate) struct PrivateJwk {
    pub(crate) key: SigningKey,
}

impl PrivateJwk {
    /// The key again, for an issuer that takes ownership of one.
    pub(crate) fn duplicate(&self) -> Result<SigningKey, BindingError> {
        Ok(SigningKey::from_jwk(&self.key.to_jwk())?)
    }
}

fn refuse_copy(what: &str) -> PyErr {
    BindingError::argument(format!(
        "a PrivateJwk cannot be {what}: it holds a private key, which must not be written to \
         caches, queues or files by accident. Pass the object itself, or store \
         key.export_private_jwk() in your secret manager and load it with \
         latticegate.jwk.load_private"
    ))
    .into()
}

#[pymethods]
impl PrivateJwk {
    /// A new key of `algorithm` (`"ML-DSA-44"`, `"ML-DSA-65"` or `"ML-DSA-87"`).
    #[staticmethod]
    fn generate(py: Python<'_>, algorithm: &str) -> PyResult<Self> {
        let alg = jose_algorithm(algorithm)?;
        let key = py
            .detach(|| SigningKey::generate(alg))
            .map_err(BindingError::from)?;
        Ok(Self { key })
    }

    /// The private JWK in `text`, with every check of RFC 9964 (its `pub`
    /// must be the public key of its seed).
    #[staticmethod]
    fn load(text: &str) -> PyResult<Self> {
        Ok(Self {
            key: signing_key(text)?,
        })
    }

    /// The algorithm, for example `"ML-DSA-65"`.
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.key.algorithm().name()
    }

    /// The key ID: the JWK's `kid`, or its RFC 9964 thumbprint.
    #[getter]
    fn kid(&self) -> String {
        self.key.kid().to_owned()
    }

    /// The public JWK, as JSON text.
    fn public_jwk(&self) -> String {
        self.key.verifying_key().to_jwk()
    }

    /// The RFC 9964 thumbprint of the key.
    fn thumbprint(&self) -> String {
        self.key.verifying_key().thumbprint()
    }

    /// The private JWK as JSON text: it holds the seed. The Python string is
    /// made straight from the zeroizing buffer, which is wiped when this
    /// returns; the string itself is Python's and cannot be wiped.
    fn export_private_jwk<'py>(&self, py: Python<'py>) -> Bound<'py, PyString> {
        let jwk = self.key.to_jwk();
        PyString::new(py, jwk.as_str())
    }

    fn __repr__(&self) -> String {
        format!(
            "PrivateJwk(algorithm={:?}, kid={:?})",
            self.key.algorithm().name(),
            self.key.kid()
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }

    fn __reduce__(&self) -> PyResult<()> {
        Err(refuse_copy("pickled"))
    }

    fn __reduce_ex__(&self, _protocol: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(refuse_copy("pickled"))
    }

    fn __getstate__(&self) -> PyResult<()> {
        Err(refuse_copy("pickled"))
    }

    fn __copy__(&self) -> PyResult<()> {
        Err(refuse_copy("copied"))
    }

    fn __deepcopy__(&self, _memo: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(refuse_copy("copied"))
    }
}

/// A public JWK checked and written back: `(json, algorithm, kid, thumbprint)`.
#[pyfunction]
pub(crate) fn public_jwk(text: &str) -> PyResult<(String, &'static str, String, String)> {
    let key = verifying_key(text)?;
    Ok((
        key.to_jwk(),
        key.algorithm().name(),
        key.kid().to_owned(),
        key.thumbprint(),
    ))
}

/// The RFC 9964 thumbprint of a public or private AKP JWK.
#[pyfunction]
pub(crate) fn thumbprint(text: &str) -> PyResult<String> {
    let map = jwk_map(text)?;
    let private = map.contains_key("priv");
    scrub(map);
    if private {
        Ok(signing_key(text)?.verifying_key().thumbprint())
    } else {
        Ok(verifying_key(text)?.thumbprint())
    }
}

/// A JWK Set document (`{"keys":[...]}`) from public JWKs (JSON texts).
/// Each key is validated; private keys and two keys with one `kid` are
/// refused.
#[pyfunction]
pub(crate) fn key_set(keys: Vec<String>) -> PyResult<String> {
    let mut checked: Vec<VerifyingKey> = Vec::with_capacity(keys.len());
    for (index, text) in keys.iter().enumerate() {
        let key = verifying_key(text).map_err(|mut error| {
            error.message = format!("keys[{index}]: {}", error.message);
            error
        })?;
        checked.push(key);
    }
    if let Some(index) = repeated_kid(&checked) {
        return Err(BindingError::argument(format!(
            "keys[{index}] has the kid \"{}\" of another key; a key ID must name one key: leave \
             the kid out (the thumbprint is then used) or give each key its own",
            truncate(checked[index].kid())
        ))
        .into());
    }
    Ok(checked
        .into_iter()
        .fold(JwkSet::new(), JwkSet::with_key)
        .to_json())
}

/// The keys a verifier trusts: one public JWK, a JWK Set, or a JSON array of
/// public JWKs. Duplicate member names are refused in every form. Whether
/// two of the keys may share a `kid` is the verifier's rule (one key of each
/// algorithm, as in `latticegate-jose`), not this function's.
pub(crate) fn trusted_keys(text: &str) -> Result<Vec<VerifyingKey>, BindingError> {
    let value: Value = serde_json::from_str(text).map_err(|_| {
        BindingError::configuration(
            "the keys are not valid JSON; pass a public JWK, a list of them or a JWK Set",
        )
    })?;
    match value {
        Value::Object(map) if map.contains_key("keys") => {
            if let Some(Value::Array(entries)) = map.get("keys") {
                for (index, entry) in entries.iter().enumerate() {
                    if let Value::Object(key) = entry {
                        if SECRET_MEMBERS.iter().any(|name| key.contains_key(*name)) {
                            return Err(BindingError::configuration(format!(
                                "keys[{index}] of the JWK Set contains private key material; \
                                 verifiers take public keys only: pass \
                                 latticegate.jwk.to_public(key)"
                            )));
                        }
                    }
                }
            }
            scrub(map);
            let set = JwkSet::from_json(text)?;
            let keys: Vec<VerifyingKey> = set.post_quantum_keys().cloned().collect();
            if keys.is_empty() {
                return Err(BindingError::key(
                    "the JWK Set has no usable ML-DSA key; the issuer must publish its ML-DSA \
                     public key (RFC 9964)",
                ));
            }
            Ok(keys)
        }
        Value::Object(map) => {
            scrub(map);
            Ok(vec![verifying_key(text)?])
        }
        Value::Array(entries) => {
            if entries.is_empty() {
                return Err(BindingError::configuration(
                    "the list of keys is empty; pass the issuer's public JWKs",
                ));
            }
            // The same entries as they were written, for the strict parse.
            let texts: Vec<&RawValue> = serde_json::from_str(text).map_err(|_| {
                BindingError::configuration(
                    "the keys are not valid JSON; pass a public JWK, a list of them or a JWK Set",
                )
            })?;
            entries
                .into_iter()
                .zip(texts)
                .enumerate()
                .map(|(index, (entry, text))| match entry {
                    Value::Object(map) => {
                        scrub(map);
                        verifying_key(text.get()).map_err(|mut error| {
                            error.message = format!("keys[{index}]: {}", error.message);
                            error
                        })
                    }
                    _ => Err(BindingError::configuration(format!(
                        "keys[{index}] is not a JWK object; pass public JWKs, as \
                         latticegate.jwk.to_public(key) returns them"
                    ))),
                })
                .collect()
        }
        _ => Err(BindingError::configuration(
            "the keys must be a public JWK, a list of public JWKs, or a JWK Set",
        )),
    }
}
