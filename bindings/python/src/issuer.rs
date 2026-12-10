//! The access-token issuer: `latticegate_jose::AccessTokenIssuer`, whose
//! rules (the claims it owns, `sub`, `scope`, the lifetime, the size limit)
//! are the ones every kit shares.

use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, FixedClock, ISSUER_CLAIMS, IssueOptions, SigningKey,
    TEST_TOKEN_CLAIM,
};
use pyo3::prelude::*;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{BindingError, truncate};
use crate::keys::{PrivateJwk, parse_object, verifying_key};

/// Issues RFC 9068 access tokens signed with ML-DSA and publishes the keys
/// that verify them.
#[pyclass(frozen, module = "latticegate._core")]
pub(crate) struct CoreIssuer {
    inner: AccessTokenIssuer,
    /// Only for the issuers of `latticegate.testing`: the private JWK, to
    /// sign a test token at another time (an expired one).
    test_key: Option<Zeroizing<String>>,
}

fn claims_of(claims_json: &str, test: bool) -> Result<AccessClaims, BindingError> {
    let mut map = parse_object(claims_json, "the claims")?;
    for name in ISSUER_CLAIMS {
        if map.contains_key(name) {
            let why = match name {
                "iss" => {
                    "every token of this issuer has its iss; leave it out, or create another \
                          issuer for another iss"
                }
                "aud" => {
                    "every token of this issuer is for its audience; leave it out. For another \
                          API, create another issuer with the same key"
                }
                "jti" => "every token gets a fresh random jti (128 bits, base64url); leave it out",
                _ => {
                    "leave it out and use expires_in (seconds, at most 86400) for the lifetime; \
                      tokens are valid from the moment they are issued"
                }
            };
            return Err(BindingError::argument(format!(
                "claims[\"{name}\"] is set by the issuer: {why}"
            )));
        }
    }
    if map.contains_key(TEST_TOKEN_CLAIM) {
        return Err(BindingError::argument(format!(
            "claims[\"{TEST_TOKEN_CLAIM}\"] marks the tokens of a test issuer \
             (latticegate.testing), which every real verifier refuses; {}",
            if test {
                "the test issuer sets it on every token: leave it out"
            } else {
                "a real issuer never sets it: leave it out (and never copy user-editable data into it)"
            }
        )));
    }
    let sub = match map.remove("sub") {
        Some(Value::String(sub)) if !sub.is_empty() => sub,
        other => {
            let given = match other {
                None => "missing",
                Some(Value::String(_)) => "empty",
                Some(Value::Null) => "None",
                Some(Value::Array(_)) => "a list",
                Some(Value::Object(_)) => "a dict",
                Some(_) => "not a string",
            };
            return Err(BindingError::argument(format!(
                "claims[\"sub\"] is {given}; an access token names its subject (RFC 9068, Section \
                 2.2): pass a non-empty string, such as the user's ID or the calling service's \
                 name (\"service:billing\")"
            )));
        }
    };
    let mut claims = AccessClaims::new(sub);
    match map.remove("client_id") {
        None => {}
        Some(Value::String(id)) if !id.is_empty() => claims = claims.client_id(id),
        Some(_) => {
            return Err(BindingError::argument(
                "claims[\"client_id\"] must be the OAuth client's ID, a non-empty string (RFC 9068, \
                 Section 2.2); leave it out for a token that is not issued to a client",
            ));
        }
    }
    match map.remove("scope") {
        None => {}
        Some(Value::String(scope)) => claims = claims.scope(scope),
        Some(_) => {
            return Err(BindingError::argument(
                "claims[\"scope\"] must be one string of scope names separated by single spaces, \
                 such as \"orders:read orders:write\" (RFC 6749, Section 3.3)",
            ));
        }
    }
    for (name, value) in map {
        claims = claims.with(name, value);
    }
    Ok(claims)
}

/// `Error::Configuration` from signing is the caller's claims or options:
/// `ERR_INVALID_ARGUMENT`, the npm package's code for the same failures.
fn sign_error(error: latticegate_jose::Error) -> BindingError {
    match error {
        latticegate_jose::Error::Configuration(message) => BindingError::argument(message),
        other => other.into(),
    }
}

#[pymethods]
impl CoreIssuer {
    #[new]
    #[pyo3(signature = (issuer, audience, key, next_keys, previous_keys, expires_in, test=false))]
    fn new(
        issuer: String,
        audience: String,
        key: &PrivateJwk,
        next_keys: Vec<String>,
        previous_keys: Vec<String>,
        expires_in: Option<i64>,
        test: bool,
    ) -> PyResult<Self> {
        let mut builder = AccessTokenIssuer::builder()
            .issuer(issuer)
            .audience(audience)
            .key(key.duplicate()?);
        for (name, list) in [("next_keys", next_keys), ("previous_keys", previous_keys)] {
            for (index, text) in list.iter().enumerate() {
                let public = verifying_key(text).map_err(|error| {
                    BindingError::configuration(format!(
                        "{name}[{index}] is not a usable public JWK: {}",
                        error.message
                    ))
                })?;
                builder = if name == "next_keys" {
                    builder.next_key(public)
                } else {
                    builder.previous_key(public)
                };
            }
        }
        if let Some(seconds) = expires_in {
            builder = builder.expires_in(seconds);
        }
        let inner = builder.build().map_err(|error| match error {
            latticegate_jose::Error::Configuration(message) => {
                BindingError::configuration(message.replace(
                    "the key with kid",
                    "next_keys or previous_keys: the key with kid",
                ))
            }
            other => other.into(),
        })?;
        Ok(Self {
            inner,
            test_key: test.then(|| key.key.to_jwk()),
        })
    }

    /// Signs an access token for the claims (JSON text). `issued_at` is for
    /// `current_time`; `expires_in` replaces the issuer's lifetime.
    #[pyo3(signature = (claims_json, expires_in=None, issued_at=None))]
    fn sign(
        &self,
        py: Python<'_>,
        claims_json: &str,
        expires_in: Option<i64>,
        issued_at: Option<i64>,
    ) -> PyResult<String> {
        let claims = claims_of(claims_json, false)?;
        let mut options = IssueOptions::new();
        if let Some(seconds) = expires_in {
            options = options.expires_in(seconds);
        }
        if let Some(at) = issued_at {
            options = options.issued_at(at);
        }
        let issuer = &self.inner;
        py.detach(|| issuer.sign_with(&claims, &options))
            .map_err(|error| sign_error(error).into())
    }

    /// Signs a token marked as a test token (`latticegate_test_token`), for
    /// `latticegate.testing` only.
    #[pyo3(signature = (claims_json, expires_in=None, issued_at=None))]
    fn sign_test_token(
        &self,
        py: Python<'_>,
        claims_json: &str,
        expires_in: Option<i64>,
        issued_at: Option<i64>,
    ) -> PyResult<String> {
        let Some(jwk) = &self.test_key else {
            return Err(BindingError::configuration(
                "only an issuer of latticegate.testing signs test tokens",
            )
            .into());
        };
        let claims = claims_of(claims_json, true)?;
        let issuer = &self.inner;
        py.detach(|| {
            if expires_in.is_none() && issued_at.is_none() {
                return issuer.sign_test_token(&claims);
            }
            // A test token at another time or with another lifetime: the same
            // issuer, with that clock and lifetime.
            let mut builder = AccessTokenIssuer::builder()
                .issuer(issuer.issuer())
                .audience(issuer.audience())
                .key(SigningKey::from_jwk(jwk)?)
                .expires_in(expires_in.unwrap_or_else(|| issuer.expires_in()));
            if let Some(at) = issued_at {
                builder = builder.clock(FixedClock(at));
            }
            builder.build()?.sign_test_token(&claims)
        })
        .map_err(|error| sign_error(error).into())
    }

    /// The public JWK Set: the signing key, the next keys, the previous keys.
    fn jwk_set(&self) -> String {
        self.inner.jwk_set().to_json()
    }

    #[getter]
    fn issuer(&self) -> String {
        self.inner.issuer().to_owned()
    }

    #[getter]
    fn audience(&self) -> String {
        self.inner.audience().to_owned()
    }

    #[getter]
    fn key_id(&self) -> String {
        self.inner.key_id().to_owned()
    }

    #[getter]
    fn algorithm(&self) -> &'static str {
        self.inner.algorithm().name()
    }

    #[getter]
    fn expires_in(&self) -> i64 {
        self.inner.expires_in()
    }

    fn public_jwk(&self) -> String {
        self.inner.verifying_key().to_jwk()
    }

    fn __repr__(&self) -> String {
        format!(
            "Issuer(issuer={:?}, audience={:?}, key_id={:?})",
            truncate(self.inner.issuer()),
            truncate(self.inner.audience()),
            self.inner.key_id()
        )
    }

    fn __reduce__(&self) -> PyResult<()> {
        Err(refuse())
    }

    fn __reduce_ex__(&self, _protocol: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(refuse())
    }

    fn __copy__(&self) -> PyResult<()> {
        Err(refuse())
    }

    fn __deepcopy__(&self, _memo: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(refuse())
    }
}

fn refuse() -> PyErr {
    BindingError::argument(
        "an issuer cannot be pickled or copied: it holds a private key. Create it again from the \
         private JWK in your secret manager where it is needed",
    )
    .into()
}
