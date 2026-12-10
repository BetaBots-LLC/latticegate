//! The request check of every framework adapter: the `Authorization` field
//! lines in, the verified token or the answer to send out. The reading of
//! the header, the checks and their order, the error codes and every answer
//! (status, headers, JSON body) are `latticegate-tower`'s, through
//! `AuthLayer::authenticate_values` and `Rejection::response`, the
//! framework-neutral form of its layer: two credentials in one value
//! (`Basic x, Bearer y`, or what a WSGI server makes of two `Authorization`
//! lines) and a value too long to hold a token are refused there, as in
//! TypeScript and Go. This file only passes the lines through and returns
//! what the core answers, and asks the core for the answers of what only
//! the Python package has (decision record 0017):
//!
//! - its JWK Set cache cannot provide the keys: `Rejection::keys_unavailable`
//!   (503);
//! - a `claims=` model refuses the claims: the core's invalid-token answer
//!   (401), with the code `ERR_JWT_CLAIMS_REJECTED`;
//! - anything else (a bug, or a configuration found broken at request
//!   time): `server_error_response` (500).
//!
//! The keys are static, or the JWK Set the Python cache passes in with its
//! generation: one layer is built per generation and kept until the next.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use latticegate_jose::{Algorithm, JwkSet, MAX_LEEWAY_SECS, VerifyingKey};
use latticegate_tower::{
    AuthLayer, DEFAULT_COOLDOWN, FetchError, KeySetError, Rejection, TestIssuer, VerifiedToken,
    server_error_response,
};
use pyo3::prelude::*;
use serde_json::{Map, Value};

use crate::error::{BindingError, jose_kind, truncate};
use crate::keys::{jose_algorithm, trusted_keys};

type Claims = Map<String, Value>;
type Layer = AuthLayer<Claims>;

/// A refused request: what to answer, and why (for the error hook only).
#[pyclass(frozen, module = "latticegate._core", get_all)]
#[derive(Clone)]
pub(crate) struct Refusal {
    /// The HTTP status: 400, 401, 403, 500 or 503.
    pub(crate) status: u16,
    /// The answer's headers, names in lower case.
    pub(crate) headers: Vec<(String, String)>,
    /// The JSON body, `{"error": ..., "message": ...}`: never why.
    pub(crate) body: String,
    /// The stable error code.
    pub(crate) code: String,
    /// The coarse group of the code.
    pub(crate) kind: String,
    /// Why, and what to do: for the error hook, never for the client.
    pub(crate) message: String,
}

/// A request whose token passed every check.
#[pyclass(frozen, module = "latticegate._core", get_all)]
pub(crate) struct Accepted {
    /// The verified claims, as JSON text.
    pub(crate) claims: String,
    /// The algorithm that verified the signature.
    pub(crate) algorithm: &'static str,
    /// The trusted issuer.
    pub(crate) issuer: String,
    /// The ID of the key that verified the token.
    pub(crate) key_id: Option<String>,
    /// The `scope` claim, when it is a string.
    pub(crate) scope: Option<String>,
}

/// One of the core's answers, with the code and the reason for the hook.
fn from_response(
    response: http::Response<String>,
    code: &str,
    kind: &str,
    message: String,
) -> Refusal {
    let (parts, body) = response.into_parts();
    Refusal {
        status: parts.status.as_u16(),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    // The core writes visible ASCII only.
                    value.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect(),
        body,
        code: code.to_owned(),
        kind: kind.to_owned(),
        message,
    }
}

/// The answer, code and reason of one of the core's refusals.
fn refusal(rejection: &Rejection) -> Refusal {
    let (kind, message) = match rejection {
        Rejection::InvalidToken(latticegate_jose::Error::TokenTooLarge { len, max }) => (
            "malformed",
            // The authenticator has no option for the limit: the issuer is the one to change.
            // `len` and `max` are the token's, or (refused before it is read) the whole
            // Authorization value's, against the token limit and 64 bytes for the scheme.
            format!(
                "the token, or the Authorization value that carries it, is {len} bytes, more than the \
                 {max} bytes accepted; the client must send the token exactly as issued, and the \
                 issuer must issue smaller tokens (fewer or shorter claims)"
            ),
        ),
        Rejection::InvalidToken(error) => {
            let mapped = BindingError::from(error.clone());
            (jose_kind(error), mapped.message)
        }
        Rejection::TestToken | Rejection::InsufficientScope { .. } => {
            ("policy", rejection.to_string())
        }
        Rejection::KeysUnavailable { .. } => ("unavailable", rejection.to_string()),
        _ => ("request", rejection.to_string()),
    };
    from_response(rejection.response(), rejection.code(), kind, message)
}

/// The answer when the issuer's keys cannot be had (503 with
/// `Retry-After`), as the core answers it, with the cache's code and reason.
fn keys_unavailable(code: &str, message: String, retry_after: Duration) -> Refusal {
    let error = if code == "ERR_JWKS_INVALID" {
        KeySetError::InvalidDocument(message.clone())
    } else {
        KeySetError::Fetch(FetchError::new(message.clone()))
    };
    let rejection = Rejection::keys_unavailable(error, retry_after);
    from_response(
        rejection.response(),
        rejection.code(),
        "unavailable",
        message,
    )
}

/// Polls the core's check once. With static keys (the only kind given to a
/// layer here) it is decided without waiting.
fn now_or_never<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

fn check(layer: &Layer, values: &[Vec<u8>]) -> Result<VerifiedToken<Claims>, Rejection> {
    let lines = values.iter().map(Vec::as_slice);
    now_or_never(layer.authenticate_values(lines)).unwrap_or_else(|| {
        // Unreachable: a layer with static keys never waits.
        Err(Rejection::InvalidToken(
            latticegate_jose::Error::Configuration(
                "the check waited for keys; this is a bug in latticegate, please report it"
                    .to_owned(),
            ),
        ))
    })
}

/// Everything a layer is built from but the keys.
#[derive(Clone)]
struct Settings {
    issuer: String,
    audiences: Vec<String>,
    any_audience: bool,
    allow: Vec<Algorithm>,
    typ: Option<String>,
    leeway: i64,
    scopes: Vec<String>,
    accept_test_tokens: bool,
}

impl Settings {
    fn layer(&self, keys: Vec<VerifyingKey>) -> Result<Layer, BindingError> {
        let mut builder = if self.accept_test_tokens {
            // Only `TestIssuer` builds a layer that accepts test tokens. Its
            // own key is trusted too; its private half is dropped with it
            // right here, so nothing can sign with it.
            let audience = self.audiences.first().cloned().unwrap_or_default();
            TestIssuer::new(self.issuer.clone(), audience).layer_builder()
        } else {
            AuthLayer::builder().issuer(self.issuer.clone())
        };
        let skip = usize::from(self.accept_test_tokens);
        for audience in self.audiences.iter().skip(skip) {
            builder = builder.audience(audience.clone());
        }
        if self.any_audience {
            builder = builder.any_audience();
        }
        builder = match &self.typ {
            Some(typ) => builder.require_type(typ.clone()),
            None => builder.any_type(),
        };
        let mut set = JwkSet::new();
        for key in keys {
            set = set.with_key(key);
        }
        builder
            .allow(&self.allow)
            .leeway(self.leeway)
            .require_scopes(self.scopes.iter().cloned())
            .key_set(set)
            .claims::<Claims>()
            .build()
            .map_err(|error| match error {
                latticegate_tower::ConfigError::Verifier(inner) => {
                    let mut mapped = BindingError::from(inner);
                    mapped.code = "ERR_CONFIGURATION";
                    mapped.kind = "configuration";
                    mapped
                }
                other => BindingError::configuration(other.to_string()),
            })
    }
}

/// A key that stands in before the issuer's keys are known, so that the
/// configuration is checked at once and the header can be read without
/// them. Every byte string of the right length is a valid encoding
/// (FIPS 204, Algorithm 23), the all-zero one included, and a signature that
/// verifies with it can be constructed: so the probe's verdict on a token is
/// never used. `precheck` keeps only the refusals of the header itself
/// (missing, another scheme, malformed), which come before any key is
/// looked at, and returns no acceptance (tests/test_api.py checks that).
fn placeholder(allow: &[Algorithm]) -> Vec<VerifyingKey> {
    allow
        .first()
        .and_then(|alg| {
            let len = alg.public_key_len()?;
            VerifyingKey::from_bytes(*alg, &vec![0; len]).ok()
        })
        .map(|key| key.with_kid("latticegate-placeholder"))
        .into_iter()
        .collect()
}

/// One generation of the keys and the layer built for it.
type Generation = (u64, Arc<Result<Layer, BindingError>>);

/// The checks of one authenticator.
#[pyclass(frozen, module = "latticegate._core")]
pub(crate) struct AuthCore {
    settings: Settings,
    /// Built from a placeholder key: reads the header without the keys.
    probe: Layer,
    /// The layer of static keys, when the keys are static.
    fixed: Option<Layer>,
    current: Mutex<Option<Generation>>,
}

fn outcome(py: Python<'_>, result: Result<VerifiedToken<Claims>, Refusal>) -> PyResult<Py<PyAny>> {
    match result {
        Ok(token) => Ok(Py::new(
            py,
            Accepted {
                claims: Value::Object(token.claims).to_string(),
                algorithm: token.algorithm.name(),
                issuer: token.issuer,
                key_id: token.key_id,
                scope: token.scope,
            },
        )?
        .into_any()),
        Err(refused) => Ok(Py::new(py, refused)?.into_any()),
    }
}

#[pymethods]
impl AuthCore {
    #[new]
    #[pyo3(signature = (issuer, audiences, any_audience, algorithms, typ, clock_tolerance, scopes, accept_test_tokens, keys_json))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        issuer: String,
        audiences: Vec<String>,
        any_audience: bool,
        algorithms: Vec<String>,
        typ: Option<String>,
        clock_tolerance: Option<i64>,
        scopes: Vec<String>,
        accept_test_tokens: bool,
        keys_json: Option<String>,
    ) -> PyResult<Self> {
        let allow = algorithms
            .iter()
            .map(|name| jose_algorithm(name))
            .collect::<Result<Vec<_>, _>>()?;
        let leeway = clock_tolerance.unwrap_or(latticegate_jose::DEFAULT_LEEWAY_SECS);
        if !(0..=MAX_LEEWAY_SECS).contains(&leeway) {
            return Err(BindingError::configuration(format!(
                "clock_tolerance must be whole seconds between 0 and {MAX_LEEWAY_SECS}"
            ))
            .into());
        }
        if accept_test_tokens && (audiences.is_empty() || issuer.is_empty()) {
            return Err(BindingError::configuration(
                "a verifier of test tokens needs the test issuer's issuer and audience; pass \
                 **test_issuer.authenticator_options()",
            )
            .into());
        }
        let settings = Settings {
            issuer,
            audiences,
            any_audience,
            allow,
            typ,
            leeway,
            scopes,
            accept_test_tokens,
        };
        let probe = settings.layer(placeholder(&settings.allow))?;
        let fixed = match keys_json {
            Some(text) => {
                let keys = trusted_keys(&text).map_err(|error| {
                    BindingError::configuration(format!("keys: {}", error.message))
                })?;
                if !keys
                    .iter()
                    .any(|key| settings.allow.contains(&key.algorithm()))
                {
                    let found: Vec<&str> = keys.iter().map(|key| key.algorithm().name()).collect();
                    return Err(BindingError::configuration(format!(
                        "the keys are for {}, but algorithms accepts only {}, so every token \
                         would be refused. Use the issuer's keys of an accepted algorithm (make \
                         the issuer sign with one). Change algorithms only if this service's \
                         configuration is the mistake",
                        found.join(", "),
                        settings
                            .allow
                            .iter()
                            .map(|a| a.name())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                    .into());
                }
                Some(settings.layer(keys)?)
            }
            None => None,
        };
        Ok(Self {
            settings,
            probe,
            fixed,
            current: Mutex::new(None),
        })
    }

    /// The refusal a request gets from its `Authorization` lines alone
    /// (none, another scheme, a malformed header), or `None`: then the keys
    /// are needed.
    fn precheck(&self, py: Python<'_>, values: Vec<Vec<u8>>) -> Option<Refusal> {
        let probe = &self.probe;
        let result = py.detach(|| check(probe, &values));
        match result {
            Err(
                rejection @ (Rejection::MissingCredentials
                | Rejection::OtherScheme
                | Rejection::MalformedCredentials(_)
                | Rejection::InvalidToken(latticegate_jose::Error::TokenTooLarge {
                    ..
                })),
            ) => Some(refusal(&rejection)),
            _ => None,
        }
    }

    /// Checks a request with the static keys, or with the JWK Set
    /// `keys_json` of `generation` from the cache. Returns `Accepted` or
    /// `Refusal`.
    #[pyo3(signature = (values, generation=None, keys_json=None))]
    fn authenticate(
        &self,
        py: Python<'_>,
        values: Vec<Vec<u8>>,
        generation: Option<u64>,
        keys_json: Option<String>,
    ) -> PyResult<Py<PyAny>> {
        let layer = match (&self.fixed, generation, keys_json) {
            (Some(layer), _, _) => Arc::new(Ok(layer.clone())),
            (None, Some(generation), Some(text)) => self.layer_for(py, generation, &text),
            _ => {
                return Err(BindingError::new(
                    "ERR_INTERNAL",
                    "internal",
                    "the authenticator was given no keys; this is a bug in latticegate, please \
                     report it",
                )
                .into());
            }
        };
        let layer = match layer.as_ref() {
            Ok(layer) => layer.clone(),
            Err(error) => {
                // A fetched set this verifier cannot use (no key of an
                // allowed algorithm, two keys with one kid): as the Rust
                // layer, the keys are unavailable.
                let message = format!(
                    "the issuer's JWK Set cannot be used ({}); the issuer must fix the set. \
                     Change algorithms only if this service's configuration is the mistake",
                    error.message
                );
                return outcome(
                    py,
                    Err(keys_unavailable(
                        "ERR_JWKS_INVALID",
                        message,
                        DEFAULT_COOLDOWN,
                    )),
                );
            }
        };
        let result = py.detach(|| check(&layer, &values));
        outcome(py, result.map_err(|rejection| refusal(&rejection)))
    }

    /// The answer when the issuer's keys cannot be had: 503 with
    /// `Retry-After`, and the cache's error as the reason.
    #[staticmethod]
    fn unavailable(code: &str, message: String, retry_after: u64) -> Refusal {
        keys_unavailable(code, message, Duration::from_secs(retry_after))
    }

    /// The answer to a valid token whose claims the claims model refused:
    /// 401 `invalid_token`, `ERR_JWT_CLAIMS_REJECTED`.
    #[staticmethod]
    fn claims_rejected(message: String) -> Refusal {
        let invalid = Rejection::InvalidToken(latticegate_jose::Error::InvalidClaim(
            "the claims model refused the claims",
        ));
        from_response(
            invalid.response(),
            "ERR_JWT_CLAIMS_REJECTED",
            "policy",
            message,
        )
    }

    /// The answer to anything else (a bug, or a broken configuration found
    /// at request time): 500, with the error's code.
    #[staticmethod]
    fn internal(code: String, kind: String, message: String) -> Refusal {
        from_response(server_error_response(), &code, &kind, message)
    }

    fn __repr__(&self) -> String {
        format!(
            "AuthCore(issuer={:?}, algorithms={:?}, scopes={:?})",
            truncate(&self.settings.issuer),
            self.settings
                .allow
                .iter()
                .map(|a| a.name())
                .collect::<Vec<_>>(),
            self.settings.scopes
        )
    }
}

impl AuthCore {
    /// The layer for one generation of the cache's keys, built once.
    fn layer_for(
        &self,
        py: Python<'_>,
        generation: u64,
        text: &str,
    ) -> Arc<Result<Layer, BindingError>> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((seen, layer)) = current.as_ref() {
            if *seen == generation {
                return Arc::clone(layer);
            }
        }
        // Built with the GIL held: releasing it here, with the lock taken,
        // could deadlock with a thread that waits for the lock holding the
        // GIL. Building is parsing the keys; it happens once per generation.
        let _ = py;
        let built = Arc::new(trusted_keys(text).and_then(|keys| self.settings.layer(keys)));
        *current = Some((generation, Arc::clone(&built)));
        built
    }
}
