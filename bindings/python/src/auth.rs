//! The request check of every framework adapter: the `Authorization` field
//! lines in, the verified token or the answer to send out. The checks, their
//! order, the error codes and the answers (status, `WWW-Authenticate`) are
//! `latticegate-tower`'s, through `AuthLayer::authenticate_values`, the
//! framework-neutral form of its layer. This file adds only what the adapter
//! kit's cases require beyond it (decision record 0017):
//!
//! - the JSON body of each answer, the one the npm and Go middleware send;
//! - two credentials joined by a comma in one value (`Basic x, Bearer y`,
//!   or what a WSGI server makes of two `Authorization` lines) are
//!   `ERR_BEARER_MULTIPLE`, as in TypeScript and Go, where the Rust layer
//!   reads another scheme (docs/parity.md);
//! - a value longer than 16,448 characters is `ERR_JWT_TOO_LARGE` before it
//!   is parsed, as in TypeScript and Go;
//! - the answer when the issuer's keys are unavailable (503), since the JWK
//!   Set cache is the Python package's.
//!
//! The keys are static, or the JWK Set the Python cache passes in with its
//! generation: one layer is built per generation and kept until the next.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use latticegate_jose::{Algorithm, JwkSet, MAX_LEEWAY_SECS, VerifyingKey};
use latticegate_tower::{AuthLayer, MalformedCredentials, Rejection, TestIssuer, VerifiedToken};
use pyo3::prelude::*;
use serde_json::{Map, Value};

use crate::error::{BindingError, jose_kind, truncate};
use crate::keys::{jose_algorithm, trusted_keys};

type Claims = Map<String, Value>;
type Layer = AuthLayer<Claims>;

/// The longest `Authorization` value read at all: the longest token a
/// verifier accepts (16,384 bytes) and room for the scheme.
const MAX_AUTHORIZATION_LEN: usize = 16_384 + 64;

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

fn answer(
    status: u16,
    challenge: Option<String>,
    retry_after: Option<u64>,
) -> (Vec<(String, String)>, String) {
    let (error, message) = match (status, challenge.as_deref()) {
        (400, _) => ("invalid_request", "Bad request."),
        (401, Some("Bearer")) => ("unauthorized", "Authentication required."),
        (401, _) => ("invalid_token", "The access token is not valid."),
        (403, _) => (
            "insufficient_scope",
            "The access token does not allow this request.",
        ),
        (503, _) => ("temporarily_unavailable", "Try again later."),
        _ => ("server_error", "Internal error."),
    };
    let mut headers = vec![("cache-control".to_owned(), "no-store".to_owned())];
    if let Some(challenge) = challenge {
        headers.push(("www-authenticate".to_owned(), challenge));
    }
    if let Some(seconds) = retry_after {
        headers.push(("retry-after".to_owned(), seconds.max(1).to_string()));
    }
    headers.push((
        "content-type".to_owned(),
        "application/json; charset=utf-8".to_owned(),
    ));
    let body = serde_json::json!({ "error": error, "message": message }).to_string();
    (headers, body)
}

/// The answer, code and reason of one of the core's refusals.
fn refusal(rejection: &Rejection) -> Refusal {
    let status = rejection.status().as_u16();
    let challenge = rejection
        .www_authenticate()
        .and_then(|value| value.to_str().ok().map(str::to_owned));
    let (headers, body) = answer(status, challenge, None);
    let (kind, message) = match rejection {
        Rejection::InvalidToken(latticegate_jose::Error::TokenTooLarge { len, max }) => (
            "malformed",
            // The authenticator has no option for the limit: the issuer is the one to change.
            format!(
                "the token is {len} bytes, more than the {max} bytes a verifier accepts; the issuer must \
                 issue smaller tokens (fewer or shorter claims)"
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
    Refusal {
        status,
        headers,
        body,
        code: rejection.code().to_owned(),
        kind: kind.to_owned(),
        message,
    }
}

/// RFC 9110, Section 5.6.2 whitespace, as the npm and Go middleware read it.
fn is_wsp(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// Whether a second `Bearer` credential follows a comma in `value`: what a
/// client or a proxy makes of two `Authorization` lines when it joins them.
fn has_second_bearer(value: &[u8]) -> bool {
    let mut comma = 0;
    while comma < value.len() {
        if value[comma] != b',' {
            comma += 1;
            continue;
        }
        let mut k = comma + 1;
        while k < value.len() && is_wsp(value[k]) {
            k += 1;
        }
        if value.len() >= k + 6
            && value[k..k + 6].eq_ignore_ascii_case(b"bearer")
            && (k + 6 == value.len() || is_wsp(value[k + 6]))
        {
            return true;
        }
        comma = k.max(comma + 1);
    }
    false
}

/// Whether a tab comes first after `Bearer` and its spaces: the core's
/// `WhitespaceInToken` for that stays `ERR_BEARER_MALFORMED`, as the npm
/// package checks it before a second credential.
fn tab_before_token(value: &[u8]) -> bool {
    let start = value
        .iter()
        .position(|b| !is_wsp(*b))
        .unwrap_or(value.len());
    let rest = &value[start..];
    let scheme_end = rest.iter().position(|b| is_wsp(*b)).unwrap_or(rest.len());
    rest[scheme_end..]
        .iter()
        .find(|b| **b != b' ')
        .is_some_and(|b| *b == b'\t')
}

/// The core's verdict, corrected for a second credential in one value.
fn classify(values: &[Vec<u8>], rejection: Rejection) -> Rejection {
    let [value] = values else { return rejection };
    let second = match &rejection {
        Rejection::OtherScheme => has_second_bearer(value),
        Rejection::MalformedCredentials(
            MalformedCredentials::WhitespaceInToken | MalformedCredentials::InvalidCharacter,
        ) => !tab_before_token(value) && has_second_bearer(value),
        _ => false,
    };
    if second {
        Rejection::MalformedCredentials(MalformedCredentials::MultipleAuthorizationHeaders)
    } else {
        rejection
    }
}

/// `ERR_JWT_TOO_LARGE` for a value no token fits in, before it is parsed.
fn too_long(values: &[Vec<u8>]) -> Option<Refusal> {
    let [value] = values else { return None };
    if value.len() <= MAX_AUTHORIZATION_LEN {
        return None;
    }
    let mut refused = refusal(&Rejection::InvalidToken(
        latticegate_jose::Error::TokenTooLarge {
            len: value.len(),
            max: latticegate_jose::jws::DEFAULT_MAX_TOKEN_LEN,
        },
    ));
    refused.message = format!(
        "the Authorization header is {} characters, more than a token of at most 16384 bytes \
         needs; the client must send the compact token as issued",
        value.len()
    );
    Some(refused)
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
        if let Some(refused) = too_long(&values) {
            return Some(refused);
        }
        let probe = &self.probe;
        let result = py.detach(|| check(probe, &values));
        match result {
            Err(
                rejection @ (Rejection::MissingCredentials
                | Rejection::OtherScheme
                | Rejection::MalformedCredentials(_)),
            ) => Some(refusal(&classify(&values, rejection))),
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
        if let Some(refused) = too_long(&values) {
            return outcome(py, Err(refused));
        }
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
                let (headers, body) = answer(503, None, Some(30));
                return outcome(
                    py,
                    Err(Refusal {
                        status: 503,
                        headers,
                        body,
                        code: "ERR_JWKS_INVALID".to_owned(),
                        kind: "unavailable".to_owned(),
                        message: format!(
                            "the issuer's JWK Set cannot be used ({}); the issuer must fix the \
                             set. Change algorithms only if this service's configuration is the \
                             mistake",
                            error.message
                        ),
                    }),
                );
            }
        };
        let result = py.detach(|| check(&layer, &values));
        outcome(
            py,
            result.map_err(|rejection| refusal(&classify(&values, rejection))),
        )
    }

    /// The answer when the issuer's keys cannot be had: 503 with
    /// `Retry-After`, and the cache's error as the reason.
    #[staticmethod]
    fn unavailable(code: &str, message: String, retry_after: u64) -> Refusal {
        let (headers, body) = answer(503, None, Some(retry_after));
        Refusal {
            status: 503,
            headers,
            body,
            code: if code == "ERR_JWKS_INVALID" {
                "ERR_JWKS_INVALID".to_owned()
            } else {
                "ERR_JWKS_UNAVAILABLE".to_owned()
            },
            kind: "unavailable".to_owned(),
            message,
        }
    }

    /// The answer to a valid token whose claims the claims model refused:
    /// 401 `invalid_token`, `ERR_JWT_CLAIMS_REJECTED`.
    #[staticmethod]
    fn claims_rejected(message: String) -> Refusal {
        let challenge = Some(r#"Bearer error="invalid_token""#.to_owned());
        let (headers, body) = answer(401, challenge, None);
        Refusal {
            status: 401,
            headers,
            body,
            code: "ERR_JWT_CLAIMS_REJECTED".to_owned(),
            kind: "policy".to_owned(),
            message,
        }
    }

    /// The answer to anything else (a bug, or a broken configuration found
    /// at request time): 500, with the error's code.
    #[staticmethod]
    fn internal(code: String, kind: String, message: String) -> Refusal {
        let (headers, body) = answer(500, None, None);
        Refusal {
            status: 500,
            headers,
            body,
            code,
            kind,
            message,
        }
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
