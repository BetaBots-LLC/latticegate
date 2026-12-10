//! The one error type of the binding, raised in Python as
//! `latticegate.LatticegateError` with a stable `code`.
//!
//! Every error that crosses into Python carries a `code` (stable API: the
//! npm package's codes, listed in docs/errors.md), a `kind` (a coarse group)
//! and a message that says what to do next. Messages of the Rust crates are
//! kept where they speak to a Python caller and rewritten where they name
//! Rust API (builder methods, Cargo features) a Python caller cannot use.
//! No message carries key material or a token.

use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::PyType;

/// An error with a stable code, ready to become a `LatticegateError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindingError {
    /// Stable machine-readable code, for example `"ERR_JWT_EXPIRED"`.
    pub(crate) code: &'static str,
    /// Coarse group: `argument`, `configuration`, `key`, `malformed`,
    /// `policy`, `signature`, `request`, `unavailable`, `random` or
    /// `internal`.
    pub(crate) kind: &'static str,
    /// What happened and what to do next.
    pub(crate) message: String,
}

impl BindingError {
    pub(crate) fn new(code: &'static str, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn argument(message: impl Into<String>) -> Self {
        Self::new("ERR_INVALID_ARGUMENT", "argument", message)
    }

    pub(crate) fn configuration(message: impl Into<String>) -> Self {
        Self::new("ERR_CONFIGURATION", "configuration", message)
    }

    pub(crate) fn key(message: impl Into<String>) -> Self {
        Self::new("ERR_JWK_INVALID", "key", message)
    }
}

static LATTICEGATE_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();

impl From<BindingError> for PyErr {
    fn from(error: BindingError) -> Self {
        Python::attach(|py| {
            match LATTICEGATE_ERROR.import(py, "latticegate.errors", "LatticegateError") {
                Ok(class) => {
                    PyErr::from_type(class.clone(), (error.code, error.message, error.kind))
                }
                Err(import_error) => import_error,
            }
        })
    }
}

/// The kind of a `latticegate_jose` error, as the npm package names it.
pub(crate) fn jose_kind(error: &latticegate_jose::Error) -> &'static str {
    use latticegate_jose::ErrorKind;
    match error.kind() {
        ErrorKind::Malformed => "malformed",
        ErrorKind::Key => "key",
        ErrorKind::Policy => "policy",
        ErrorKind::Signature => "signature",
        ErrorKind::Configuration => "configuration",
        ErrorKind::Random => "random",
        _ => "internal",
    }
}

impl From<latticegate_jose::Error> for BindingError {
    fn from(error: latticegate_jose::Error) -> Self {
        use latticegate_jose::Error as E;
        let kind = jose_kind(&error);
        let (code, message) = match &error {
            E::TokenTooLarge { len, max } => (
                "ERR_JWT_TOO_LARGE",
                format!(
                    "the token is {len} bytes, more than the {max}-byte limit; the issuer must issue \
                     smaller tokens (fewer or shorter claims). Raise max_token_length only if this \
                     service's configuration is the mistake"
                ),
            ),
            E::Malformed(_) => ("ERR_JWT_MALFORMED", error.to_string()),
            E::InvalidClaim(_) => ("ERR_JWT_INVALID_CLAIM", error.to_string()),
            E::InvalidKey(what) => (
                "ERR_JWK_INVALID",
                format!(
                    "invalid key: {what}; pass an AKP JWK as latticegate.jwk.generate() makes it \
                     (private) or latticegate.jwk.to_public() returns it (public)"
                ),
            ),
            E::AlgorithmNotAllowed { algorithm } if algorithm == "none" => {
                ("ERR_JWT_ALGORITHM_NOT_ALLOWED", error.to_string())
            }
            E::AlgorithmNotAllowed { algorithm } => (
                "ERR_JWT_ALGORITHM_NOT_ALLOWED",
                format!(
                    "algorithm \"{}\" is not allowed here; the issuer must sign with an algorithm \
                     this service allows. Add it to algorithms only if this service's configuration \
                     is the mistake (ML-DSA-44, ML-DSA-65 and ML-DSA-87 can be allowed; classical \
                     algorithms, HMAC and \"none\" never are)",
                    truncate(algorithm)
                ),
            ),
            E::CriticalHeaderNotSupported { .. } => ("ERR_JWT_CRITICAL_HEADER", error.to_string()),
            E::UnencodedPayloadNotSupported => ("ERR_JWT_UNENCODED_PAYLOAD", error.to_string()),
            E::TypeMismatch => (
                "ERR_JWT_TYPE_MISMATCH",
                "the token type (typ header) is not the one this service requires, so it is another \
                 kind of token (an ID token, for example); the issuer must issue the kind this \
                 service requires (an access token is typed \"at+jwt\", as create_issuer issues it). \
                 Change typ only if this service's configuration is the mistake"
                    .to_owned(),
            ),
            E::UnknownIssuer { issuer } => (
                "ERR_JWT_UNKNOWN_ISSUER",
                format!(
                    "issuer \"{}\" is not one this service trusts; refuse the token, and have the \
                     client get one from this service's issuer. Change issuer only if this service's \
                     configuration is the mistake",
                    truncate(issuer)
                ),
            ),
            E::KeyNotFound { kid: Some(kid) } => (
                "ERR_JWT_KEY_NOT_FOUND",
                format!(
                    "no trusted key with kid \"{}\" for this issuer and algorithm; refuse the token, \
                     and if the issuer rotated its keys, reload its published JWK Set \
                     (create_remote_jwk_set and jwks_uri do this by themselves)",
                    truncate(kid)
                ),
            ),
            E::KeyNotFound { kid: None } => (
                "ERR_JWT_KEY_NOT_FOUND",
                "no trusted key of this issuer matches the token's algorithm; the issuer must sign \
                 with a key it publishes, for an algorithm this service allows. Add an algorithm to \
                 algorithms only if this service's configuration is the mistake"
                    .to_owned(),
            ),
            E::AmbiguousKey { .. } => ("ERR_JWT_AMBIGUOUS_KEY", error.to_string()),
            E::MissingClaim(claim) => (
                "ERR_JWT_MISSING_CLAIM",
                format!(
                    "required claim \"{claim}\" is missing; the issuer must include it \
                     (create_issuer sets iss, aud and exp on every token)"
                ),
            ),
            E::AudienceMismatch => (
                "ERR_JWT_AUDIENCE_MISMATCH",
                "the token was issued for another audience (aud claim), not for this service; the \
                 client must get a token issued for this service's audience. Change audience only \
                 if this service's configuration is the mistake"
                    .to_owned(),
            ),
            E::Expired { .. } => ("ERR_JWT_EXPIRED", error.to_string()),
            E::NotYetValid { .. } => ("ERR_JWT_NOT_YET_VALID", error.to_string()),
            E::IssuedInFuture { .. } => ("ERR_JWT_ISSUED_IN_FUTURE", error.to_string()),
            E::InvalidSignature => ("ERR_JWT_SIGNATURE_INVALID", error.to_string()),
            E::Configuration(_) => ("ERR_CONFIGURATION", error.to_string()),
            E::Random => ("ERR_RANDOM_SOURCE", error.to_string()),
            _ => ("ERR_INTERNAL", error.to_string()),
        };
        Self::new(code, kind, message)
    }
}

/// At most 64 printable ASCII characters of an untrusted string, for
/// messages.
pub(crate) fn truncate(value: &str) -> String {
    value
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}
