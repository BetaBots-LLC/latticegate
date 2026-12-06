//! The one error type of the bindings, with stable codes.
//!
//! Every error that crosses into JavaScript carries a `code` (stable: part
//! of the npm package's API, listed in its README), a `kind` (a coarse
//! group for logging and metrics) and a message that says what to do next.
//! Messages from the Rust crates are reused where they already speak to a
//! JavaScript caller, and rewritten where they name Rust API (builder
//! methods, Cargo features) that a JavaScript caller cannot use.

use core::fmt;

/// An error with a stable code, ready to become a JavaScript exception.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingError {
    /// Stable machine-readable code, for example `"ERR_JWT_EXPIRED"`.
    pub code: &'static str,
    /// Coarse group: `argument`, `key`, `malformed`, `policy`, `signature`,
    /// `configuration`, `random` or `internal`.
    pub kind: &'static str,
    /// Human-readable message that says what to change.
    pub message: String,
}

impl BindingError {
    /// A new error.
    #[must_use]
    pub fn new(code: &'static str, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            message: message.into(),
        }
    }

    /// An invalid argument from the caller (wrong type, length or value).
    #[must_use]
    pub fn argument(message: impl Into<String>) -> Self {
        Self::new("ERR_INVALID_ARGUMENT", "argument", message)
    }

    /// A configuration mistake in options passed to a verifier or policy
    /// call.
    #[must_use]
    pub fn configuration(message: impl Into<String>) -> Self {
        Self::new("ERR_CONFIGURATION", "configuration", message)
    }
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for BindingError {}

impl From<latticegate::Error> for BindingError {
    fn from(error: latticegate::Error) -> Self {
        use latticegate::Error as E;
        let message = error.to_string();
        let (code, kind) = match &error {
            E::UnknownAlgorithm { .. } => ("ERR_UNKNOWN_ALGORITHM", "argument"),
            E::AlgorithmNotEnabled { algorithm, .. } => {
                return Self::new(
                    "ERR_ALGORITHM_NOT_ENABLED",
                    "argument",
                    format!(
                        "{algorithm} is not available in this build of the latticegate npm \
                         package; it supports ML-DSA-44/65/87 and ML-KEM-512/768/1024"
                    ),
                );
            }
            E::WrongAlgorithmKind {
                algorithm,
                expected,
            } => {
                let hint = if *expected == "signature" {
                    "use mlkem.* for ML-KEM"
                } else {
                    "use mldsa.* for ML-DSA"
                };
                return Self::new(
                    "ERR_WRONG_ALGORITHM_KIND",
                    "argument",
                    format!("{algorithm} is not a {expected} algorithm; {hint}"),
                );
            }
            E::UnexpectedAlgorithm { .. } => ("ERR_UNEXPECTED_ALGORITHM", "key"),
            E::InvalidLength { .. } => ("ERR_INVALID_LENGTH", "argument"),
            E::InvalidEncapsulationKey => ("ERR_INVALID_PUBLIC_KEY", "key"),
            E::InvalidPrivateKey | E::InconsistentPrivateKey => ("ERR_INVALID_PRIVATE_KEY", "key"),
            E::InvalidSignature => ("ERR_SIGNATURE_INVALID", "signature"),
            E::ContextTooLong => ("ERR_CONTEXT_TOO_LONG", "argument"),
            E::RandomSource => ("ERR_RANDOM_SOURCE", "random"),
            E::PairwiseConsistency => ("ERR_PAIRWISE_CONSISTENCY", "internal"),
            _ => ("ERR_INTERNAL", "internal"),
        };
        Self::new(code, kind, message)
    }
}

impl From<latticegate_jose::Error> for BindingError {
    fn from(error: latticegate_jose::Error) -> Self {
        use latticegate_jose::Error as E;
        let kind = match error.kind() {
            latticegate_jose::ErrorKind::Malformed => "malformed",
            latticegate_jose::ErrorKind::Key => "key",
            latticegate_jose::ErrorKind::Policy => "policy",
            latticegate_jose::ErrorKind::Signature => "signature",
            latticegate_jose::ErrorKind::Configuration => "configuration",
            latticegate_jose::ErrorKind::Random => "random",
            _ => "internal",
        };
        // Messages that name Rust API are rewritten for JavaScript callers;
        // the rest are the crate's own (sanitized, safe to log).
        let (code, message) = match &error {
            E::TokenTooLarge { len, max } => (
                "ERR_JWT_TOO_LARGE",
                format!(
                    "token is {len} bytes, more than the {max}-byte limit; the issuer must issue \
                     smaller tokens (fewer or shorter claims). Raise the maxTokenLength option only \
                     if this service's configuration is the mistake (its issuer's tokens are meant to \
                     be this large)"
                ),
            ),
            E::Malformed(_) => ("ERR_JWT_MALFORMED", error.to_string()),
            E::InvalidClaim(_) => ("ERR_JWT_INVALID_CLAIM", error.to_string()),
            E::InvalidKey(what) => (
                "ERR_JWK_INVALID",
                format!(
                    "invalid key: {what}; pass an AKP JWK as jwk.generate (private) or jwk.toPublic \
                     (public) writes it"
                ),
            ),
            E::AlgorithmNotAllowed { algorithm } if algorithm == "none" => {
                ("ERR_JWT_ALGORITHM_NOT_ALLOWED", error.to_string())
            }
            E::AlgorithmNotAllowed { algorithm } => (
                "ERR_JWT_ALGORITHM_NOT_ALLOWED",
                format!(
                    "algorithm \"{algorithm}\" is not allowed here; the issuer must sign with an \
                     algorithm this service allows. Add it to the algorithms option only if this \
                     service's configuration is the mistake (this build accepts ML-DSA-44, ML-DSA-65 \
                     and ML-DSA-87; classical algorithms, HMAC and \"none\" are never accepted)"
                ),
            ),
            E::CriticalHeaderNotSupported { .. } => ("ERR_JWT_CRITICAL_HEADER", error.to_string()),
            E::UnencodedPayloadNotSupported => ("ERR_JWT_UNENCODED_PAYLOAD", error.to_string()),
            E::TypeMismatch => (
                "ERR_JWT_TYPE_MISMATCH",
                "token type (typ header) is not the one this service requires, so it is another \
                 kind of token (an ID token, for example); the issuer must issue the kind this \
                 service requires (an access token is typed \"at+jwt\": createIssuer issues it so, \
                 and jwt.sign with { type: \"at+jwt\" }). Change the typ option only if this \
                 service's configuration is the mistake"
                    .to_owned(),
            ),
            E::UnknownIssuer { issuer } => (
                "ERR_JWT_UNKNOWN_ISSUER",
                format!(
                    "issuer \"{issuer}\" is not one this service trusts; refuse the token, and have \
                     the client get one from this service's issuer. Change the issuer option only \
                     if this service's configuration is the mistake"
                ),
            ),
            E::KeyNotFound { kid: Some(kid) } => (
                "ERR_JWT_KEY_NOT_FOUND",
                format!(
                    "no trusted key with kid \"{kid}\" for this issuer and algorithm; refuse the \
                     token, and if the issuer rotated its keys, reload its published JWK Set \
                     (createRemoteJwkSet and jwksUri do this by themselves)"
                ),
            ),
            E::KeyNotFound { kid: None } => (
                "ERR_JWT_KEY_NOT_FOUND",
                "no trusted key of this issuer matches the token's algorithm; the issuer must sign \
                 with a key it publishes, for an algorithm this service allows. Add an algorithm \
                 to the algorithms option only if this service's configuration is the mistake"
                    .to_owned(),
            ),
            E::AmbiguousKey { .. } => ("ERR_JWT_AMBIGUOUS_KEY", error.to_string()),
            E::MissingClaim(claim) => (
                "ERR_JWT_MISSING_CLAIM",
                format!(
                    "required claim \"{claim}\" is missing; the issuer must include it \
                     (createIssuer sets iss, aud and exp on every token)"
                ),
            ),
            E::AudienceMismatch => (
                "ERR_JWT_AUDIENCE_MISMATCH",
                "token was issued for another audience (aud claim), not for this service; the \
                 client must get a token issued for this service's audience. Change the audience \
                 option only if this service's configuration is the mistake"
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

impl From<latticegate_policy::ProfileError> for BindingError {
    fn from(error: latticegate_policy::ProfileError) -> Self {
        match error {
            latticegate_policy::ProfileError::UnknownBuiltin(name) => Self::new(
                "ERR_UNKNOWN_PROFILE",
                "argument",
                format!(
                    "unknown profile {:?}; built-in profiles are {}, or pass {{ toml: \"...\" }} \
                     for a custom one",
                    truncate(&name),
                    latticegate_policy::BUILTIN_NAMES.join(", ")
                ),
            ),
            other => Self::new("ERR_PROFILE_INVALID", "configuration", other.to_string()),
        }
    }
}

impl From<latticegate_policy::UnknownAlgorithm> for BindingError {
    fn from(error: latticegate_policy::UnknownAlgorithm) -> Self {
        // The registry's own message: the name quoted with every character
        // outside visible ASCII escaped, and its did-you-mean
        // (`registry::suggest`), so that the npm package, the Rust API and the
        // CLI suggest the same name for the same typo.
        Self::new("ERR_UNKNOWN_ALGORITHM", "argument", error.to_string())
    }
}

impl From<latticegate_policy::DateError> for BindingError {
    fn from(error: latticegate_policy::DateError) -> Self {
        Self::argument(format!(
            "invalid date: {error}; pass a Date or a YYYY-MM-DD string"
        ))
    }
}

impl From<latticegate_policy::size::SizeError> for BindingError {
    fn from(error: latticegate_policy::size::SizeError) -> Self {
        Self::new("ERR_TOKEN_BUDGET", "argument", error.to_string())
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
