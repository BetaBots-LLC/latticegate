//! The one error type of this crate.

use core::fmt;

/// What went wrong, grouped so that callers can count and log rejections
/// without matching every variant. See [`Error::kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The input is not a well-formed token, header, claims set or key
    /// encoding. Nothing was verified.
    Malformed,
    /// A key could not be imported: wrong key type, wrong length, a private
    /// key whose public part does not match, and so on.
    Key,
    /// The token is well formed but the policy you configured rejects it:
    /// algorithm not allowed, issuer or key unknown, audience mismatch,
    /// expired, not yet valid.
    Policy,
    /// The signature does not verify. This is the only kind that says the
    /// token may have been forged or tampered with.
    Signature,
    /// The verifier or signer was configured inconsistently. Raised when it
    /// is built, never while verifying.
    Configuration,
    /// The operating system's random source failed.
    Random,
}

/// Errors returned by this crate.
///
/// Every variant is described by [`Error::kind`]. No variant carries data
/// derived from a private key; the few that carry strings copy them from
/// the (public) token or configuration, truncated to 64 characters and with
/// non-printable characters replaced, so that they are safe to log.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The token is longer than the configured maximum
    /// ([`VerifierBuilder::max_token_len`](crate::VerifierBuilder::max_token_len)).
    /// Checked before any decoding or cryptography.
    TokenTooLarge {
        /// Length of the token in bytes.
        len: usize,
        /// The configured maximum.
        max: usize,
    },
    /// The token, header or claims are not well formed. The text says which
    /// rule was broken.
    Malformed(&'static str),
    /// A claim has the wrong JSON type (for example `exp` is a string). The
    /// text names the claim.
    InvalidClaim(&'static str),
    /// A key could not be imported. The text says why.
    InvalidKey(&'static str),
    /// The header's `alg` is `none`, unknown, or not in the list of allowed
    /// algorithms.
    AlgorithmNotAllowed {
        /// The `alg` value from the token (sanitized).
        algorithm: String,
    },
    /// The header lists a `crit` extension this crate does not process
    /// (RFC 7515, Section 4.1.11).
    CriticalHeaderNotSupported {
        /// The extension name (sanitized).
        name: String,
    },
    /// The header sets `"b64": false` (RFC 7797). Unencoded payloads are not
    /// supported.
    UnencodedPayloadNotSupported,
    /// The token's `typ` header does not match the type the verifier
    /// requires.
    TypeMismatch,
    /// The token's `iss` is not one of the trusted issuers.
    UnknownIssuer {
        /// The `iss` value from the token (sanitized).
        issuer: String,
    },
    /// No trusted key of the issuer matches the token's `kid` and `alg`.
    KeyNotFound {
        /// The `kid` from the token, if it had one (sanitized).
        kid: Option<String>,
    },
    /// The token has no `kid` and the issuer has more than one key for its
    /// algorithm, so the key cannot be chosen without guessing.
    AmbiguousKey {
        /// How many keys matched the algorithm.
        candidates: usize,
    },
    /// A claim the verifier requires (`iss`, `exp`, `aud`) is missing.
    MissingClaim(&'static str),
    /// None of the token's audiences is one the verifier accepts.
    AudienceMismatch,
    /// The token expired: `exp` (plus the leeway) is not after the current
    /// time (RFC 7519, Section 4.1.4).
    Expired {
        /// The token's `exp`, in seconds since the Unix epoch.
        exp: i64,
        /// The verifier's current time.
        now: i64,
    },
    /// The token is not valid yet: `nbf` (minus the leeway) is after the
    /// current time (RFC 7519, Section 4.1.5).
    NotYetValid {
        /// The token's `nbf`.
        nbf: i64,
        /// The verifier's current time.
        now: i64,
    },
    /// The token's `iat` is in the future by more than the leeway.
    IssuedInFuture {
        /// The token's `iat`.
        iat: i64,
        /// The verifier's current time.
        now: i64,
    },
    /// The signature does not verify with the selected key.
    InvalidSignature,
    /// The verifier, signer or header was configured inconsistently. The
    /// text says what to change.
    Configuration(String),
    /// The operating system's random source failed while generating a key
    /// or signing.
    Random,
}

impl Error {
    /// The category of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::TokenTooLarge { .. } | Self::Malformed(_) | Self::InvalidClaim(_) => {
                ErrorKind::Malformed
            }
            Self::InvalidKey(_) => ErrorKind::Key,
            Self::AlgorithmNotAllowed { .. }
            | Self::CriticalHeaderNotSupported { .. }
            | Self::UnencodedPayloadNotSupported
            | Self::TypeMismatch
            | Self::UnknownIssuer { .. }
            | Self::KeyNotFound { .. }
            | Self::AmbiguousKey { .. }
            | Self::MissingClaim(_)
            | Self::AudienceMismatch
            | Self::Expired { .. }
            | Self::NotYetValid { .. }
            | Self::IssuedInFuture { .. } => ErrorKind::Policy,
            Self::InvalidSignature => ErrorKind::Signature,
            Self::Configuration(_) => ErrorKind::Configuration,
            Self::Random => ErrorKind::Random,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TokenTooLarge { len, max } => write!(
                f,
                "token is {len} bytes, more than the {max}-byte limit; raise it with \
                 VerifierBuilder::max_token_len if your tokens are legitimately this large"
            ),
            Self::Malformed(what) => write!(f, "malformed token: {what}"),
            Self::InvalidClaim(what) => write!(f, "invalid claim: {what}"),
            Self::InvalidKey(what) => write!(f, "invalid key: {what}"),
            Self::AlgorithmNotAllowed { algorithm } if algorithm == "none" => {
                f.write_str("token is unsigned (alg \"none\"); unsigned tokens are never accepted")
            }
            Self::AlgorithmNotAllowed { algorithm } => write!(
                f,
                "algorithm \"{algorithm}\" is not allowed; allow it with VerifierBuilder::allow \
                 if you expect it (classical algorithms also need MigrationPhase::AcceptClassicalAndPostQuantum)"
            ),
            Self::CriticalHeaderNotSupported { name } => write!(
                f,
                "header marks \"{name}\" as critical (crit) and this verifier does not process it"
            ),
            Self::UnencodedPayloadNotSupported => {
                f.write_str("unencoded payloads (\"b64\": false, RFC 7797) are not supported")
            }
            Self::TypeMismatch => f.write_str(
                "token type (typ header) is not the one this verifier requires; issue the token \
                 with that type (Header::jwt().with_type(..), for example \"at+jwt\" for an \
                 access token) or change VerifierBuilder::require_type",
            ),
            Self::UnknownIssuer { issuer } => write!(
                f,
                "issuer \"{issuer}\" is not trusted; add it with VerifierBuilder::issuer"
            ),
            Self::KeyNotFound { kid: Some(kid) } => write!(
                f,
                "no trusted key with kid \"{kid}\" for this issuer and algorithm; refresh the \
                 issuer's JWK Set if it rotated keys"
            ),
            Self::KeyNotFound { kid: None } => {
                f.write_str("no trusted key of this issuer matches the token's algorithm")
            }
            Self::AmbiguousKey { candidates } => write!(
                f,
                "token has no kid and the issuer has {candidates} keys for its algorithm; \
                 issue tokens with a kid header"
            ),
            Self::MissingClaim(claim) => write!(f, "required claim \"{claim}\" is missing"),
            Self::AudienceMismatch => {
                f.write_str("token is not intended for this audience (aud claim)")
            }
            Self::Expired { exp, now } => {
                write!(f, "token expired (exp {exp}, now {now}, leeway applied)")
            }
            Self::NotYetValid { nbf, now } => {
                write!(
                    f,
                    "token is not valid yet (nbf {nbf}, now {now}, leeway applied)"
                )
            }
            Self::IssuedInFuture { iat, now } => write!(
                f,
                "token was issued in the future (iat {iat}, now {now}); check the clocks"
            ),
            Self::InvalidSignature => f.write_str("signature verification failed"),
            Self::Configuration(what) => write!(f, "configuration error: {what}"),
            Self::Random => f.write_str("the operating system's random source failed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<latticegate_mldsa::Error> for Error {
    fn from(error: latticegate_mldsa::Error) -> Self {
        match error {
            latticegate_mldsa::Error::Random => Self::Random,
            latticegate_mldsa::Error::Verification => Self::InvalidSignature,
            latticegate_mldsa::Error::InvalidLength => {
                Self::InvalidKey("public key has the wrong length for its algorithm")
            }
            _ => Self::InvalidKey("the ML-DSA implementation rejected the key"),
        }
    }
}

/// Copies an untrusted string for use in an error: at most 64 characters,
/// with control and non-ASCII characters replaced by `?`.
pub(crate) fn sanitize(value: &str) -> String {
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
