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
    /// is built, or when a remote signer's answer contradicts what it stated
    /// (decision record 0019), never while verifying.
    Configuration,
    /// The operating system's random source failed.
    Random,
    /// A service the issuer depends on did not answer: a remote signer
    /// failed or ran out of time (decision record 0019). Nothing was
    /// issued; a later attempt may succeed.
    Unavailable,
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
    /// A remote [`Signer`](crate::Signer) did not answer, not in time, or
    /// answered that it cannot sign now (decision record 0019). No token
    /// was issued; a later attempt may succeed. The text says what
    /// happened, never what was to be signed.
    SignerUnavailable(String),
    /// The service behind a remote [`Signer`](crate::Signer) refused to
    /// sign with its key, and trying again will not change that (a key
    /// disabled, pending deletion or missing; no permission). No token was
    /// issued.
    SignerRefused(String),
    /// A remote [`Signer`](crate::Signer) returned something that is not a
    /// signature, under the public key it stated when the issuer was built,
    /// of the bytes it was given: a wrong, truncated or over-long signature,
    /// one by another key, or an answer for another key or algorithm. No
    /// token was issued.
    SignerSignatureInvalid(String),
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
            Self::Configuration(_) | Self::SignerRefused(_) | Self::SignerSignatureInvalid(_) => {
                ErrorKind::Configuration
            }
            Self::Random => ErrorKind::Random,
            Self::SignerUnavailable(_) => ErrorKind::Unavailable,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TokenTooLarge { len, max } => write!(
                f,
                "token is {len} bytes, more than the {max}-byte limit; the issuer must issue \
                 smaller tokens (fewer or shorter claims). Raise VerifierBuilder::max_token_len \
                 only if this service's configuration is the mistake (its issuer's tokens are \
                 meant to be this large)"
            ),
            Self::Malformed(what) => write!(
                f,
                "malformed token: {what}; pass the token exactly as the issuer produced it (three \
                 base64url parts separated by '.', nothing added, cut or re-encoded)"
            ),
            Self::InvalidClaim(what) => write!(
                f,
                "invalid claim: {what}; the issuer must write the claim as RFC 7519 defines it \
                 (and, for your own claims type, as that type expects)"
            ),
            Self::InvalidKey(what) => write!(
                f,
                "invalid key: {what}; pass an AKP JWK as SigningKey::to_jwk (private) or \
                 VerifyingKey::to_jwk (public) writes it"
            ),
            Self::AlgorithmNotAllowed { algorithm } if algorithm == "none" => f.write_str(
                "token is unsigned (alg \"none\"); unsigned tokens are never accepted: the issuer \
                 must sign its tokens with ML-DSA",
            ),
            Self::AlgorithmNotAllowed { algorithm } => write!(
                f,
                "algorithm \"{algorithm}\" is not allowed here; the issuer must sign with an \
                 algorithm this service allows (ML-DSA) and with the key's own algorithm. Allow it \
                 (VerifierBuilder::allow) only if this service's configuration is the mistake; a \
                 classical algorithm also needs MigrationPhase::AcceptClassicalAndPostQuantum, \
                 and only for the duration of a migration"
            ),
            Self::CriticalHeaderNotSupported { name } => write!(
                f,
                "header marks \"{name}\" as critical (crit) and this verifier does not process it; \
                 the issuer must not mark that extension critical, or the token is not meant for \
                 this verifier"
            ),
            Self::UnencodedPayloadNotSupported => f.write_str(
                "unencoded payloads (\"b64\": false, RFC 7797) are not supported; the issuer must \
                 sign the base64url-encoded payload (leave b64 out of the header)",
            ),
            Self::TypeMismatch => f.write_str(
                "token type (typ header) is not the one this service requires, so it is another \
                 kind of token (an ID token, for example); the issuer must issue the kind this \
                 service requires (an access token is typed \"at+jwt\", as AccessTokenIssuer \
                 issues it). Change the required type (VerifierBuilder::require_type, or \
                 AuthLayerBuilder::require_type in latticegate-tower) only if this service's \
                 configuration is the mistake",
            ),
            Self::UnknownIssuer { issuer } => write!(
                f,
                "issuer \"{issuer}\" is not one this service trusts; refuse the token, and have \
                 the client get one from this service's issuer. Trust another issuer \
                 (VerifierBuilder::issuer) only if this service's configuration is the mistake"
            ),
            Self::KeyNotFound { kid: Some(kid) } => write!(
                f,
                "no trusted key with kid \"{kid}\" for this issuer and algorithm; refuse the \
                 token, and if the issuer rotated its keys, reload its published JWK Set \
                 (latticegate-tower's RemoteJwks does this by itself)"
            ),
            Self::KeyNotFound { kid: None } => f.write_str(
                "no trusted key of this issuer matches the token's algorithm; the issuer must sign \
                 with a key it publishes, for an algorithm this service allows. Allow another \
                 algorithm (VerifierBuilder::allow) only if this service's configuration is the \
                 mistake",
            ),
            Self::AmbiguousKey { candidates } => write!(
                f,
                "token has no kid and the issuer has {candidates} keys for its algorithm; \
                 issue tokens with a kid header"
            ),
            Self::MissingClaim(claim) => write!(
                f,
                "required claim \"{claim}\" is missing; the issuer must include it \
                 (AccessTokenIssuer sets iss, aud and exp on every token)"
            ),
            Self::AudienceMismatch => f.write_str(
                "token was issued for another audience (aud claim), not for this service; the \
                 client must get a token issued for this service's audience. Change the accepted \
                 audience (VerifierBuilder::audience, or AuthLayerBuilder::audience in \
                 latticegate-tower) only if this service's configuration is the mistake",
            ),
            Self::Expired { exp, now } => write!(
                f,
                "token expired (exp {exp}, now {now}, leeway applied); the client must get a new \
                 token"
            ),
            Self::NotYetValid { nbf, now } => write!(
                f,
                "token is not valid yet (nbf {nbf}, now {now}, leeway applied); retry once nbf \
                 has passed, or synchronise the issuer's and this server's clocks"
            ),
            Self::IssuedInFuture { iat, now } => write!(
                f,
                "token was issued in the future (iat {iat}, now {now}); synchronise the issuer's \
                 and this server's clocks (NTP)"
            ),
            Self::InvalidSignature => f.write_str(
                "signature verification failed: the token was altered after signing, or was not \
                 signed by the key it names; refuse it, and if every token fails, check that you \
                 trust the issuer's current public key",
            ),
            Self::Configuration(what) => write!(f, "configuration error: {what}"),
            Self::Random => f.write_str(
                "the operating system's random source failed, so nothing was generated or signed; \
                 retry, and check the system's random source (getrandom) if it keeps failing",
            ),
            Self::SignerUnavailable(what) => write!(
                f,
                "the signer did not sign ({what}), so no token was issued; try again later (answer \
                 503 with Retry-After). If it persists, check the signing service's health, the \
                 network path to it and its throttling limits, and the signer's time limit"
            ),
            Self::SignerRefused(what) => write!(
                f,
                "the signing service refused to sign ({what}), so no token was issued, and trying \
                 again will not help: check that the key exists, is enabled and is not pending \
                 deletion, that this service may sign with it, and that it is an ML-DSA signing key; \
                 if it was disabled on purpose, switch the issuer to its successor"
            ),
            Self::SignerSignatureInvalid(what) => write!(
                f,
                "the signer's answer is not a signature by the public key it stated when the issuer \
                 was built ({what}), so no token was issued: check the key identifier and region the \
                 signer was made with, and that the key or alias was not changed while this issuer \
                 runs (restart it after a change, publishing the new key first); if both are right, \
                 treat the signing path as faulty or tampered with and stop issuing until it is \
                 understood"
            ),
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
