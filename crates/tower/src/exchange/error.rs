//! Why an exchange was refused: the error codes of the npm package's
//! `latticegate/exchange`, with the same meaning.

use core::fmt;

/// The stable code of an [`ExchangeError`]: the `code` of the npm package's
/// `LatticegateError` for the same condition (its string is
/// [`as_str`](Self::as_str), documented in the error reference,
/// <https://latticegate.dev/docs/reference/errors>). Match on the code, not
/// on the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// `ERR_JWT_TOO_LARGE`: the provider token is longer than 16 KiB.
    JwtTooLarge,
    /// `ERR_JWT_MALFORMED`: not a compact JWS, not canonical base64url, not
    /// a UTF-8 JSON object, duplicate member names, no `alg`.
    JwtMalformed,
    /// `ERR_JWT_ALGORITHM_NOT_ALLOWED`: an `alg` outside the preset's list
    /// (`none` and HMAC never).
    JwtAlgorithmNotAllowed,
    /// `ERR_JWT_CRITICAL_HEADER`: a `crit` header.
    JwtCriticalHeader,
    /// `ERR_JWT_UNENCODED_PAYLOAD`: a `b64` header.
    JwtUnencodedPayload,
    /// `ERR_JWT_TYPE_MISMATCH`: a `typ` the preset does not accept.
    JwtTypeMismatch,
    /// `ERR_JWT_INVALID_CLAIM`: a claim of the wrong type or size.
    JwtInvalidClaim,
    /// `ERR_JWT_MISSING_CLAIM`: no `iss`, `exp`, `sub`, `aud` or `azp`.
    JwtMissingClaim,
    /// `ERR_JWT_UNKNOWN_ISSUER`: another `iss` than the preset's.
    JwtUnknownIssuer,
    /// `ERR_JWT_KEY_NOT_FOUND`: no key of the provider's set for the token.
    JwtKeyNotFound,
    /// `ERR_JWT_AMBIGUOUS_KEY`: no `kid`, and several keys of its algorithm.
    JwtAmbiguousKey,
    /// `ERR_JWT_SIGNATURE_INVALID`: the signature does not verify.
    JwtSignatureInvalid,
    /// `ERR_JWT_EXPIRED`: expired, or expiring in less than a second.
    JwtExpired,
    /// `ERR_JWT_NOT_YET_VALID`: `nbf` in the future.
    JwtNotYetValid,
    /// `ERR_JWT_ISSUED_IN_FUTURE`: `iat` in the future.
    JwtIssuedInFuture,
    /// `ERR_JWT_AUDIENCE_MISMATCH`: not for the preset's audience.
    JwtAudienceMismatch,
    /// `ERR_JWKS_UNAVAILABLE`: the provider's JWK Set cannot be fetched.
    JwksUnavailable,
    /// `ERR_JWKS_INVALID`: the provider's JWK Set cannot be used.
    JwksInvalid,
    /// `ERR_EXCHANGE_REQUEST`: the token request is malformed.
    ExchangeRequest,
    /// `ERR_EXCHANGE_GRANT_TYPE`: a `grant_type` other than token exchange.
    ExchangeGrantType,
    /// `ERR_EXCHANGE_TARGET`: an audience outside the exchange's, none when
    /// there are several, several, or a `resource`.
    ExchangeTarget,
    /// `ERR_EXCHANGE_SCOPE`: a malformed scope, or one outside the policy.
    ExchangeScope,
    /// `ERR_EXCHANGE_TOKEN_KIND`: a valid provider token of a kind that is
    /// not exchanged (an ID token, a machine or anonymous subject by
    /// default, a sender-constrained token, an actor under
    /// [`Actors::Refuse`](super::Actors::Refuse)).
    ExchangeTokenKind,
    /// `ERR_EXCHANGE_DENIED`: a hook of the exchange refused the subject.
    ExchangeDenied,
    /// `ERR_CONFIGURATION`: the exchange's configuration is wrong (for
    /// example `map_claims` returned a claim it may not set).
    Configuration,
    /// `ERR_INTERNAL`: a bug.
    Internal,
}

impl ErrorCode {
    /// The code as the npm package spells it, such as `"ERR_JWT_EXPIRED"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JwtTooLarge => "ERR_JWT_TOO_LARGE",
            Self::JwtMalformed => "ERR_JWT_MALFORMED",
            Self::JwtAlgorithmNotAllowed => "ERR_JWT_ALGORITHM_NOT_ALLOWED",
            Self::JwtCriticalHeader => "ERR_JWT_CRITICAL_HEADER",
            Self::JwtUnencodedPayload => "ERR_JWT_UNENCODED_PAYLOAD",
            Self::JwtTypeMismatch => "ERR_JWT_TYPE_MISMATCH",
            Self::JwtInvalidClaim => "ERR_JWT_INVALID_CLAIM",
            Self::JwtMissingClaim => "ERR_JWT_MISSING_CLAIM",
            Self::JwtUnknownIssuer => "ERR_JWT_UNKNOWN_ISSUER",
            Self::JwtKeyNotFound => "ERR_JWT_KEY_NOT_FOUND",
            Self::JwtAmbiguousKey => "ERR_JWT_AMBIGUOUS_KEY",
            Self::JwtSignatureInvalid => "ERR_JWT_SIGNATURE_INVALID",
            Self::JwtExpired => "ERR_JWT_EXPIRED",
            Self::JwtNotYetValid => "ERR_JWT_NOT_YET_VALID",
            Self::JwtIssuedInFuture => "ERR_JWT_ISSUED_IN_FUTURE",
            Self::JwtAudienceMismatch => "ERR_JWT_AUDIENCE_MISMATCH",
            Self::JwksUnavailable => "ERR_JWKS_UNAVAILABLE",
            Self::JwksInvalid => "ERR_JWKS_INVALID",
            Self::ExchangeRequest => "ERR_EXCHANGE_REQUEST",
            Self::ExchangeGrantType => "ERR_EXCHANGE_GRANT_TYPE",
            Self::ExchangeTarget => "ERR_EXCHANGE_TARGET",
            Self::ExchangeScope => "ERR_EXCHANGE_SCOPE",
            Self::ExchangeTokenKind => "ERR_EXCHANGE_TOKEN_KIND",
            Self::ExchangeDenied => "ERR_EXCHANGE_DENIED",
            Self::Configuration => "ERR_CONFIGURATION",
            Self::Internal => "ERR_INTERNAL",
        }
    }

    /// The coarse group of the code, as the npm package's `kind`:
    /// `"malformed"`, `"policy"`, `"signature"`, `"unavailable"`,
    /// `"request"`, `"configuration"` or `"internal"`. It decides the HTTP
    /// answer ([`TokenExchange::failure`](super::TokenExchange::failure)).
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::JwtSignatureInvalid => "signature",
            Self::JwtTooLarge | Self::JwtMalformed | Self::JwtInvalidClaim => "malformed",
            Self::JwksUnavailable | Self::JwksInvalid => "unavailable",
            Self::ExchangeRequest | Self::ExchangeGrantType => "request",
            Self::Configuration => "configuration",
            Self::Internal => "internal",
            _ => "policy",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An exchange that was refused: a stable [`code`](Self::code) and a
/// message that says what to do next. The message never contains the
/// provider token; values from it are cut to 64 characters, without
/// control characters or quotes. It is for your logs
/// ([`TokenExchangeBuilder::on_error`](super::TokenExchangeBuilder::on_error)):
/// the token endpoint never sends it to the client.
#[derive(Debug)]
pub struct ExchangeError {
    code: ErrorCode,
    message: String,
}

impl ExchangeError {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The stable code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// What went wrong and what to do next.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ExchangeError {}

/// A refusal with `code`, for the `?` operator.
pub(crate) fn refuse<T>(code: ErrorCode, message: impl Into<String>) -> Result<T, ExchangeError> {
    Err(ExchangeError::new(code, message))
}
