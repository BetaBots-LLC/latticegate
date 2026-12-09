//! Why a request was refused, and the HTTP answer for each reason
//! (RFC 6750, Section 3; RFC 9110, Sections 11.6.1 and 10.2.3).

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use http::header::{CACHE_CONTROL, RETRY_AFTER, WWW_AUTHENTICATE};
use http::{HeaderValue, Response, StatusCode};

use crate::KeySetError;

/// How an `Authorization` header fails to be a bearer credential
/// (RFC 6750, Section 2.1; RFC 9110, Section 11.6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MalformedCredentials {
    /// More than one `Authorization` header (RFC 9110, Section 5.3: it is a
    /// singleton field).
    MultipleAuthorizationHeaders,
    /// The header holds bytes other than visible ASCII, space and tab
    /// (including any non-ASCII or non-UTF-8 byte).
    NotVisibleAscii,
    /// `Bearer` with no token after it.
    EmptyToken,
    /// Whitespace inside the token, or a tab between `Bearer` and the token.
    WhitespaceInToken,
    /// A character outside the `b64token` syntax (for example a comma, a
    /// quote, or `=` other than trailing padding).
    InvalidCharacter,
    /// A gRPC request with binary `authorization-bin` metadata (feature
    /// `tonic`): the token is read from ASCII `authorization` metadata only,
    /// and a second, binary credential is refused as a second
    /// `Authorization` header is.
    BinaryAuthorization,
}

impl fmt::Display for MalformedCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MultipleAuthorizationHeaders => {
                "the request has more than one Authorization header; the client must send exactly \
                 one"
            }
            Self::NotVisibleAscii => {
                "the Authorization header contains bytes that are not visible ASCII; the client \
                 must send `Bearer <token>` with the token exactly as issued"
            }
            Self::EmptyToken => {
                "the Authorization header has the Bearer scheme but no token; the client must \
                 send `Authorization: Bearer <token>`"
            }
            Self::WhitespaceInToken => {
                "the bearer token contains whitespace; the client must send the token as one word, \
                 after `Bearer` and a single space"
            }
            Self::InvalidCharacter => {
                "the bearer token contains a character outside the b64token syntax; the client \
                 must send the token exactly as issued, without quotes, commas or other additions"
            }
            Self::BinaryAuthorization => {
                "the gRPC request carries binary authorization-bin metadata; the client must send \
                 the token only as ASCII metadata, `authorization: Bearer <token>`"
            }
        })
    }
}

/// Why [`AuthLayer`](crate::AuthLayer) refused a request.
///
/// The layer answers with [`response`](Self::response): a status code,
/// `WWW-Authenticate` and, for 503, `Retry-After`, with an empty body. The
/// body never says why; this value does, for your logs and metrics, through
/// [`AuthLayerBuilder::on_reject`](crate::AuthLayerBuilder::on_reject).
///
/// | Variant | Status | `WWW-Authenticate` |
/// | --- | --- | --- |
/// | [`MissingCredentials`](Self::MissingCredentials), [`OtherScheme`](Self::OtherScheme) | 401 | `Bearer` |
/// | [`MalformedCredentials`](Self::MalformedCredentials) | 400 | `Bearer error="invalid_request"` |
/// | [`InvalidToken`](Self::InvalidToken), [`TestToken`](Self::TestToken) | 401 | `Bearer error="invalid_token"` |
/// | [`InsufficientScope`](Self::InsufficientScope) | 403 | `Bearer error="insufficient_scope", scope="…"` |
/// | [`KeysUnavailable`](Self::KeysUnavailable) | 503 | none; `Retry-After: <seconds>` |
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Rejection {
    /// No `Authorization` header (RFC 6750, Section 3.1: no error code).
    MissingCredentials,
    /// An `Authorization` header with a scheme other than `Bearer`; treated
    /// as no bearer credentials.
    OtherScheme,
    /// The `Authorization` header is not a valid bearer credential
    /// (RFC 6750, Section 3.1: `invalid_request`, 400).
    MalformedCredentials(MalformedCredentials),
    /// The token was refused by [`latticegate_jose::Verifier`]: malformed,
    /// bad signature, unknown key, wrong issuer, audience or type, expired,
    /// an algorithm that is not allowed (including every classical one and
    /// `none`), or claims that do not match the claims type.
    InvalidToken(latticegate_jose::Error),
    /// The token verified, but carries [`TEST_TOKEN_CLAIM`](crate::TEST_TOKEN_CLAIM):
    /// it was made by a `TestIssuer` (feature `testing`), and this layer
    /// was not. Answered as an invalid token (401). A test issuer, or its
    /// key, is wired into this service by mistake.
    TestToken,
    /// The token is valid but lacks scopes the layer requires (RFC 6750,
    /// Section 3.1: `insufficient_scope`, 403). Only this crate constructs
    /// it.
    #[non_exhaustive]
    InsufficientScope {
        /// The required scopes the token does not have.
        missing: Vec<String>,
        /// Every scope the layer requires, sent in the `scope` attribute.
        required: Arc<[String]>,
    },
    /// The issuer's keys are not available (the JWK Set could not be
    /// fetched or used, or the cached copy expired and could not be
    /// refreshed), so no token can be verified (503). Only this crate
    /// constructs it.
    #[non_exhaustive]
    KeysUnavailable {
        /// Why the keys are not available.
        error: KeySetError,
        /// When a new attempt to get them is allowed.
        retry_after: Duration,
    },
}

impl Rejection {
    /// The HTTP status code of the answer.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::MissingCredentials
            | Self::OtherScheme
            | Self::InvalidToken(_)
            | Self::TestToken => StatusCode::UNAUTHORIZED,
            Self::MalformedCredentials(_) => StatusCode::BAD_REQUEST,
            Self::InsufficientScope { .. } => StatusCode::FORBIDDEN,
            Self::KeysUnavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The `WWW-Authenticate` challenge of the answer, if it has one.
    #[must_use]
    pub fn www_authenticate(&self) -> Option<HeaderValue> {
        Some(match self {
            Self::MissingCredentials | Self::OtherScheme => HeaderValue::from_static("Bearer"),
            Self::MalformedCredentials(_) => {
                HeaderValue::from_static(r#"Bearer error="invalid_request""#)
            }
            Self::InvalidToken(_) | Self::TestToken => {
                HeaderValue::from_static(r#"Bearer error="invalid_token""#)
            }
            Self::InsufficientScope { required, .. } => {
                // The scope attribute is sent only if every scope is a
                // scope-token (RFC 6749, Section 3.3: visible ASCII without
                // space, quote or backslash), so nothing can break out of
                // the quoted string. The layer checks this when it is
                // built; this check holds whatever the value.
                let plain = HeaderValue::from_static(r#"Bearer error="insufficient_scope""#);
                if required.is_empty() || !required.iter().all(|scope| is_scope_token(scope)) {
                    plain
                } else {
                    let value = format!(
                        r#"Bearer error="insufficient_scope", scope="{}""#,
                        required.join(" ")
                    );
                    HeaderValue::from_str(&value).unwrap_or(plain)
                }
            }
            Self::KeysUnavailable { .. } => return None,
        })
    }

    /// The answer the layer sends: [`status`](Self::status),
    /// [`www_authenticate`](Self::www_authenticate), `Retry-After` for
    /// 503, `Cache-Control: no-store`, and an empty (default) body. Use it to answer the same way
    /// outside a Tower stack, for example in an `ext_authz` server.
    #[must_use]
    pub fn response<B: Default>(&self) -> Response<B> {
        let mut response = Response::new(B::default());
        *response.status_mut() = self.status();
        let headers = response.headers_mut();
        // An answer about this request's credentials is never cached.
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(challenge) = self.www_authenticate() {
            headers.insert(WWW_AUTHENTICATE, challenge);
        }
        if let Self::KeysUnavailable { retry_after, .. } = self {
            headers.insert(
                RETRY_AFTER,
                HeaderValue::from(retry_after_secs(*retry_after)),
            );
        }
        response
    }

    /// The stable error code of this refusal: the code the npm package's
    /// middleware gives the same request (`ERR_BEARER_MISSING`,
    /// `ERR_JWT_EXPIRED`, `ERR_INSUFFICIENT_SCOPE`, `ERR_JWKS_UNAVAILABLE`
    /// …), documented in the error reference
    /// (<https://latticegate.dev/docs/reference/errors>). Codes are stable
    /// API; the `Display` text may improve. The gRPC answers (feature
    /// `tonic`) carry it in the metadata entry `latticegate-error-code`; the
    /// HTTP answers carry no code (RFC 6750 says what the client may be
    /// told), so log it from [`on_reject`](crate::AuthLayerBuilder::on_reject).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingCredentials | Self::OtherScheme => "ERR_BEARER_MISSING",
            Self::MalformedCredentials(MalformedCredentials::MultipleAuthorizationHeaders) => {
                "ERR_BEARER_MULTIPLE"
            }
            Self::MalformedCredentials(_) => "ERR_BEARER_MALFORMED",
            Self::InvalidToken(error) => jose_code(error),
            Self::TestToken => "ERR_JWT_TEST_TOKEN",
            Self::InsufficientScope { .. } => "ERR_INSUFFICIENT_SCOPE",
            Self::KeysUnavailable { error, .. } => key_set_code(error),
        }
    }

    /// Whole seconds until a new attempt to get the keys is allowed, for a
    /// [`KeysUnavailable`](Self::KeysUnavailable) refusal: the value of
    /// `Retry-After`.
    #[cfg(feature = "tonic")]
    pub(crate) fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::KeysUnavailable { retry_after, .. } => Some(retry_after_secs(*retry_after)),
            _ => None,
        }
    }
}

/// `ERR_JWKS_UNAVAILABLE`: no usable answer from the issuer.
pub(crate) const JWKS_UNAVAILABLE: &str = "ERR_JWKS_UNAVAILABLE";
/// `ERR_JWKS_INVALID`: an answer that is not a usable JWK Set.
pub(crate) const JWKS_INVALID: &str = "ERR_JWKS_INVALID";

/// The code of a token error, as the npm package's WebAssembly binding
/// names the same `latticegate_jose::Error`.
pub(crate) fn jose_code(error: &latticegate_jose::Error) -> &'static str {
    use latticegate_jose::Error as JoseError;
    match error {
        JoseError::TokenTooLarge { .. } => "ERR_JWT_TOO_LARGE",
        JoseError::Malformed(_) => "ERR_JWT_MALFORMED",
        JoseError::InvalidClaim(_) => "ERR_JWT_INVALID_CLAIM",
        JoseError::InvalidKey(_) => "ERR_JWK_INVALID",
        JoseError::AlgorithmNotAllowed { .. } => "ERR_JWT_ALGORITHM_NOT_ALLOWED",
        JoseError::CriticalHeaderNotSupported { .. } => "ERR_JWT_CRITICAL_HEADER",
        JoseError::UnencodedPayloadNotSupported => "ERR_JWT_UNENCODED_PAYLOAD",
        JoseError::TypeMismatch => "ERR_JWT_TYPE_MISMATCH",
        JoseError::UnknownIssuer { .. } => "ERR_JWT_UNKNOWN_ISSUER",
        JoseError::KeyNotFound { .. } => "ERR_JWT_KEY_NOT_FOUND",
        JoseError::AmbiguousKey { .. } => "ERR_JWT_AMBIGUOUS_KEY",
        JoseError::MissingClaim(_) => "ERR_JWT_MISSING_CLAIM",
        JoseError::AudienceMismatch => "ERR_JWT_AUDIENCE_MISMATCH",
        JoseError::Expired { .. } => "ERR_JWT_EXPIRED",
        JoseError::NotYetValid { .. } => "ERR_JWT_NOT_YET_VALID",
        JoseError::IssuedInFuture { .. } => "ERR_JWT_ISSUED_IN_FUTURE",
        JoseError::InvalidSignature => "ERR_JWT_SIGNATURE_INVALID",
        JoseError::Configuration(_) => "ERR_CONFIGURATION",
        JoseError::Random => "ERR_RANDOM_SOURCE",
        _ => "ERR_INTERNAL",
    }
}

/// The code of a key-set failure: `ERR_JWKS_INVALID` for an answer that is
/// not a usable set, `ERR_JWKS_UNAVAILABLE` for no usable answer.
pub(crate) fn key_set_code(error: &KeySetError) -> &'static str {
    match error {
        KeySetError::BodyTooLarge { .. }
        | KeySetError::InvalidDocument(_)
        | KeySetError::TooManyKeys { .. }
        | KeySetError::PrivateKeyMaterial { .. }
        | KeySetError::NoPostQuantumKey { .. }
        | KeySetError::Unusable(_) => JWKS_INVALID,
        KeySetError::NotLoaded
        | KeySetError::NoRuntime
        | KeySetError::TimedOut { .. }
        | KeySetError::Fetch(_)
        | KeySetError::Status(_)
        | KeySetError::Redirect { .. }
        | KeySetError::RedirectRefused { .. } => JWKS_UNAVAILABLE,
    }
}

/// RFC 6749, Section 3.3: `scope-token = 1*( %x21 / %x23-5B / %x5D-7E )`.
pub(crate) fn is_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.bytes().all(|byte| {
            byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
        })
}

/// Whole seconds, rounded up, at least 1 (RFC 9110, Section 10.2.3:
/// `delay-seconds`).
fn retry_after_secs(delay: Duration) -> u64 {
    let secs = delay
        .as_secs()
        .saturating_add(u64::from(delay.subsec_nanos() > 0));
    secs.max(1)
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredentials => f.write_str(
                "the request has no Authorization header; the client must send \
                 `Authorization: Bearer <access token>`",
            ),
            Self::OtherScheme => f.write_str(
                "the Authorization header uses a scheme other than Bearer; this service accepts \
                 only `Authorization: Bearer <access token>` (RFC 6750)",
            ),
            Self::MalformedCredentials(why) => write!(f, "{why} (RFC 6750, Section 2.1)"),
            Self::InvalidToken(error) => write!(f, "the bearer token was refused: {error}"),
            Self::TestToken => f.write_str(
                "the bearer token is a test token (it carries the claim latticegate_test_token \
                 that TestIssuer sets), and this layer was not built by a TestIssuer; a test \
                 issuer, or its key, is wired into this service by mistake: remove it from the \
                 service's configuration",
            ),
            Self::InsufficientScope { missing, required } => write!(
                f,
                "the token lacks the scope(s) \"{}\"; the client must obtain a token with the \
                 scope \"{}\"",
                missing.join(" "),
                required.join(" ")
            ),
            Self::KeysUnavailable { error, retry_after } => write!(
                f,
                "the issuer's keys are not available, so every token is refused until they are: \
                 {error} (next attempt allowed in {} s)",
                retry_after_secs(*retry_after)
            ),
        }
    }
}

impl std::error::Error for Rejection {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidToken(error) => Some(error),
            Self::KeysUnavailable { error, .. } => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{Rejection, retry_after_secs};

    fn challenge(required: &[&str]) -> String {
        let rejection = Rejection::InsufficientScope {
            missing: Vec::new(),
            required: required
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect::<Arc<[_]>>(),
        };
        let value = rejection.www_authenticate().expect("challenge");
        value.to_str().expect("visible ASCII").to_owned()
    }

    #[test]
    fn scopes_cannot_inject_into_the_challenge() {
        assert_eq!(
            challenge(&["orders:read", "orders:write"]),
            r#"Bearer error="insufficient_scope", scope="orders:read orders:write""#
        );
        for hostile in [
            r#"a", error_uri="https://evil.example"#,
            r"a\",
            "a\r\nSet-Cookie: x=1",
            "a b",
            "caf\u{e9}",
            "",
        ] {
            assert_eq!(
                challenge(&["orders:read", hostile]),
                r#"Bearer error="insufficient_scope""#,
                "{hostile:?}"
            );
        }
        assert_eq!(challenge(&[]), r#"Bearer error="insufficient_scope""#);
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_secs(30)), 30);
        assert_eq!(retry_after_secs(Duration::from_millis(29_001)), 30);
    }
}
