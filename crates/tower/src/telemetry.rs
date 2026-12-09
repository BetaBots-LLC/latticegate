//! Metrics and spans for every verification and every JWK Set fetch, through
//! the [`metrics`] and [`tracing`] facades (feature `telemetry`).
//!
//! With the feature on, every [`AuthLayer`](crate::AuthLayer) and every
//! [`RemoteJwks`](crate::RemoteJwks) records:
//!
//! | Name | Kind | Unit | Attributes |
//! | --- | --- | --- | --- |
//! | [`VERIFICATIONS`] | counter | count (`{verification}`) | [`OUTCOME`], [`ALGORITHM_NAME`], [`ALGORITHM_CLASS`], and [`ERROR_TYPE`] unless accepted |
//! | [`VERIFICATION_DURATION`] | histogram | seconds (`s`) | [`OUTCOME`], [`ALGORITHM_NAME`], [`ALGORITHM_CLASS`] |
//! | [`JWKS_FETCHES`] | counter | count (`{fetch}`) | [`FETCH_OUTCOME`], [`FETCH_REASON`], and [`ERROR_TYPE`] unless fetched |
//! | span [`VERIFY_SPAN`] | `tracing` span, INFO | | as [`VERIFICATIONS`]; `otel.status_code = "error"` unless accepted |
//! | span [`JWKS_FETCH_SPAN`] | `tracing` span, INFO | | as [`JWKS_FETCHES`]; `otel.status_code = "error"` unless fetched |
//!
//! Nothing is recorded unless the application installs a `metrics`
//! recorder (an exporter) or a `tracing` subscriber; the names are the
//! OpenTelemetry names, which an OpenTelemetry bridge
//! (`tracing-opentelemetry`, an OpenTelemetry `metrics` exporter) exports
//! as they are. The same names, units and values as the npm package's
//! `telemetry` option; the reference, with the cardinality bound, is
//! <https://latticegate.dev/docs/reference/telemetry>.
//!
//! **What never appears.** Every attribute value is one of the constants of
//! this module: the outcome, the algorithm's exact name if it is one of
//! [`ALGORITHM_NAMES`] (else `other`, whatever an attacker writes into a
//! token's header), its class, and the stable error code. Never the token or
//! a part of it, a claim, a key ID, a key, the JWK Set URL or an error
//! message. The issuer and the audience are not attributes either: they are
//! the same for every verification of a layer; name the service with your
//! exporter's resource attributes (`service.name`).
//!
//! **Never in the request path.** A recorder or subscriber that panics is
//! caught (unless the binary aborts on panic): what the layer answers does
//! not change.
//!
//! The histogram is recorded as a [`Duration`](std::time::Duration), which
//! the `metrics` facade converts to seconds; this crate does no floating-point
//! arithmetic. Buckets are the exporter's to configure; [`DURATION_BUCKETS_MICROS`]
//! are the boundaries the npm package advises.
//!
//! For the migration verifier of `latticegate-jose`, which a layer never
//! uses (it accepts classical tokens), [`verify`] records the same signals.
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Install a metrics recorder and a tracing subscriber first (an exporter of
//! // your choice), then build the layer as usual: it records by itself.
//! latticegate_tower::telemetry::describe(); // units and descriptions, for recorders installed late
//! # Ok(())
//! # }
//! ```

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use http::HeaderMap;
use latticegate_jose::{Algorithm, Error as JoseError, Verified, Verifier};
use metrics::Unit;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::Span;
use tracing::field::Empty;

use crate::bearer::{self, Credential};
use crate::remote::FetchReason;
use crate::{KeySetError, MalformedCredentials, Rejection};

/// Counter: token verifications, one per request a layer authenticates
/// (and one per call of [`verify`]).
pub const VERIFICATIONS: &str = "latticegate.verifications";
/// Histogram: time to authenticate a request, waiting for keys included.
pub const VERIFICATION_DURATION: &str = "latticegate.verification.duration";
/// Counter: fetches of the issuer's JWK Set by a [`RemoteJwks`](crate::RemoteJwks).
pub const JWKS_FETCHES: &str = "latticegate.jwks.fetches";
/// The span of one verification.
pub const VERIFY_SPAN: &str = "latticegate.verify";
/// The span of one JWK Set fetch.
pub const JWKS_FETCH_SPAN: &str = "latticegate.jwks.fetch";

/// Attribute: how the request was answered, one of [`OUTCOMES`].
pub const OUTCOME: &str = "latticegate.verification.outcome";
/// Attribute: the token's `alg`, one of [`ALGORITHM_NAMES`].
pub const ALGORITHM_NAME: &str = "latticegate.algorithm.name";
/// Attribute: the class of [`ALGORITHM_NAME`], one of [`ALGORITHM_CLASSES`].
pub const ALGORITHM_CLASS: &str = "latticegate.algorithm.class";
/// Attribute: the stable error code of a refusal, one of [`ERROR_TYPES`]
/// (the OpenTelemetry attribute `error.type`).
pub const ERROR_TYPE: &str = "error.type";
/// Attribute: how a JWK Set fetch ended, one of [`FETCH_OUTCOMES`].
pub const FETCH_OUTCOME: &str = "latticegate.jwks.fetch.outcome";
/// Attribute: what caused a JWK Set fetch, one of [`FETCH_REASONS`].
pub const FETCH_REASON: &str = "latticegate.jwks.fetch.reason";

/// The values of [`OUTCOME`]: `accepted`; `refused` (400, 401 or 403);
/// `unavailable` (503); `error` (500, which only the npm package answers).
pub const OUTCOMES: [&str; 4] = ["accepted", "refused", "unavailable", "error"];

/// The values of [`ALGORITHM_NAME`]: the algorithms this project can name,
/// then `other` for any other value, a header that cannot be read, and no
/// token at all.
pub const ALGORITHM_NAMES: [&str; 21] = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "ES256",
    "ES384",
    "ES512",
    "ES256K",
    "EdDSA",
    "Ed25519",
    "Ed448",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "HS256",
    "HS384",
    "HS512",
    "none",
    OTHER,
];

/// The values of [`ALGORITHM_CLASS`]: `post-quantum` (ML-DSA), `classical`
/// (quantum-vulnerable: ECDSA, EdDSA, RSA), `symmetric` (HMAC), `none` and
/// `unknown` (`other`).
pub const ALGORITHM_CLASSES: [&str; 5] =
    ["post-quantum", "classical", "symmetric", "none", "unknown"];

/// The values of [`ERROR_TYPE`] for a verification: the error codes of the
/// npm package's `LatticegateError` (the same strings), and `_OTHER`.
pub const ERROR_TYPES: [&str; 32] = [
    "ERR_BEARER_MISSING",
    "ERR_BEARER_MULTIPLE",
    "ERR_BEARER_MALFORMED",
    "ERR_JWT_TOO_LARGE",
    "ERR_JWT_MALFORMED",
    "ERR_JWT_ALGORITHM_NOT_ALLOWED",
    "ERR_JWT_CRITICAL_HEADER",
    "ERR_JWT_UNENCODED_PAYLOAD",
    "ERR_JWT_TYPE_MISMATCH",
    "ERR_JWT_INVALID_CLAIM",
    "ERR_JWT_MISSING_CLAIM",
    "ERR_JWT_UNKNOWN_ISSUER",
    "ERR_JWT_KEY_NOT_FOUND",
    "ERR_JWT_AMBIGUOUS_KEY",
    "ERR_JWT_SIGNATURE_INVALID",
    "ERR_JWT_EXPIRED",
    "ERR_JWT_NOT_YET_VALID",
    "ERR_JWT_ISSUED_IN_FUTURE",
    "ERR_JWT_AUDIENCE_MISMATCH",
    "ERR_JWT_CLAIMS_REJECTED",
    "ERR_JWT_TEST_TOKEN",
    "ERR_INSUFFICIENT_SCOPE",
    JWKS_UNAVAILABLE,
    JWKS_INVALID,
    "ERR_JWK_INVALID",
    "ERR_CONFIGURATION",
    "ERR_PROFILE_INVALID",
    "ERR_UNKNOWN_PROFILE",
    "ERR_WASM_LOAD",
    "ERR_RANDOM_SOURCE",
    "ERR_INTERNAL",
    "_OTHER",
];

/// The values of [`FETCH_OUTCOME`]: `fetched` (a valid set, now in use),
/// `failed` (no usable answer) and `refused` (an answer that is not a usable
/// JWK Set).
pub const FETCH_OUTCOMES: [&str; 3] = ["fetched", "failed", "refused"];

/// The values of [`FETCH_REASON`]: `load` (no current set cached), `refresh`
/// (the early refresh near the end of the cache lifetime) and `unknown_kid`
/// (a token named a key the set does not have).
pub const FETCH_REASONS: [&str; 3] = ["load", "refresh", "unknown_kid"];

/// The values of [`ERROR_TYPE`] for a fetch.
pub const FETCH_ERROR_TYPES: [&str; 2] = [JWKS_UNAVAILABLE, JWKS_INVALID];

/// A header segment longer than this is not decoded: its algorithm is
/// `other`.
pub const MAX_HEADER_CHARS: usize = 4096;

/// The histogram boundaries the npm package advises, in microseconds (100
/// µs to the 5-second fetch timeout), for configuring your exporter's
/// buckets; in seconds they are 0.0001, 0.00025, …, 5.
pub const DURATION_BUCKETS_MICROS: [u64; 15] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000, 2_500_000, 5_000_000,
];

const OTHER: &str = "other";
const JWKS_UNAVAILABLE: &str = "ERR_JWKS_UNAVAILABLE";
const JWKS_INVALID: &str = "ERR_JWKS_INVALID";

const VERIFICATIONS_DESCRIPTION: &str = "Token verifications, one per request the middleware \
                                         authenticates, by outcome, algorithm, algorithm class \
                                         and the error code of a refusal";
const DURATION_DESCRIPTION: &str =
    "Time to authenticate a request, waiting for the issuer's keys included";
const FETCHES_DESCRIPTION: &str =
    "Fetches of the issuer's JWK Set, by outcome and by what caused them";

/// Describes the three instruments (unit and description) to the
/// installed `metrics` recorder. Building an [`AuthLayer`](crate::AuthLayer)
/// or a [`RemoteJwks`](crate::RemoteJwks) calls it; call it yourself if you
/// install the recorder after that.
pub fn describe() {
    quietly(|| {
        metrics::describe_counter!(VERIFICATIONS, Unit::Count, VERIFICATIONS_DESCRIPTION);
        metrics::describe_histogram!(VERIFICATION_DURATION, Unit::Seconds, DURATION_DESCRIPTION);
        metrics::describe_counter!(JWKS_FETCHES, Unit::Count, FETCHES_DESCRIPTION);
    });
}

/// Verifies `token` with `verifier` (`Verifier::verify_as`) and records the
/// verification as a layer does: the counter, the histogram and the span,
/// `accepted` with the algorithm and its class, or `refused` with the error
/// code. For the migration verifier of `latticegate-jose`, which accepts
/// classical tokens under its `MigrationPhase` (feature `classical`): each
/// one it accepts is counted as `accepted` and `classical`, which is how a
/// dashboard shows the share of classical tokens during a migration.
///
/// # Errors
///
/// As `Verifier::verify_as`.
pub fn verify<C: DeserializeOwned>(
    verifier: &Verifier,
    token: &str,
) -> Result<Verified<C>, JoseError> {
    let probe = VerificationProbe::start();
    let outcome = verifier.verify_as::<C>(token);
    match &outcome {
        Ok(verified) => probe.accepted(verified.algorithm),
        Err(error) => probe.record(
            "refused",
            algorithm_name(header_algorithm(token)),
            Some(jose_code(error)),
        ),
    }
    outcome
}

// ---------------------------------------------------------------------------
// The closed sets
// ---------------------------------------------------------------------------

/// `alg` as an attribute value: its exact name if it is one of
/// [`ALGORITHM_NAMES`], else `other`.
pub(crate) fn algorithm_name(alg: Option<&str>) -> &'static str {
    alg.and_then(|alg| {
        ALGORITHM_NAMES
            .iter()
            .copied()
            .find(|name| *name != OTHER && *name == alg)
    })
    .unwrap_or(OTHER)
}

/// The class of a name from [`algorithm_name`].
pub(crate) fn algorithm_class(name: &str) -> &'static str {
    if name.starts_with("ML-DSA-") {
        "post-quantum"
    } else if name.starts_with("HS") {
        "symmetric"
    } else if name == "none" {
        "none"
    } else if name == OTHER {
        "unknown"
    } else {
        "classical"
    }
}

/// The code of a token error, as the npm package's WebAssembly binding
/// names the same `latticegate_jose::Error`.
pub(crate) fn jose_code(error: &JoseError) -> &'static str {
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

/// The code of a refusal of the layer.
pub(crate) fn rejection_code(rejection: &Rejection) -> &'static str {
    match rejection {
        Rejection::MissingCredentials | Rejection::OtherScheme => "ERR_BEARER_MISSING",
        Rejection::MalformedCredentials(MalformedCredentials::MultipleAuthorizationHeaders) => {
            "ERR_BEARER_MULTIPLE"
        }
        Rejection::MalformedCredentials(_) => "ERR_BEARER_MALFORMED",
        Rejection::InvalidToken(error) => jose_code(error),
        Rejection::TestToken => "ERR_JWT_TEST_TOKEN",
        Rejection::InsufficientScope { .. } => "ERR_INSUFFICIENT_SCOPE",
        Rejection::KeysUnavailable { error, .. } => key_set_code(error),
    }
}

/// The `alg` member of a token's protected header, read WITHOUT verifying,
/// only to label a refusal. As the npm package reads it: either base64
/// alphabet, padding as `atob` accepts it, UTF-8 JSON.
pub(crate) fn header_algorithm(token: &str) -> Option<&'static str> {
    let (header, _) = token.split_once('.')?;
    if header.is_empty() || header.len() > MAX_HEADER_CHARS {
        return None;
    }
    let bytes = forgiving_base64(header)?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    // The decoded text is discarded; only the matching constant is kept.
    let name = algorithm_name(value.get("alg").and_then(Value::as_str));
    (name != OTHER).then_some(name)
}

/// The forgiving-base64 decode of the WHATWG Infra standard (what `atob`
/// does), over both alphabets: up to two `=` removed when the length is a
/// multiple of 4, then a length of 1 modulo 4 or any other character fails.
fn forgiving_base64(text: &str) -> Option<Vec<u8>> {
    let mut text = text;
    if text.len() % 4 == 0 {
        for _ in 0..2 {
            text = text.strip_suffix('=').unwrap_or(text);
        }
    }
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in text.bytes() {
        let sextet = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(sextet);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let [low, ..] = (buffer >> bits).to_le_bytes();
            out.push(low);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------

/// Runs `step` and drops whatever it panics with: a recorder or subscriber
/// must not change what the layer answers.
fn quietly(step: impl FnOnce()) {
    drop(catch_unwind(AssertUnwindSafe(step)));
}

fn span(make: impl FnOnce() -> Span) -> Span {
    catch_unwind(AssertUnwindSafe(make)).unwrap_or_else(|_| Span::none())
}

/// Times one verification, from the request's arrival to its answer.
pub(crate) struct VerificationProbe {
    started: Instant,
    span: Span,
}

impl VerificationProbe {
    pub(crate) fn start() -> Self {
        let span = span(|| {
            tracing::info_span!(
                "latticegate.verify",
                otel.kind = "internal",
                otel.status_code = Empty,
                "latticegate.verification.outcome" = Empty,
                "latticegate.algorithm.name" = Empty,
                "latticegate.algorithm.class" = Empty,
                "error.type" = Empty,
            )
        });
        Self {
            started: Instant::now(),
            span,
        }
    }

    /// A verified token, with the algorithm that verified it.
    pub(crate) fn accepted(self, algorithm: Algorithm) {
        self.record("accepted", algorithm_name(Some(algorithm.name())), None);
    }

    /// A refusal: the algorithm is read (unverified) from the request's token.
    pub(crate) fn refused(self, rejection: &Rejection, headers: &HeaderMap) {
        let alg = match bearer::extract(headers) {
            Credential::Bearer(token) => header_algorithm(token),
            _ => None,
        };
        let outcome = if rejection.status() == http::StatusCode::SERVICE_UNAVAILABLE {
            "unavailable"
        } else {
            "refused"
        };
        self.record(
            outcome,
            algorithm_name(alg),
            Some(rejection_code(rejection)),
        );
    }

    fn record(self, outcome: &'static str, name: &'static str, code: Option<&'static str>) {
        let Self { started, span } = self;
        let elapsed = started.elapsed();
        let class = algorithm_class(name);
        quietly(|| match code {
            None => metrics::counter!(
                VERIFICATIONS,
                OUTCOME => outcome,
                ALGORITHM_NAME => name,
                ALGORITHM_CLASS => class,
            )
            .increment(1),
            Some(code) => metrics::counter!(
                VERIFICATIONS,
                OUTCOME => outcome,
                ALGORITHM_NAME => name,
                ALGORITHM_CLASS => class,
                ERROR_TYPE => code,
            )
            .increment(1),
        });
        quietly(|| {
            metrics::histogram!(
                VERIFICATION_DURATION,
                OUTCOME => outcome,
                ALGORITHM_NAME => name,
                ALGORITHM_CLASS => class,
            )
            .record(elapsed);
        });
        quietly(|| {
            span.record(OUTCOME, outcome);
            span.record(ALGORITHM_NAME, name);
            span.record(ALGORITHM_CLASS, class);
            if let Some(code) = code {
                span.record(ERROR_TYPE, code);
                span.record("otel.status_code", "error");
            }
        });
        // Closing the span runs the subscriber's code too.
        quietly(move || drop(span));
    }
}

/// Times one fetch of a JWK Set.
pub(crate) struct FetchProbe {
    reason: &'static str,
    span: Span,
}

impl FetchProbe {
    pub(crate) fn start(reason: FetchReason) -> Self {
        let reason = match reason {
            FetchReason::Load => "load",
            FetchReason::Refresh => "refresh",
            FetchReason::UnknownKid => "unknown_kid",
        };
        let span = span(|| {
            tracing::info_span!(
                "latticegate.jwks.fetch",
                otel.kind = "internal",
                otel.status_code = Empty,
                "latticegate.jwks.fetch.outcome" = Empty,
                "latticegate.jwks.fetch.reason" = reason,
                "error.type" = Empty,
            )
        });
        Self { reason, span }
    }

    pub(crate) fn finish<T>(self, outcome: &Result<T, KeySetError>) {
        let Self { reason, span } = self;
        let (result, code) = match outcome {
            Ok(_) => ("fetched", None),
            Err(error) => {
                let code = key_set_code(error);
                let result = if code == JWKS_INVALID {
                    "refused"
                } else {
                    "failed"
                };
                (result, Some(code))
            }
        };
        quietly(|| match code {
            None => metrics::counter!(
                JWKS_FETCHES,
                FETCH_OUTCOME => result,
                FETCH_REASON => reason,
            )
            .increment(1),
            Some(code) => metrics::counter!(
                JWKS_FETCHES,
                FETCH_OUTCOME => result,
                FETCH_REASON => reason,
                ERROR_TYPE => code,
            )
            .increment(1),
        });
        quietly(|| {
            span.record(FETCH_OUTCOME, result);
            if let Some(code) = code {
                span.record(ERROR_TYPE, code);
                span.record("otel.status_code", "error");
            }
        });
        quietly(move || drop(span));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ALGORITHM_CLASSES, ALGORITHM_NAMES, ERROR_TYPES, algorithm_class, algorithm_name,
        forgiving_base64, header_algorithm,
    };

    #[test]
    fn names_map_to_themselves_and_everything_else_to_other() {
        for name in ALGORITHM_NAMES {
            assert_eq!(algorithm_name(Some(name)), name);
            assert!(ALGORITHM_CLASSES.contains(&algorithm_class(name)));
        }
        for made_up in [
            "ml-dsa-65",
            "ML-DSA-65 ",
            "ML-DSA-650",
            "",
            "__proto__",
            "other",
        ] {
            assert_eq!(algorithm_name(Some(made_up)), "other", "{made_up:?}");
        }
        assert_eq!(algorithm_name(None), "other");
        assert!(ERROR_TYPES.iter().all(|code| code.len() <= 32));
    }

    #[test]
    fn base64_decodes_as_atob_does() {
        assert_eq!(forgiving_base64("YQ").as_deref(), Some(&b"a"[..]));
        assert_eq!(forgiving_base64("YQ==").as_deref(), Some(&b"a"[..]));
        assert_eq!(forgiving_base64("YQ="), None);
        assert_eq!(forgiving_base64("Y"), None);
        assert_eq!(forgiving_base64("Y=Q="), None);
        assert_eq!(
            forgiving_base64("-_+/").as_deref(),
            Some(&[0xfb, 0xff, 0xbf][..])
        );
        assert_eq!(header_algorithm("eyJhbGciOiJFUzI1NiJ9.e30."), Some("ES256"));
        assert_eq!(header_algorithm("eyJhbGciOiJFUzI1NiJ9"), None);
        assert_eq!(header_algorithm(".e30."), None);
    }
}
