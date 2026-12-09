//! Every message of this crate says what to do next, the safe way first:
//! a token issued for another service or of another kind is fixed at the
//! issuer; a setting that weakens a check is named only in a sentence that
//! says "only", and an answer to a request never mentions switching a
//! check off.

mod common;

use std::time::Duration;

use common::{AUDIENCE, ISSUER, key};
use http::StatusCode;
use latticegate_tower::jose::{Algorithm, Error as JoseError, JwkSet};
use latticegate_tower::{
    AuthLayer, ConfigError, FetchError, KeySetError, MalformedCredentials, Rejection, RemoteJwks,
};

/// Settings that weaken a check.
const WIDENING: [&str; 15] = [
    "VerifierBuilder::allow",
    "VerifierBuilder::audience",
    "VerifierBuilder::issuer",
    "require_type",
    "AuthLayerBuilder::audience",
    "max_token_len",
    "max_body_len",
    "max_keys",
    "allow_redirects",
    "danger_allow_http",
    "AcceptClassicalAndPostQuantum",
    "allowed algorithms",
    "any_audience",
    "any_type",
    "leeway",
];

/// Options and words that switch a check off.
const SWITCH_OFF: [&str; 7] = [
    "any_audience",
    "any_type",
    "allow_classical",
    "danger_",
    "disable",
    "turn off",
    "giving up",
];

fn assert_safe_advice(message: &str) {
    let text = message
        .strip_prefix("configuration error: ")
        .unwrap_or(message);
    let (problem, advice) = text
        .split_once("; ")
        .or_else(|| text.split_once(": "))
        .unwrap_or_else(|| panic!("no advice after the problem: {message}"));
    assert!(!problem.is_empty(), "{message}");
    let first = advice.split(". ").next().unwrap_or(advice);
    let first = first.split("; ").next().unwrap_or(first);
    for word in SWITCH_OFF.iter().chain(&WIDENING) {
        for (at, _) in first.match_indices(word) {
            let before = &first[..at];
            assert!(
                ["remove ", "remove .", "keep ", "keep ."]
                    .iter()
                    .any(|safe| before.ends_with(safe)),
                "the first advice recommends {word}: {message}"
            );
        }
    }
    for sentence in advice.split(". ").flat_map(|part| part.split("; ")) {
        if WIDENING
            .iter()
            .chain(&SWITCH_OFF)
            .any(|word| sentence.contains(word))
            && !sentence.contains("remove")
        {
            assert!(
                sentence.contains("only") || sentence.contains("Only"),
                "a weakening setting without \"only\": {message}"
            );
        }
    }
}

fn every_jose_error() -> Vec<JoseError> {
    vec![
        JoseError::TokenTooLarge {
            len: 20_000,
            max: 16_384,
        },
        JoseError::Malformed("the header is not a JSON object"),
        JoseError::InvalidClaim("exp must be an integer NumericDate"),
        JoseError::InvalidKey("kty must be a string"),
        JoseError::AlgorithmNotAllowed {
            algorithm: "ES256".into(),
        },
        JoseError::CriticalHeaderNotSupported { name: "exp".into() },
        JoseError::UnencodedPayloadNotSupported,
        JoseError::TypeMismatch,
        JoseError::UnknownIssuer {
            issuer: "https://other.example".into(),
        },
        JoseError::KeyNotFound {
            kid: Some("k1".into()),
        },
        JoseError::KeyNotFound { kid: None },
        JoseError::AmbiguousKey { candidates: 2 },
        JoseError::MissingClaim("aud"),
        JoseError::AudienceMismatch,
        JoseError::Expired { exp: 1, now: 2 },
        JoseError::NotYetValid { nbf: 2, now: 1 },
        JoseError::IssuedInFuture { iat: 2, now: 1 },
        JoseError::InvalidSignature,
    ]
}

fn every_key_set_error() -> Vec<KeySetError> {
    vec![
        KeySetError::NotLoaded,
        KeySetError::NoRuntime,
        KeySetError::TimedOut {
            after: Duration::from_secs(5),
        },
        KeySetError::Fetch(FetchError::new("connection refused")),
        KeySetError::Status(StatusCode::NOT_FOUND),
        KeySetError::Redirect {
            status: StatusCode::FOUND,
            location: Some("https://id.example.com/keys".into()),
        },
        KeySetError::RedirectRefused {
            location: "http://evil.example/".into(),
            reason: "it changes the scheme",
        },
        KeySetError::BodyTooLarge { max: 131_072 },
        KeySetError::InvalidDocument("it is not JSON".into()),
        KeySetError::TooManyKeys { count: 40, max: 32 },
        KeySetError::PrivateKeyMaterial {
            index: 0,
            kid: Some("k".into()),
        },
        KeySetError::NoPostQuantumKey { skipped: 2 },
        KeySetError::Unusable(JoseError::Configuration(
            "issuer \"x\" has no key for any allowed algorithm".into(),
        )),
    ]
}

/// Every answer a request can get: the safe advice first, and never a
/// word about switching a check off.
#[test]
fn rejections_put_the_safe_fix_first_and_never_suggest_switching_a_check_off() {
    let mut rejections = vec![
        Rejection::MissingCredentials,
        Rejection::OtherScheme,
        Rejection::TestToken,
    ];
    for why in [
        MalformedCredentials::MultipleAuthorizationHeaders,
        MalformedCredentials::NotVisibleAscii,
        MalformedCredentials::EmptyToken,
        MalformedCredentials::WhitespaceInToken,
        MalformedCredentials::InvalidCharacter,
        MalformedCredentials::BinaryAuthorization,
    ] {
        // The reason alone says what to do, too.
        assert_safe_advice(&why.to_string());
        rejections.push(Rejection::MalformedCredentials(why));
    }
    rejections.extend(every_jose_error().into_iter().map(Rejection::InvalidToken));
    // KeysUnavailable carries one of these (it is built only by the layer).
    for error in every_key_set_error() {
        assert_safe_advice(&error.to_string());
    }
    for rejection in rejections {
        let message = rejection.to_string();
        assert_safe_advice(&message);
        for word in SWITCH_OFF {
            assert!(!message.contains(word), "{rejection:?}: {message}");
        }
        // The gRPC answer's message is for the client: the same rules.
        #[cfg(feature = "tonic")]
        {
            let status = rejection.grpc_status();
            assert_safe_advice(status.message());
            for word in SWITCH_OFF {
                assert!(
                    !status.message().contains(word),
                    "{rejection:?}: {status:?}"
                );
            }
        }
    }
}

/// The layer's answer to a token of another kind (an ID token): the issuer
/// issues an access token; the layer changes only if it is misconfigured.
#[test]
fn the_type_mismatch_answer_never_recommends_any_type() {
    let message = Rejection::InvalidToken(JoseError::TypeMismatch).to_string();
    assert!(!message.contains("any_type"), "{message}");
    assert!(message.contains("the issuer must issue"), "{message}");
    assert!(
        message.contains("only if this service's configuration is the mistake"),
        "{message}"
    );
}

fn config_error(outcome: Result<impl core::fmt::Debug, ConfigError>) -> String {
    match outcome {
        Err(error) => error.to_string(),
        Ok(built) => panic!("built: {built:?}"),
    }
}

/// Configurations that do not build: the safe fix first.
#[test]
fn configuration_errors_put_the_safe_fix_first() {
    let issuer_key = || key(Algorithm::MlDsa65, 1).verifying_key();
    let layer = || {
        AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .key(issuer_key())
    };
    let mut messages = vec![
        config_error(
            AuthLayer::builder()
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .build(),
        ),
        config_error(
            AuthLayer::builder()
                .audience(AUDIENCE)
                .key(issuer_key())
                .build(),
        ),
        config_error(
            AuthLayer::builder()
                .issuer(ISSUER)
                .key(issuer_key())
                .build(),
        ),
        config_error(layer().any_audience().build()),
        config_error(layer().require_type("JWT").any_type().build()),
        config_error(layer().allow(&[Algorithm::Es256]).build()),
        config_error(layer().leeway(601).build()),
        config_error(layer().require_scopes(["a b"]).build()),
        config_error(layer().issuer("https://second.example").build()),
        config_error(RemoteJwks::builder("http://id.example.com/jwks").build()),
        config_error(RemoteJwks::builder("not a url").build()),
        config_error(
            RemoteJwks::builder("https://id.example.com/jwks")
                .cooldown(Duration::ZERO)
                .build(),
        ),
        config_error(
            RemoteJwks::builder("https://id.example.com/jwks")
                .cache_lifetime(Duration::from_secs(200_000))
                .build(),
        ),
    ];
    #[cfg(feature = "axum")]
    {
        messages.push(config_error(latticegate_tower::ServeJwks::new(
            &JwkSet::new(),
        )));
        let k = key(Algorithm::MlDsa65, 1).verifying_key();
        messages.push(config_error(latticegate_tower::ServeJwks::new(
            &JwkSet::new().with_key(k.clone()).with_key(k),
        )));
    }
    #[cfg(not(feature = "axum"))]
    let _ = JwkSet::new();
    #[cfg(feature = "tonic")]
    {
        let jwks = RemoteJwks::builder("https://id.example.com/jwks")
            .fetcher(common::FakeFetcher::serving(String::new()))
            .build()
            .expect("a remote key set");
        let remote = AuthLayer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .jwks(jwks)
            .build()
            .expect("a layer");
        messages.push(config_error(remote.interceptor()));
    }
    for message in &messages {
        assert_safe_advice(message);
    }
}
