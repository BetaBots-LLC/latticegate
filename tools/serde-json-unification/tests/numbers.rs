//! Tokens and keys in a build with `serde_json/arbitrary_precision`. Every
//! expectation here is what latticegate-jose does without the feature.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Error, FixedClock, Issuer, JwkSet, SigningKey,
    Verified, Verifier, jws, profile,
};
use latticegate_tower::AuthLayer;
use serde::Deserialize;
use serde::de::DeserializeOwned;

const ISSUER: &str = "https://id.example.com";
const AUDIENCE: &str = "orders-api";

/// The feature is on: without it, this number would be rounded.
#[test]
fn the_feature_is_on() {
    let text = "0.1000000000000000000000000000000001";
    let value: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(value.to_string(), text);
}

struct Fixture {
    key: SigningKey,
    verifier: Verifier,
}

impl Fixture {
    fn new() -> Self {
        let key = SigningKey::generate(Algorithm::MlDsa65).unwrap();
        let verifier = Verifier::builder()
            .allow(profile::PQ_WEB)
            .issuer(Issuer::new(ISSUER).key(key.verifying_key()))
            .audience(AUDIENCE)
            .clock(FixedClock(1000))
            .leeway(0)
            .build()
            .unwrap();
        Self { key, verifier }
    }

    /// Verifies a token with exactly these members after `iss` and `aud`.
    fn verify<C: DeserializeOwned>(&self, members: &str) -> Result<Verified<C>, Error> {
        let payload = format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}",{members}}}"#);
        let token = jws::sign(&self.key, &jws::Header::new(), payload.as_bytes()).unwrap();
        self.verifier.verify_as::<C>(&token)
    }
}

#[derive(Debug, Deserialize)]
struct Limit<T> {
    limit: T,
}

#[test]
fn typed_claims_read_every_number() {
    let fixture = Fixture::new();
    for (text, expected) in [
        ("1.5", 1.5),
        ("-1.5e3", -1500.0),
        ("1e3", 1000.0),
        ("7", 7.0),
        ("99999999999999999999", 1e20),
    ] {
        let verified = fixture
            .verify::<Limit<f64>>(&format!(r#""exp":2000,"limit":{text}"#))
            .unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(verified.claims.limit, expected, "{text}");
        // Nested, and as a plain value.
        let verified = fixture
            .verify::<Limit<Vec<serde_json::Value>>>(&format!(r#""exp":2000,"limit":[{text}]"#))
            .unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(verified.claims.limit[0].as_f64(), Some(expected), "{text}");
    }
    let verified = fixture
        .verify::<Limit<u64>>(&format!(r#""exp":2000,"limit":{}"#, u64::MAX))
        .unwrap();
    assert_eq!(verified.claims.limit, u64::MAX);
}

/// Nothing is accepted that is refused without the feature.
#[test]
fn dates_and_ranges_are_as_strict() {
    let fixture = Fixture::new();
    let accepts = |members: &str| fixture.verify::<serde_json::Value>(members).is_ok();
    assert!(accepts(r#""exp":2000"#));
    assert!(accepts(r#""exp":9223372036854775807"#));
    for refused in [
        r#""exp":2000.0"#,
        r#""exp":2e3"#,
        r#""exp":-0"#,
        r#""exp":9223372036854775808"#,
        r#""exp":99999999999999999999"#,
        r#""exp":1e400"#,
        r#""exp":2000,"nbf":1.0"#,
        r#""exp":2000,"iat":1e2"#,
        // Out of the range of an f64: not a number serde_json accepts
        // without the feature.
        r#""exp":2000,"limit":1e400"#,
        r#""exp":2000,"limit":-1e400"#,
        // Objects in the token that look like serde_json's own form.
        r#""exp":{"$serde_json::private::Number":"2000"}"#,
        r#""exp":{"\u0024serde_json::private::Number":"2000"}"#,
        r#""exp":2000,"nbf":{"$serde_json::private::Number":"1"}"#,
    ] {
        assert!(!accepts(refused), "accepted {refused}");
    }
}

#[test]
fn keys_issuer_and_layer_work() {
    let key = SigningKey::generate(Algorithm::MlDsa65).unwrap();
    let key = SigningKey::from_jwk(&key.to_jwk()).unwrap();
    let issuer = AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(key)
        .build()
        .unwrap();
    let set = JwkSet::from_json(&issuer.jwk_set().to_json()).unwrap();
    let layer = AuthLayer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key_set(set)
        .claims::<Limit<f64>>()
        .build()
        .unwrap();
    let token = issuer
        .sign(&AccessClaims::new("user-1").with("limit", 1.5))
        .unwrap();
    let header = format!("Bearer {token}");
    let future = pin!(layer.authenticate_values([header.as_bytes()]));
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(outcome) = Future::poll(future, &mut context) else {
        panic!("verification with in-memory keys does not wait");
    };
    assert_eq!(outcome.unwrap().claims.limit, 1.5);
}
