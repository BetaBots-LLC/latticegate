//! `AccessTokenIssuer`: the claims the issuer owns, the lifetime, size and
//! clock bounds, the published key set, configurations that must not build,
//! rotation; the low-level escape hatch; and error messages that say what
//! to do, the safe way first.

mod common;

use base64ct::{Base64UrlUnpadded, Encoding};
use common::{AUDIENCE, ISSUER, NOW, key};
use latticegate_jose::jws::{DEFAULT_MAX_TOKEN_LEN, Header};
use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, AccessTokenIssuerBuilder, Algorithm, Claims, Error, ErrorKind,
    FixedClock, ISSUER_CLAIMS, IssueOptions, Issuer, JwkSet, MAX_LIFETIME_SECS, MigrationPhase,
    RandomError, SecureRandom, TEST_TOKEN_CLAIM, Verifier, profile,
};
use serde_json::{Map, Value, json};

fn builder() -> AccessTokenIssuerBuilder {
    AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(key(Algorithm::MlDsa65, 1))
        .clock(FixedClock(NOW))
}

fn issuer() -> AccessTokenIssuer {
    builder().build().expect("valid issuer")
}

/// A verifier as a resource server builds it, trusting the issuer's
/// published set and requiring access tokens.
fn verifier(set: JwkSet) -> Verifier {
    Verifier::builder()
        .allow(profile::ML_DSA_ALL)
        .issuer(Issuer::new(ISSUER).key_set(set))
        .audience(AUDIENCE)
        .require_type("at+jwt")
        .clock(FixedClock(NOW))
        .build()
        .expect("valid verifier")
}

fn part(token: &str, index: usize) -> Map<String, Value> {
    let text = token.split('.').nth(index).expect("three parts");
    let bytes = Base64UrlUnpadded::decode_vec(text).expect("base64url");
    serde_json::from_slice(&bytes).expect("a JSON object")
}

fn configuration_error(result: Result<AccessTokenIssuer, Error>) -> String {
    match result {
        Err(error @ Error::Configuration(_)) => error.to_string(),
        Err(other) => panic!("not a configuration error: {other:?}"),
        Ok(issuer) => panic!("built: {issuer:?}"),
    }
}

fn refused(claims: &AccessClaims) -> String {
    match issuer().sign(claims) {
        Err(error @ Error::Configuration(_)) => error.to_string(),
        Err(other) => panic!("not a configuration error: {other:?}"),
        Ok(token) => panic!("signed: {token}"),
    }
}

#[test]
fn tokens_carry_the_issuers_claims_and_type_and_verify() {
    let issuer = issuer();
    let claims = AccessClaims::new("user-123")
        .client_id("orders-web")
        .scope("orders:read orders:write")
        .with("tenant", "acme");
    let token = issuer.sign(&claims).expect("sign");

    let header = part(&token, 0);
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["alg"], "ML-DSA-65");
    assert_eq!(header["kid"], issuer.key_id());
    assert_eq!(header.len(), 3, "{header:?}");

    let payload = part(&token, 1);
    assert_eq!(payload["iss"], ISSUER);
    assert_eq!(payload["aud"], AUDIENCE);
    assert_eq!(payload["iat"], NOW);
    assert_eq!(payload["exp"], NOW + 300);
    assert_eq!(payload["sub"], "user-123");
    assert_eq!(payload["client_id"], "orders-web");
    assert_eq!(payload["scope"], "orders:read orders:write");
    assert_eq!(payload["tenant"], "acme");
    assert!(
        !payload.contains_key("nbf"),
        "valid from the moment of issue"
    );
    let jti = payload["jti"].as_str().expect("jti");
    assert_eq!(
        Base64UrlUnpadded::decode_vec(jti).expect("base64url").len(),
        16
    );
    assert_eq!(payload.len(), 9, "{payload:?}");

    let verified = verifier(issuer.jwk_set()).verify(&token).expect("verifies");
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    assert_eq!(verified.key_id.as_deref(), Some(issuer.key_id()));
    assert_eq!(verified.header.typ(), Some("at+jwt"));
}

#[test]
fn every_token_gets_a_fresh_jti() {
    let issuer = issuer();
    let claims = AccessClaims::new("user-123");
    let jtis: Vec<Value> = (0..20)
        .map(|_| part(&issuer.sign(&claims).expect("sign"), 1)["jti"].clone())
        .collect();
    for (index, jti) in jtis.iter().enumerate() {
        assert!(!jtis[..index].contains(jti), "repeated jti {jti}");
    }
}

/// A real issuer cannot produce a token that looks like a test token (every
/// verifier outside tests refuses those), and the test helpers' own call
/// marks the token after the claims were checked.
#[test]
fn only_sign_test_token_sets_the_test_marker() {
    for value in [json!(true), json!(false), json!("yes"), json!(null)] {
        let message = refused(&AccessClaims::new("user-123").with(TEST_TOKEN_CLAIM, value));
        assert!(message.contains("latticegate_test_token"), "{message}");
        assert!(message.contains("sign_test_token"), "{message}");
    }
    let issuer = issuer();
    let claims = AccessClaims::new("user-123");
    let ordinary = issuer.sign(&claims).expect("signed");
    let marked = issuer.sign_test_token(&claims).expect("signed");
    let verifier = verifier(issuer.jwk_set());
    let read = |token: &str| verifier.verify_as::<Value>(token).expect("verifies").claims;
    assert!(read(&ordinary).get(TEST_TOKEN_CLAIM).is_none());
    assert_eq!(read(&marked)[TEST_TOKEN_CLAIM], json!(true));
    // The marker cannot be combined with a caller's own value either.
    assert!(
        issuer
            .sign_test_token(&AccessClaims::new("user-123").with(TEST_TOKEN_CLAIM, false))
            .is_err()
    );
}

#[test]
fn the_caller_cannot_set_the_claims_the_issuer_owns() {
    assert_eq!(ISSUER_CLAIMS, ["iss", "aud", "iat", "exp", "nbf", "jti"]);
    for name in ISSUER_CLAIMS {
        // Even the value the issuer would have set is refused: the claims
        // are the issuer's, not the caller's.
        let value = match name {
            "iss" => json!(ISSUER),
            "aud" => json!(AUDIENCE),
            "jti" => json!("my-own-id"),
            _ => json!(NOW + 10 * 365 * 86_400),
        };
        let message = refused(&AccessClaims::new("user-123").with(name, value.clone()));
        assert!(message.contains(&format!("\"{name}\"")), "{message}");
        assert!(message.contains("remove it"), "{message}");
        // Set on the public field directly: the same.
        let mut claims = AccessClaims::new("user-123");
        claims.extra.insert(name.to_owned(), value);
        refused(&claims);
    }
    // The audience message says how to issue for another API.
    assert!(refused(&AccessClaims::new("u").with("aud", "billing-api")).contains("another"));
    // The lifetime message names the setting and its bounds.
    let message = refused(&AccessClaims::new("u").with("exp", 4_102_444_800_i64));
    assert!(
        message.contains("expires_in") && message.contains("86400"),
        "{message}"
    );
}

#[test]
fn fields_with_their_own_setter_are_refused_through_with() {
    for name in ["sub", "client_id", "scope"] {
        let message = refused(&AccessClaims::new("user-123").with(name, "x"));
        assert!(message.contains("own field"), "{message}");
    }
}

#[test]
fn empty_subjects_and_malformed_scopes_are_refused() {
    assert!(refused(&AccessClaims::new("")).contains("subject (sub) is empty"));
    refused(&AccessClaims::new("u").client_id(""));
    for scope in [
        "",
        " orders:read",
        "orders:read ",
        "a  b",
        "a\"b",
        "a\\b",
        "caf\u{e9}",
    ] {
        let message = refused(&AccessClaims::new("u").scope(scope));
        assert!(message.contains("RFC 6749"), "{scope:?}: {message}");
    }
    assert!(
        issuer()
            .sign(&AccessClaims::new("u").scope("a b:c"))
            .is_ok()
    );
}

#[test]
fn lifetimes_are_whole_seconds_from_one_to_a_day() {
    let lifetime = |token: &str| {
        let payload = part(token, 1);
        payload["exp"].as_i64().expect("exp") - payload["iat"].as_i64().expect("iat")
    };
    let claims = AccessClaims::new("user-123");
    assert_eq!(lifetime(&issuer().sign(&claims).expect("sign")), 300);
    for seconds in [1, 600, MAX_LIFETIME_SECS] {
        let issuer = builder().expires_in(seconds).build().expect("in range");
        assert_eq!(issuer.expires_in(), seconds);
        assert_eq!(lifetime(&issuer.sign(&claims).expect("sign")), seconds);
    }
    for seconds in [0, -1, MAX_LIFETIME_SECS + 1, 300_000, i64::MAX, i64::MIN] {
        let message = configuration_error(builder().expires_in(seconds).build());
        assert!(message.contains("seconds, not milliseconds"), "{message}");
        assert!(message.contains("86400"), "{message}");
    }
}

#[test]
fn the_published_set_holds_public_keys_only_in_order() {
    let current = key(Algorithm::MlDsa65, 1);
    let next = key(Algorithm::MlDsa87, 2).verifying_key();
    let previous = key(Algorithm::MlDsa44, 3).verifying_key();
    let issuer = AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .previous_key(previous.clone())
        .next_key(next.clone())
        .key(current)
        .build()
        .expect("valid");
    let set = issuer.jwk_set();
    let document = set.to_json();
    assert!(!document.contains("priv"), "{document}");
    let parsed: Value = serde_json::from_str(&document).expect("JSON");
    let keys = parsed["keys"].as_array().expect("keys");
    let kids: Vec<&str> = keys
        .iter()
        .map(|key| key["kid"].as_str().expect("kid"))
        .collect();
    assert_eq!(kids, [issuer.key_id(), next.kid(), previous.kid()]);
    for key in keys {
        let mut members: Vec<&str> = key
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(members, ["alg", "kid", "kty", "pub"], "{key}");
    }
    // The document parses back to the same keys, none skipped.
    let reparsed = JwkSet::from_json(&document).expect("a JWK Set");
    assert_eq!(reparsed.len(), 3);
    assert!(reparsed.skipped().is_empty());
    assert_eq!(
        issuer.verifying_key(),
        key(Algorithm::MlDsa65, 1).verifying_key()
    );
    assert_eq!(issuer.algorithm(), Algorithm::MlDsa65);
}

#[test]
fn configurations_that_contradict_themselves_do_not_build() {
    let key1 = || key(Algorithm::MlDsa65, 1);
    let cases: Vec<(AccessTokenIssuerBuilder, &str)> = vec![
        (
            AccessTokenIssuer::builder().audience(AUDIENCE).key(key1()),
            "no issuer name",
        ),
        (
            builder().issuer("https://other.example.com"),
            "more than once",
        ),
        (
            AccessTokenIssuer::builder()
                .issuer("")
                .audience(AUDIENCE)
                .key(key1()),
            "issuer name is empty",
        ),
        (
            AccessTokenIssuer::builder().issuer(ISSUER).key(key1()),
            "no audience",
        ),
        (builder().audience(AUDIENCE), "given twice"),
        (
            AccessTokenIssuer::builder()
                .issuer(ISSUER)
                .audience("")
                .key(key1()),
            "audience is empty",
        ),
        (
            AccessTokenIssuer::builder()
                .issuer(ISSUER)
                .audience(AUDIENCE),
            "no signing key",
        ),
        (builder().key(key(Algorithm::MlDsa65, 2)), ".next_key(..)"),
        // The signing key published again as a next or previous key.
        (
            builder().next_key(key1().verifying_key()),
            "published twice",
        ),
        (
            builder().previous_key(key1().verifying_key()),
            "published twice",
        ),
        // The same public key under another key ID.
        (
            builder().previous_key(key1().verifying_key().with_kid("renamed")),
            "published twice",
        ),
        // Two published keys with one key ID.
        (
            builder()
                .next_key(key(Algorithm::MlDsa65, 2).verifying_key().with_kid("k"))
                .previous_key(key(Algorithm::MlDsa65, 3).verifying_key().with_kid("k")),
            "published twice",
        ),
    ];
    for (builder, expected) in cases {
        let message = configuration_error(builder.build());
        assert!(message.contains(expected), "{expected}: {message}");
    }
}

struct FailingRandom;

impl SecureRandom for FailingRandom {
    fn fill(&mut self, _destination: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

/// Fails only its first call: the `jti` draw, before the signature's.
struct FailingFirst(u32);

impl SecureRandom for FailingFirst {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        self.0 += 1;
        if self.0 == 1 {
            return Err(RandomError);
        }
        destination.fill(7);
        Ok(())
    }
}

#[test]
fn a_failed_jti_draw_signs_nothing() {
    let mut random = FailingFirst(0);
    let error = issuer()
        .sign_with_rng(&AccessClaims::new("user-123"), &mut random)
        .expect_err("no jti, no token");
    assert_eq!(error, Error::Random);
    assert_eq!(random.0, 1, "nothing is drawn after the failure");
}

#[test]
fn a_failing_random_source_signs_nothing() {
    let error = issuer()
        .sign_with_rng(&AccessClaims::new("user-123"), &mut FailingRandom)
        .expect_err("no randomness, no token");
    assert_eq!(error, Error::Random);
    assert_eq!(error.kind(), ErrorKind::Random);
}

#[test]
fn rotation_keeps_every_token_valid_until_it_expires() {
    let old = || key(Algorithm::MlDsa65, 1);
    let new = || key(Algorithm::MlDsa65, 2);
    let base = || {
        AccessTokenIssuer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .clock(FixedClock(NOW))
    };
    let claims = AccessClaims::new("user-123");
    // 1. Publish the next key; still sign with the old one.
    let step1 = base()
        .key(old())
        .next_key(new().verifying_key())
        .build()
        .expect("1");
    let old_token = step1.sign(&claims).expect("sign");
    // 2. Sign with the new key; publish the old one as previous.
    let step2 = base()
        .key(new())
        .previous_key(old().verifying_key())
        .build()
        .expect("2");
    let new_token = step2.sign(&claims).expect("sign");
    // A verifier with the set of step 1 already accepts tokens of step 2.
    assert!(verifier(step1.jwk_set()).verify(&new_token).is_ok());
    let during = verifier(step2.jwk_set());
    assert!(during.verify(&old_token).is_ok());
    assert!(during.verify(&new_token).is_ok());
    // 3. Retire the old key: its tokens no longer verify.
    let step3 = base().key(new()).build().expect("3");
    let after = verifier(step3.jwk_set());
    assert!(after.verify(&new_token).is_ok());
    assert!(matches!(
        after.verify(&old_token),
        Err(Error::KeyNotFound { .. })
    ));
}

/// Issue #11 is served by `AccessTokenIssuer`; the low-level way to sign
/// an `at+jwt` token, `sign_jwt_with_header`, checks nothing, and says so.
#[test]
fn the_escape_hatch_types_the_token_and_checks_nothing() {
    let signer = key(Algorithm::MlDsa44, 4);
    let claims = Claims::new_at(ISSUER, "user-123", AUDIENCE, &FixedClock(NOW));
    let token = signer
        .sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)
        .expect("sign");
    assert_eq!(part(&token, 0)["typ"], "at+jwt");
    let verifier = verifier(JwkSet::new().with_key(signer.verifying_key()));
    assert!(verifier.verify(&token).is_ok());
    // A plain JWT is not an access token.
    let plain = signer.sign_jwt(&claims).expect("sign");
    assert_eq!(verifier.verify(&plain), Err(Error::TypeMismatch));
    // It signs what the issuer would refuse: a century-long lifetime.
    let century = claims.clone().expires_in(100 * 365 * 86_400);
    assert!(
        signer
            .sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &century)
            .is_ok()
    );
}

#[test]
fn the_issuer_prints_no_key_material() {
    let issuer = issuer();
    let printed = format!("{issuer:?} {:?}", builder());
    assert!(printed.contains(issuer.key_id()), "{printed}");
    let seed_b64 = Base64UrlUnpadded::encode_string(&common::seed(1));
    assert!(!printed.contains(&seed_b64), "{printed}");
    assert!(!printed.contains("priv"), "{printed}");
}

#[test]
fn tokens_longer_than_a_verifier_accepts_are_not_signed() {
    let issuer = issuer();
    // Just under the limit: signed, and a default verifier accepts it.
    let fits = (1..20_000)
        .rev()
        .map(|n| AccessClaims::new("u").with("profile", "x".repeat(n)))
        .find_map(|claims| issuer.sign(&claims).ok())
        .expect("some size fits");
    assert!(fits.len() <= DEFAULT_MAX_TOKEN_LEN);
    assert!(fits.len() > DEFAULT_MAX_TOKEN_LEN - 4, "{}", fits.len());
    assert!(verifier(issuer.jwk_set()).verify(&fits).is_ok());
    // Over it: refused, naming the large claim and what to do.
    for size in [20_000, 138_000] {
        let claims = AccessClaims::new("u")
            .with("roles", json!(["a"]))
            .with("blob", "x".repeat(size));
        let message = refused(&claims);
        assert!(message.contains("\"blob\""), "{message}");
        assert!(message.contains("16384"), "{message}");
        assert!(message.contains("behind an identifier"), "{message}");
    }
    // Every algorithm's signature counts: ML-DSA-87 leaves less room.
    let big = AccessTokenIssuer::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .key(key(Algorithm::MlDsa87, 2))
        .build()
        .expect("issuer");
    let room = fits.len() - DEFAULT_MAX_TOKEN_LEN / 2;
    let claims = AccessClaims::new("u").with("profile", "x".repeat(room));
    assert!(big.sign(&claims).is_err());
}

#[test]
fn clock_values_outside_1970_to_9999_are_not_signed() {
    let at = |now: i64| {
        AccessTokenIssuer::builder()
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .key(key(Algorithm::MlDsa65, 1))
            .clock(FixedClock(now))
            .build()
            .expect("issuer")
            .sign(&AccessClaims::new("u"))
    };
    let latest = 253_402_300_799; // 9999-12-31T23:59:59Z
    for now in [
        i64::MAX,
        i64::MAX - 100,
        i64::MIN,
        -1,
        latest + 1,
        1 << 53,
        (1 << 53) + 1,
        // Issued in range, but would expire after 9999-12-31.
        latest - 299,
        latest,
    ] {
        match at(now) {
            Err(Error::Configuration(message)) => {
                assert!(message.contains("clock"), "{now}: {message}");
                assert!(message.contains("no token was signed"), "{now}: {message}");
            }
            other => panic!("{now}: {other:?}"),
        }
    }
    for now in [0, NOW, latest - 300] {
        let token = at(now).unwrap_or_else(|error| panic!("{now}: {error}"));
        let payload = part(&token, 1);
        assert_eq!(payload["iat"], now);
        assert_eq!(payload["exp"], now + 300);
    }
}

#[test]
fn claims_nested_too_deep_get_a_message_that_says_so() {
    let nested = |depth: usize| (0..depth).fold(json!(1), |inner, _| json!([inner]));
    // With the payload object, 127 levels: the most a verifier reads.
    assert!(
        issuer()
            .sign(&AccessClaims::new("u").with("deep", nested(126)))
            .is_ok()
    );
    let message = refused(&AccessClaims::new("u").with("deep", nested(127)));
    assert!(message.contains("more than 127 levels deep"), "{message}");
    assert!(message.contains("flatten"), "{message}");
    assert!(!message.contains("JSON object"), "{message}");
    // The same claims through sign_jwt: the same message.
    let signer = key(Algorithm::MlDsa65, 1);
    let deep = Claims::new_at(ISSUER, "u", AUDIENCE, &FixedClock(NOW)).with("deep", nested(200));
    match signer.sign_jwt(&deep) {
        Err(Error::Configuration(message)) => assert!(message.contains("127 levels")),
        other => panic!("{other:?}"),
    }
}

/// Settings that weaken a check. Advice may name one only in a sentence
/// that says "only": changing the verifier is right only when this
/// service's configuration is the mistake.
const WIDENING: [&str; 12] = [
    "VerifierBuilder::allow",
    "VerifierBuilder::audience",
    "VerifierBuilder::issuer",
    "VerifierBuilder::require_type",
    "AuthLayerBuilder::audience",
    "AuthLayerBuilder::require_type",
    "max_token_len",
    "leeway",
    "AcceptClassicalAndPostQuantum",
    ".allow(",
    "any_audience",
    "any_type",
];

/// Options and words that switch a check off: never the first advice, and
/// never mentioned at all by an error a token can cause.
const SWITCH_OFF: [&str; 7] = [
    "any_audience",
    "any_type",
    "allow_classical",
    "danger_",
    "disable",
    "turn off",
    "giving up",
];

/// The first advice is safe, and a later mention of a weakening setting is
/// qualified with "only".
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

/// Every error says what to do next (AGENTS.md, rule 7), the safe way
/// first: a token issued for another service or of another kind is fixed
/// at the issuer, and widening this verifier is right only when this
/// service's configuration is the mistake.
#[test]
fn every_error_message_says_what_to_do_the_safe_way_first() {
    let errors = [
        Error::TokenTooLarge {
            len: 20_000,
            max: 16_384,
        },
        Error::Malformed("the header is not a JSON object"),
        Error::InvalidClaim("exp must be an integer NumericDate"),
        Error::InvalidKey("kty must be a string"),
        Error::AlgorithmNotAllowed {
            algorithm: "none".into(),
        },
        Error::AlgorithmNotAllowed {
            algorithm: "HS256".into(),
        },
        Error::CriticalHeaderNotSupported { name: "exp".into() },
        Error::UnencodedPayloadNotSupported,
        Error::TypeMismatch,
        Error::UnknownIssuer {
            issuer: "https://evil.example".into(),
        },
        Error::KeyNotFound {
            kid: Some("k1".into()),
        },
        Error::KeyNotFound { kid: None },
        Error::AmbiguousKey { candidates: 2 },
        Error::MissingClaim("exp"),
        Error::AudienceMismatch,
        Error::Expired { exp: 1, now: 2 },
        Error::NotYetValid { nbf: 2, now: 1 },
        Error::IssuedInFuture { iat: 2, now: 1 },
        Error::InvalidSignature,
        Error::Random,
    ];
    let actions = [
        "must",
        "add",
        "use",
        "pass",
        "check",
        "retry",
        "refuse",
        "remove",
        "issue",
        "trust",
        "synchronise",
        "raise",
        "allow",
        "change",
        "get",
        "reload",
        "refresh",
    ];
    for error in errors {
        let message = error.to_string();
        assert_safe_advice(&message);
        // An error a token can cause never mentions switching a check off.
        for word in SWITCH_OFF {
            assert!(
                !message.contains(word),
                "{error:?} mentions {word}: {message}"
            );
        }
        let (_, advice) = message.split_once("; ").expect("advice");
        assert!(
            actions.iter().any(|action| advice.contains(action)),
            "{error:?} names no action: {message}"
        );
    }
    // The checks that would be widened say so in those words.
    for error in [
        Error::AudienceMismatch,
        Error::TypeMismatch,
        Error::UnknownIssuer { issuer: "x".into() },
        Error::AlgorithmNotAllowed {
            algorithm: "ES256".into(),
        },
        Error::TokenTooLarge { len: 2, max: 1 },
    ] {
        let message = error.to_string();
        assert!(
            message.contains("only if this service's configuration is the mistake"),
            "{message}"
        );
    }
}

/// The same rule for the messages of configurations that do not build.
#[test]
fn configuration_errors_put_the_safe_fix_first() {
    let k = key(Algorithm::MlDsa65, 1);
    let base = || {
        Verifier::builder()
            .allow(profile::PQ_WEB)
            .issuer(Issuer::new(ISSUER).key(k.verifying_key()))
    };
    let failures = [
        Verifier::builder().audience(AUDIENCE).build(),
        base().allow(&[Algorithm::Es256]).audience(AUDIENCE).build(),
        base()
            .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
            .audience(AUDIENCE)
            .build(),
        base().build(),
        base().audience(AUDIENCE).any_audience().build(),
        base().audience(AUDIENCE).leeway(-1).build(),
        base().audience(AUDIENCE).leeway(601).build(),
        base().audience(AUDIENCE).max_token_len(0).build(),
        Verifier::builder()
            .allow(profile::PQ_WEB)
            .audience(AUDIENCE)
            .build(),
    ];
    for outcome in failures {
        match outcome {
            Err(error @ Error::Configuration(_)) => assert_safe_advice(&error.to_string()),
            other => panic!("{other:?}"),
        }
    }
    for outcome in [
        builder().expires_in(0).build(),
        builder().audience(AUDIENCE).build(),
        AccessTokenIssuer::builder().issuer(ISSUER).build(),
    ] {
        assert_safe_advice(&configuration_error(outcome));
    }
    let several = builder().audience("other").build().expect("two audiences");
    for outcome in [
        several.sign(&AccessClaims::new("user-123")),
        several.sign_with(
            &AccessClaims::new("user-123"),
            &IssueOptions::new().audience("payments-api"),
        ),
    ] {
        match outcome {
            Err(error @ Error::Configuration(_)) => assert_safe_advice(&error.to_string()),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn several_audiences_one_per_token_chosen_by_the_caller() {
    let issuer = builder()
        .audience("billing-api")
        .build()
        .expect("two audiences");
    assert_eq!(issuer.audiences(), [AUDIENCE, "billing-api"]);
    // Without a choice, nothing is signed: a default could pick the wrong API.
    let error = issuer
        .sign(&AccessClaims::new("user-123"))
        .expect_err("no audience named");
    assert!(
        error.to_string().contains("IssueOptions::new().audience"),
        "{error}"
    );
    let error = issuer
        .sign_with(
            &AccessClaims::new("user-123"),
            &IssueOptions::new().audience("payments-api"),
        )
        .expect_err("not configured");
    assert!(
        error
            .to_string()
            .contains("not one of this issuer's audiences"),
        "{error}"
    );
    for audience in [AUDIENCE, "billing-api"] {
        let token = issuer
            .sign_with(
                &AccessClaims::new("user-123"),
                &IssueOptions::new().audience(audience),
            )
            .expect("signed");
        let verified = Verifier::builder()
            .allow(profile::PQ_WEB)
            .issuer(Issuer::new(ISSUER).key_set(issuer.jwk_set()))
            .audience(audience)
            .require_type("at+jwt")
            .clock(FixedClock(NOW))
            .build()
            .expect("verifier")
            .verify(&token)
            .expect("verified");
        assert_eq!(
            verified.claims.aud,
            Some(latticegate_jose::Audience::One(audience.to_owned()))
        );
    }
    // One audience: sign() keeps signing for it, and naming it works too.
    let single = builder().build().expect("one audience");
    single.sign(&AccessClaims::new("user-123")).expect("signed");
    single
        .sign_with(
            &AccessClaims::new("user-123"),
            &IssueOptions::new().audience(AUDIENCE),
        )
        .expect("signed");
}
