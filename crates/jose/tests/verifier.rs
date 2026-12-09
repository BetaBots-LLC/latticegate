//! The migration verifier: policy, header hardening (RFC 7515, RFC 8725),
//! claim validation (RFC 7519) and metering. One test per rejection path.

mod common;

use common::{AUDIENCE, ISSUER, NOW, b64, claims_json, forge, header_json, key};
use latticegate_jose::classical::{ClassicalVerifier, SignatureRejected};
use latticegate_jose::jws::{self, Header};
use latticegate_jose::{
    Algorithm, Claims, Error, ErrorKind, FixedClock, Issuer, JwkSet, MAX_LEEWAY_SECS,
    MigrationPhase, SigningKey, Verifier, VerifierBuilder, profile,
};

const ALG: Algorithm = Algorithm::MlDsa65;
const LABEL: u8 = 1;

fn builder_for(keys: &[&SigningKey]) -> VerifierBuilder {
    let mut issuer = Issuer::new(ISSUER);
    for key in keys {
        issuer = issuer.key(key.verifying_key());
    }
    Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(issuer)
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
}

fn verifier() -> Verifier {
    builder_for(&[&key(ALG, LABEL)])
        .build()
        .expect("valid configuration")
}

/// A validly signed token with this crate's header for the standard key.
fn token_with_claims(claims: &str) -> String {
    forge(
        ALG,
        LABEL,
        &header_json(ALG, key(ALG, LABEL).kid()),
        claims.as_bytes(),
    )
}

fn token_with_header(header: &str) -> String {
    forge(ALG, LABEL, header, claims_json("").as_bytes())
}

fn err(result: Result<impl core::fmt::Debug, Error>) -> Error {
    result.map(|_| ()).expect_err("must be rejected")
}

// --- The happy path --------------------------------------------------------

#[test]
fn issued_tokens_verify_for_every_parameter_set() {
    for alg in Algorithm::POST_QUANTUM {
        let signing = key(alg, 2);
        let claims = Claims::new_at(ISSUER, "user-123", AUDIENCE, &FixedClock(NOW))
            .with("scope", "orders:read");
        let token = signing.sign_jwt(&claims).expect("sign");
        assert_eq!(
            token.len(),
            signing.jwt_len(&claims).expect("size"),
            "size is exact"
        );
        let verifier = builder_for(&[&signing])
            .allow(profile::ML_DSA_ALL)
            .build()
            .expect("build");
        let verified = verifier.verify(&token).expect("verifies");
        assert_eq!(verified.claims, claims);
        assert_eq!(verified.algorithm, alg);
        assert!(verified.post_quantum);
        assert_eq!(verified.issuer, ISSUER);
        assert_eq!(verified.key_id.as_deref(), Some(signing.kid()));
        assert_eq!(verified.header.typ(), Some("JWT"));
    }
}

#[test]
fn typed_claims_deserialize_after_validation() {
    #[derive(serde::Deserialize)]
    struct Mine {
        sub: String,
        scope: String,
    }
    let token = token_with_claims(&claims_json(r#""scope":"orders:read""#));
    let verified = verifier().verify_as::<Mine>(&token).expect("verifies");
    assert_eq!(verified.claims.sub, "user-123");
    assert_eq!(verified.claims.scope, "orders:read");
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct NeedsMissing {
        tenant: String,
    }
    assert!(matches!(
        verifier().verify_as::<NeedsMissing>(&token),
        Err(Error::InvalidClaim(_))
    ));
}

// --- Algorithms ------------------------------------------------------------

#[test]
fn none_is_never_accepted() {
    let token = format!(
        "{}.{}.",
        b64(br#"{"alg":"none","typ":"JWT"}"#),
        b64(claims_json("").as_bytes())
    );
    let error = err(verifier().verify(&token));
    assert_eq!(
        error,
        Error::AlgorithmNotAllowed {
            algorithm: "none".into()
        }
    );
    assert!(error.to_string().contains("unsigned"));
}

#[test]
fn unknown_and_hmac_algorithms_are_rejected_before_any_key_is_touched() {
    // Algorithm confusion (RFC 8725, Section 2.1): an HS256 token "signed"
    // with the issuer's public key as the HMAC secret.
    for alg in [
        "HS256",
        "HS512",
        "RS1",
        "ML-DSA-44-ES256",
        "ml-dsa-65",
        "Ed448",
        "",
    ] {
        let token = format!(
            "{}.{}.{}",
            b64(format!(r#"{{"alg":"{alg}"}}"#).as_bytes()),
            b64(claims_json("").as_bytes()),
            b64(&[0u8; 32])
        );
        assert_eq!(
            err(verifier().verify(&token)).kind(),
            ErrorKind::Policy,
            "{alg}"
        );
    }
    let token = format!("{}.{}.", b64(br#"{"alg":7}"#), b64(b"{}"));
    assert_eq!(err(verifier().verify(&token)).kind(), ErrorKind::Malformed);
    let token = format!("{}.{}.", b64(br#"{"typ":"JWT"}"#), b64(b"{}"));
    assert_eq!(
        err(verifier().verify(&token)),
        Error::Malformed("the header has no alg")
    );
}

#[test]
fn ml_dsa_outside_the_allow_list_is_rejected() {
    // A valid ML-DSA-87 token from a trusted issuer, but the verifier allows
    // only pq-web (65 and 44).
    let signing = key(Algorithm::MlDsa87, 3);
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(
            Issuer::new(ISSUER)
                .key(signing.verifying_key())
                .key(key(ALG, LABEL).verifying_key()),
        )
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
        .build()
        .expect("build");
    let token = forge(
        Algorithm::MlDsa87,
        3,
        &header_json(Algorithm::MlDsa87, signing.kid()),
        claims_json("").as_bytes(),
    );
    assert_eq!(
        err(verifier.verify(&token)),
        Error::AlgorithmNotAllowed {
            algorithm: "ML-DSA-87".into()
        }
    );
}

#[test]
fn alg_header_must_match_the_keys_own_algorithm() {
    // Both keys are trusted and both algorithms allowed. A token signed by
    // the ML-DSA-44 key but labelled ML-DSA-65 with the 44 key's kid finds
    // no ML-DSA-65 key with that kid.
    let k44 = key(Algorithm::MlDsa44, 4);
    let k65 = key(Algorithm::MlDsa65, 5);
    let verifier = builder_for(&[&k44, &k65]).build().expect("build");
    let token = forge(
        Algorithm::MlDsa44,
        4,
        &header_json(Algorithm::MlDsa65, k44.kid()),
        claims_json("").as_bytes(),
    );
    assert_eq!(
        err(verifier.verify(&token)),
        Error::KeyNotFound {
            kid: Some(k44.kid().to_owned())
        }
    );
    // Labelled ML-DSA-65 without a kid: the 65 key is chosen and the
    // signature (made by the 44 key) fails.
    let token = forge(
        Algorithm::MlDsa44,
        4,
        r#"{"alg":"ML-DSA-65"}"#,
        claims_json("").as_bytes(),
    );
    assert_eq!(err(verifier.verify(&token)), Error::InvalidSignature);
    // jws::verify with an explicitly chosen key also refuses another alg.
    let token = forge(Algorithm::MlDsa44, 4, r#"{"alg":"ML-DSA-44"}"#, b"x");
    assert_eq!(
        err(jws::verify(&token, &k65.verifying_key())).kind(),
        ErrorKind::Policy
    );
}

#[test]
fn classical_algorithms_are_refused_in_post_quantum_only() {
    // No classical key is configured; an ES256 token is refused on its alg.
    let token = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"ES256"}"#),
        b64(claims_json("").as_bytes()),
        b64(&[1u8; 64])
    );
    assert_eq!(
        err(verifier().verify(&token)),
        Error::AlgorithmNotAllowed {
            algorithm: "ES256".into()
        }
    );
}

// --- Keys and issuers ------------------------------------------------------

#[test]
fn unknown_issuer_and_missing_iss_are_rejected() {
    let claims = claims_json("").replace(ISSUER, "https://evil.example");
    assert_eq!(
        err(verifier().verify(&token_with_claims(&claims))),
        Error::UnknownIssuer {
            issuer: "https://evil.example".into()
        }
    );
    let claims = format!(r#"{{"sub":"u","aud":"{AUDIENCE}","exp":{}}}"#, NOW + 60);
    assert_eq!(
        err(verifier().verify(&token_with_claims(&claims))),
        Error::MissingClaim("iss")
    );
    let claims = format!(
        r#"{{"iss":["{ISSUER}"],"aud":"{AUDIENCE}","exp":{}}}"#,
        NOW + 60
    );
    assert_eq!(
        err(verifier().verify(&token_with_claims(&claims))).kind(),
        ErrorKind::Malformed
    );
}

#[test]
fn keys_of_another_issuer_are_never_used() {
    // Issuer B's key signs a token claiming issuer A, with B's kid.
    let a = key(ALG, 6);
    let b = key(ALG, 7);
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(ISSUER).key(a.verifying_key()))
        .issuer(Issuer::new("https://b.example").key(b.verifying_key()))
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
        .build()
        .expect("build");
    let token = forge(
        ALG,
        7,
        &header_json(ALG, b.kid()),
        claims_json("").as_bytes(),
    );
    assert_eq!(
        err(verifier.verify(&token)),
        Error::KeyNotFound {
            kid: Some(b.kid().to_owned())
        }
    );
    // The same token claiming issuer B verifies.
    let token = forge(
        ALG,
        7,
        &header_json(ALG, b.kid()),
        claims_json("")
            .replace(ISSUER, "https://b.example")
            .as_bytes(),
    );
    assert_eq!(
        verifier.verify(&token).expect("verifies").issuer,
        "https://b.example"
    );
}

#[test]
fn embedded_keys_in_the_header_are_ignored() {
    // An attacker signs with their own key and embeds it (jwk) or points to
    // it (jku, x5u). Only configured keys are used.
    let attacker = key(ALG, 66);
    let jwk = attacker.verifying_key().to_jwk();
    let header = format!(
        r#"{{"alg":"ML-DSA-65","kid":"{}","jwk":{jwk},"jku":"https://evil.example/jwks"}}"#,
        attacker.kid()
    );
    let token = forge(ALG, 66, &header, claims_json("").as_bytes());
    assert_eq!(
        err(verifier().verify(&token)),
        Error::KeyNotFound {
            kid: Some(attacker.kid().to_owned())
        }
    );
    let header = format!(r#"{{"alg":"ML-DSA-65","jwk":{jwk}}}"#);
    let token = forge(ALG, 66, &header, claims_json("").as_bytes());
    assert_eq!(err(verifier().verify(&token)), Error::InvalidSignature);
}

#[test]
fn kid_is_required_when_the_issuer_has_several_keys_for_the_algorithm() {
    let first = key(ALG, 8);
    let second = key(ALG, 9);
    let verifier = builder_for(&[&first, &second]).build().expect("build");
    let token = forge(ALG, 8, r#"{"alg":"ML-DSA-65"}"#, claims_json("").as_bytes());
    assert_eq!(
        err(verifier.verify(&token)),
        Error::AmbiguousKey { candidates: 2 }
    );
    let token = forge(
        ALG,
        9,
        &header_json(ALG, second.kid()),
        claims_json("").as_bytes(),
    );
    assert_eq!(
        verifier
            .verify(&token)
            .expect("kid picks the key")
            .key_id
            .as_deref(),
        Some(second.kid())
    );
    let token = forge(
        ALG,
        9,
        r#"{"alg":"ML-DSA-65","kid":42}"#,
        claims_json("").as_bytes(),
    );
    assert_eq!(
        err(verifier.verify(&token)),
        Error::Malformed("the header's kid is not a string")
    );
}

#[test]
fn key_sets_feed_issuers() {
    let current = key(ALG, 10);
    let next = key(ALG, 11).with_kid("next");
    let set = JwkSet::new()
        .with_key(current.verifying_key())
        .with_key(next.verifying_key());
    let published = JwkSet::from_json(&set.to_json()).expect("parse");
    let verifier = Verifier::builder()
        .allow(&[ALG])
        .issuer(Issuer::new(ISSUER).key_set(published))
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
        .build()
        .expect("build");
    let token = next
        .sign_jwt(&Claims::new_at(ISSUER, "u", AUDIENCE, &FixedClock(NOW)))
        .expect("sign");
    assert_eq!(
        verifier.verify(&token).expect("verifies").key_id.as_deref(),
        Some("next")
    );
}

// --- Header hardening ------------------------------------------------------

#[test]
fn duplicate_members_are_rejected_in_header_and_claims() {
    let kid = key(ALG, LABEL).kid().to_owned();
    let header = format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","alg":"ML-DSA-65"}}"#);
    assert_eq!(
        err(verifier().verify(&token_with_header(&header))),
        Error::Malformed("the header has a duplicate member name")
    );
    let claims = claims_json(r#""aud":"someone-else""#);
    assert_eq!(
        err(verifier().verify(&token_with_claims(&claims))),
        Error::Malformed("the claims have a duplicate member name")
    );
}

/// `Ok(())`: accepted; `Err(Ok(error))`: exactly this error;
/// `Err(Err(kind))`: an error of this kind.
type Expectation = Result<(), Result<Error, ErrorKind>>;

#[test]
fn crit_is_processed_per_rfc_7515() {
    let kid = key(ALG, LABEL).kid().to_owned();
    let cases: [(String, Expectation); 9] = [
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":["exp"],"exp":1}}"#),
            Err(Ok(Error::CriticalHeaderNotSupported { name: "exp".into() })),
        ),
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":["x-unknown"],"x-unknown":1}}"#),
            Err(Ok(Error::CriticalHeaderNotSupported {
                name: "x-unknown".into(),
            })),
        ),
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":[]}}"#),
            Err(Err(ErrorKind::Malformed)),
        ),
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":["alg"]}}"#),
            Err(Err(ErrorKind::Malformed)),
        ),
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":["b64","b64"],"b64":true}}"#),
            Err(Err(ErrorKind::Malformed)),
        ),
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":["b64"]}}"#),
            Err(Err(ErrorKind::Malformed)),
        ),
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":"b64","b64":true}}"#),
            Err(Err(ErrorKind::Malformed)),
        ),
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":[1]}}"#),
            Err(Err(ErrorKind::Malformed)),
        ),
        // b64 true is the default encoding (RFC 7797), and understood.
        (
            format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","crit":["b64"],"b64":true}}"#),
            Ok(()),
        ),
    ];
    for (header, expected) in cases {
        let outcome = verifier().verify(&token_with_header(&header));
        match expected {
            Ok(()) => {
                let verified = outcome.expect(&header);
                assert!(verified.header.member("crit").is_some());
            }
            Err(Ok(error)) => assert_eq!(err(outcome), error, "{header}"),
            Err(Err(kind)) => assert_eq!(err(outcome).kind(), kind, "{header}"),
        }
    }
}

#[test]
fn unencoded_payloads_are_rejected() {
    let kid = key(ALG, LABEL).kid().to_owned();
    let header = format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","b64":false,"crit":["b64"]}}"#);
    assert_eq!(
        err(verifier().verify(&token_with_header(&header))),
        Error::UnencodedPayloadNotSupported
    );
    let header = format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","b64":false}}"#);
    assert_eq!(
        err(verifier().verify(&token_with_header(&header))),
        Error::UnencodedPayloadNotSupported
    );
    let header = format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","b64":"false"}}"#);
    assert_eq!(
        err(verifier().verify(&token_with_header(&header))).kind(),
        ErrorKind::Malformed
    );
}

#[test]
fn typ_is_checked_when_required() {
    let verifier = builder_for(&[&key(ALG, LABEL)])
        .require_type("at+jwt")
        .build()
        .expect("build");
    let signing = key(ALG, LABEL);
    let claims = Claims::new_at(ISSUER, "u", AUDIENCE, &FixedClock(NOW));
    assert_eq!(
        err(verifier.verify(&signing.sign_jwt(&claims).expect("sign"))),
        Error::TypeMismatch
    );
    let header = Header::jwt().with_type("application/AT+JWT");
    verifier
        .verify(
            &signing
                .sign_jwt_with_header(&header, &claims)
                .expect("sign"),
        )
        .expect("typ matches");
    assert_eq!(
        err(verifier.verify(
            &signing
                .sign_jwt_with_header(&Header::new(), &claims)
                .expect("sign")
        )),
        Error::TypeMismatch
    );
}

/// Found by the `jws` and `bearer` fuzz targets (fuzz/): a `typ` whose 13th
/// byte falls inside a multi-byte character panicked the verifier while it
/// looked for an `application/` prefix, before any signature was checked,
/// so an unsigned token in an `Authorization` header was enough. It is a
/// type mismatch like any other.
#[test]
fn typ_with_a_multibyte_character_at_the_prefix_boundary_is_a_mismatch() {
    let verifier = builder_for(&[&key(ALG, LABEL)])
        .require_type("at+jwt")
        .build()
        .expect("build");
    // 11 ASCII bytes, then U+04FE (bytes 11 and 12 of the value), as the
    // fuzzer found it; then U+00E9 across byte 12 after 11 bytes, and a
    // three-byte character that starts at byte 10.
    for typ in [
        "fuzz-MLRRRR\u{4fe}",
        "aaaaaaaaaaa\u{e9}",
        "aaaaaaaaaa\u{20ac}x",
    ] {
        let header = format!(r#"{{"alg":"ML-DSA-65","typ":"{typ}"}}"#);
        // Unsigned: the type is checked before the signature.
        let unsigned = format!("{}.{}.AA", b64(header.as_bytes()), b64(b"{}"));
        assert_eq!(
            err(verifier.verify(&unsigned)),
            Error::TypeMismatch,
            "{typ}"
        );
        assert_eq!(
            err(verifier.verify(&token_with_header(&header))),
            Error::TypeMismatch,
            "{typ}"
        );
    }
}

// --- Structure and size ------------------------------------------------------

#[test]
fn tampered_header_payload_and_signature_are_rejected() {
    let token = token_with_claims(&claims_json(""));
    let parts: Vec<&str> = token.split('.').collect();
    let kid = key(ALG, LABEL).kid().to_owned();
    // A different (valid) header with the original signature.
    let header = b64(format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","typ":"jwt"}}"#).as_bytes());
    assert_eq!(
        err(verifier().verify(&format!("{header}.{}.{}", parts[1], parts[2]))),
        Error::InvalidSignature
    );
    // Different claims (another subject) with the original signature.
    let claims = b64(claims_json("").replace("user-123", "admin").as_bytes());
    assert_eq!(
        err(verifier().verify(&format!("{}.{claims}.{}", parts[0], parts[2]))),
        Error::InvalidSignature
    );
    // A changed signature byte.
    let mut signature = common::unb64(parts[2]);
    signature[100] ^= 0x80;
    assert_eq!(
        err(verifier().verify(&format!("{}.{}.{}", parts[0], parts[1], b64(&signature)))),
        Error::InvalidSignature
    );
    // The signature of another token.
    let other = token_with_claims(&claims_json(r#""x":1"#));
    let other_signature = other.rsplit('.').next().expect("signature");
    assert_eq!(
        err(verifier().verify(&format!("{}.{}.{other_signature}", parts[0], parts[1]))),
        Error::InvalidSignature
    );
}

#[test]
fn every_truncation_is_rejected() {
    let token = token_with_claims(&claims_json(""));
    let verifier = verifier();
    for len in 0..token.len() {
        let outcome = verifier.verify(&token[..len]);
        assert!(outcome.is_err(), "prefix of {len} bytes accepted");
    }
    let metrics = verifier.metrics();
    assert_eq!(metrics.rejected, u64::try_from(token.len()).expect("fits"));
    assert_eq!(metrics.post_quantum, 0);
}

#[test]
fn oversized_tokens_are_rejected_before_decoding() {
    let verifier = builder_for(&[&key(ALG, LABEL)])
        .max_token_len(5000)
        .build()
        .expect("build");
    let token = token_with_claims(&claims_json(&format!(r#""pad":"{}""#, "a".repeat(2000))));
    assert!(token.len() > 5000);
    assert_eq!(
        err(verifier.verify(&token)),
        Error::TokenTooLarge {
            len: token.len(),
            max: 5000
        }
    );
    // Far too large and not even base64: still the size error, not a parse
    // error, because nothing is decoded first.
    let junk = "!".repeat(10 * 1024 * 1024);
    assert_eq!(
        err(verifier.verify(&junk)),
        Error::TokenTooLarge {
            len: junk.len(),
            max: 5000
        }
    );
    // The default limit is 16 KiB.
    let token = token_with_claims(&claims_json(&format!(r#""pad":"{}""#, "a".repeat(12_000))));
    let default_limit = builder_for(&[&key(ALG, LABEL)]).build().expect("build");
    assert!(matches!(
        err(default_limit.verify(&token)),
        Error::TokenTooLarge { max: 16_384, .. }
    ));
}

#[test]
fn structure_is_strict() {
    let token = token_with_claims(&claims_json(""));
    let parts: Vec<&str> = token.split('.').collect();
    let cases = [
        String::new(),
        ".".into(),
        "..".into(),
        format!("{}.{}", parts[0], parts[1]),
        format!("{token}.{}", parts[2]),
        format!("{}.{}.{}.x.y", parts[0], parts[1], parts[2]),
        format!("{}=.{}.{}", parts[0], parts[1], parts[2]),
        format!("{} .{}.{}", parts[0], parts[1], parts[2]),
        format!("{}.{}.{}=", parts[0], parts[1], parts[2]),
        format!("{}.{}+.{}", parts[0], parts[1], parts[2]),
        format!("{}.{}.", parts[0], parts[1]),
        format!("{}.{}.{}", b64(b"[]"), parts[1], parts[2]),
        format!("{}.{}.{}", b64(b"\xff\xfe"), parts[1], parts[2]),
        format!("{}.{}.{}", parts[0], b64(b"[1,2]"), parts[2]),
        format!("{}.{}.{}", parts[0], b64(b"not json"), parts[2]),
    ];
    for case in cases {
        let error = err(verifier().verify(&case));
        assert!(
            matches!(error.kind(), ErrorKind::Malformed | ErrorKind::Signature),
            "{case}: {error:?}"
        );
    }
    let jwe = "eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d";
    assert!(err(verifier().verify(jwe)).to_string().contains("JWE"));
}

// --- Claims -------------------------------------------------------------------

fn claims_at(exp: i64, extra: &str) -> String {
    let separator = if extra.is_empty() { "" } else { "," };
    format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":{exp}{separator}{extra}}}"#)
}

fn verifier_at(now: i64, leeway: i64) -> Verifier {
    builder_for(&[&key(ALG, LABEL)])
        .clock(FixedClock(now))
        .leeway(leeway)
        .build()
        .expect("build")
}

#[test]
fn expiry_boundaries() {
    let token = token_with_claims(&claims_at(1000, ""));
    verifier_at(999, 0)
        .verify(&token)
        .expect("one second before exp");
    assert_eq!(
        err(verifier_at(1000, 0).verify(&token)),
        Error::Expired {
            exp: 1000,
            now: 1000
        }
    );
    verifier_at(1059, 60).verify(&token).expect("within leeway");
    assert_eq!(
        err(verifier_at(1060, 60).verify(&token)),
        Error::Expired {
            exp: 1000,
            now: 1060
        }
    );
    // Extreme values do not overflow.
    verifier_at(0, 60)
        .verify(&token_with_claims(&claims_at(i64::MAX, "")))
        .expect("far future");
    assert!(matches!(
        err(verifier_at(0, 60).verify(&token_with_claims(&claims_at(i64::MIN, "")))),
        Error::Expired { .. }
    ));
}

#[test]
fn not_before_and_issued_at() {
    let token = token_with_claims(&claims_at(5000, r#""nbf":1000"#));
    assert_eq!(
        err(verifier_at(999, 0).verify(&token)),
        Error::NotYetValid {
            nbf: 1000,
            now: 999
        }
    );
    verifier_at(1000, 0).verify(&token).expect("at nbf");
    verifier_at(950, 60).verify(&token).expect("within leeway");
    assert_eq!(
        err(verifier_at(939, 60).verify(&token)),
        Error::NotYetValid {
            nbf: 1000,
            now: 939
        }
    );
    let token = token_with_claims(&claims_at(5000, r#""iat":2000"#));
    assert_eq!(
        err(verifier_at(1000, 60).verify(&token)),
        Error::IssuedInFuture {
            iat: 2000,
            now: 1000
        }
    );
    verifier_at(1990, 60)
        .verify(&token)
        .expect("iat within leeway");
    // Exact boundaries: iat == now + leeway is accepted, one second later
    // is not.
    verifier_at(1940, 60)
        .verify(&token)
        .expect("iat exactly at now + leeway");
    assert_eq!(
        err(verifier_at(1939, 60).verify(&token)),
        Error::IssuedInFuture {
            iat: 2000,
            now: 1939
        }
    );
    verifier_at(2000, 0).verify(&token).expect("iat == now");
    assert_eq!(
        err(verifier_at(1999, 0).verify(&token)),
        Error::IssuedInFuture {
            iat: 2000,
            now: 1999
        }
    );
}

#[test]
fn exp_is_required_and_numeric_dates_are_integers() {
    let claims = format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}"}}"#);
    assert_eq!(
        err(verifier().verify(&token_with_claims(&claims))),
        Error::MissingClaim("exp")
    );
    for bad in [
        r#""exp":"2030""#,
        r#""exp":1.5"#,
        r#""exp":null"#,
        r#""exp":18446744073709551615"#,
    ] {
        let claims = format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}",{bad}}}"#);
        assert!(
            matches!(
                err(verifier().verify(&token_with_claims(&claims))),
                Error::InvalidClaim(_)
            ),
            "{bad}"
        );
    }
    for bad in [r#""nbf":"x""#, r#""iat":[]"#, r#""sub":1"#, r#""jti":{}"#] {
        let token = token_with_claims(&claims_at(NOW + 60, bad));
        assert!(
            matches!(err(verifier().verify(&token)), Error::InvalidClaim(_)),
            "{bad}"
        );
    }
}

#[test]
fn audience_rules() {
    let token = |aud: &str| {
        token_with_claims(
            &format!(r#"{{"iss":"{ISSUER}","exp":{},{aud}}}"#, NOW + 60).replace(",}", "}"),
        )
    };
    verifier()
        .verify(&token(&format!(r#""aud":"{AUDIENCE}""#)))
        .expect("string");
    verifier()
        .verify(&token(&format!(r#""aud":["other","{AUDIENCE}"]"#)))
        .expect("array");
    assert_eq!(
        err(verifier().verify(&token(r#""aud":"other-api""#))),
        Error::AudienceMismatch
    );
    assert_eq!(
        err(verifier().verify(&token(r#""aud":[]"#))),
        Error::AudienceMismatch
    );
    assert_eq!(
        err(verifier().verify(&token(r#""aud":"ORDERS-API""#))),
        Error::AudienceMismatch
    );
    assert_eq!(
        err(verifier().verify(&token(r#""x":1"#))),
        Error::MissingClaim("aud")
    );
    assert!(matches!(
        err(verifier().verify(&token(r#""aud":[1]"#))),
        Error::InvalidClaim(_)
    ));
    let any = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(ISSUER).key(key(ALG, LABEL).verifying_key()))
        .any_audience()
        .clock(FixedClock(NOW))
        .build()
        .expect("build");
    any.verify(&token(r#""x":1"#))
        .expect("no aud accepted with any_audience");
    any.verify(&token(r#""aud":"other-api""#))
        .expect("any audience");
}

#[test]
fn an_audience_and_any_audience_cannot_be_combined() {
    // Layered configuration (a dev default plus a production override) must
    // not silently switch the audience check off (RFC 8725, Section 3.9).
    let k = key(ALG, LABEL);
    let outcome = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(ISSUER).key(k.verifying_key()))
        .audience(AUDIENCE)
        .any_audience()
        .clock(FixedClock(NOW))
        .build();
    assert!(
        matches!(&outcome, Err(Error::Configuration(message)) if message.contains("keep .audience(..)")),
        "{outcome:?}"
    );
    // The audience alone still rejects a token for another service.
    let mut claims = Claims::new_at(ISSUER, "user-123", "some-other-api", &FixedClock(NOW));
    claims.exp = Some(NOW + 300);
    let token = k.sign_jwt(&claims).expect("sign");
    assert_eq!(err(verifier().verify(&token)), Error::AudienceMismatch);
}

#[test]
fn leeway_is_bounded_so_it_cannot_switch_expiry_off() {
    let k = key(ALG, LABEL);
    let build = |leeway: i64| {
        Verifier::builder()
            .allow(profile::PQ_WEB)
            .issuer(Issuer::new(ISSUER).key(k.verifying_key()))
            .audience(AUDIENCE)
            .leeway(leeway)
            .clock(FixedClock(NOW))
            .build()
    };
    for too_large in [MAX_LEEWAY_SECS + 1, 60_000, i64::MAX] {
        assert!(
            matches!(build(too_large), Err(Error::Configuration(_))),
            "leeway {too_large}"
        );
    }
    // At the maximum, a token long expired is still rejected.
    let verifier = build(MAX_LEEWAY_SECS).expect("the maximum itself is allowed");
    let mut claims = Claims::new_at(ISSUER, "user-123", AUDIENCE, &FixedClock(0));
    claims.exp = Some(1);
    let token = k.sign_jwt(&claims).expect("sign");
    assert_eq!(
        err(verifier.verify(&token)),
        Error::Expired { exp: 1, now: NOW }
    );
}

#[test]
fn an_empty_key_id_selects_its_own_verifying_key() {
    // A kid of "" is kept verbatim by both halves of the key, so the
    // verifying key of a signing key always matches the kid in its tokens.
    let k = key(ALG, LABEL).with_kid("");
    assert_eq!(k.kid(), "");
    assert_eq!(k.verifying_key().kid(), "");
    let loaded = SigningKey::from_jwk(&k.to_jwk()).expect("private JWK round-trips");
    assert_eq!(loaded.kid(), "");
    assert_eq!(loaded.verifying_key().kid(), "");
    for signer in [&k, &loaded] {
        let verifier = Verifier::builder()
            .allow(profile::PQ_WEB)
            .issuer(Issuer::new(ISSUER).key(signer.verifying_key()))
            .audience(AUDIENCE)
            .clock(FixedClock(NOW))
            .build()
            .expect("build");
        let token = signer
            .sign_jwt(&Claims::new_at(
                ISSUER,
                "user-123",
                AUDIENCE,
                &FixedClock(NOW),
            ))
            .expect("sign");
        let verified = verifier.verify(&token).expect("own token verifies");
        assert_eq!(verified.key_id.as_deref(), Some(""));
    }
}

// --- Configuration ---------------------------------------------------------------

#[test]
fn configuration_mistakes_do_not_build() {
    let k = key(ALG, LABEL);
    let issuer = || Issuer::new(ISSUER).key(k.verifying_key());
    let base = || Verifier::builder().issuer(issuer()).audience(AUDIENCE);
    let message = |builder: VerifierBuilder| match builder.build() {
        Err(Error::Configuration(message)) => message,
        other => panic!("expected a configuration error, got {other:?}"),
    };
    assert!(message(base()).contains("no algorithms are allowed"));
    assert!(message(base().allow(&[ALG, Algorithm::Es256])).contains("PostQuantumOnly"));
    assert!(
        message(
            base()
                .allow(&[ALG])
                .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        )
        .contains("no classical algorithm")
    );
    assert!(message(Verifier::builder().allow(&[ALG]).audience(AUDIENCE)).contains("no issuer"));
    assert!(message(Verifier::builder().allow(&[ALG]).issuer(issuer())).contains("no audience"));
    assert!(
        message(
            Verifier::builder()
                .allow(&[ALG])
                .issuer(Issuer::new(ISSUER))
                .audience(AUDIENCE)
        )
        .contains("no key")
    );
    assert!(
        message(base().allow(&[Algorithm::MlDsa87])).contains("no key for any allowed algorithm")
    );
    assert!(message(base().allow(&[ALG]).issuer(issuer())).contains("listed twice"));
    let twice = Issuer::new(ISSUER)
        .key(k.verifying_key())
        .key(key(ALG, 2).verifying_key().with_kid(k.kid()));
    assert!(
        message(
            Verifier::builder()
                .allow(&[ALG])
                .issuer(twice)
                .audience(AUDIENCE)
        )
        .contains("same kid")
    );
    assert!(message(base().allow(&[ALG]).leeway(-1)).contains("leeway"));
    // The migration phase with classical algorithms only can never accept
    // a post-quantum token.
    assert!(
        message(
            base()
                .allow(&[Algorithm::Es256])
                .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        )
        .contains("no post-quantum algorithm")
    );
    // Both an audience and any_audience: refused, not silently any.
    assert!(
        message(base().allow(&[ALG]).any_audience())
            .contains("both .audience(..) and .any_audience()")
    );
    // The leeway is bounded.
    assert!(message(base().allow(&[ALG]).leeway(MAX_LEEWAY_SECS + 1)).contains("maximum"));
    assert!(message(base().allow(&[ALG]).leeway(i64::MAX)).contains("seconds"));
    assert!(message(base().allow(&[ALG]).max_token_len(0)).contains("limit"));

    // A custom classical key that claims to be post-quantum is refused.
    struct Liar;
    impl ClassicalVerifier for Liar {
        fn algorithm(&self) -> Algorithm {
            Algorithm::MlDsa65
        }
        fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), SignatureRejected> {
            Ok(())
        }
    }
    let liar = Issuer::new(ISSUER).classical_key(Liar);
    assert!(
        message(
            Verifier::builder()
                .allow(&[ALG])
                .issuer(liar)
                .audience(AUDIENCE)
        )
        .contains("claims the post-quantum")
    );
}

// --- Migration with a custom classical verifier ------------------------------------

/// A stand-in classical verifier for these tests: accepts a signature equal
/// to the first 8 bytes of the message, reversed. Not cryptography; the
/// built-in ES256/Ed25519/RSA verifiers are tested in `tests/classical.rs`.
struct ToyEs256 {
    kid: &'static str,
}

impl ClassicalVerifier for ToyEs256 {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Es256
    }
    fn key_id(&self) -> Option<&str> {
        Some(self.kid)
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureRejected> {
        let mut expected = message[..8].to_vec();
        expected.reverse();
        if signature == expected {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

fn toy_token(kid: &str, claims: &str) -> String {
    let input = format!(
        "{}.{}",
        b64(format!(r#"{{"alg":"ES256","kid":"{kid}"}}"#).as_bytes()),
        b64(claims.as_bytes())
    );
    let mut signature = input.as_bytes()[..8].to_vec();
    signature.reverse();
    format!("{input}.{}", b64(&signature))
}

#[test]
fn migration_accepts_both_and_meters_classical_traffic() {
    let pq = key(ALG, LABEL);
    let migrating = Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(
            Issuer::new(ISSUER)
                .key(pq.verifying_key())
                .classical_key(ToyEs256 { kid: "legacy" }),
        )
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
        .build()
        .expect("build");
    let classical = migrating
        .verify(&toy_token("legacy", &claims_json("")))
        .expect("classical accepted");
    assert_eq!(classical.algorithm, Algorithm::Es256);
    assert!(!classical.post_quantum);
    assert_eq!(classical.key_id.as_deref(), Some("legacy"));
    let modern = migrating
        .verify(&token_with_claims(&claims_json("")))
        .expect("post-quantum accepted");
    assert!(modern.post_quantum);
    // A classical token still fails every other check.
    assert_eq!(
        err(migrating.verify(&toy_token("other", &claims_json("")))),
        Error::KeyNotFound {
            kid: Some("other".into())
        }
    );
    assert_eq!(
        err(migrating.verify(&toy_token("legacy", &claims_at(10, "")))),
        Error::Expired { exp: 10, now: NOW }
    );
    let mut forged = toy_token("legacy", &claims_json(""));
    forged.push('A');
    forged.push('A');
    assert!(migrating.verify(&forged).is_err());
    // A classical token cannot select the post-quantum key, nor the reverse.
    assert_eq!(
        err(migrating.verify(&toy_token(pq.kid(), &claims_json("")))),
        Error::KeyNotFound {
            kid: Some(pq.kid().to_owned())
        }
    );
    let token = forge(
        ALG,
        LABEL,
        r#"{"alg":"ML-DSA-65","kid":"legacy"}"#,
        claims_json("").as_bytes(),
    );
    assert_eq!(
        err(migrating.verify(&token)),
        Error::KeyNotFound {
            kid: Some("legacy".into())
        }
    );

    let metrics = migrating.metrics();
    assert_eq!(metrics.classical, 1);
    assert_eq!(metrics.post_quantum, 1);
    assert_eq!(metrics.rejected, 5);
    assert_eq!(
        metrics.accepted_by_algorithm,
        [(Algorithm::MlDsa65, 1), (Algorithm::Es256, 1)]
    );

    // Switching to post-quantum only: the same issuer configuration, without
    // the classical algorithm, refuses the classical token outright.
    let switched = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(
            Issuer::new(ISSUER)
                .key(pq.verifying_key())
                .classical_key(ToyEs256 { kid: "legacy" }),
        )
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
        .build()
        .expect("classical keys are inert without the algorithm");
    assert_eq!(switched.phase(), MigrationPhase::PostQuantumOnly);
    assert_eq!(
        err(switched.verify(&toy_token("legacy", &claims_json("")))),
        Error::AlgorithmNotAllowed {
            algorithm: "ES256".into()
        }
    );
    switched
        .verify(&token_with_claims(&claims_json("")))
        .expect("post-quantum still accepted");
}

#[test]
fn an_issuer_pinned_to_post_quantum_cannot_be_impersonated_classically() {
    // During the migration, a migrated issuer's classical key is still
    // trusted unless the issuer is pinned; pinned, its classical keys are
    // ignored while other issuers' classical tokens are still accepted.
    const LEGACY: &str = "https://legacy.example.com";
    let pq = key(ALG, LABEL);
    let build = |pinned: bool| {
        let mut migrated = Issuer::new(ISSUER)
            .key(pq.verifying_key())
            .classical_key(ToyEs256 { kid: "legacy" });
        if pinned {
            migrated = migrated.post_quantum_only();
        }
        Verifier::builder()
            .allow(profile::PQ_WEB)
            .allow(&[Algorithm::Es256])
            .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
            .issuer(migrated)
            .issuer(Issuer::new(LEGACY).classical_key(ToyEs256 { kid: "legacy" }))
            .audience(AUDIENCE)
            .clock(FixedClock(NOW))
            .build()
            .expect("build")
    };
    let classical_for_migrated = toy_token("legacy", &claims_json(""));
    let legacy_claims = claims_json("").replace(ISSUER, LEGACY);
    let classical_for_legacy = toy_token("legacy", &legacy_claims);

    let unpinned = build(false);
    unpinned
        .verify(&classical_for_migrated)
        .expect("without the pin the classical key is trusted");

    let pinned = build(true);
    assert_eq!(
        err(pinned.verify(&classical_for_migrated)),
        Error::KeyNotFound {
            kid: Some("legacy".into())
        }
    );
    pinned
        .verify(&classical_for_legacy)
        .expect("other issuers keep their classical path");
    pinned
        .verify(&token_with_claims(&claims_json("")))
        .expect("post-quantum still accepted");

    // A pinned issuer with only classical keys has nothing left to trust.
    let outcome = Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(
            Issuer::new(LEGACY)
                .classical_key(ToyEs256 { kid: "legacy" })
                .post_quantum_only(),
        )
        .audience(AUDIENCE)
        .build();
    assert!(
        matches!(&outcome, Err(Error::Configuration(message)) if message.contains("post_quantum_only")),
        "{outcome:?}"
    );
}

#[test]
fn verifier_is_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Verifier>();
    assert_send_sync::<latticegate_jose::VerifyingKey>();
    assert_send_sync::<SigningKey>();
    let verifier = std::sync::Arc::new(verifier());
    let token = token_with_claims(&claims_json(""));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let verifier = std::sync::Arc::clone(&verifier);
            let token = token.clone();
            std::thread::spawn(move || verifier.verify(&token).map(|_| ()))
        })
        .collect();
    for handle in handles {
        handle.join().expect("thread").expect("verifies");
    }
    assert_eq!(verifier.metrics().post_quantum, 4);
}

#[test]
fn errors_name_their_kind_and_say_what_to_do() {
    assert_eq!(Error::InvalidSignature.kind(), ErrorKind::Signature);
    assert_eq!(Error::Expired { exp: 1, now: 2 }.kind(), ErrorKind::Policy);
    assert_eq!(Error::Malformed("x").kind(), ErrorKind::Malformed);
    assert!(
        Error::AlgorithmNotAllowed {
            algorithm: "ES256".into()
        }
        .to_string()
        .contains("allow")
    );
    assert!(
        Error::UnknownIssuer { issuer: "x".into() }
            .to_string()
            .contains("VerifierBuilder::issuer")
    );
    // Untrusted strings are sanitized before they reach an error.
    let header = format!(r#"{{"alg":"\u0000\n{}"}}"#, "A".repeat(100));
    let token = format!("{}.{}.", b64(header.as_bytes()), b64(b"{}"));
    match err(verifier().verify(&token)) {
        Error::AlgorithmNotAllowed { algorithm } => {
            assert_eq!(algorithm.len(), 64);
            assert!(algorithm.starts_with("??AAA"));
            assert!(algorithm.chars().all(|c| c.is_ascii_graphic()));
        }
        other => panic!("{other:?}"),
    }
}

/// The two SLH-DSA names of draft-ietf-cose-sphincs-plus-11 (2026-11-19),
/// which no RFC or IANA registration defines for JOSE, are refused like
/// any unknown algorithm, before any key is looked up, whatever the
/// signature's size (7,856 bytes is an SLH-DSA-SHAKE-128s signature).
#[test]
fn slh_dsa_draft_names_are_refused_like_any_unknown_algorithm() {
    for alg in ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"] {
        for signature_len in [0, 32, 7_856] {
            let token = format!(
                "{}.{}.{}",
                b64(format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#).as_bytes()),
                b64(claims_json("").as_bytes()),
                b64(&vec![0u8; signature_len])
            );
            let error = err(verifier().verify(&token));
            assert_eq!(error.kind(), ErrorKind::Policy, "{alg}");
            assert_eq!(
                error,
                Error::AlgorithmNotAllowed {
                    algorithm: alg.into()
                },
                "{alg}"
            );
        }
    }
}
