//! The `hazmat-external-signature` feature (decision record 0014): verification and
//! signing with the ML-DSA operation performed by the caller must give
//! exactly what the in-crate versions give, error for error, so that a
//! binding that runs the primitive elsewhere cannot accept or refuse a
//! token differently, or report a different first failure.

#![cfg(feature = "hazmat-external-signature")]

mod common;

use common::{AUDIENCE, ISSUER, NOW, b64, claims_json, forge, header_json, key, raw_sign, unb64};
use latticegate_jose::jws::Header;
use latticegate_jose::{
    Algorithm, DetachedSigningKey, Error, FixedClock, Issuer, SigningKey, Verified, Verifier,
};
use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
use serde_json::{Map, Value};

const ALGORITHMS: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];

fn verifier(alg: Algorithm) -> Verifier {
    Verifier::builder()
        .allow(&[alg])
        .issuer(Issuer::new(ISSUER).key(key(alg, 1).verifying_key()))
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
        .build()
        .expect("valid configuration")
}

/// ML-DSA.Verify with the empty context, outside the crate under test.
fn primitive_verify(alg: Algorithm, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match alg {
        Algorithm::MlDsa44 => mldsa44::VerifyingKey::from_bytes(public_key)
            .is_ok_and(|key| key.verify(message, b"", signature).is_ok()),
        Algorithm::MlDsa65 => mldsa65::VerifyingKey::from_bytes(public_key)
            .is_ok_and(|key| key.verify(message, b"", signature).is_ok()),
        Algorithm::MlDsa87 => mldsa87::VerifyingKey::from_bytes(public_key)
            .is_ok_and(|key| key.verify(message, b"", signature).is_ok()),
        other => panic!("{other} is not ML-DSA"),
    }
}

/// Verification with the signature checked outside, given the verdict the
/// external primitive returns.
fn external(
    verifier: &Verifier,
    token: &str,
    verdict: impl FnOnce(Algorithm, &[u8], &[u8], &[u8]) -> bool,
) -> Result<Verified<Map<String, Value>>, Error> {
    let pending = verifier.verify_external::<Map<String, Value>>(token)?;
    let valid = pending.signature_check().is_none_or(|check| {
        verdict(
            check.algorithm(),
            check.public_key(),
            check.message(),
            check.signature(),
        )
    });
    pending.finish(valid)
}

fn same(
    left: &Result<Verified<Map<String, Value>>, Error>,
    right: &Result<Verified<Map<String, Value>>, Error>,
) -> bool {
    match (left, right) {
        (Ok(a), Ok(b)) => a == b,
        (Err(a), Err(b)) => a.to_string() == b.to_string() && a.kind() == b.kind(),
        _ => false,
    }
}

/// Tokens that fail at every step of the verifier, and some that pass.
fn tokens(alg: Algorithm) -> Vec<(&'static str, String)> {
    let kid = key(alg, 1).kid().to_owned();
    let header = header_json(alg, &kid);
    let valid = forge(alg, 1, &header, claims_json("").as_bytes());
    let (input, signature) = valid.rsplit_once('.').expect("compact JWS");
    let mut flipped = unb64(signature);
    flipped[7] ^= 1;
    let mut cases = vec![
        ("valid", valid.clone()),
        ("signature changed", format!("{input}.{}", b64(&flipped))),
        (
            "signature truncated",
            format!("{input}.{}", b64(&unb64(signature)[..100])),
        ),
        (
            "signed by another key",
            forge(alg, 2, &header, claims_json("").as_bytes()),
        ),
        (
            "expired",
            forge(
                alg,
                1,
                &header,
                format!(
                    r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":{}}}"#,
                    NOW - 3600
                )
                .as_bytes(),
            ),
        ),
        (
            "other audience",
            forge(
                alg,
                1,
                &header,
                format!(r#"{{"iss":"{ISSUER}","aud":"other","exp":{}}}"#, NOW + 60).as_bytes(),
            ),
        ),
        (
            "no exp",
            forge(
                alg,
                1,
                &header,
                format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}"}}"#).as_bytes(),
            ),
        ),
        (
            "not yet valid",
            forge(
                alg,
                1,
                &header,
                format!(
                    r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":{},"nbf":{}}}"#,
                    NOW + 9000,
                    NOW + 3600
                )
                .as_bytes(),
            ),
        ),
        (
            "unknown issuer",
            forge(
                alg,
                1,
                &header,
                format!(
                    r#"{{"iss":"https://other.example","aud":"{AUDIENCE}","exp":{}}}"#,
                    NOW + 60
                )
                .as_bytes(),
            ),
        ),
        (
            "unknown kid",
            forge(
                alg,
                1,
                &header_json(alg, "nope"),
                claims_json("").as_bytes(),
            ),
        ),
        (
            "alg none",
            format!(
                "{}.{}.",
                b64(br#"{"alg":"none"}"#),
                b64(claims_json("").as_bytes())
            ),
        ),
        ("malformed", "a.b".to_owned()),
        ("too long", "a".repeat(20_000)),
    ];
    // Expired and forged: the signature check comes first, so the signature error wins.
    let expired = forge(
        alg,
        1,
        &header,
        format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":{}}}"#,
            NOW - 3600
        )
        .as_bytes(),
    );
    let (expired_input, _) = expired.rsplit_once('.').expect("compact JWS");
    cases.push((
        "expired and forged",
        format!("{expired_input}.{}", b64(&flipped)),
    ));
    cases
}

#[test]
fn external_verification_is_verification_error_for_error() {
    for alg in ALGORITHMS {
        let verifier = verifier(alg);
        for (what, token) in tokens(alg) {
            let inside = verifier.verify_as::<Map<String, Value>>(&token);
            let outside = external(&verifier, &token, primitive_verify);
            assert!(
                same(&inside, &outside),
                "{alg} {what}: {inside:?} vs {outside:?}"
            );
        }
    }
}

#[test]
fn the_verdict_decides_only_the_signature() {
    let alg = Algorithm::MlDsa65;
    let verifier = verifier(alg);
    for (what, token) in tokens(alg) {
        // A primitive that accepts everything turns a forgery into the outcome of the later
        // checks, never into an acceptance of a token an earlier check refused.
        let accepting = external(&verifier, &token, |_, _, _, _| true);
        let refusing = external(&verifier, &token, |_, _, _, _| false);
        let inside = verifier.verify_as::<Map<String, Value>>(&token);
        match &inside {
            Err(Error::InvalidSignature) => {
                assert!(matches!(refusing, Err(Error::InvalidSignature)), "{what}");
            }
            Err(error)
                if refusing.is_err() && !matches!(refusing, Err(Error::InvalidSignature)) =>
            {
                // Refused before the signature: the verdict is never asked for.
                assert_eq!(
                    accepting.as_ref().map_err(ToString::to_string),
                    Err(error.to_string()),
                    "{what}"
                );
            }
            _ => assert!(matches!(refusing, Err(Error::InvalidSignature)), "{what}"),
        }
    }
}

#[test]
fn the_check_carries_the_exact_inputs() {
    let alg = Algorithm::MlDsa87;
    let verifier = verifier(alg);
    let token = forge(
        alg,
        1,
        &header_json(alg, key(alg, 1).kid()),
        claims_json("").as_bytes(),
    );
    let pending = verifier
        .verify_external::<Map<String, Value>>(&token)
        .expect("passes the checks before the signature");
    let check = pending
        .signature_check()
        .expect("an ML-DSA key leaves the signature to the caller");
    let (input, signature) = token.rsplit_once('.').expect("compact JWS");
    assert_eq!(check.algorithm(), alg);
    assert_eq!(check.message(), input.as_bytes());
    assert_eq!(check.signature(), unb64(signature));
    assert_eq!(check.public_key(), key(alg, 1).verifying_key().to_bytes());
    assert!(pending.finish(true).is_ok());
}

#[test]
fn detached_signing_gives_the_tokens_signing_gives() {
    for alg in ALGORITHMS {
        let full = key(alg, 1).to_jwk();
        let detached = DetachedSigningKey::from_jwk(&full).expect("valid private JWK");
        assert_eq!(detached.public_key(), &key(alg, 1).verifying_key());
        assert_eq!(detached.public_key().kid(), key(alg, 1).kid());
        let claims: Map<String, Value> =
            serde_json::from_str(&claims_json(r#""scope":"read""#)).expect("JSON");
        for header in [Header::jwt(), Header::jwt().with_type("at+jwt")] {
            let unsigned = detached
                .prepare_jwt(&header, &claims)
                .expect("claims serialize");
            let signature = raw_sign(alg, 1, unsigned.signing_input());
            let token = unsigned.finish(&signature).expect("right length");
            let made_here = key(alg, 1)
                .sign_jwt_with_header(&header, &claims)
                .expect("signs");
            // Hedged signatures differ; everything before them is the same bytes.
            assert_eq!(
                token.rsplit_once('.').map(|p| p.0),
                made_here.rsplit_once('.').map(|p| p.0)
            );
            verifier(alg)
                .verify_as::<Map<String, Value>>(&token)
                .expect("verifies");
        }
        let unsigned = detached
            .prepare_jwt(&Header::jwt(), &claims)
            .expect("claims serialize");
        let short = vec![0; alg.signature_len().unwrap_or(1) - 1];
        assert!(matches!(
            unsigned.finish(&short),
            Err(Error::Configuration(_))
        ));
    }
}

#[test]
fn detached_keys_make_every_check_that_needs_no_seed_in_the_same_order() {
    let alg = Algorithm::MlDsa65;
    let full = key(alg, 1).to_jwk();
    let map: Map<String, Value> = serde_json::from_str(&full).expect("JSON");
    let with = |name: &str, value: Value| {
        let mut changed = map.clone();
        changed.insert(name.to_owned(), value);
        Value::Object(changed).to_string()
    };
    let without = |name: &str| {
        let mut changed = map.clone();
        changed.remove(name);
        Value::Object(changed).to_string()
    };
    // Refused alike, with the same message.
    for jwk in [
        "[]".to_owned(),
        "{".to_owned(),
        r#"{"kty":"AKP","kty":"AKP"}"#.to_owned(),
        with("kty", "OKP".into()),
        with("alg", "ES256".into()),
        with("priv", 7.into()),
        with("pub", "!".into()),
        with("pub", b64(&[0; 10]).into()),
        with("crv", "P-256".into()),
        with("use", "enc".into()),
        with("key_ops", serde_json::json!(["verify"])),
        without("priv"),
        without("pub"),
    ] {
        let signing = SigningKey::from_jwk(&jwk)
            .map(|_| ())
            .map_err(|e| e.to_string());
        let detached = DetachedSigningKey::from_jwk(&jwk)
            .map(|_| ())
            .map_err(|e| e.to_string());
        assert!(signing.is_err(), "{jwk}");
        assert_eq!(signing, detached, "{jwk}");
    }
    // The two checks left to the caller: a seed that is not canonical base64url of 32 bytes, and
    // a seed whose public key is not pub.
    for jwk in [
        with("priv", "AAAA".into()),
        with("priv", b64(&[9; 32]).into()),
    ] {
        assert!(SigningKey::from_jwk(&jwk).is_err(), "{jwk}");
        assert!(DetachedSigningKey::from_jwk(&jwk).is_ok(), "{jwk}");
    }
    // The seed is never decoded: any string stands in for it.
    assert!(DetachedSigningKey::from_jwk(&with("priv", "".into())).is_ok());
    // An explicit kid is kept.
    let detached = DetachedSigningKey::from_jwk(&with("kid", "k-1".into())).expect("valid");
    assert_eq!(detached.public_key().kid(), "k-1");
}
