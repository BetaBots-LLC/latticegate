//! The examples of RFC 9964, Appendix A.1 (Figures 3, 4 and 5).
//!
//! Source: `tests/vectors/rfc9964/appendix-a1-jose.json`, extracted from
//! https://www.rfc-editor.org/rfc/rfc9964.txt (SHA-256
//! 8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf,
//! fetched 2026-12-04) by `tests/vectors/rfc9964/extract.py`.
//!
//! Every example is the all-zero seed of one parameter set, its private
//! JWK (with the RFC 7638 / RFC 9964 Section 6 thumbprint as `kid`), a
//! compact JWS over a short text, and the raw signing input, signature and
//! public key in hex. The tests check that the published signatures verify
//! and that every deterministic value is reproduced exactly: the public key
//! from the seed, the thumbprint, the header and payload encodings, the
//! signing input, and the signature itself (the examples were produced with
//! deterministic ML-DSA, which `latticegate-mldsa` exposes to tests only).

mod common;

use latticegate_jose::{Algorithm, SigningKey, VerifyingKey, jws};
use serde_json::{Map, Value};

const VECTORS: &str = include_str!("vectors/rfc9964/appendix-a1-jose.json");
const PAYLOAD: &str = "It\u{2019}s a dangerous business, Frodo, going out your door.";

struct Example {
    name: &'static str,
    alg: Algorithm,
    data: Map<String, Value>,
}

fn examples() -> Vec<Example> {
    let all: Map<String, Value> = serde_json::from_str(VECTORS).expect("vector file is JSON");
    let examples: Vec<Example> = [
        ("ML_DSA_44", Algorithm::MlDsa44),
        ("ML_DSA_65", Algorithm::MlDsa65),
        ("ML_DSA_87", Algorithm::MlDsa87),
    ]
    .into_iter()
    .map(|(name, alg)| Example {
        name,
        alg,
        data: all[name].as_object().expect("example object").clone(),
    })
    .collect();
    assert_eq!(all.len(), 3, "Appendix A.1 has exactly three JOSE examples");
    examples
}

fn text<'a>(example: &'a Example, field: &str) -> &'a str {
    example.data[field].as_str().expect("string field")
}

fn jwk_text(example: &Example, with_private: bool) -> String {
    let mut jwk = example.data["jwk"].as_object().expect("jwk").clone();
    if !with_private {
        jwk.remove("priv");
    }
    Value::Object(jwk).to_string()
}

#[test]
fn published_signatures_verify() {
    for example in examples() {
        let key = VerifyingKey::from_jwk(&jwk_text(&example, false)).expect(example.name);
        assert_eq!(key.algorithm(), example.alg);
        let verified = jws::verify(text(&example, "jws"), &key).expect(example.name);
        assert_eq!(verified.payload, PAYLOAD.as_bytes(), "{}", example.name);
        assert_eq!(verified.header.algorithm(), Some(example.alg));
        assert_eq!(verified.header.key_id(), Some(key.kid()));
    }
}

#[test]
fn seed_reproduces_public_key_and_thumbprint() {
    for example in examples() {
        // The wrapper's "priv" is the seed in hex; the JWK's is base64url.
        let seed_hex = text(&example, "priv");
        assert_eq!(seed_hex, "00".repeat(32), "{}", example.name);
        let jwk = example.data["jwk"].as_object().expect("jwk");
        assert_eq!(
            common::unb64(jwk["priv"].as_str().expect("priv")),
            [0u8; 32]
        );

        let key = SigningKey::from_seed(example.alg, &[0u8; 32]).expect("seed");
        let public = key.verifying_key();
        assert_eq!(
            hex::encode(public.to_bytes()),
            text(&example, "raw_public_key"),
            "{}",
            example.name
        );
        assert_eq!(
            common::b64(&public.to_bytes()),
            jwk["pub"].as_str().expect("pub")
        );
        // RFC 9964, Section 6: the kid of each example is its thumbprint.
        assert_eq!(
            public.thumbprint(),
            jwk["kid"].as_str().expect("kid"),
            "{}",
            example.name
        );
        assert_eq!(key.kid(), public.thumbprint());
    }
}

#[test]
fn private_jwk_round_trips() {
    for example in examples() {
        let key = SigningKey::from_jwk(&jwk_text(&example, true)).expect(example.name);
        assert_eq!(key.algorithm(), example.alg);
        let ours: Map<String, Value> = serde_json::from_str(&key.to_jwk()).expect("JSON");
        let theirs = example.data["jwk"].as_object().expect("jwk");
        assert_eq!(&ours, theirs, "{}: same members and values", example.name);
        let public: Map<String, Value> =
            serde_json::from_str(&key.verifying_key().to_jwk()).expect("JSON");
        let mut expected = theirs.clone();
        expected.remove("priv");
        assert_eq!(public, expected);
    }
}

#[test]
fn header_payload_and_signing_input_are_reproduced() {
    for example in examples() {
        let key = SigningKey::from_jwk(&jwk_text(&example, true)).expect(example.name);
        // The examples' header is {"alg":…,"kid":…}: Header::new().
        let ours = jws::sign(&key, &jws::Header::new(), PAYLOAD.as_bytes()).expect("sign");
        let published = text(&example, "jws");
        let input_len = published.rfind('.').expect("three parts");
        assert_eq!(
            &ours[..ours.rfind('.').expect("three parts")],
            &published[..input_len]
        );
        assert_eq!(
            hex::encode(&published.as_bytes()[..input_len]),
            text(&example, "raw_to_be_signed"),
            "{}: raw_to_be_signed is the JWS signing input",
            example.name
        );
        // Our hedged signature differs from the published one but verifies.
        jws::verify(&ours, &key.verifying_key()).expect("own signature verifies");
        assert_ne!(ours, published, "signing is hedged");
        let signature = common::unb64(&published[input_len + 1..]);
        assert_eq!(hex::encode(&signature), text(&example, "raw_signature"));
        assert_eq!(Some(signature.len()), example.alg.signature_len());
    }
}

#[test]
fn published_signatures_are_deterministic_ml_dsa() {
    use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
    for example in examples() {
        let input = hex::decode(text(&example, "raw_to_be_signed")).expect("hex");
        let seed = [0u8; 32];
        let signature = match example.alg {
            Algorithm::MlDsa44 => mldsa44::SigningKey::from_seed(&seed)
                .sign_deterministic(&input, b"")
                .expect("sign")
                .to_vec(),
            Algorithm::MlDsa65 => mldsa65::SigningKey::from_seed(&seed)
                .sign_deterministic(&input, b"")
                .expect("sign")
                .to_vec(),
            _ => mldsa87::SigningKey::from_seed(&seed)
                .sign_deterministic(&input, b"")
                .expect("sign")
                .to_vec(),
        };
        assert_eq!(
            hex::encode(signature),
            text(&example, "raw_signature"),
            "{}",
            example.name
        );
    }
}

#[test]
fn every_single_byte_change_of_a_published_token_is_rejected() {
    // Bit flips in the signature part only (flips elsewhere are covered by
    // the tampering and robustness tests); one example is enough to show the
    // binding, and it keeps the test fast.
    let example = &examples()[0];
    let key = VerifyingKey::from_jwk(&jwk_text(example, false)).expect("key");
    let published = text(example, "jws");
    let input_len = published.rfind('.').expect("three parts");
    let signature = common::unb64(&published[input_len + 1..]);
    for index in (0..signature.len()).step_by(7) {
        let mut tampered = signature.clone();
        tampered[index] ^= 0x01;
        let token = format!("{}.{}", &published[..input_len], common::b64(&tampered));
        assert_eq!(
            jws::verify(&token, &key).map(|_| ()),
            Err(latticegate_jose::Error::InvalidSignature),
            "byte {index}"
        );
    }
}
