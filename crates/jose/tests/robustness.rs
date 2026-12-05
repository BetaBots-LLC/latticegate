//! Arbitrary input into every parsing entry point: nothing may panic, and
//! nothing malformed may be accepted.
//!
//! Inputs come from a fixed-seed generator (SplitMix64), so failures are
//! reproducible. Four families: raw random bytes, random strings over the
//! base64url alphabet and '.', random JSON built from the member names the
//! parsers look for, and single-character mutations of valid tokens, keys
//! and key sets.

mod common;

use common::{AUDIENCE, ISSUER, NOW, Rng, b64, claims_json, forge, header_json, key};
use latticegate_jose::{
    Algorithm, FixedClock, Issuer, JwkSet, SigningKey, Verifier, VerifyingKey, jws, profile,
};
use serde_json::Value;

const ROUNDS: usize = 10_000;

/// Calls every parser on `input`. Returns how many accepted it (imported a
/// key or verified a token).
fn every_parser(input: &str, verifier: &Verifier, key: &VerifyingKey) -> usize {
    let mut accepted = 0;
    accepted += usize::from(VerifyingKey::from_jwk(input).is_ok());
    accepted += usize::from(SigningKey::from_jwk(input).is_ok());
    // A well-formed set whose keys are all unusable parses (RFC 7517,
    // Section 5: skip them); what matters is that no key is imported.
    accepted += usize::from(JwkSet::from_json(input).is_ok_and(|set| !set.is_empty()));
    accepted += usize::from(
        JwkSet::from_json_with_default_algorithm(input, Algorithm::Rs256)
            .is_ok_and(|set| !set.is_empty()),
    );
    accepted += usize::from(jws::verify(input, key).is_ok());
    accepted += usize::from(verifier.verify(input).is_ok());
    accepted += usize::from(verifier.verify_as::<Value>(input).is_ok());
    accepted += usize::from(Algorithm::from_name(input).is_some());
    accepted += usize::from(input.parse::<Algorithm>().is_ok());
    #[cfg(feature = "classical")]
    {
        accepted += usize::from(latticegate_jose::classical::from_jwk(input).is_ok());
        accepted +=
            usize::from(latticegate_jose::classical::from_jwk_as(input, Algorithm::Es256).is_ok());
    }
    accepted
}

fn setup() -> (Verifier, VerifyingKey, String) {
    let signing = key(Algorithm::MlDsa44, 1);
    let verifier = Verifier::builder()
        .allow(profile::ML_DSA_ALL)
        .issuer(Issuer::new(ISSUER).key(signing.verifying_key()))
        .audience(AUDIENCE)
        .clock(FixedClock(NOW))
        .build()
        .expect("build");
    let token = forge(
        Algorithm::MlDsa44,
        1,
        &header_json(Algorithm::MlDsa44, signing.kid()),
        claims_json("").as_bytes(),
    );
    verifier.verify(&token).expect("the base token is valid");
    (verifier, signing.verifying_key(), token)
}

#[test]
fn random_bytes() {
    let (verifier, key, _) = setup();
    let mut rng = Rng(1);
    for _ in 0..ROUNDS {
        let len = rng.below(600);
        let bytes = rng.bytes(len);
        let input = String::from_utf8_lossy(&bytes);
        assert_eq!(every_parser(&input, &verifier, &key), 0, "{input:?}");
    }
}

#[test]
fn random_base64url_shapes() {
    let (verifier, key, _) = setup();
    let alphabet: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.="
        .chars()
        .collect();
    let mut rng = Rng(2);
    for _ in 0..ROUNDS {
        let len = rng.below(5000);
        let input: String = (0..len).map(|_| *rng.pick(&alphabet)).collect();
        assert_eq!(every_parser(&input, &verifier, &key), 0, "{input}");
    }
}

/// Random JSON values, biased towards the names and shapes the parsers use.
fn random_json(rng: &mut Rng, depth: usize) -> Value {
    const NAMES: [&str; 24] = [
        "alg", "kty", "pub", "priv", "kid", "use", "key_ops", "crit", "b64", "typ", "keys", "iss",
        "aud", "exp", "nbf", "iat", "crv", "x", "y", "n", "e", "d", "jwk", "sub",
    ];
    const STRINGS: [&str; 16] = [
        "AKP",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "none",
        "ES256",
        "EC",
        "RSA",
        "OKP",
        "P-256",
        "Ed25519",
        "sig",
        "verify",
        "b64",
        "AQAB",
        ISSUER,
    ];
    match rng.below(if depth > 3 { 5 } else { 8 }) {
        0 => Value::Null,
        1 => Value::Bool(rng.below(2) == 0),
        2 => Value::from(i64::try_from(rng.next_u64() >> 1).expect("fits") - i64::MAX / 2),
        3 => Value::from(*rng.pick(&STRINGS)),
        4 => {
            let len = rng.below(80);
            Value::from(b64(&rng.bytes(len)))
        }
        5 | 6 => {
            let mut map = serde_json::Map::new();
            for _ in 0..rng.below(8) {
                let name = (*rng.pick(&NAMES)).to_owned();
                map.insert(name, random_json(rng, depth + 1));
            }
            Value::Object(map)
        }
        _ => Value::Array(
            (0..rng.below(4))
                .map(|_| random_json(rng, depth + 1))
                .collect(),
        ),
    }
}

#[test]
fn random_json_keys_and_tokens() {
    let (verifier, key, _) = setup();
    let mut rng = Rng(3);
    for _ in 0..ROUNDS {
        let value = random_json(&mut rng, 0);
        let text = value.to_string();
        assert_eq!(every_parser(&text, &verifier, &key), 0, "{text}");
        // As a token: random header and payload, random signature bytes.
        let header = random_json(&mut rng, 1).to_string();
        let payload = random_json(&mut rng, 1).to_string();
        let len = rng.below(2500);
        let token = format!(
            "{}.{}.{}",
            b64(header.as_bytes()),
            b64(payload.as_bytes()),
            b64(&rng.bytes(len))
        );
        assert_eq!(every_parser(&token, &verifier, &key), 0, "{token}");
        // A random but validly signed token: the signature is real, so any
        // acceptance would have to be a genuine policy decision; with a
        // random header and claims none should pass.
        let signed = forge(Algorithm::MlDsa44, 1, &header, payload.as_bytes());
        assert!(verifier.verify(&signed).is_err(), "{header} {payload}");
    }
}

fn mutate(rng: &mut Rng, text: &str) -> String {
    let mut bytes = text.as_bytes().to_vec();
    match rng.below(4) {
        0 if !bytes.is_empty() => {
            let index = rng.below(bytes.len());
            bytes[index] = rng.bytes(1)[0];
        }
        1 if !bytes.is_empty() => {
            let index = rng.below(bytes.len());
            bytes.remove(index);
        }
        2 => {
            let index = rng.below(bytes.len() + 1);
            bytes.insert(index, *rng.pick(b"A_-.=\"{}[],:0 \\"));
        }
        _ => {
            let cut = rng.below(bytes.len() + 1);
            bytes.truncate(cut);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn mutated_tokens_keys_and_sets() {
    let (verifier, key, token) = setup();
    let signing = common::key(Algorithm::MlDsa44, 1);
    let private = signing.to_jwk();
    let public = signing.verifying_key().to_jwk();
    let set = JwkSet::new().with_key(signing.verifying_key()).to_json();
    let mut rng = Rng(4);
    let mut accepted_mutations = 0;
    for round in 0..ROUNDS {
        let mutated = mutate(&mut rng, &token);
        if mutated != token && verifier.verify(&mutated).is_ok() {
            accepted_mutations += 1;
        }
        let _ = jws::verify(&mutated, &key);
        let base: &str = match round % 3 {
            0 => &private,
            1 => &public,
            _ => &set,
        };
        let mutated = mutate(&mut rng, base);
        // A mutated key may still parse (for example a changed kid); it must
        // never panic, and a parsed private key must still match its pub.
        if let Ok(parsed) = SigningKey::from_jwk(&mutated) {
            let _ = parsed.verifying_key();
        }
        let _ = VerifyingKey::from_jwk(&mutated);
        let _ = JwkSet::from_json(&mutated);
    }
    assert_eq!(accepted_mutations, 0, "a changed token was accepted");
}
