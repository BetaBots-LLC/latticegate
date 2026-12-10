//! AKP JWK import and export (RFC 9964, Sections 3, 4 and 7), thumbprints
//! (RFC 7638) and JWK Sets (RFC 7517, Section 5): every rejection path.

mod common;

use latticegate_jose::{Algorithm, Error, ErrorKind, JwkSet, SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};

fn private_jwk(alg: Algorithm, label: u8) -> Map<String, Value> {
    serde_json::from_str(&common::key(alg, label).to_jwk()).expect("JSON")
}

fn public_jwk(alg: Algorithm, label: u8) -> Map<String, Value> {
    serde_json::from_str(&common::key(alg, label).verifying_key().to_jwk()).expect("JSON")
}

fn with(mut map: Map<String, Value>, name: &str, value: Value) -> String {
    map.insert(name.to_owned(), value);
    Value::Object(map).to_string()
}

fn without(mut map: Map<String, Value>, name: &str) -> String {
    map.remove(name);
    Value::Object(map).to_string()
}

fn key_error(result: Result<impl core::fmt::Debug, Error>) -> &'static str {
    match result {
        Err(Error::InvalidKey(reason)) => reason,
        other => panic!("expected InvalidKey, got {other:?}"),
    }
}

#[test]
fn round_trip_for_every_parameter_set() {
    for alg in Algorithm::POST_QUANTUM {
        let key = SigningKey::generate(alg).expect("generate");
        let loaded = SigningKey::from_jwk(&key.to_jwk()).expect("private JWK");
        assert_eq!(loaded.verifying_key(), key.verifying_key());
        assert_eq!(loaded.kid(), key.kid());
        let public = VerifyingKey::from_jwk(&key.verifying_key().to_jwk()).expect("public JWK");
        assert_eq!(public, key.verifying_key());
        assert_eq!(public.kid(), key.verifying_key().thumbprint());
        assert_eq!(Some(public.to_bytes().len()), alg.public_key_len());
    }
}

#[test]
fn thumbprint_is_independent_of_optional_members_and_kid() {
    let map = public_jwk(Algorithm::MlDsa65, 1);
    let plain = VerifyingKey::from_jwk(&without(map.clone(), "kid")).expect("key");
    let decorated = VerifyingKey::from_jwk(&with(
        with_map(
            with_map(map, "use", json!("sig")),
            "key_ops",
            json!(["verify"]),
        ),
        "kid",
        json!("my-key"),
    ))
    .expect("key");
    assert_eq!(plain.thumbprint(), decorated.thumbprint());
    assert_eq!(decorated.kid(), "my-key");
    assert_eq!(plain.kid(), plain.thumbprint());
}

fn with_map(mut map: Map<String, Value>, name: &str, value: Value) -> Map<String, Value> {
    map.insert(name.to_owned(), value);
    map
}

#[test]
fn alg_is_required_and_must_be_ml_dsa() {
    let map = public_jwk(Algorithm::MlDsa44, 1);
    let reason = key_error(VerifyingKey::from_jwk(&without(map.clone(), "alg")));
    assert!(reason.contains("required"), "{reason}");
    for bad in [
        json!("ES256"),
        json!("none"),
        json!("ml-dsa-44"),
        json!("ML-DSA-128"),
        json!(44),
    ] {
        assert_eq!(
            VerifyingKey::from_jwk(&with(map.clone(), "alg", bad))
                .map(|_| ())
                .unwrap_err()
                .kind(),
            ErrorKind::Key
        );
    }
    // The alg names a different parameter set than the key bytes have.
    let reason = key_error(VerifyingKey::from_jwk(&with(
        map,
        "alg",
        json!("ML-DSA-65"),
    )));
    assert!(reason.contains("length"), "{reason}");
}

#[test]
fn kty_must_be_akp() {
    let map = public_jwk(Algorithm::MlDsa44, 1);
    for bad in [json!("EC"), json!("OKP"), json!("akp"), json!(7)] {
        key_error(VerifyingKey::from_jwk(&with(map.clone(), "kty", bad)));
    }
    key_error(VerifyingKey::from_jwk(&without(map, "kty")));
}

#[test]
fn pub_must_be_exact_and_canonical() {
    let map = public_jwk(Algorithm::MlDsa44, 1);
    let public = common::unb64(map["pub"].as_str().expect("pub"));
    key_error(VerifyingKey::from_jwk(&without(map.clone(), "pub")));
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "pub",
        json!(common::b64(&public[1..])),
    )));
    let mut longer = public.clone();
    longer.push(0);
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "pub",
        json!(common::b64(&longer)),
    )));
    // Padding, the standard alphabet and whitespace are not base64url.
    let encoded = map["pub"].as_str().expect("pub").to_owned();
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "pub",
        json!(format!("{encoded}=")),
    )));
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "pub",
        json!(encoded.replace('-', "+").replace('_', "/") + "+"),
    )));
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "pub",
        json!(format!(" {encoded}")),
    )));
    key_error(VerifyingKey::from_jwk(&with(
        map,
        "pub",
        json!(public.len()),
    )));
}

#[test]
fn non_canonical_trailing_bits_are_rejected() {
    // 1312 bytes encode to 1750 characters; since 1312 mod 3 = 1, the last
    // character carries 4 unused bits. Setting one of them gives a string
    // that lenient decoders accept as the same key.
    let map = public_jwk(Algorithm::MlDsa44, 1);
    let encoded = map["pub"].as_str().expect("pub").to_owned();
    let last = encoded.chars().last().expect("non-empty");
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let index = alphabet.find(last).expect("alphabet");
    let tweaked = alphabet.chars().nth(index | 1).expect("alphabet");
    assert_ne!(tweaked, last);
    let mut changed = encoded.clone();
    changed.pop();
    changed.push(tweaked);
    key_error(VerifyingKey::from_jwk(&with(map, "pub", json!(changed))));
}

#[test]
fn private_and_public_imports_do_not_mix() {
    let reason = key_error(VerifyingKey::from_jwk(
        &Value::Object(private_jwk(Algorithm::MlDsa65, 2)).to_string(),
    ));
    assert!(reason.contains("private"), "{reason}");
    let reason = key_error(SigningKey::from_jwk(
        &Value::Object(public_jwk(Algorithm::MlDsa65, 2)).to_string(),
    ));
    assert!(reason.contains("public"), "{reason}");
}

#[test]
fn priv_must_be_the_32_byte_seed() {
    let map = private_jwk(Algorithm::MlDsa44, 3);
    for len in [0, 16, 31, 33, 64, 2560] {
        let reason = key_error(SigningKey::from_jwk(&with(
            map.clone(),
            "priv",
            json!(common::b64(&vec![3u8; len])),
        )));
        assert!(reason.contains("32-byte"), "{len}: {reason}");
    }
    key_error(SigningKey::from_jwk(&with(map.clone(), "priv", json!(32))));
    let encoded = map["priv"].as_str().expect("priv").to_owned();
    key_error(SigningKey::from_jwk(&with(
        map,
        "priv",
        json!(format!("{encoded}=")),
    )));
}

#[test]
fn mismatched_pub_and_priv_are_rejected() {
    // RFC 9964, Section 7.4.
    let map = private_jwk(Algorithm::MlDsa65, 4);
    let other = public_jwk(Algorithm::MlDsa65, 5);
    let reason = key_error(SigningKey::from_jwk(&with(
        map,
        "pub",
        other["pub"].clone(),
    )));
    assert!(reason.contains("does not match"), "{reason}");
}

#[test]
fn foreign_members_use_and_key_ops_are_checked() {
    let map = public_jwk(Algorithm::MlDsa87, 6);
    for member in ["crv", "x", "y", "d", "n", "e", "k"] {
        key_error(VerifyingKey::from_jwk(&with(
            map.clone(),
            member,
            json!("AAAA"),
        )));
    }
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "use",
        json!("enc"),
    )));
    key_error(VerifyingKey::from_jwk(&with(map.clone(), "use", json!(1))));
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "key_ops",
        json!(["sign"]),
    )));
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "key_ops",
        json!(["verify", "verify"]),
    )));
    key_error(VerifyingKey::from_jwk(&with(
        map.clone(),
        "key_ops",
        json!("verify"),
    )));
    key_error(VerifyingKey::from_jwk(&with(map.clone(), "kid", json!(7))));
    VerifyingKey::from_jwk(&with(map.clone(), "key_ops", json!(["verify", "sign"])))
        .expect("allowed");
    // Unregistered members are ignored (RFC 7517, Section 4).
    VerifyingKey::from_jwk(&with(map, "x-vendor", json!({"a": 1}))).expect("ignored");
    let private = private_jwk(Algorithm::MlDsa87, 6);
    key_error(SigningKey::from_jwk(&with(
        private.clone(),
        "key_ops",
        json!(["verify"]),
    )));
    SigningKey::from_jwk(&with(private, "key_ops", json!(["sign"]))).expect("allowed");
}

#[test]
fn json_structure_is_strict() {
    let text = Value::Object(public_jwk(Algorithm::MlDsa44, 7)).to_string();
    let duplicated = text.replacen('{', r#"{"kty":"AKP","#, 1);
    assert!(key_error(VerifyingKey::from_jwk(&duplicated)).contains("duplicate"));
    key_error(VerifyingKey::from_jwk("[]"));
    key_error(VerifyingKey::from_jwk(""));
    key_error(VerifyingKey::from_jwk(&text[..text.len() - 1]));
    key_error(VerifyingKey::from_jwk(&format!("{text} {{}}")));
}

#[test]
fn signing_keys_hide_their_secret() {
    let key = common::key(Algorithm::MlDsa65, 8);
    let debug = format!("{key:?}");
    let jwk = key.to_jwk();
    let seed = serde_json::from_str::<Map<String, Value>>(&jwk).expect("JSON")["priv"]
        .as_str()
        .expect("priv")
        .to_owned();
    assert!(!debug.contains(&seed), "Debug must not print the seed");
    assert!(!debug.contains(&hex::encode(common::seed(8))));
    assert!(debug.contains("ML-DSA-65"));
}

#[test]
fn signing_key_is_not_clone_copy_or_partial_eq() {
    // The standard "ambiguous impl" check: if SigningKey implemented the
    // trait, both impls would apply and this would not compile.
    trait AmbiguousIfClone<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    trait AmbiguousIfEq<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfEq<()> for T {}
    impl<T: PartialEq> AmbiguousIfEq<u8> for T {}
    <SigningKey as AmbiguousIfClone<_>>::check();
    <SigningKey as AmbiguousIfEq<_>>::check();
    assert!(core::mem::needs_drop::<SigningKey>());
}

#[test]
fn non_post_quantum_algorithms_cannot_make_signing_keys() {
    for alg in [Algorithm::Es256, Algorithm::Ed25519, Algorithm::Rs256] {
        assert_eq!(
            SigningKey::from_seed(alg, &[0; 32])
                .map(|_| ())
                .unwrap_err()
                .kind(),
            ErrorKind::Configuration
        );
        assert_eq!(
            SigningKey::generate(alg).map(|_| ()).unwrap_err().kind(),
            ErrorKind::Configuration
        );
        key_error(VerifyingKey::from_bytes(alg, &[0; 64]));
    }
}

#[test]
fn failing_random_source_is_an_error() {
    struct Failing;
    impl latticegate_jose::SecureRandom for Failing {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), latticegate_jose::RandomError> {
            Err(latticegate_jose::RandomError)
        }
    }
    assert_eq!(
        SigningKey::generate_with_rng(Algorithm::MlDsa44, &mut Failing).map(|_| ()),
        Err(Error::Random)
    );
    let key = common::key(Algorithm::MlDsa44, 9);
    let signed = latticegate_jose::jws::sign_with_rng(
        &key,
        &latticegate_jose::jws::Header::new(),
        b"x",
        &mut Failing,
    );
    if cfg!(feature = "aws-lc") {
        // AWS-LC takes no signing randomness from the caller (decision
        // record 0016): refused, whatever the source.
        match signed {
            Err(Error::Configuration(message)) => assert!(message.contains("aws-lc"), "{message}"),
            other => panic!("{other:?}"),
        }
    } else {
        assert_eq!(signed, Err(Error::Random));
    }
}

#[test]
fn jwk_sets_skip_what_they_cannot_use() {
    let good44 = public_jwk(Algorithm::MlDsa44, 10);
    let good87 = public_jwk(Algorithm::MlDsa87, 11);
    let set = json!({
        "keys": [
            good44,
            {"kty": "AKP", "alg": "SLH-DSA-SHA2-128s", "pub": "AAAA", "kid": "slh"},
            {"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA", "kid": "short"},
            {"kty": "XYZ", "kid": "made-up"},
            "not an object",
            Value::Object(private_jwk(Algorithm::MlDsa65, 12)),
            {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": "ec"},
            good87,
            {"kid": "no-kty"},
            {"kty": "RSA", "alg": "RS256", "n": "AQAB", "e": "AQAB", "p": "AQAB", "kid": "rsa-private"},
            {"kty": "EC", "alg": "ES256", "crv": "P-256", "x": "AA", "y": "AA", "d": "AA", "kid": "ec-private"},
        ],
        "x-extra": true
    });
    let parsed = JwkSet::from_json(&set.to_string()).expect("set");
    assert_eq!(parsed.len(), 2);
    let algs: Vec<Algorithm> = parsed
        .post_quantum_keys()
        .map(VerifyingKey::algorithm)
        .collect();
    assert_eq!(algs, [Algorithm::MlDsa44, Algorithm::MlDsa87]);
    let skipped: Vec<(usize, Option<&str>)> = parsed
        .skipped()
        .iter()
        .map(|s| (s.index, s.kid.as_deref()))
        .collect();
    assert_eq!(
        skipped,
        [
            (1, Some("slh")),
            (2, Some("short")),
            (3, Some("made-up")),
            (4, None),
            (5, Some(common::key(Algorithm::MlDsa65, 12).kid())),
            (6, Some("ec")),
            (8, Some("no-kty")),
            (9, Some("rsa-private")),
            (10, Some("ec-private")),
        ]
    );
    // Private material is caught by the set itself, before any per-type
    // importer, and with this exact reason.
    for position in [4, 7, 8] {
        assert_eq!(
            parsed.skipped()[position].reason,
            "contains private key material; a published key set must not",
            "{:?}",
            parsed.skipped()[position]
        );
    }

    // Publishing: the set re-serializes its ML-DSA keys.
    let again = JwkSet::from_json(&parsed.to_json()).expect("set");
    assert_eq!(again.len(), 2);
    assert!(again.skipped().is_empty());
}

#[test]
fn jwk_set_documents_are_strict() {
    for bad in [
        "",
        "[]",
        r#"{"keys":{}}"#,
        r#"{"key":[]}"#,
        r#"{"keys":[],"keys":[]}"#,
        r#"{"keys":[{"kty":"AKP","kty":"AKP"}]}"#,
    ] {
        assert_eq!(
            JwkSet::from_json(bad).map(|_| ()).unwrap_err().kind(),
            ErrorKind::Key,
            "{bad}"
        );
    }
    assert!(
        JwkSet::from_json(r#"{"keys":[]}"#)
            .expect("empty")
            .is_empty()
    );
}

/// No JOSE identifier is registered for SLH-DSA. The two names of the only
/// document that defines one, draft-ietf-cose-sphincs-plus-11 (*SLH-DSA for
/// JOSE and COSE*, 2026-11-19), are refused like any unknown algorithm: as
/// the `alg` of an AKP key, and in a JWK Set, where such a key is skipped.
/// Decision record 0012 says when this changes (an RFC and an IANA
/// registration).
#[test]
fn slh_dsa_draft_names_are_refused_like_any_unknown_algorithm() {
    for name in ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"] {
        assert_eq!(Algorithm::from_name(name), None, "{name}");
        let draft_key = json!({
            "kty": "AKP",
            "alg": name,
            "pub": common::b64(&[7u8; 32]),
        });
        assert_eq!(
            VerifyingKey::from_jwk(&draft_key.to_string())
                .map(|_| ())
                .unwrap_err()
                .kind(),
            ErrorKind::Key,
            "{name}"
        );
        let mut ml_dsa = public_jwk(Algorithm::MlDsa65, 1);
        ml_dsa.insert("kid".to_owned(), json!("ml-dsa"));
        let set =
            JwkSet::from_json(&json!({ "keys": [draft_key, Value::Object(ml_dsa)] }).to_string())
                .expect("the ML-DSA key is usable");
        assert_eq!(set.len(), 1, "{name}");
        assert_eq!(set.skipped().len(), 1, "{name}");
        assert_eq!(set.skipped()[0].index, 0);
    }
}
