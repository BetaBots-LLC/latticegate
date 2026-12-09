//! The split of JWT signing and verification around the ML-DSA operation
//! (decision record 0014): `jwt_verify_prepare` with the primitive's verdict
//! must equal `jwt_verify` error for error, and `jwt_sign_prepare` with a
//! signature made elsewhere must give a token `jwt_verify` accepts, with the
//! same refusals as `jwt_sign` for everything that does not need the seed.

use latticegate_wasm::{BindingError, prims, tokens};
use serde_json::{Map, Value, json};

const NOW: i64 = 1_800_000_000;
const ISS: &str = "https://id.example.com";

fn b64url(bytes: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(bytes)
}

fn options(alg: &str) -> String {
    json!({"algorithms": [alg], "issuer": ISS, "audience": ["orders-api"], "now": NOW}).to_string()
}

/// `jwt_verify` through the split, with the bindings' own primitive as the
/// external verifier.
fn split_verify(token: &str, keys: &str, options: &str) -> Result<String, BindingError> {
    let prepared = tokens::jwt_verify_prepare(token, keys, options)?;
    let valid = match &prepared.check {
        Some(check) => prims::mldsa_verify(
            check.algorithm,
            &check.public_key,
            &check.message,
            &check.signature,
            b"",
        )?,
        None => prepared.signature_checked,
    };
    if valid {
        prepared.if_valid
    } else {
        Err(prepared.if_invalid)
    }
}

/// The private JWK with `priv` replaced by the empty string, as the npm
/// package passes it.
fn detach(private: &str) -> (String, Vec<u8>) {
    let mut map: Map<String, Value> = serde_json::from_str(private).expect("JSON");
    let Some(Value::String(seed)) = map.insert("priv".into(), "".into()) else {
        panic!("a private JWK has priv");
    };
    use base64ct::{Base64UrlUnpadded, Encoding};
    (
        Value::Object(map).to_string(),
        Base64UrlUnpadded::decode_vec(&seed).expect("base64url"),
    )
}

fn tamper(token: &str, at: usize) -> String {
    let (input, signature) = token.rsplit_once('.').expect("compact");
    let mut bytes: Vec<u8> = signature.bytes().collect();
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    format!("{input}.{}", String::from_utf8(bytes).expect("ascii"))
}

#[test]
fn split_verification_equals_verification() {
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let private = tokens::jwk_generate(alg).expect("jwk");
        let public = tokens::jwk_to_public(&private).expect("public");
        let other =
            tokens::jwk_to_public(&tokens::jwk_generate(alg).expect("jwk")).expect("public");
        let sign = |claims: Value| {
            tokens::jwt_sign(&private, &claims.to_string(), NOW, None, None).expect("sign")
        };
        let valid = sign(json!({"iss": ISS, "sub": "u", "aud": "orders-api"}));
        let expired = sign(json!({"iss": ISS, "aud": "orders-api", "exp": NOW - 3600}));
        let cases = [
            valid.clone(),
            tamper(&valid, 20),
            tamper(&valid, 5),
            expired.clone(),
            tamper(&expired, 20),
            sign(json!({"iss": ISS, "aud": "other"})),
            sign(json!({"iss": "https://other.example", "aud": "orders-api"})),
            sign(json!({"iss": ISS, "aud": "orders-api", "nbf": NOW + 3600})),
            sign(json!({"iss": ISS, "aud": "orders-api", "iat": NOW + 3600, "exp": NOW + 7200})),
            "a.b.c".to_owned(),
            "x".repeat(17_000),
            valid.rsplit_once('.').expect("compact").0.to_owned() + ".",
        ];
        for token in &cases {
            for keys in [&public, &other, &format!("[{public},{other}]"), &private] {
                for options in [options(alg), options("ML-DSA-65"), "{}".to_owned()] {
                    let whole = tokens::jwt_verify(token, keys, &options);
                    let split = split_verify(token, keys, &options);
                    assert_eq!(
                        whole, split,
                        "{alg}: {token:.40} with {keys:.30}, {options}"
                    );
                }
            }
        }
        assert!(split_verify(&valid, &public, &options(alg)).is_ok());
        assert_eq!(
            split_verify(&tamper(&expired, 20), &public, &options(alg)).map_err(|e| e.code),
            Err("ERR_JWT_SIGNATURE_INVALID"),
            "the signature is checked before the expiry, on both paths"
        );
    }
}

#[test]
fn prepared_verification_carries_the_exact_inputs() {
    let private = tokens::jwk_generate("ML-DSA-65").expect("jwk");
    let public = tokens::jwk_to_public(&private).expect("public");
    let token = tokens::jwt_sign(
        &private,
        &json!({"iss": ISS, "aud": "orders-api"}).to_string(),
        NOW,
        None,
        None,
    )
    .expect("sign");
    let prepared =
        tokens::jwt_verify_prepare(&token, &public, &options("ML-DSA-65")).expect("passes");
    let check = prepared.check.expect("an ML-DSA check");
    let (input, _) = token.rsplit_once('.').expect("compact");
    assert_eq!(check.algorithm, "ML-DSA-65");
    assert_eq!(check.message, input.as_bytes());
    assert_eq!(
        check.public_key,
        tokens::jwk_to_key_pair(&private).expect("pair").public_key
    );
    assert_eq!(prepared.if_invalid.code, "ERR_JWT_SIGNATURE_INVALID");
}

/// `jwt_sign` through the split, as the npm package makes it: the core sees
/// the JWK with `priv` blanked, and the seed's checks are made outside it
/// (here with the bindings' own primitives standing in for the runtime).
fn split_sign(
    private: &str,
    claims: &str,
    expires: Option<i64>,
    typ: Option<&str>,
) -> Result<String, BindingError> {
    let mut map: Map<String, Value> = serde_json::from_str(private).expect("a JSON object");
    let Some(Value::String(priv_text)) = map.insert("priv".into(), "".into()) else {
        panic!("the split takes JWKs whose priv is a string");
    };
    let prepared =
        tokens::jwt_sign_prepare(&Value::Object(map).to_string(), claims, NOW, expires, typ)?;
    use base64ct::{Base64UrlUnpadded, Encoding};
    let seed = match Base64UrlUnpadded::decode_vec(&priv_text) {
        Ok(seed) if seed.len() == 32 => seed,
        _ => return Err(prepared.seed_error),
    };
    if prims::mldsa_public_key(prepared.algorithm, &seed)? != prepared.public_key {
        return Err(prepared.mismatch_error);
    }
    let input = prepared.signing_input?;
    let signature = prims::mldsa_sign(prepared.algorithm, &seed, input.as_bytes(), b"")?;
    tokens::jws_finish(prepared.algorithm, &input, &signature)
}

#[test]
fn split_signing_makes_tokens_that_verify() {
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let private = tokens::jwk_generate(alg).expect("jwk");
        let public = tokens::jwk_to_public(&private).expect("public");
        let (detached, seed) = detach(&private);
        let claims = json!({"iss": ISS, "sub": "u", "aud": "orders-api"}).to_string();
        for typ in [None, Some("at+jwt")] {
            let prepared = tokens::jwt_sign_prepare(&detached, &claims, NOW, Some(600), typ)
                .expect("prepares");
            assert_eq!(prepared.algorithm, alg);
            assert_eq!(
                prepared.public_key,
                prims::mldsa_public_key(alg, &seed).expect("public")
            );
            let input = prepared.signing_input.expect("valid claims");
            let signature = prims::mldsa_sign(alg, &seed, input.as_bytes(), b"").expect("sign");
            let token = tokens::jws_finish(alg, &input, &signature).expect("finishes");
            let whole = tokens::jwt_sign(&private, &claims, NOW, Some(600), typ).expect("signs");
            assert_eq!(
                token.rsplit_once('.').map(|p| p.0),
                whole.rsplit_once('.').map(|p| p.0)
            );
            tokens::jwt_verify(&token, &public, &options(alg)).expect("verifies");
            assert_eq!(
                tokens::jws_finish(alg, &input, &signature[1..]).map_err(|e| e.code),
                Err("ERR_INTERNAL")
            );
        }
    }
}

#[test]
fn split_signing_refuses_what_signing_refuses_in_the_same_order() {
    let private = tokens::jwk_generate("ML-DSA-44").expect("jwk");
    let other = tokens::jwk_generate("ML-DSA-44").expect("jwk");
    let map: Map<String, Value> = serde_json::from_str(&private).expect("JSON");
    let other_map: Map<String, Value> = serde_json::from_str(&other).expect("JSON");
    let with = |name: &str, value: Value| {
        let mut changed = map.clone();
        changed.insert(name.to_owned(), value);
        Value::Object(changed).to_string()
    };
    let priv_text = map["priv"].as_str().expect("priv").to_owned();
    let last = if priv_text.ends_with('A') { 'B' } else { 'A' };
    let keys = [
        private.to_string(),
        with("pub", other_map["pub"].clone()),
        with("priv", other_map["priv"].clone()),
        with("priv", format!("{}{last}", &priv_text[..42]).into()),
        with("priv", priv_text[..42].into()),
        with("priv", format!("{priv_text}=").into()),
        with("priv", "".into()),
        with("kty", "OKP".into()),
        with("alg", "ES256".into()),
        with("use", "enc".into()),
        with("key_ops", json!(["verify"])),
        with("kid", "".into()),
    ];
    let claims = [
        json!({"iss": ISS, "aud": "orders-api"}),
        json!([1]),
        json!({"exp": "soon"}),
        json!({"aud": []}),
    ];
    for key in &keys {
        for claim in &claims {
            for (expires, typ) in [(None, None), (Some(0), None), (None, Some(""))] {
                let whole = tokens::jwt_sign(key, &claim.to_string(), NOW, expires, typ)
                    .map(|token| token.rsplit_once('.').map(|p| p.0.to_owned()));
                let split = split_sign(key, &claim.to_string(), expires, typ)
                    .map(|token| token.rsplit_once('.').map(|p| p.0.to_owned()));
                assert_eq!(whole, split, "{key:.60} {claim} {expires:?} {typ:?}");
            }
        }
    }
    // A public JWK, and text that is not a JWK, fail in the core before any seed is involved.
    let public = tokens::jwk_to_public(&private).expect("public");
    for key in [public.as_str(), "{}", "not json"] {
        assert_eq!(
            tokens::jwt_sign_prepare(key, "{}", NOW, None, None).map(|_| ()),
            tokens::jwt_sign(key, "{}", NOW, None, None).map(|_| ())
        );
    }
}

#[test]
fn private_jwk_functions_without_the_seed() {
    let private = tokens::jwk_generate("ML-DSA-87").expect("jwk");
    let (detached, seed) = detach(&private);
    let info = tokens::jwk_private_prepare(&detached).expect("valid");
    assert_eq!(
        info.public_jwk,
        tokens::jwk_to_public(&private).expect("public")
    );
    assert_eq!(
        info.thumbprint,
        tokens::jwk_thumbprint(&private).expect("thumbprint")
    );
    let pair = tokens::jwk_to_key_pair(&private).expect("pair");
    assert_eq!(info.public_key, pair.public_key);
    assert_eq!(info.kid, pair.kid);
    assert_eq!(info.algorithm, pair.algorithm);
    assert_eq!(*pair.seed, seed);
    let mut map: Map<String, Value> = serde_json::from_str(&private).expect("JSON");
    map.insert("pub".into(), b64url(&[0; 2592]).into());
    let mismatched = Value::Object(map).to_string();
    assert_eq!(
        tokens::jwk_to_public(&mismatched).map(|_| ()),
        Err(info.mismatch_error.clone())
    );
    let mut map: Map<String, Value> = serde_json::from_str(&private).expect("JSON");
    map.insert("priv".into(), "AAAA".into());
    assert_eq!(
        tokens::jwk_to_public(&Value::Object(map).to_string()).map(|_| ()),
        Err(info.seed_error)
    );
    assert_eq!(
        tokens::jwk_from_key_pair("ML-DSA-87", &seed, Some(&[0; 2592]), None).map(|_| ()),
        Err(tokens::key_pair_mismatch_error())
    );
}

#[test]
fn the_key_check_of_encapsulation_alone() {
    let pair = prims::mlkem_generate("ML-KEM-768").expect("pair");
    assert_eq!(
        prims::mlkem_check_public_key("ML-KEM-768", &pair.public_key),
        Ok(())
    );
    let mut bad = pair.public_key.clone();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    for key in [&bad[..], &pair.public_key[1..]] {
        assert_eq!(
            prims::mlkem_check_public_key("ML-KEM-768", key).map_err(|e| e.code),
            prims::mlkem_encapsulate("ML-KEM-768", key)
                .map(|_| ())
                .map_err(|e| e.code)
        );
    }
    assert_eq!(
        prims::mlkem_check_public_key("ML-KEM-769", &pair.public_key),
        prims::mlkem_encapsulate("ML-KEM-769", &pair.public_key).map(|_| ())
    );
}
