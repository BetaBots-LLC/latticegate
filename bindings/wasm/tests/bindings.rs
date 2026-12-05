//! Native tests of the logic behind the WebAssembly exports: round trips,
//! the RFC 9964 Appendix A.1 examples, NIST ACVP key-generation vectors,
//! every option check of `jwt_verify`, and the error codes the npm package
//! documents. The same behaviour is tested again through JavaScript in
//! `packages/latticegate/test`.

use latticegate_wasm::{BindingError, policy, prims, tokens};
use serde_json::{Value, json};

const NOW: i64 = 1_800_000_000;
const ISS: &str = "https://id.example.com";

fn code<T>(result: Result<T, BindingError>) -> &'static str {
    match result {
        Ok(_) => "OK",
        Err(error) => error.code,
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn b64url(bytes: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(bytes)
}

fn read_json(path: &str) -> Value {
    let full = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&full).expect("vector file")).expect("json")
}

#[test]
fn mldsa_round_trip_every_parameter_set() {
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let pair = prims::mldsa_generate(alg).expect("generate");
        assert_eq!(pair.algorithm, alg);
        assert_eq!(pair.seed.len(), 32);
        assert_eq!(
            prims::mldsa_public_key(alg, &pair.seed).expect("public"),
            pair.public_key
        );
        let sig = prims::mldsa_sign(alg, &pair.seed, b"message", b"ctx").expect("sign");
        assert!(prims::mldsa_verify(alg, &pair.public_key, b"message", &sig, b"ctx").expect("ok"));
        assert!(!prims::mldsa_verify(alg, &pair.public_key, b"message", &sig, b"").expect("ok"));
        assert!(!prims::mldsa_verify(alg, &pair.public_key, b"messagE", &sig, b"ctx").expect("ok"));
        assert!(
            !prims::mldsa_verify(alg, &pair.public_key, b"message", &sig[1..], b"ctx").expect("ok")
        );
    }
}

#[test]
fn mldsa_argument_errors() {
    let pair = prims::mldsa_generate("ML-DSA-65").expect("generate");
    assert_eq!(
        code(prims::mldsa_generate("ML-DSA-66")),
        "ERR_UNKNOWN_ALGORITHM"
    );
    let Err(error) = prims::mldsa_generate("mldsa65") else {
        panic!("a near-miss name must be rejected");
    };
    assert!(error.message.contains("ML-DSA-65"), "{}", error.message);
    assert_eq!(
        code(prims::mldsa_generate("ML-KEM-768")),
        "ERR_WRONG_ALGORITHM_KIND"
    );
    assert_eq!(
        code(prims::mldsa_sign("ML-DSA-65", &[0; 31], b"", b"")),
        "ERR_INVALID_LENGTH"
    );
    let expanded = prims::mldsa_sign("ML-DSA-65", &[0; 4032], b"", b"").expect_err("error");
    assert!(
        expanded.message.contains("expanded"),
        "{}",
        expanded.message
    );
    assert_eq!(
        code(prims::mldsa_sign("ML-DSA-65", &pair.seed, b"", &[0; 256])),
        "ERR_CONTEXT_TOO_LONG"
    );
    assert_eq!(
        code(prims::mldsa_verify(
            "ML-DSA-65",
            &[0; 10],
            b"",
            &[0; 3309],
            b""
        )),
        "ERR_INVALID_LENGTH"
    );
    assert_eq!(
        code(prims::mldsa_verify(
            "ML-DSA-65",
            &pair.public_key,
            b"",
            &[0; 3309],
            &[0; 256]
        )),
        "ERR_CONTEXT_TOO_LONG"
    );
}

#[test]
fn mlkem_round_trip_and_errors() {
    for alg in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let pair = prims::mlkem_generate(alg).expect("generate");
        assert_eq!(pair.seed.len(), 64);
        assert_eq!(
            prims::mlkem_public_key(alg, &pair.seed).expect("public"),
            pair.public_key
        );
        let enc = prims::mlkem_encapsulate(alg, &pair.public_key).expect("encapsulate");
        let secret = prims::mlkem_decapsulate(alg, &pair.seed, &enc.ciphertext).expect("decaps");
        assert_eq!(*secret, *enc.shared_secret);
        // Implicit rejection: a modified ciphertext gives another secret.
        let mut tampered = enc.ciphertext.clone();
        tampered[0] ^= 1;
        let other = prims::mlkem_decapsulate(alg, &pair.seed, &tampered).expect("decaps");
        assert_ne!(*other, *enc.shared_secret);
        assert_eq!(
            code(prims::mlkem_decapsulate(
                alg,
                &pair.seed,
                &enc.ciphertext[1..]
            )),
            "ERR_INVALID_LENGTH"
        );
        // FIPS 203, Section 7.2: a coefficient >= q fails the modulus check.
        let mut bad = pair.public_key.clone();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert_eq!(
            code(prims::mlkem_encapsulate(alg, &bad)),
            "ERR_INVALID_PUBLIC_KEY"
        );
    }
    assert_eq!(
        code(prims::mlkem_generate("X-Wing")),
        "ERR_ALGORITHM_NOT_ENABLED"
    );
    assert_eq!(
        code(prims::mlkem_public_key("ML-KEM-768", &[0; 32])),
        "ERR_INVALID_LENGTH"
    );
}

/// NIST ACVP-Server, ML-DSA-keyGen-FIPS204 and ML-KEM-keyGen-FIPS203
/// sample vectors (`vectors/acvp`, commit pinned in `vectors/PINS.txt`):
/// the public key of each seed.
#[test]
fn acvp_key_generation_through_the_bindings() {
    let dsa = read_json("../../vectors/acvp/ML-DSA-keyGen-FIPS204/internalProjection.json");
    let mut count = 0;
    for group in dsa["testGroups"].as_array().expect("groups") {
        let alg = group["parameterSet"].as_str().expect("set");
        for test in group["tests"].as_array().expect("tests") {
            let seed = hex(test["seed"].as_str().expect("seed"));
            let pk = hex(test["pk"].as_str().expect("pk"));
            assert_eq!(prims::mldsa_public_key(alg, &seed).expect("pk"), pk);
            count += 1;
        }
    }
    assert_eq!(count, 75);
    let kem = read_json("../../vectors/acvp/ML-KEM-keyGen-FIPS203/internalProjection.json");
    let mut count = 0;
    for group in kem["testGroups"].as_array().expect("groups") {
        let alg = group["parameterSet"].as_str().expect("set");
        for test in group["tests"].as_array().expect("tests") {
            let mut seed = hex(test["d"].as_str().expect("d"));
            seed.extend(hex(test["z"].as_str().expect("z")));
            let ek = hex(test["ek"].as_str().expect("ek"));
            assert_eq!(prims::mlkem_public_key(alg, &seed).expect("ek"), ek);
            count += 1;
        }
    }
    assert_eq!(count, 75);
}

/// RFC 9964, Appendix A.1: the all-zero seed gives the published public
/// key and thumbprint, and the published signatures verify.
#[test]
fn rfc9964_appendix_a1() {
    let vectors = read_json("../../crates/jose/tests/vectors/rfc9964/appendix-a1-jose.json");
    for (name, alg) in [
        ("ML_DSA_44", "ML-DSA-44"),
        ("ML_DSA_65", "ML-DSA-65"),
        ("ML_DSA_87", "ML-DSA-87"),
    ] {
        let v = &vectors[name];
        let seed = hex(v["priv"].as_str().expect("priv"));
        let private = tokens::jwk_from_key_pair(alg, &seed, None, None).expect("jwk");
        let private: Value = serde_json::from_str(&private).expect("json");
        assert_eq!(private["pub"], v["jwk"]["pub"]);
        assert_eq!(private["kid"], v["jwk"]["kid"]);
        let public_jwk = v["jwk"].to_string();
        assert_eq!(
            tokens::jwk_thumbprint(&public_jwk).expect("thumbprint"),
            v["jwk"]["kid"].as_str().expect("kid")
        );
        let ok = prims::mldsa_verify(
            alg,
            &hex(v["raw_public_key"].as_str().expect("pk")),
            &hex(v["raw_to_be_signed"].as_str().expect("tbs")),
            &hex(v["raw_signature"].as_str().expect("sig")),
            b"",
        )
        .expect("verify");
        assert!(ok, "{alg}");
    }
}

fn issue(claims: &Value) -> (String, String, String) {
    let private = tokens::jwk_generate("ML-DSA-65").expect("jwk");
    let public = tokens::jwk_to_public(&private).expect("public");
    let token = tokens::jwt_sign(&private, &claims.to_string(), NOW, None, None).expect("sign");
    (private.to_string(), public, token)
}

fn options(extra: &Value) -> String {
    let mut base = json!({
        "algorithms": ["ML-DSA-65"],
        "issuer": ISS,
        "audience": ["orders-api"],
        "now": NOW,
    });
    for (key, value) in extra.as_object().expect("object") {
        base[key] = value.clone();
    }
    base.to_string()
}

#[test]
fn jwt_round_trip_sets_iat_and_exp() {
    let (_, public, token) = issue(&json!({"iss": ISS, "sub": "u", "aud": "orders-api"}));
    let result: Value = serde_json::from_str(
        &tokens::jwt_verify(&token, &public, &options(&json!({}))).expect("ok"),
    )
    .expect("json");
    assert_eq!(result["claims"]["iat"], NOW);
    assert_eq!(result["claims"]["exp"], NOW + 300);
    assert_eq!(result["algorithm"], "ML-DSA-65");
    assert_eq!(result["postQuantum"], true);
    assert_eq!(result["header"]["typ"], "JWT");
}

#[test]
fn jwt_verify_option_errors() {
    let (private, public, token) = issue(&json!({"iss": ISS, "aud": "orders-api"}));
    let verify =
        |keys: &str, extra: Value| code(tokens::jwt_verify(&token, keys, &options(&extra)));
    assert_eq!(
        verify(&public, json!({"algorithms": []})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"algorithms": null})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"algorithms": ["ES256"]})),
        "ERR_ALGORITHM_NOT_ENABLED"
    );
    assert_eq!(
        verify(&public, json!({"algorithms": ["HS256"]})),
        "ERR_UNKNOWN_ALGORITHM"
    );
    assert_eq!(
        verify(&public, json!({"algorithms": ["none"]})),
        "ERR_UNKNOWN_ALGORITHM"
    );
    assert_eq!(verify(&public, json!({"issuer": ""})), "ERR_CONFIGURATION");
    assert_eq!(
        verify(&public, json!({"audience": []})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"anyAudience": true})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"clockTolerance": 601})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"clockTolerance": -1})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"maxTokenLength": 0})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"unknownOption": 1})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(
        verify(&public, json!({"algorithms": ["ML-DSA-44"]})),
        "ERR_CONFIGURATION"
    );
    assert_eq!(verify(&private, json!({})), "ERR_JWK_INVALID");
    assert_eq!(verify("[]", json!({})), "ERR_INVALID_ARGUMENT");
    assert_eq!(verify("not json", json!({})), "ERR_INVALID_ARGUMENT");
    assert_eq!(verify(r#"{"keys":[]}"#, json!({})), "ERR_JWK_INVALID");
    let twice = format!("[{public},{public}]");
    assert_eq!(verify(&twice, json!({})), "ERR_CONFIGURATION");
    assert_eq!(
        code(tokens::jwt_verify(
            &token,
            &public,
            &json!({"algorithms": ["ML-DSA-65"], "issuer": ISS, "anyAudience": true, "now": NOW})
                .to_string()
        )),
        "OK"
    );
}

#[test]
fn jwt_sign_argument_errors() {
    let private = tokens::jwk_generate("ML-DSA-44").expect("jwk");
    let public = tokens::jwk_to_public(&private).expect("public");
    let sign = |claims: Value, expires: Option<i64>| {
        code(tokens::jwt_sign(
            &private,
            &claims.to_string(),
            NOW,
            expires,
            None,
        ))
    };
    assert_eq!(sign(json!([1]), None), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({"exp": "soon"}), None), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({"exp": 1.5}), None), "ERR_INVALID_ARGUMENT");
    assert_eq!(
        sign(json!({"iat": 1_800_000_000_000_i64}), None),
        "ERR_INVALID_ARGUMENT"
    );
    assert_eq!(sign(json!({"aud": 7}), None), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({"aud": []}), None), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({"iss": 7}), None), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({"exp": NOW}), Some(10)), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({}), Some(0)), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({}), Some(86_401)), "ERR_INVALID_ARGUMENT");
    assert_eq!(sign(json!({}), Some(86_400)), "OK");
    assert_eq!(sign(json!({"exp": NOW + 10_000_000}), None), "OK");
    assert_eq!(
        code(tokens::jwt_sign(&public, "{}", NOW, None, None)),
        "ERR_JWK_INVALID"
    );
    assert_eq!(
        code(tokens::jwt_sign(&private, "{}", NOW, None, Some(""))),
        "ERR_INVALID_ARGUMENT"
    );
}

#[test]
fn jwk_helpers() {
    let pair = prims::mldsa_generate("ML-DSA-87").expect("generate");
    let private =
        tokens::jwk_from_key_pair("ML-DSA-87", &pair.seed, Some(&pair.public_key), Some("k1"))
            .expect("jwk");
    let back = tokens::jwk_to_key_pair(&private).expect("back");
    assert_eq!(*back.seed, *pair.seed);
    assert_eq!(back.public_key, pair.public_key);
    assert_eq!(back.kid, "k1");
    let public = tokens::jwk_to_public(&private).expect("public");
    let parsed = tokens::jwk_to_public_key(&public).expect("parsed");
    assert_eq!(parsed.public_key, pair.public_key);
    assert_eq!(
        tokens::jwk_thumbprint(&private).expect("t1"),
        tokens::jwk_thumbprint(&public).expect("t2")
    );
    let other = prims::mldsa_generate("ML-DSA-87").expect("generate");
    assert_eq!(
        code(tokens::jwk_from_key_pair(
            "ML-DSA-87",
            &pair.seed,
            Some(&other.public_key),
            None
        )),
        "ERR_INVALID_PRIVATE_KEY"
    );
    assert_eq!(
        code(tokens::jwk_from_key_pair(
            "ML-DSA-87",
            &pair.seed,
            None,
            Some("")
        )),
        "ERR_INVALID_ARGUMENT"
    );
    assert_eq!(code(tokens::jwk_to_public_key(&private)), "ERR_JWK_INVALID");
    assert_eq!(code(tokens::jwk_to_key_pair(&public)), "ERR_JWK_INVALID");
    // A private JWK whose pub belongs to another seed (RFC 9964, Section 7.4).
    let mut mismatched: Value = serde_json::from_str(&private).expect("json");
    mismatched["pub"] = json!(b64url(&other.public_key));
    assert_eq!(
        code(tokens::jwk_to_public(&mismatched.to_string())),
        "ERR_JWK_INVALID"
    );
    let set: Value =
        serde_json::from_str(&tokens::jwk_set(&format!("[{public}]")).expect("set")).expect("json");
    assert_eq!(set["keys"].as_array().expect("keys").len(), 1);
    assert_eq!(
        code(tokens::jwk_set(&format!("[{}]", &*private))),
        "ERR_JWK_INVALID"
    );
    assert_eq!(code(tokens::jwk_set("{}")), "ERR_INVALID_ARGUMENT");
}

#[test]
fn policy_decisions_and_budgets() {
    let pq_web = r#"{"name":"pq-web"}"#;
    let decision: Value = serde_json::from_str(
        &policy::policy_check(pq_web, "ES256", "verify", "2026-12-04").expect("check"),
    )
    .expect("json");
    assert_eq!(decision["decision"], "denied");
    assert_eq!(decision["quantum"], "vulnerable");
    let decision: Value = serde_json::from_str(
        &policy::policy_check(
            r#"{"name":"nist-default"}"#,
            "ES256",
            "verify",
            "2031-01-01",
        )
        .expect("check"),
    )
    .expect("json");
    assert_eq!(decision["decision"], "deprecated");
    assert_eq!(decision["until"], "2035-12-31");
    assert_eq!(
        code(policy::policy_check(
            r#"{"name":"pq-webb"}"#,
            "ES256",
            "verify",
            "2026-12-04"
        )),
        "ERR_UNKNOWN_PROFILE"
    );
    assert_eq!(
        code(policy::policy_check(
            pq_web,
            "es256",
            "verify",
            "2026-12-04"
        )),
        "ERR_UNKNOWN_ALGORITHM"
    );
    assert_eq!(
        code(policy::policy_check(
            pq_web,
            "ES256",
            "encrypt",
            "2026-12-04"
        )),
        "ERR_INVALID_ARGUMENT"
    );
    assert_eq!(
        code(policy::policy_check(
            pq_web,
            "ES256",
            "verify",
            "2026-02-30"
        )),
        "ERR_INVALID_ARGUMENT"
    );
    assert_eq!(
        code(policy::policy_check(
            r#"{"toml":"schema = 2"}"#,
            "ES256",
            "verify",
            "2026-12-04"
        )),
        "ERR_PROFILE_INVALID"
    );
    let budget: Value = serde_json::from_str(
        &policy::policy_token_budget(
            pq_web,
            r#"{"payloadBytes":347,"transport":"cookie","cookieNameBytes":7,"cookieAttributeBytes":40}"#,
            "2026-12-04",
        )
        .expect("budget"),
    )
    .expect("json");
    assert_eq!(budget["fits"], false);
    assert_eq!(budget["worst"]["algorithm"], "ML-DSA-65");
    assert_eq!(
        code(policy::policy_token_budget(
            pq_web,
            r#"{"payloadBytes":1,"transport":"pigeon"}"#,
            "2026-12-04"
        )),
        "ERR_INVALID_ARGUMENT"
    );
    let summary: Value =
        serde_json::from_str(&policy::policy_profile(pq_web).expect("profile")).expect("json");
    assert_eq!(summary["signatures"]["default"], "ML-DSA-65");
    assert_eq!(policy::policy_profile_names().len(), 6);
}

/// The size a budget predicts equals the length of a token `jwt_sign`
/// actually produces, for each ML-DSA parameter set.
#[test]
fn budget_matches_real_tokens() {
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let private = tokens::jwk_generate(alg).expect("jwk");
        let claims = json!({"iss": ISS, "sub": "user-123", "aud": "orders-api", "iat": NOW, "exp": NOW + 300});
        let token = tokens::jwt_sign(&private, &claims.to_string(), NOW, None, None).expect("sign");
        let kid_len = serde_json::from_str::<Value>(&private).expect("json")["kid"]
            .as_str()
            .expect("kid")
            .len();
        let header_extra = format!(r#","kid":"{}","typ":"JWT""#, "x".repeat(kid_len)).len();
        let profile = format!(
            r#"{{"toml":{}}}"#,
            serde_json::to_string(
                &latticegate_policy::builtin_source("nist-default")
                    .expect("source")
                    .replace("name = \"nist-default\"", "name = \"test-only\"")
            )
            .expect("toml")
        );
        let budget: Value = serde_json::from_str(
            &policy::policy_token_budget(
                &profile,
                &json!({"payloadBytes": claims.to_string().len(), "transport": "bearer", "headerExtraBytes": header_extra}).to_string(),
                "2026-12-04",
            )
            .expect("budget"),
        )
        .expect("json");
        let size = budget["sizes"]
            .as_array()
            .expect("sizes")
            .iter()
            .find(|s| s["algorithm"] == alg)
            .expect("alg")["tokenBytes"]
            .as_u64()
            .expect("bytes");
        assert_eq!(usize::try_from(size).expect("usize"), token.len(), "{alg}");
    }
}

/// `info().implementation` names latticegate's own Rust code, never
/// `"native"`, which a JavaScript reader takes for native WebCrypto (review
/// finding WASM-8).
#[test]
fn backend_info_does_not_say_native() {
    let info: Value = serde_json::from_str(&latticegate_wasm::info::backend_info()).expect("json");
    assert_eq!(info["implementation"], "latticegate-rust");
    assert_eq!(
        latticegate_wasm::info::implementation_name("native"),
        "latticegate-rust"
    );
    assert_eq!(
        latticegate_wasm::info::implementation_name("other"),
        "other"
    );
    assert_eq!(info["audited"], false);
    assert_eq!(info["validated"], false);
}
