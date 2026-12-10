//! The C2SP Wycheproof ML-DSA and ML-KEM vectors (`vectors/wycheproof/`)
//! through this crate's public API, under whichever backend the build
//! selected (decision record 0016).
//!
//! The point is the malformed inputs: public keys, signatures, ciphertexts
//! and private keys of the wrong length or with a broken encoding must be
//! refused with the same error class under either backend. Each test runs
//! unchanged under `native` and `aws-lc` and asserts the class every
//! invalid case is refused with, so the two backends agree with each other
//! through the expectation. A case the API cannot express under this
//! backend (a non-empty context under `aws-lc`, deterministic signing) is
//! counted, never passed; the counts are pinned per backend.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use common::{AWS_LC, assert_refused, hex, mlkem_expanded};
use latticegate::{
    DecapsulationKey, EncapsulationKey, Error, KemAlgorithm, SignatureAlgorithm, SigningKey,
    VerifyingKey,
};
use serde_json::Value;

fn load(file: &str) -> Value {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        "wycheproof",
        file,
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("JSON")
}

fn field(value: &Value, key: &str) -> Vec<u8> {
    hex(value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}")))
}

fn optional(value: &Value, key: &str) -> Option<Vec<u8>> {
    value[key].as_str().map(hex)
}

fn flags(case: &Value) -> Vec<&str> {
    case["flags"]
        .as_array()
        .map(|flags| flags.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// The error class: the variant, without its fields.
fn class(error: &Error) -> &'static str {
    match error {
        Error::InvalidLength { .. } => "InvalidLength",
        Error::InvalidSignature => "InvalidSignature",
        Error::InvalidEncapsulationKey => "InvalidEncapsulationKey",
        Error::InvalidPrivateKey => "InvalidPrivateKey",
        Error::ContextTooLong => "ContextTooLong",
        Error::NotSupportedByBackend { .. } => "NotSupportedByBackend",
        other => panic!("unexpected error {other:?}"),
    }
}

#[derive(Default)]
struct Tally {
    counts: BTreeMap<String, usize>,
}

impl Tally {
    fn count(&mut self, what: impl Into<String>) {
        *self.counts.entry(what.into()).or_default() += 1;
    }

    fn print(&self, title: &str) {
        println!("{title} [{}]", latticegate::backend::active().name());
        for (what, count) in &self.counts {
            println!("  {count:4}  {what}");
        }
    }

    fn get(&self, prefix: &str) -> usize {
        self.counts
            .iter()
            .filter(|(what, _)| what.starts_with(prefix))
            .map(|(_, count)| count)
            .sum()
    }
}

// ---- ML-DSA -----------------------------------------------------------------

/// `mldsa_*_verify_test.json`: 631 cases. Wrong-length public keys fail
/// with `InvalidLength`; every other invalid case with `InvalidSignature`;
/// valid ones verify. Under `aws-lc` a non-empty context of at most 255
/// bytes is refused; a longer one fails as under `native`.
#[test]
fn ml_dsa_verification() {
    let mut tally = Tally::default();
    for (algorithm, file) in [
        (SignatureAlgorithm::MlDsa44, "mldsa_44_verify_test.json"),
        (SignatureAlgorithm::MlDsa65, "mldsa_65_verify_test.json"),
        (SignatureAlgorithm::MlDsa87, "mldsa_87_verify_test.json"),
    ] {
        for group in load(file)["testGroups"].as_array().unwrap() {
            let public = field(group, "publicKey");
            let key = VerifyingKey::from_bytes(algorithm, &public);
            for case in group["tests"].as_array().unwrap() {
                let id = format!("{file} tcId {}", case["tcId"]);
                let valid = case["result"] == "valid";
                let key = match &key {
                    Ok(key) => key,
                    Err(error) => {
                        assert!(!valid, "{id}");
                        assert_eq!(class(error), "InvalidLength", "{id}");
                        tally.count(format!(
                            "ran: {algorithm} invalid public key: InvalidLength"
                        ));
                        continue;
                    }
                };
                let context = optional(case, "ctx").unwrap_or_default();
                let result = key.verify(&field(case, "msg"), &context, &field(case, "sig"));
                if AWS_LC && !context.is_empty() && context.len() <= 255 {
                    assert_refused(result);
                    tally.count(format!(
                        "not runnable: {algorithm} {}: non-empty context (refused)",
                        case["result"].as_str().unwrap()
                    ));
                    continue;
                }
                match result {
                    Ok(()) => {
                        assert!(valid, "{id}: accepted an invalid signature");
                        tally.count(format!("ran: {algorithm} valid: verifies"));
                    }
                    Err(error) => {
                        assert!(!valid, "{id}: rejected a valid signature: {error:?}");
                        assert_eq!(class(&error), "InvalidSignature", "{id}");
                        tally.count(format!("ran: {algorithm} invalid: InvalidSignature"));
                    }
                }
            }
        }
    }
    tally.print("Wycheproof ML-DSA verify");
    let (ran, not_runnable) = (tally.get("ran:"), tally.get("not runnable:"));
    assert_eq!(ran + not_runnable, 180 + 210 + 241);
    assert_eq!(not_runnable, if AWS_LC { 6 } else { 0 });
}

/// `mldsa_*_sign_seed_test.json`: 287 cases. The seed gives the group's
/// public key, and each vector signature verifies under it (or, for an
/// invalid case, the seed or the context is refused with the class both
/// backends give). This checks keys and verification; reproducing the
/// signatures byte for byte is the primitive's own Wycheproof test
/// (`crates/mldsa/tests/wycheproof.rs`), since `aws-lc` cannot take the
/// signing randomness.
#[test]
fn ml_dsa_signing_keys_from_seeds() {
    let mut tally = Tally::default();
    for (algorithm, file) in [
        (SignatureAlgorithm::MlDsa44, "mldsa_44_sign_seed_test.json"),
        (SignatureAlgorithm::MlDsa65, "mldsa_65_sign_seed_test.json"),
        (SignatureAlgorithm::MlDsa87, "mldsa_87_sign_seed_test.json"),
    ] {
        for group in load(file)["testGroups"].as_array().unwrap() {
            let seed = field(group, "privateSeed");
            let key = SigningKey::from_seed(algorithm, &seed);
            for case in group["tests"].as_array().unwrap() {
                let id = format!("{file} tcId {}", case["tcId"]);
                let valid = case["result"] == "valid";
                let key = match &key {
                    Ok(key) => key,
                    Err(error) => {
                        assert!(!valid, "{id}");
                        assert_eq!(class(error), "InvalidLength", "{id}");
                        tally.count(format!("ran: {algorithm} invalid seed: InvalidLength"));
                        continue;
                    }
                };
                assert_eq!(
                    key.verifying_key().to_bytes(),
                    field(group, "publicKey"),
                    "{id}"
                );
                let context = optional(case, "ctx").unwrap_or_default();
                let Some(message) = optional(case, "msg") else {
                    // An external-μ case: verify_mu (native) or refused.
                    let mu: [u8; 64] = field(case, "mu").try_into().unwrap();
                    let result = key.verifying_key().verify_mu(&mu, &field(case, "sig"));
                    if AWS_LC {
                        assert_refused(result);
                        tally.count(format!("not runnable: {algorithm} external μ (refused)"));
                    } else {
                        result.unwrap();
                        tally.count(format!("ran: {algorithm} external μ: verifies"));
                    }
                    continue;
                };
                let result = key
                    .verifying_key()
                    .verify(&message, &context, &field(case, "sig"));
                if !valid {
                    // The one invalid case with a key: a context of 256
                    // bytes; signing refuses it under either backend.
                    assert_eq!(
                        key.sign(&message, &context).unwrap_err(),
                        Error::ContextTooLong,
                        "{id}"
                    );
                    assert_eq!(class(&result.unwrap_err()), "InvalidSignature", "{id}");
                    tally.count(format!("ran: {algorithm} invalid context: ContextTooLong"));
                } else if AWS_LC && !context.is_empty() {
                    assert_refused(result);
                    tally.count(format!(
                        "not runnable: {algorithm} non-empty context (refused)"
                    ));
                } else {
                    result.unwrap();
                    tally.count(format!("ran: {algorithm} the vector's signature verifies"));
                }
            }
        }
    }
    tally.print("Wycheproof ML-DSA sign (seed)");
    let (ran, not_runnable) = (tally.get("ran:"), tally.get("not runnable:"));
    assert_eq!(ran + not_runnable, 287);
    assert_eq!(not_runnable, if AWS_LC { 51 } else { 0 });
}

// ---- ML-KEM -----------------------------------------------------------------

const ML_KEM: [(KemAlgorithm, &str); 3] = [
    (KemAlgorithm::MlKem512, "512"),
    (KemAlgorithm::MlKem768, "768"),
    (KemAlgorithm::MlKem1024, "1024"),
];

/// `mlkem_*_encaps_test.json`: invalid encapsulation keys fail with
/// `InvalidEncapsulationKey` (the FIPS 203 Section 7.2 check, in AWS-LC
/// under `aws-lc`) or `InvalidLength`; for valid keys the exact
/// encapsulation with the vector's `m` runs under `native` and is refused
/// under `aws-lc`, which then encapsulates with its own randomness.
#[test]
fn ml_kem_encapsulation_keys() {
    let mut tally = Tally::default();
    for (algorithm, size) in ML_KEM {
        for group in load(&format!("mlkem_{size}_encaps_test.json"))["testGroups"]
            .as_array()
            .unwrap()
        {
            for case in group["tests"].as_array().unwrap() {
                let id = format!("{algorithm} encaps tcId {}", case["tcId"]);
                let valid = case["result"] == "valid";
                let key = match EncapsulationKey::from_bytes(algorithm, &field(case, "ek")) {
                    Ok(key) => key,
                    Err(error) => {
                        assert!(!valid, "{id}");
                        let class = class(&error);
                        assert!(
                            matches!(class, "InvalidEncapsulationKey" | "InvalidLength"),
                            "{id}: {class}"
                        );
                        tally.count(format!("ran: {algorithm} invalid ek: {class}"));
                        continue;
                    }
                };
                assert!(valid, "{id}: accepted an invalid encapsulation key");
                let result =
                    key.encapsulate_with_rng(&mut common::Scripted::new(&field(case, "m")));
                if AWS_LC {
                    assert_refused(result);
                    let (ciphertext, secret) = key.encapsulate().unwrap();
                    assert_eq!(ciphertext.len(), algorithm.ciphertext_len());
                    assert_eq!(secret.len(), 32);
                    tally.count(format!(
                        "not runnable: {algorithm} valid ek: exact (c, K) for the vector's m \
                         (refused)"
                    ));
                } else {
                    let (ciphertext, secret) = result.unwrap();
                    assert_eq!(ciphertext, field(case, "c"), "{id}");
                    assert_eq!(secret.as_bytes(), &field(case, "K")[..], "{id}");
                    tally.count(format!("ran: {algorithm} valid ek: exact (c, K)"));
                }
            }
        }
    }
    tally.print("Wycheproof ML-KEM encaps");
    let (ran, not_runnable) = (tally.get("ran:"), tally.get("not runnable:"));
    assert_eq!(ran + not_runnable, 3 * 265);
    assert_eq!(not_runnable, if AWS_LC { 3 * 133 } else { 0 });
}

/// `mlkem_*_test.json`: decapsulation of valid, malleable and wrong-length
/// ciphertexts with the key of a seed (wrong-length seeds fail with
/// `InvalidLength` under `native`; `aws-lc` refuses every seed). Under
/// `aws-lc` the key is the first-party primitive's expanded key for the
/// seed, imported; the decapsulation is AWS-LC's.
#[test]
fn ml_kem_decapsulation() {
    let mut tally = Tally::default();
    for (algorithm, size) in ML_KEM {
        for group in load(&format!("mlkem_{size}_test.json"))["testGroups"]
            .as_array()
            .unwrap()
        {
            for case in group["tests"].as_array().unwrap() {
                let id = format!("{algorithm} tcId {}", case["tcId"]);
                let valid = case["result"] == "valid";
                let seed = field(case, "seed");
                let from_seed = DecapsulationKey::from_seed(algorithm, &seed);
                let key = if AWS_LC {
                    assert_refused(from_seed);
                    let Ok(seed) = <[u8; 64]>::try_from(&seed[..]) else {
                        assert!(!valid, "{id}");
                        tally.count(format!(
                            "not runnable: {algorithm} seed of the wrong length (seeds refused)"
                        ));
                        continue;
                    };
                    DecapsulationKey::from_expanded_bytes(
                        algorithm,
                        &mlkem_expanded(algorithm, &seed),
                    )
                    .unwrap()
                } else {
                    match from_seed {
                        Ok(key) => key,
                        Err(error) => {
                            assert!(!valid, "{id}");
                            assert_eq!(class(&error), "InvalidLength", "{id}");
                            tally.count(format!("ran: {algorithm} invalid seed: InvalidLength"));
                            continue;
                        }
                    }
                };
                if let Some(ek) = optional(case, "ek") {
                    assert_eq!(key.encapsulation_key().to_bytes(), ek, "{id}");
                }
                match key.decapsulate(&field(case, "c")) {
                    Ok(secret) => {
                        assert!(valid, "{id}");
                        assert_eq!(secret.as_bytes(), &field(case, "K")[..], "{id}");
                        tally.count(format!("ran: {algorithm} valid: K"));
                    }
                    Err(error) => {
                        assert!(!valid, "{id}");
                        assert_eq!(class(&error), "InvalidLength", "{id}");
                        tally.count(format!(
                            "ran: {algorithm} invalid ciphertext: InvalidLength"
                        ));
                    }
                }
            }
        }
    }
    tally.print("Wycheproof ML-KEM decaps");
    let (ran, not_runnable) = (tally.get("ran:"), tally.get("not runnable:"));
    assert_eq!(ran + not_runnable, 201 * 3);
    assert_eq!(not_runnable, if AWS_LC { 3 * 20 } else { 0 });
}

/// `mlkem_*_semi_expanded_decaps_test.json`: expanded decapsulation keys
/// of the wrong length (`InvalidLength`), with a corrupted `H(ek)` or
/// embedded `ek` (`InvalidPrivateKey`), and ciphertexts of the wrong
/// length (`InvalidLength`), the same under either backend.
#[test]
fn ml_kem_expanded_keys() {
    let mut tally = Tally::default();
    for (algorithm, size) in ML_KEM {
        for group in load(&format!("mlkem_{size}_semi_expanded_decaps_test.json"))["testGroups"]
            .as_array()
            .unwrap()
        {
            for case in group["tests"].as_array().unwrap() {
                let id = format!("{algorithm} semi-expanded tcId {}", case["tcId"]);
                let valid = case["result"] == "valid";
                let expected = match flags(case).first().copied() {
                    Some("IncorrectCiphertextLength" | "IncorrectDecapsulationKeyLength") => {
                        Some("InvalidLength")
                    }
                    Some("InvalidDecapsulationKey") => Some("InvalidPrivateKey"),
                    _ => None,
                };
                let result = DecapsulationKey::from_expanded_bytes(algorithm, &field(case, "dk"))
                    .and_then(|key| key.decapsulate(&field(case, "c")));
                match (result, expected) {
                    (Ok(secret), None) => {
                        assert!(valid, "{id}");
                        assert_eq!(secret.as_bytes(), &field(case, "K")[..], "{id}");
                        tally.count(format!("ran: {algorithm} valid: K"));
                    }
                    (Err(error), Some(expected)) => {
                        assert!(!valid, "{id}");
                        assert_eq!(class(&error), expected, "{id}");
                        tally.count(format!("ran: {algorithm} invalid: {expected}"));
                    }
                    (other, expected) => panic!("{id}: {:?}, expected {expected:?}", other.err()),
                }
            }
        }
    }
    tally.print("Wycheproof ML-KEM semi-expanded decaps");
    assert_eq!(tally.get("ran:"), 3 * 9);
}
