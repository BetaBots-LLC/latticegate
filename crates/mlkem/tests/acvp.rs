//! NIST ACVP sample vectors for ML-KEM (`vectors/acvp/ML-KEM-keyGen-FIPS203`
//! and `vectors/acvp/ML-KEM-encapDecap-FIPS203`, file
//! `internalProjection.json`, ACVP-Server commit pinned in
//! `vectors/PINS.txt`).
//!
//! Every test asserts the exact number of cases it ran, per parameter set and
//! per function, so that an upstream format change cannot silently turn a
//! test into a no-op.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;

use common::{array32, by_name, implicit_rejection_key, load_json, unhex};
use latticegate_mlkem::Error;
use serde_json::Value;

fn groups(set: &Value) -> &Vec<Value> {
    set["testGroups"].as_array().expect("testGroups")
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().expect("tests")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn hex_field(value: &Value, key: &str) -> Vec<u8> {
    unhex(text(value, key))
}

/// Key generation from `d` and `z` (FIPS 203 Algorithm 16): compares `ek`
/// and the expanded `dk`.
#[test]
fn acvp_key_generation() {
    let set = load_json("acvp/ML-KEM-keyGen-FIPS203/internalProjection.json");
    assert_eq!(set["algorithm"], "ML-KEM");
    assert_eq!(set["mode"], "keyGen");
    assert_eq!(set["revision"], "FIPS203");
    let mut ran: BTreeMap<&str, usize> = BTreeMap::new();
    for group in groups(&set) {
        assert_eq!(group["testType"], "AFT");
        let ops = by_name(text(group, "parameterSet"));
        for case in tests(group) {
            let id = &case["tcId"];
            let mut seed = hex_field(case, "d");
            seed.extend_from_slice(&hex_field(case, "z"));
            let (ek, dk) = (ops.keygen)(&seed).expect("valid seed");
            assert_eq!(
                hex::encode(ek),
                text(case, "ek").to_lowercase(),
                "{} tcId {id} ek",
                ops.name
            );
            assert_eq!(
                hex::encode(dk),
                text(case, "dk").to_lowercase(),
                "{} tcId {id} dk",
                ops.name
            );
            *ran.entry(ops.name).or_default() += 1;
        }
    }
    println!("ACVP keyGen: {ran:?}");
    assert_eq!(
        ran,
        BTreeMap::from([("ML-KEM-1024", 25), ("ML-KEM-512", 25), ("ML-KEM-768", 25)])
    );
}

/// All four functions of the encapDecap vector set.
#[test]
fn acvp_encapsulation_decapsulation_and_key_checks() {
    let set = load_json("acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json");
    assert_eq!(set["algorithm"], "ML-KEM");
    assert_eq!(set["mode"], "encapDecap");
    assert_eq!(set["revision"], "FIPS203");

    // (function, parameter set) -> cases run; plus outcome tallies.
    let mut ran: BTreeMap<(String, &str), usize> = BTreeMap::new();
    let mut accepted_keys: BTreeMap<String, usize> = BTreeMap::new();
    let mut implicit_rejections = 0;
    let mut valid_decapsulations = 0;
    // Encapsulation cases decapsulated with their own dk, and cases whose dk
    // embeds the case's ek (checked on every encapsulation and decapsulation
    // case: dk[384k : 768k + 32] = ek, Algorithm 16 line 3).
    let mut encapsulation_round_trips = 0;
    let mut embedded_ek_matches = 0;

    for group in groups(&set) {
        let ops = by_name(text(group, "parameterSet"));
        let function = text(group, "function").to_owned();
        for case in tests(group) {
            let id = &case["tcId"];
            // No case defers its expected result to the server.
            assert_eq!(case["deferred"], false, "{} tcId {id}", ops.name);
            if function == "encapsulation" || function == "decapsulation" {
                let dk = hex_field(case, "dk");
                let ek = hex_field(case, "ek");
                let t_len = 384 * ops.k;
                assert_eq!(
                    dk[t_len..2 * t_len + 32],
                    ek[..],
                    "{} tcId {id}: the ek embedded in dk",
                    ops.name
                );
                embedded_ek_matches += 1;
            }
            match function.as_str() {
                // Algorithm 17 with the given m; then Algorithm 18 on the
                // result with the case's expanded dk, a known-answer test of
                // the non-rejecting decapsulation path (FIPS 140-3 IG 10.3.A
                // asks decapsulation self-tests to cover it).
                "encapsulation" => {
                    assert_eq!(group["testType"], "AFT");
                    let m = array32(&hex_field(case, "m"));
                    let (c, k) = (ops.encaps)(&hex_field(case, "ek"), &m).expect("valid ek");
                    assert_eq!(
                        hex::encode(&c),
                        text(case, "c").to_lowercase(),
                        "{} tcId {id} c",
                        ops.name
                    );
                    assert_eq!(
                        hex::encode(k),
                        text(case, "k").to_lowercase(),
                        "{} tcId {id} k",
                        ops.name
                    );
                    let expected_c = hex_field(case, "c");
                    let decapsulated = (ops.decaps_expanded)(&hex_field(case, "dk"), &expected_c)
                        .expect("valid dk and c");
                    assert_eq!(
                        hex::encode(decapsulated),
                        text(case, "k").to_lowercase(),
                        "{} tcId {id}: decapsulation with the case's dk",
                        ops.name
                    );
                    encapsulation_round_trips += 1;
                }
                // Algorithm 18 with the expanded dk; valid and modified
                // ciphertexts (implicit rejection).
                "decapsulation" => {
                    assert_eq!(group["testType"], "VAL");
                    let dk = hex_field(case, "dk");
                    let c = hex_field(case, "c");
                    let k = (ops.decaps_expanded)(&dk, &c).expect("valid dk and c");
                    assert_eq!(
                        hex::encode(k),
                        text(case, "k").to_lowercase(),
                        "{} tcId {id}",
                        ops.name
                    );
                    // The expected outcome is also checked independently:
                    // a modified ciphertext must produce exactly J(z‖c).
                    let rejection_key = implicit_rejection_key(&dk, &c);
                    let passed = case["testPassed"].as_bool().expect("testPassed");
                    match text(case, "reason") {
                        "valid decapsulation" => {
                            assert!(passed);
                            assert_ne!(k, rejection_key, "{} tcId {id}", ops.name);
                            valid_decapsulations += 1;
                        }
                        "modified ciphertext" => {
                            assert!(!passed);
                            assert_eq!(k, rejection_key, "{} tcId {id}", ops.name);
                            implicit_rejections += 1;
                        }
                        other => panic!("unexpected reason {other}"),
                    }
                }
                // FIPS 203 Section 7.3: type check and hash check.
                "decapsulationKeyCheck" => {
                    let expected = case["testPassed"].as_bool().expect("testPassed");
                    let result = (ops.import_dk)(&hex_field(case, "dk"));
                    assert_eq!(
                        result.is_ok(),
                        expected,
                        "{} tcId {id}: {result:?}",
                        ops.name
                    );
                    if expected {
                        *accepted_keys.entry(function.clone()).or_default() += 1;
                    } else {
                        assert_eq!(result.unwrap_err(), Error::InvalidDecapsulationKey);
                    }
                }
                // FIPS 203 Section 7.2: type check and modulus check.
                "encapsulationKeyCheck" => {
                    let expected = case["testPassed"].as_bool().expect("testPassed");
                    let result = (ops.import_ek)(&hex_field(case, "ek"));
                    assert_eq!(
                        result.is_ok(),
                        expected,
                        "{} tcId {id}: {result:?}",
                        ops.name
                    );
                    if expected {
                        *accepted_keys.entry(function.clone()).or_default() += 1;
                    } else {
                        assert_eq!(result.unwrap_err(), Error::InvalidEncapsulationKey);
                    }
                }
                other => panic!("unexpected function {other}"),
            }
            *ran.entry((function.clone(), ops.name)).or_default() += 1;
        }
    }
    println!("ACVP encapDecap: {ran:?}");

    let mut expected = BTreeMap::new();
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        expected.insert(("encapsulation".to_owned(), name), 25);
        expected.insert(("decapsulation".to_owned(), name), 10);
        expected.insert(("decapsulationKeyCheck".to_owned(), name), 10);
        expected.insert(("encapsulationKeyCheck".to_owned(), name), 10);
    }
    assert_eq!(ran, expected);
    // Totals stated in the brief: 75 encapsulation, 30 decapsulation, 30 and
    // 30 key checks; half of the key-check cases are valid keys.
    assert_eq!(valid_decapsulations, 15);
    assert_eq!(implicit_rejections, 15);
    assert_eq!(encapsulation_round_trips, 75);
    assert_eq!(embedded_ek_matches, 75 + 30);
    assert_eq!(
        accepted_keys,
        BTreeMap::from([
            ("decapsulationKeyCheck".to_owned(), 15),
            ("encapsulationKeyCheck".to_owned(), 15)
        ])
    );
}
