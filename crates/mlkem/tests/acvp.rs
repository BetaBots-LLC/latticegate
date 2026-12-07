//! NIST ACVP sample vectors for ML-KEM (`vectors/acvp/ML-KEM-keyGen-FIPS203`,
//! `vectors/acvp/ML-KEM-encapDecap-FIPS203` and
//! `vectors/acvp/ML-KEM-encapDecap-FIPS203-tr1`, file
//! `internalProjection.json`, ACVP-Server commit pinned in
//! `vectors/PINS.txt`).
//!
//! Every test asserts the exact number of cases it ran, per parameter set and
//! per function, so that an upstream format change cannot silently turn a
//! test into a no-op.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;

use common::{Ops, array32, by_name, implicit_rejection_key, load_json, unhex};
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

/// Asserts that `value` is an object with exactly the fields `expected`, so
/// that a field added or dropped upstream fails the test instead of being
/// ignored.
fn assert_fields(value: &Value, expected: &[&str], what: &str) {
    let mut fields: Vec<&str> = value
        .as_object()
        .unwrap_or_else(|| panic!("{what}: not a JSON object"))
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(fields, expected, "{what}: fields");
}

/// Whether the expanded `dk` embeds `ek`: `dk[384k : 768k + 32] = ek`
/// (FIPS 203, Algorithm 16, line 3).
fn embeds_ek(ops: &Ops, dk: &[u8], ek: &[u8]) -> bool {
    let t_len = 384 * ops.k;
    dk[t_len..2 * t_len + 32] == *ek
}

/// Algorithm 17 with the given `m`; then Algorithm 18 on the result with the
/// case's expanded `dk`, a known-answer test of the non-rejecting
/// decapsulation path (FIPS 140-3 IG 10.3.A asks decapsulation self-tests to
/// cover it).
fn check_encapsulation(ops: &Ops, case: &Value) {
    let id = &case["tcId"];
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
    let decapsulated =
        (ops.decaps_expanded)(&hex_field(case, "dk"), &expected_c).expect("valid dk and c");
    assert_eq!(
        hex::encode(decapsulated),
        text(case, "k").to_lowercase(),
        "{} tcId {id}: decapsulation with the case's dk",
        ops.name
    );
}

/// The input checks of FIPS 203 Section 7.2 (`encapsulationKeyCheck`: type
/// check and modulus check) and Section 7.3 (`decapsulationKeyCheck`: type
/// check and hash check), against `testPassed`. Returns whether the key was
/// accepted.
fn check_key(ops: &Ops, function: &str, case: &Value) -> bool {
    let id = &case["tcId"];
    let expected = case["testPassed"].as_bool().expect("testPassed");
    let (error, rejection) = match function {
        "encapsulationKeyCheck" => (
            (ops.import_ek)(&hex_field(case, "ek")).err(),
            Error::InvalidEncapsulationKey,
        ),
        "decapsulationKeyCheck" => (
            (ops.import_dk)(&hex_field(case, "dk")).err(),
            Error::InvalidDecapsulationKey,
        ),
        other => panic!("{other} is not a key check"),
    };
    assert_eq!(
        error.is_none(),
        expected,
        "{} tcId {id}: {error:?}",
        ops.name
    );
    if !expected {
        assert_eq!(error, Some(rejection), "{} tcId {id}", ops.name);
    }
    expected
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
                assert!(
                    embeds_ek(ops, &hex_field(case, "dk"), &hex_field(case, "ek")),
                    "{} tcId {id}: the ek embedded in dk",
                    ops.name
                );
                embedded_ek_matches += 1;
            }
            match function.as_str() {
                "encapsulation" => {
                    assert_eq!(group["testType"], "AFT");
                    check_encapsulation(ops, case);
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
                "decapsulationKeyCheck" | "encapsulationKeyCheck" => {
                    if check_key(ops, &function, case) {
                        *accepted_keys.entry(function.clone()).or_default() += 1;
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

/// The `FIPS203-tr1` revision of encapDecap. It adds the group property
/// `keyFormat`: decapsulation runs once from the seed `d‖z` (`"seed"`, the
/// only private-key format this crate stores, ADR 0004) and once from the
/// expanded `dk` (`"expanded"`), and the expanded groups add three kinds of
/// ciphertext created with a deliberately malformed key (`m' mismatch`).
/// Encapsulation and the two key checks are as in `FIPS203`.
#[test]
fn acvp_tr1_seed_and_expanded_decapsulation_keys() {
    let set = load_json("acvp/ML-KEM-encapDecap-FIPS203-tr1/internalProjection.json");
    assert_fields(
        &set,
        &[
            "vsId",
            "algorithm",
            "mode",
            "revision",
            "isSample",
            "testGroups",
        ],
        "vector set",
    );
    assert_eq!(set["algorithm"], "ML-KEM");
    assert_eq!(set["mode"], "encapDecap");
    assert_eq!(set["revision"], "FIPS203-tr1");

    // (function, keyFormat, parameter set) -> cases run.
    let mut ran: BTreeMap<(String, String, &str), usize> = BTreeMap::new();
    // (keyFormat or key-check function, reason) -> cases.
    let mut reasons: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut implicit_rejections = 0;
    let mut valid_decapsulations = 0;
    // Decapsulations repeated with the case's key in the other format.
    let mut other_format_agreements = 0;

    for group in groups(&set) {
        let group_id = format!("tgId {}", group["tgId"]);
        assert_fields(
            group,
            &[
                "tgId",
                "testType",
                "parameterSet",
                "function",
                "keyFormat",
                "tests",
            ],
            &group_id,
        );
        let ops = by_name(text(group, "parameterSet"));
        let function = text(group, "function");
        let key_format = text(group, "keyFormat");
        // Every group shape the file may contain, with the fields of its
        // cases; anything else fails.
        let fields: &[&str] = match (function, key_format, text(group, "testType")) {
            ("encapsulation", "none", "AFT") => &["tcId", "deferred", "ek", "dk", "m", "c", "k"],
            ("decapsulation", "seed" | "expanded", "VAL") => {
                &["tcId", "deferred", "d", "z", "dk", "ek", "c", "k", "reason"]
            }
            ("encapsulationKeyCheck", "none", "VAL")
            | ("decapsulationKeyCheck", "expanded", "VAL") => {
                &["tcId", "deferred", "ek", "dk", "reason", "testPassed"]
            }
            other => panic!("{group_id}: unexpected group {other:?}"),
        };
        for case in tests(group) {
            let id = format!("{} {group_id} tcId {}", ops.name, case["tcId"]);
            assert_fields(case, fields, &id);
            // No case defers its expected result to the server.
            assert_eq!(case["deferred"], false, "{id}");
            match function {
                "encapsulation" => {
                    assert!(
                        embeds_ek(ops, &hex_field(case, "dk"), &hex_field(case, "ek")),
                        "{id}"
                    );
                    check_encapsulation(ops, case);
                }
                "decapsulation" => {
                    let rejected = check_tr1_decapsulation(ops, key_format, case, &id);
                    if rejected {
                        implicit_rejections += 1;
                    } else {
                        valid_decapsulations += 1;
                    }
                    if !text(case, "reason").starts_with("m' mismatch") {
                        other_format_agreements += 1;
                    }
                    *reasons
                        .entry((key_format.to_owned(), text(case, "reason").to_owned()))
                        .or_default() += 1;
                }
                _ => {
                    let accepted = check_key(ops, function, case);
                    let expected_reason = match (function, accepted) {
                        ("encapsulationKeyCheck", true) => "valid encapsulation key",
                        ("encapsulationKeyCheck", false) => "noisy linear system values too large",
                        ("decapsulationKeyCheck", true) => "valid decapsulation key",
                        ("decapsulationKeyCheck", false) => "modified H",
                        other => unreachable!("{id}: {other:?}"),
                    };
                    assert_eq!(text(case, "reason"), expected_reason, "{id}");
                    *reasons
                        .entry((function.to_owned(), expected_reason.to_owned()))
                        .or_default() += 1;
                }
            }
            *ran.entry((function.to_owned(), key_format.to_owned(), ops.name))
                .or_default() += 1;
        }
    }
    println!("ACVP encapDecap FIPS203-tr1: {ran:?}\n{reasons:?}");

    let mut expected = BTreeMap::new();
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        for (function, key_format, count) in [
            ("encapsulation", "none", 25),
            ("decapsulation", "seed", 15),
            ("decapsulation", "expanded", 27),
            ("encapsulationKeyCheck", "none", 10),
            ("decapsulationKeyCheck", "expanded", 10),
        ] {
            expected.insert((function.to_owned(), key_format.to_owned(), name), count);
        }
    }
    assert_eq!(ran, expected);
    assert_eq!(ran.values().sum::<usize>(), 261);
    let expected_reasons: BTreeMap<(String, String), usize> = [
        ("seed", "valid decapsulation", 15),
        ("seed", "modified ciphertext", 15),
        ("seed", "decrypt pass decapsulation fail", 15),
        ("expanded", "valid decapsulation", 15),
        ("expanded", "modified ciphertext", 15),
        ("expanded", "decrypt pass decapsulation fail", 15),
        ("expanded", "m' mismatch - off by one term", 15),
        ("expanded", "m' mismatch - off by one value in one term", 6),
        ("expanded", "m' mismatch - off by many terms", 15),
        ("encapsulationKeyCheck", "valid encapsulation key", 15),
        (
            "encapsulationKeyCheck",
            "noisy linear system values too large",
            15,
        ),
        ("decapsulationKeyCheck", "valid decapsulation key", 15),
        ("decapsulationKeyCheck", "modified H", 15),
    ]
    .into_iter()
    .map(|(a, b, n)| ((a.to_owned(), b.to_owned()), n))
    .collect();
    assert_eq!(reasons, expected_reasons);
    assert_eq!(valid_decapsulations, 60);
    assert_eq!(implicit_rejections, 66);
    assert_eq!(other_format_agreements, 90);
}

/// One `FIPS203-tr1` decapsulation case: Algorithm 18 with the private key in
/// the group's format, compared with `k`. Returns whether `k` is the
/// implicit-rejection key `J(z‖c)`, which is checked independently of the
/// crate for every reason.
fn check_tr1_decapsulation(ops: &Ops, key_format: &str, case: &Value, id: &str) -> bool {
    let dk = hex_field(case, "dk");
    let ek = hex_field(case, "ek");
    let c = hex_field(case, "c");
    // The ACVP "seed" format is the pair (d, z) of ML-KEM.KeyGen_internal
    // (FIPS 203, Algorithm 16); this crate stores it as the 64 bytes d‖z.
    let mut seed = hex_field(case, "d");
    seed.extend_from_slice(&hex_field(case, "z"));
    let from_seed = (ops.decaps_seed, &seed);
    let from_expanded = (ops.decaps_expanded, &dk);
    let ((decapsulate, key), (decapsulate_other, other_key)) = match key_format {
        "seed" => (from_seed, from_expanded),
        "expanded" => (from_expanded, from_seed),
        other => panic!("{id}: unexpected keyFormat {other}"),
    };
    let k = decapsulate(key, &c).unwrap_or_else(|e| panic!("{id}: {e:?}"));
    assert_eq!(hex::encode(k), text(case, "k").to_lowercase(), "{id}");

    let rejected = k == implicit_rejection_key(&dk, &c);
    let (seed_ek, seed_dk) = (ops.keygen)(&seed).expect("64-byte seed");
    match text(case, "reason") {
        // The ciphertext is an unmodified encapsulation to ek.
        //
        // "decrypt pass decapsulation fail" is specified as a ciphertext
        // whose c2 is changed so that K-PKE.Decrypt still yields m' while
        // re-encryption differs, which would be implicitly rejected. At the
        // pinned ACVP-Server commit the case generator
        // (gen-val/src/orleans/src/NIST.CVP.ACVTS.Libraries.Orleans.Grains/
        // Pqc/OracleObserverMLKEMDecapCaseGrain.cs) has no branch for this
        // disposition, so its ciphertexts are unmodified and the expected k
        // is the non-rejecting one, as checked here. A later pin that does
        // modify them fails this assertion.
        "valid decapsulation" | "decrypt pass decapsulation fail" => {
            assert!(!rejected, "{id}: expected the non-rejecting path");
        }
        // One bit of c flipped: implicit rejection (Algorithm 18, line 10).
        "modified ciphertext" => assert!(rejected, "{id}: expected J(z‖c)"),
        // An expanded dk whose K-PKE error vector was sampled with a much
        // larger η, so that decryption of an encapsulation to its own ek
        // yields m' ≠ m: implicit rejection. The dk is well formed (it
        // passes the checks of Section 7.3), and the case's d, z and ek
        // belong to the key pair generated before the server replaced dk.
        "m' mismatch - off by one term"
        | "m' mismatch - off by one value in one term"
        | "m' mismatch - off by many terms" => {
            assert_eq!(key_format, "expanded", "{id}");
            assert!(rejected, "{id}: expected J(z‖c)");
            assert_ne!(seed_dk, dk, "{id}");
            assert!(!embeds_ek(ops, &dk, &ek), "{id}");
            return rejected;
        }
        other => panic!("{id}: unexpected reason {other}"),
    }
    // Every other case gives one key pair in both formats: d‖z expands to
    // exactly (ek, dk), and decapsulation from the other format agrees.
    assert_eq!((&seed_ek, &seed_dk), (&ek, &dk), "{id}: KeyGen(d, z)");
    assert_eq!(decapsulate_other(other_key, &c), Ok(k), "{id}");
    rejected
}
