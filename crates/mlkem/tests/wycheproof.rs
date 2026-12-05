//! C2SP Wycheproof vectors for ML-KEM (`vectors/wycheproof/mlkem_*.json`,
//! commit pinned in `vectors/PINS.txt`).
//!
//! Every test group and every flag is run, and each case's `result` is
//! honoured: a `valid` case must succeed and reproduce the expected outputs,
//! an `invalid` case must be rejected with the error its flags and comment
//! describe. Each file asserts its exact case counts per result and per flag.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;

use common::{Ops, array32, by_name, implicit_rejection_key, load_json, unhex};
use latticegate_mlkem::Error;
use serde_json::Value;

/// Case counts of one file: by `result`, and by `(flag, result)`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    by_result: BTreeMap<String, usize>,
    by_flag: BTreeMap<(String, String), usize>,
}

impl Tally {
    fn record(&mut self, case: &Value) {
        let result = case["result"].as_str().expect("result").to_owned();
        for flag in case["flags"].as_array().into_iter().flatten() {
            let flag = flag.as_str().expect("flag").to_owned();
            *self.by_flag.entry((flag, result.clone())).or_default() += 1;
        }
        *self.by_result.entry(result).or_default() += 1;
    }

    fn total(&self) -> usize {
        self.by_result.values().sum()
    }
}

fn expect_tally(valid: usize, invalid: usize, flags: &[(&str, &str, usize)]) -> Tally {
    let mut tally = Tally::default();
    if valid > 0 {
        tally.by_result.insert("valid".into(), valid);
    }
    if invalid > 0 {
        tally.by_result.insert("invalid".into(), invalid);
    }
    for &(flag, result, count) in flags {
        tally.by_flag.insert((flag.into(), result.into()), count);
    }
    tally
}

fn field(case: &Value, key: &str) -> Vec<u8> {
    unhex(
        case[key]
            .as_str()
            .unwrap_or_else(|| panic!("missing {key}")),
    )
}

fn comment(case: &Value) -> &str {
    case["comment"].as_str().unwrap_or("")
}

/// Runs every case of one file through `check`, which returns normally for a
/// correct outcome and panics otherwise; returns the tally.
fn run_file(file: &str, expected_type: &str, check: impl Fn(&Ops, &Value)) -> Tally {
    let set = load_json(&format!("wycheproof/{file}"));
    let mut tally = Tally::default();
    for group in set["testGroups"].as_array().expect("testGroups") {
        assert_eq!(group["type"], expected_type, "{file}");
        let ops = by_name(group["parameterSet"].as_str().expect("parameterSet"));
        assert!(
            file.contains(&ops.name["ML-KEM-".len()..]),
            "{file} holds {}",
            ops.name
        );
        for case in group["tests"].as_array().expect("tests") {
            check(ops, case);
            tally.record(case);
        }
    }
    assert_eq!(
        Some(u64::try_from(tally.total()).expect("small")),
        set["numberOfTests"].as_u64(),
        "{file}: numberOfTests"
    );
    println!("{file}: {tally:?}");
    tally
}

fn is_valid(case: &Value) -> bool {
    match case["result"].as_str().expect("result") {
        "valid" => true,
        "invalid" => false,
        other => panic!("unexpected result {other} (no 'acceptable' cases are expected)"),
    }
}

/// `mlkem_*_test.json` (MLKEMTest): key generation from the 64-byte seed,
/// then decapsulation of `c`. Invalid cases have a seed or a ciphertext of
/// the wrong length.
fn check_seed_and_decapsulation(ops: &Ops, case: &Value) {
    let id = &case["tcId"];
    let seed = field(case, "seed");
    let c = field(case, "c");
    if is_valid(case) {
        let (ek, dk) = (ops.keygen)(&seed).expect("valid seed");
        assert_eq!(hex::encode(&ek), case["ek"], "{} tcId {id} ek", ops.name);
        let k = (ops.decaps_seed)(&seed, &c).expect("valid ciphertext");
        assert_eq!(hex::encode(k), case["K"], "{} tcId {id} K", ops.name);
        let flags: Vec<&str> = case["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| f.as_str().expect("flag"))
            .collect();
        // Strcmp and MalleableCiphertext cases (and the random or bit-flipped
        // ciphertexts) must take the implicit-rejection path.
        let rejected = flags.contains(&"Strcmp")
            || flags.contains(&"MalleableCiphertext")
            || matches!(
                comment(case),
                "Random ciphertext" | "Bit flipped ciphertext"
            );
        if rejected {
            assert_eq!(k, implicit_rejection_key(&dk, &c), "{} tcId {id}", ops.name);
        }
    } else if seed.len() == 64 {
        assert!(
            comment(case).starts_with("Ciphertext too"),
            "{} tcId {id}",
            ops.name
        );
        assert_ne!(c.len(), ops.ct_len);
        assert_eq!(
            (ops.decaps_seed)(&seed, &c),
            Err(Error::InvalidLength),
            "{} tcId {id}",
            ops.name
        );
    } else {
        assert!(
            comment(case).starts_with("Private key too"),
            "{} tcId {id}",
            ops.name
        );
        assert_eq!(
            (ops.keygen)(&seed).map(|_| ()),
            Err(Error::InvalidLength),
            "{} tcId {id}",
            ops.name
        );
    }
}

/// `mlkem_*_encaps_test.json` (MLKEMEncapsTest): the Section 7.2 checks and
/// Algorithm 17 with the given `m`.
fn check_encapsulation(ops: &Ops, case: &Value) {
    let id = &case["tcId"];
    let ek = field(case, "ek");
    let m = array32(&field(case, "m"));
    let result = (ops.encaps)(&ek, &m);
    if is_valid(case) {
        let (c, k) = result.expect("valid ek");
        assert_eq!(hex::encode(c), case["c"], "{} tcId {id} c", ops.name);
        assert_eq!(hex::encode(k), case["K"], "{} tcId {id} K", ops.name);
    } else {
        let expected = if ek.len() == ops.ek_len {
            // "Public key not reduced" and ModulusOverflow.
            Error::InvalidEncapsulationKey
        } else {
            Error::InvalidLength
        };
        assert_eq!(
            result.map(|_| ()),
            Err(expected),
            "{} tcId {id} ({})",
            ops.name,
            comment(case)
        );
    }
}

/// `mlkem_*_keygen_seed_test.json` (MLKEMKeyGen): seed to `ek` and expanded
/// `dk`.
fn check_keygen(ops: &Ops, case: &Value) {
    let id = &case["tcId"];
    assert!(is_valid(case));
    let (ek, dk) = (ops.keygen)(&field(case, "seed")).expect("valid seed");
    assert_eq!(hex::encode(ek), case["ek"], "{} tcId {id} ek", ops.name);
    assert_eq!(hex::encode(dk), case["dk"], "{} tcId {id} dk", ops.name);
}

/// `mlkem_*_semi_expanded_decaps_test.json` (MLKEMDecapsValidationTest): the
/// Section 7.3 checks on an expanded `dk` and on `c`, then decapsulation.
fn check_expanded_decapsulation(ops: &Ops, case: &Value) {
    let id = &case["tcId"];
    let dk = field(case, "dk");
    let c = field(case, "c");
    let flags: Vec<&str> = case["flags"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| f.as_str().expect("flag"))
        .collect();
    if is_valid(case) {
        let (ek, re_encoded) = (ops.import_dk)(&dk).expect("valid dk");
        assert_eq!(hex::encode(ek), case["ek"], "{} tcId {id} ek", ops.name);
        assert_eq!(re_encoded, dk, "{} tcId {id} round trip", ops.name);
        let k = (ops.decaps_expanded)(&dk, &c).expect("valid c");
        assert_eq!(hex::encode(k), case["K"], "{} tcId {id} K", ops.name);
        if flags.contains(&"MalleableCiphertext") {
            assert_eq!(k, implicit_rejection_key(&dk, &c), "{} tcId {id}", ops.name);
        }
    } else {
        let result = (ops.decaps_expanded)(&dk, &c).map(|_| ());
        let expected = match flags.as_slice() {
            ["IncorrectCiphertextLength"] => Error::InvalidLength,
            ["IncorrectDecapsulationKeyLength"] => Error::InvalidLength,
            ["InvalidDecapsulationKey"] => Error::InvalidDecapsulationKey,
            other => panic!("{} tcId {id}: unexpected flags {other:?}", ops.name),
        };
        assert_eq!(
            result,
            Err(expected),
            "{} tcId {id} ({})",
            ops.name,
            comment(case)
        );
        if flags == ["IncorrectCiphertextLength"] {
            // The key itself is fine: the ciphertext type check rejects.
            assert!((ops.import_dk)(&dk).is_ok());
        }
    }
}

#[test]
fn wycheproof_seed_keygen_and_decapsulation() {
    let cases = [
        ("mlkem_512_test.json", 160, 7),
        ("mlkem_768_test.json", 161, 8),
        ("mlkem_1024_test.json", 162, 9),
    ];
    for (file, valid, malleable) in cases {
        let tally = run_file(file, "MLKEMTest", check_seed_and_decapsulation);
        assert_eq!(
            tally,
            expect_tally(
                valid,
                40,
                &[
                    ("Strcmp", "valid", 1),
                    ("MalleableCiphertext", "valid", malleable)
                ]
            ),
            "{file}"
        );
    }
}

#[test]
fn wycheproof_encapsulation() {
    let cases = [
        ("mlkem_512_encaps_test.json", 128, 8),
        ("mlkem_768_encaps_test.json", 132, 12),
        ("mlkem_1024_encaps_test.json", 136, 16),
    ];
    for (file, invalid, modulus_overflow) in cases {
        let tally = run_file(file, "MLKEMEncapsTest", check_encapsulation);
        assert_eq!(
            tally,
            expect_tally(
                133,
                invalid,
                &[("ModulusOverflow", "invalid", modulus_overflow)]
            ),
            "{file}"
        );
    }
}

#[test]
fn wycheproof_keygen_from_seed() {
    for file in [
        "mlkem_512_keygen_seed_test.json",
        "mlkem_768_keygen_seed_test.json",
        "mlkem_1024_keygen_seed_test.json",
    ] {
        let tally = run_file(file, "MLKEMKeyGen", check_keygen);
        assert_eq!(tally, expect_tally(100, 0, &[]), "{file}");
    }
}

#[test]
fn wycheproof_semi_expanded_decapsulation() {
    for file in [
        "mlkem_512_semi_expanded_decaps_test.json",
        "mlkem_768_semi_expanded_decaps_test.json",
        "mlkem_1024_semi_expanded_decaps_test.json",
    ] {
        let tally = run_file(
            file,
            "MLKEMDecapsValidationTest",
            check_expanded_decapsulation,
        );
        assert_eq!(
            tally,
            expect_tally(
                3,
                6,
                &[
                    ("IncorrectCiphertextLength", "invalid", 2),
                    ("IncorrectDecapsulationKeyLength", "invalid", 2),
                    ("InvalidDecapsulationKey", "invalid", 2),
                    ("MalleableCiphertext", "valid", 2),
                ]
            ),
            "{file}"
        );
    }
}
