//! Case files and results files come from other programs (Go, Node.js) and
//! are untrusted input: no input may make the parsers or the checker panic.
//! This test feeds them arbitrary bytes, truncated and bit-flipped valid
//! files, well-formed JSON with arbitrary field contents, and results files
//! whose counts are as large as JSON allows.

use latticegate_interop::exchange::{
    self, CaseFile, DsaCase, DsaSet, KemCase, KemSet, Mutation, SlhCase, SlhSet,
};
use latticegate_interop::report::Report;
use latticegate_interop::stream::CaseRng;

const ROUNDS: u64 = 3000;

fn arbitrary_text(rng: &mut CaseRng) -> String {
    let len = rng.below(400);
    String::from_utf8_lossy(&rng.bytes(len)).into_owned()
}

/// A hex-looking string of arbitrary length, sometimes not hex at all.
fn arbitrary_hex(rng: &mut CaseRng) -> String {
    match rng.below(6) {
        0 => arbitrary_text(rng),
        1 => String::new(),
        2 => {
            let len = rng.below(5000);
            "0".repeat(len)
        }
        3 => {
            let len = rng.below(5000);
            hex::encode(rng.bytes(len)).to_uppercase()
        }
        _ => {
            let len = rng.below(5000);
            hex::encode(rng.bytes(len))
        }
    }
}

fn maybe(rng: &mut CaseRng) -> Option<String> {
    (rng.below(4) != 0).then(|| arbitrary_hex(rng))
}

fn parameter_set(rng: &mut CaseRng, kem: bool) -> String {
    let names = if kem {
        ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-9"]
    } else {
        ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", ""]
    };
    names[rng.below(4)].to_owned()
}

#[test]
fn arbitrary_bytes_never_panic_the_parsers() {
    let valid = exchange::emit(1, 1).to_json().expect("serialize");
    let mut results = Report::new();
    results.check("x", "y", "ML-KEM-512", true, String::new);
    let valid_results = results.to_json().expect("serialize");
    for round in 0..ROUNDS {
        let mut rng = CaseRng::new("parse-fuzz", round);
        let text = arbitrary_text(&mut rng);
        assert!(CaseFile::from_json(&text).is_err());
        assert!(Report::from_json(&text).is_err());

        for source in [&valid, &valid_results] {
            let mut bytes = source.as_bytes().to_vec();
            match rng.below(3) {
                0 => bytes.truncate(rng.below(bytes.len())),
                1 => {
                    for _ in 0..1 + rng.below(8) {
                        let position = rng.below(bytes.len());
                        bytes[position] ^= 1 << rng.below(8);
                    }
                }
                _ => {
                    let position = rng.below(bytes.len());
                    let len = 1 + rng.below(16);
                    let insert = rng.bytes(len);
                    bytes.splice(position..position, insert);
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            if let Ok(file) = CaseFile::from_json(&text) {
                let _ = exchange::check(&file, "fuzz");
            }
            if let Ok(report) = Report::from_json(&text) {
                let _ = report.render_matrix();
            }
        }
    }
}

#[test]
fn arbitrary_field_contents_never_panic_the_checker() {
    for round in 0..ROUNDS / 3 {
        let mut rng = CaseRng::new("field-fuzz", round);
        let kem_case = KemCase {
            case: rng.word(),
            seed: arbitrary_hex(&mut rng),
            ek: maybe(&mut rng),
            m: maybe(&mut rng),
            det_ct: maybe(&mut rng),
            det_ss: maybe(&mut rng),
            enc_ct: maybe(&mut rng),
            enc_ss: maybe(&mut rng),
            random_ct: maybe(&mut rng),
            random_ss: maybe(&mut rng),
            flipped_ct: maybe(&mut rng),
            flipped_ss: maybe(&mut rng),
            mutated_ek: maybe(&mut rng),
            mutated_ek_valid: (rng.below(2) == 0).then(|| rng.below(2) == 0),
        };
        let dsa_case = DsaCase {
            case: rng.word(),
            seed: arbitrary_hex(&mut rng),
            pk: maybe(&mut rng),
            msg: arbitrary_hex(&mut rng),
            ctx: arbitrary_hex(&mut rng),
            sig: maybe(&mut rng),
            deterministic: rng.below(2) == 0,
            mutated_sig: maybe(&mut rng),
            mutated_sig_valid: (rng.below(2) == 0).then(|| rng.below(2) == 0),
            mutated_pk: maybe(&mut rng),
            mutated_pk_valid: (rng.below(2) == 0).then(|| rng.below(2) == 0),
        };
        let file = CaseFile {
            format: exchange::CASES_FORMAT.to_owned(),
            producer: "fuzz".to_owned(),
            mlkem: vec![KemSet {
                parameter_set: parameter_set(&mut rng, true),
                cases: vec![kem_case],
            }],
            mldsa: vec![DsaSet {
                parameter_set: parameter_set(&mut rng, false),
                cases: vec![dsa_case],
            }],
            slhdsa: Vec::new(),
        };
        // Through JSON, as a real file would arrive.
        let text = file.to_json().expect("serialize");
        let parsed = CaseFile::from_json(&text).expect("well-formed file");
        let report = exchange::check(&parsed, "fuzz");
        let _ = report.render_matrix();
    }
}

#[test]
fn files_of_the_wrong_format_are_rejected() {
    let mut file = exchange::emit(1, 1);
    file.format = "latticegate-interop-cases/v0".to_owned();
    assert!(CaseFile::from_json(&file.to_json().expect("json")).is_err());
    file.format = exchange::CASES_FORMAT.to_owned();
    file.producer = " ".to_owned();
    assert!(CaseFile::from_json(&file.to_json().expect("json")).is_err());
    let text = r#"{"format":"latticegate-interop-results/v1","rows":[
        {"implementation":"a","operation":"b","parameter_set":"c"},
        {"implementation":"a","operation":"b","parameter_set":"c"}]}"#;
    assert!(
        Report::from_json(text).is_err(),
        "repeated rows must be rejected"
    );
}

/// Counts in a results file are untrusted integers. Every profile of this
/// package enables overflow checks, so summing them with `+` would panic;
/// merging, totalling and rendering must saturate instead. (Found by the
/// independent review of this harness: `agreed` = 2^64 - 1 with
/// `documented` = 1 used to panic in `render_matrix` and in `merge`.)
#[test]
fn results_with_extreme_counts_never_panic() {
    const HUGE: &str = r#"{"format":"latticegate-interop-results/v1","rows":[
      {"implementation":"a","operation":"b","parameter_set":"ML-KEM-512","agreed":18446744073709551615,"documented":1}]}"#;
    let report = Report::from_json(HUGE).expect("well-formed results file");
    assert!(
        report
            .render_matrix()
            .contains("ok 18446744073709551615 +1 doc")
    );
    let mut merged = Report::new();
    merged.merge(Report::from_json(HUGE).expect("parse"));
    merged.merge(Report::from_json(HUGE).expect("parse"));
    assert_eq!(merged.agreements(), u64::MAX);
    assert_eq!(merged.disagreements(), 0);
    let _ = merged.render_matrix();

    let edges = [0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX];
    let pick = |rng: &mut CaseRng| {
        if rng.below(2) == 0 {
            edges[rng.below(edges.len())]
        } else {
            rng.word()
        }
    };
    for round in 0..ROUNDS {
        let mut rng = CaseRng::new("count-fuzz", round);
        let rows: Vec<String> = (0..1 + rng.below(4))
            .map(|i| {
                format!(
                    r#"{{"implementation":"x{i}","operation":"accumulated op","parameter_set":"{}","agreed":{},"documented":{},"disagreed":{},"note":"digest 00"}}"#,
                    parameter_set(&mut rng, i % 2 == 0),
                    pick(&mut rng),
                    pick(&mut rng),
                    pick(&mut rng)
                )
            })
            .collect();
        let text = format!(
            r#"{{"format":"latticegate-interop-results/v1","rows":[{}]}}"#,
            rows.join(",")
        );
        let parsed = Report::from_json(&text).expect("well-formed results file");
        let mut merged = Report::new();
        merged.merge(parsed.clone());
        merged.merge(parsed);
        let _ = merged.render_matrix();
        let _ = (merged.agreements(), merged.disagreements());
    }
}

fn maybe_number(rng: &mut CaseRng) -> Option<u64> {
    match rng.below(4) {
        0 => None,
        1 => Some(rng.word()),
        _ => Some(u64::try_from(rng.below(20_000)).unwrap_or(0)),
    }
}

fn arbitrary_mutation(rng: &mut CaseRng) -> Mutation {
    Mutation {
        kind: arbitrary_text(rng),
        flip_byte: maybe_number(rng),
        flip_mask: (rng.below(2) == 0).then(|| rng.array::<1>()[0]),
        truncate: maybe_number(rng),
        append: maybe(rng),
        msg: maybe(rng),
        ctx: maybe(rng),
        pk: maybe(rng),
        valid: (rng.below(2) == 0).then(|| rng.below(2) == 0),
    }
}

/// SLH-DSA entries: arbitrary seeds, keys, signatures, pre-hash names and
/// mutation edits (byte indices and lengths up to 2^64 - 1). Only the fast
/// SLH-DSA-SHAKE-128f set and unknown names, so that a round stays cheap.
#[test]
fn arbitrary_slhdsa_fields_never_panic_the_checker() {
    for round in 0..ROUNDS / 6 {
        let mut rng = CaseRng::new("slh-field-fuzz", round);
        // A valid seed in a quarter of the rounds, so that the checks after
        // key generation run too.
        let seed = if rng.below(4) == 0 {
            hex::encode(rng.bytes(48))
        } else {
            arbitrary_hex(&mut rng)
        };
        let mutations = (0..rng.below(4))
            .map(|_| arbitrary_mutation(&mut rng))
            .collect();
        let case = SlhCase {
            case: rng.word(),
            seed,
            sk: maybe(&mut rng),
            pk: maybe(&mut rng),
            msg: arbitrary_hex(&mut rng),
            ctx: arbitrary_hex(&mut rng),
            sig: maybe(&mut rng),
            deterministic: rng.below(2) == 0,
            addrnd: maybe(&mut rng),
            hedged_sig: maybe(&mut rng),
            ph: (rng.below(2) == 0)
                .then(|| ["SHA2-256", "SHAKE256", "SHA-1", ""][rng.below(4)].to_owned()),
            ph_sig: maybe(&mut rng),
            mutated: mutations,
            mutated_sk: maybe(&mut rng),
            mutated_sk_valid: (rng.below(2) == 0).then(|| rng.below(2) == 0),
        };
        let file = CaseFile {
            format: exchange::CASES_FORMAT.to_owned(),
            producer: "fuzz".to_owned(),
            mlkem: Vec::new(),
            mldsa: Vec::new(),
            slhdsa: vec![SlhSet {
                parameter_set: ["SLH-DSA-SHAKE-128f", "SLH-DSA-SHA2-128f", ""][rng.below(3)]
                    .to_owned(),
                producer: (rng.below(2) == 0).then(|| arbitrary_text(&mut rng)),
                cases: vec![case],
            }],
        };
        let text = file.to_json().expect("serialize");
        let parsed = CaseFile::from_json(&text).expect("well-formed file");
        let report = exchange::check(&parsed, "fuzz");
        let _ = report.render_matrix();
    }
}

/// A valid SLH-DSA case file, truncated and bit-flipped as text: the parser
/// either refuses it or the checker reports on it, never panics.
#[test]
fn damaged_slhdsa_files_never_panic() {
    let mut file = exchange::emit(0, 0);
    file.slhdsa = exchange::emit_slhdsa(1, 0);
    // Keep only SLH-DSA-SHAKE-128f, and only the parts that need no signing
    // on the checking side, so that each round is fast.
    file.slhdsa
        .retain(|set| set.parameter_set == "SLH-DSA-SHAKE-128f");
    for case in &mut file.slhdsa[0].cases {
        case.deterministic = false;
        case.addrnd = None;
        case.hedged_sig = None;
        case.ph = None;
        case.ph_sig = None;
    }
    let valid = file.to_json().expect("serialize");
    for round in 0..ROUNDS / 10 {
        let mut rng = CaseRng::new("slh-parse-fuzz", round);
        let mut bytes = valid.as_bytes().to_vec();
        if rng.below(2) == 0 {
            bytes.truncate(rng.below(bytes.len()));
        } else {
            for _ in 0..1 + rng.below(8) {
                let position = rng.below(bytes.len());
                bytes[position] ^= 1 << rng.below(8);
            }
        }
        let text = String::from_utf8_lossy(&bytes);
        if let Ok(file) = CaseFile::from_json(&text) {
            let _ = exchange::check(&file, "fuzz").render_matrix();
        }
    }
}
