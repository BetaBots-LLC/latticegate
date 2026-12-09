//! The harness must be able to fail. Each test corrupts one expected value
//! in a case file and checks that the checker reports a disagreement that
//! names the case, and that malformed entries count as disagreements rather
//! than being skipped.

use latticegate_interop::exchange::{self, CaseFile};
use latticegate_interop::mldsa;
use latticegate_interop::mlkem;
use latticegate_interop::report::Report;
use latticegate_interop::slhdsa;

fn flip_hex_digit(hex: &mut String, position: usize) {
    let mut chars: Vec<char> = hex.chars().collect();
    chars[position] = if chars[position] == '0' { '1' } else { '0' };
    *hex = chars.into_iter().collect();
}

fn emitted() -> CaseFile {
    exchange::emit(3, 2)
}

fn disagreement(report: &Report, operation: &str, parameter_set: &str) -> Vec<String> {
    report
        .get(exchange::LATTICEGATE, operation, parameter_set)
        .map(|row| {
            assert!(row.disagreed > 0, "{operation}: no disagreement recorded");
            row.failures.clone()
        })
        .unwrap_or_default()
}

#[test]
fn a_wrong_encapsulation_key_is_reported() {
    let mut file = emitted();
    let ek = file.mlkem[1].cases[2].ek.as_mut().expect("ek");
    flip_hex_digit(ek, 10);
    let report = exchange::check(&file, "corrupt.json");
    let failures = disagreement(&report, mlkem::op::KEYGEN_EK, "ML-KEM-768");
    assert!(failures[0].contains("case 2"), "{failures:?}");
    assert_eq!(report.disagreements(), 1);
}

#[test]
fn a_wrong_implicit_rejection_secret_is_reported() {
    let mut file = emitted();
    let ss = file.mlkem[0].cases[1]
        .random_ss
        .as_mut()
        .expect("random_ss");
    flip_hex_digit(ss, 0);
    let report = exchange::check(&file, "corrupt.json");
    disagreement(&report, mlkem::op::DECAPS_RANDOM, "ML-KEM-512");
    assert_eq!(report.disagreements(), 1);
}

#[test]
fn a_wrong_verdict_is_reported() {
    let mut file = emitted();
    let case = &mut file.mlkem[2].cases[0];
    case.mutated_ek_valid = case.mutated_ek_valid.map(|valid| !valid);
    let case = &mut file.mldsa[0].cases[1];
    case.mutated_sig_valid = case.mutated_sig_valid.map(|valid| !valid);
    let report = exchange::check(&file, "corrupt.json");
    disagreement(&report, mlkem::op::EK_VERDICT, "ML-KEM-1024");
    disagreement(&report, mldsa::op::VERDICT_SIG, "ML-DSA-44");
    assert_eq!(report.disagreements(), 2);
}

#[test]
fn a_forged_signature_is_reported() {
    let mut file = emitted();
    let sig = file.mldsa[2].cases[0].sig.as_mut().expect("sig");
    flip_hex_digit(sig, 100);
    let report = exchange::check(&file, "corrupt.json");
    disagreement(&report, mldsa::op::VERIFY_THEIRS, "ML-DSA-87");
    // The deterministic comparison fails too.
    disagreement(&report, mldsa::op::SIGN_DET_EMPTY, "ML-DSA-87");
}

#[test]
fn malformed_entries_are_disagreements_not_skips() {
    let mut file = emitted();
    file.mlkem[0].cases[0].seed = "zz".to_owned();
    file.mlkem[1].cases[0].det_ct = Some("00".to_owned());
    file.mldsa[1].cases[0].msg = "0".to_owned();
    file.mlkem.push(exchange::KemSet {
        parameter_set: "ML-KEM-256".to_owned(),
        cases: Vec::new(),
    });
    let report = exchange::check(&file, "corrupt.json");
    assert_eq!(report.disagreements(), 4, "\n{}", report.render_matrix());
}

#[test]
fn the_matrix_shows_disagreements_and_fails() {
    let mut file = emitted();
    flip_hex_digit(file.mlkem[1].cases[0].det_ss.as_mut().expect("det_ss"), 3);
    let report = exchange::check(&file, "corrupt.json");
    let text = report.render_matrix();
    assert!(text.contains("DISAGREED"), "{text}");
    assert!(text.contains("DISAGREEMENTS"), "{text}");
    assert!(text.contains("corrupt.json ML-KEM-768 case 0"), "{text}");
}

/// An SLH-DSA file with one case per "f" parameter set (the "s" sets sign
/// for about a second and add nothing to these checks). Set 1 is
/// SLH-DSA-SHAKE-128f.
fn emitted_slh() -> CaseFile {
    let mut file = exchange::emit(0, 0);
    file.slhdsa = exchange::emit_slhdsa(1, 0);
    file
}

const SLH_128F: &str = "SLH-DSA-SHAKE-128f";

#[test]
fn a_wrong_slhdsa_public_key_is_reported() {
    let mut file = emitted_slh();
    flip_hex_digit(file.slhdsa[1].cases[0].pk.as_mut().expect("pk"), 40);
    let report = exchange::check(&file, "corrupt.json");
    let failures = disagreement(&report, slhdsa::op::KEYGEN_PK, SLH_128F);
    assert!(
        failures[0].contains("SLH-DSA-SHAKE-128f case 0"),
        "{failures:?}"
    );
    // The signature does not verify under the corrupted key either.
    disagreement(&report, slhdsa::op::VERIFY_THEIRS, SLH_128F);
}

#[test]
fn a_wrong_slhdsa_private_key_is_reported() {
    let mut file = emitted_slh();
    flip_hex_digit(file.slhdsa[3].cases[0].sk.as_mut().expect("sk"), 2);
    let report = exchange::check(&file, "corrupt.json");
    disagreement(&report, slhdsa::op::KEYGEN_SK, "SLH-DSA-SHAKE-192f");
    assert_eq!(report.disagreements(), 1);
}

#[test]
fn a_forged_slhdsa_signature_is_reported() {
    let mut file = emitted_slh();
    let case = &mut file.slhdsa[5].cases[0];
    flip_hex_digit(case.sig.as_mut().expect("sig"), 100);
    flip_hex_digit(case.hedged_sig.as_mut().expect("hedged_sig"), 7);
    flip_hex_digit(case.ph_sig.as_mut().expect("ph_sig"), 3000);
    let report = exchange::check(&file, "corrupt.json");
    let ps = "SLH-DSA-SHAKE-256f";
    disagreement(&report, slhdsa::op::VERIFY_THEIRS, ps);
    disagreement(&report, slhdsa::op::SIGN_DET_EMPTY, ps);
    disagreement(&report, slhdsa::op::SIGN_HEDGED, ps);
    disagreement(&report, slhdsa::op::PREHASH_SIGN, ps);
    disagreement(&report, slhdsa::op::PREHASH_VERIFY, ps);
}

#[test]
fn a_wrong_slhdsa_verdict_is_reported() {
    let mut file = emitted_slh();
    let case = &mut file.slhdsa[1].cases[0];
    case.mutated[2].valid = Some(true);
    case.mutated[7].valid = Some(true);
    case.mutated_sk_valid = case.mutated_sk_valid.map(|valid| !valid);
    let report = exchange::check(&file, "corrupt.json");
    disagreement(&report, slhdsa::op::VERDICT_SIG, SLH_128F);
    disagreement(&report, slhdsa::op::VERDICT_INPUT, SLH_128F);
    disagreement(&report, slhdsa::op::SK_IMPORT, SLH_128F);
    assert_eq!(report.disagreements(), 3, "\n{}", report.render_matrix());
}

#[test]
fn malformed_slhdsa_entries_are_disagreements_not_skips() {
    let mut file = emitted_slh();
    file.slhdsa[1].cases[0].mutated[0].flip_byte = Some(u64::MAX);
    file.slhdsa[1].cases[0].mutated[5].append = Some("0".to_owned());
    // A "mutation" that leaves every input unchanged is malformed, so a
    // producer cannot pass off a valid signature as a rejected mutation.
    let msg = file.slhdsa[1].cases[0].msg.clone();
    file.slhdsa[1].cases[0].mutated[6].msg = Some(msg);
    file.slhdsa[3].cases[0].ph = Some("SHA-1".to_owned());
    file.slhdsa[5].cases[0].seed = "zz".to_owned();
    file.slhdsa.push(exchange::SlhSet {
        parameter_set: "SLH-DSA-SHA2-128s".to_owned(),
        producer: None,
        cases: Vec::new(),
    });
    let report = exchange::check(&file, "corrupt.json");
    assert_eq!(report.disagreements(), 6, "\n{}", report.render_matrix());
}
