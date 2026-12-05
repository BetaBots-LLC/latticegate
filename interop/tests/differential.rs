//! `cargo test` entry to the differential suites, at small case counts (the
//! full counts run through `scripts/interop.sh`). Every test asserts both
//! that nothing disagreed and that the comparisons actually ran: a row that
//! silently recorded zero cases would otherwise look like success.

use latticegate_interop::report::Report;
use latticegate_interop::stream::Cases;
use latticegate_interop::{accumulated, exchange, mldsa, mlkem, wycheproof};

const KEM_CASES: u64 = 24;
const DSA_CASES: u64 = 8;

fn assert_clean(report: &Report) {
    assert_eq!(report.disagreements(), 0, "\n{}", report.render_matrix());
}

fn agreed(report: &Report, implementation: &str, operation: &str, parameter_set: &str) -> u64 {
    report
        .get(implementation, operation, parameter_set)
        .map_or(0, |row| row.agreed)
}

fn unsupported(
    report: &Report,
    implementation: &str,
    operation: &str,
    parameter_set: &str,
) -> bool {
    report
        .get(implementation, operation, parameter_set)
        .is_some_and(|row| row.unsupported.is_some() && row.agreed == 0)
}

#[test]
fn mlkem_agrees_with_every_rust_oracle() {
    for (run, ps) in [
        (mlkem::run_mlkem512 as fn(&mut Report, &Cases), "ML-KEM-512"),
        (mlkem::run_mlkem768, "ML-KEM-768"),
        (mlkem::run_mlkem1024, "ML-KEM-1024"),
    ] {
        let mut report = Report::new();
        run(&mut report, &Cases::Count(KEM_CASES));
        assert_clean(&report);
        for oracle in [mlkem::RUSTCRYPTO, mlkem::LIBCRUX, mlkem::FIPS203] {
            for operation in [
                mlkem::op::KEYGEN_EK,
                mlkem::op::KEYGEN_DK,
                mlkem::op::DECAPS_VALID,
                mlkem::op::DECAPS_RANDOM,
                mlkem::op::DECAPS_FLIPPED,
                mlkem::op::EK_VERDICT,
            ] {
                assert_eq!(
                    agreed(&report, oracle, operation, ps),
                    KEM_CASES,
                    "{oracle} / {operation} / {ps}"
                );
            }
            // Deterministic encapsulation also runs on mutated keys that pass
            // the modulus check, so it runs at least once per case.
            assert!(agreed(&report, oracle, mlkem::op::ENCAPS_DET, ps) >= KEM_CASES);
            let dk = report
                .get(oracle, mlkem::op::DK_VERDICT, ps)
                .expect("dk verdict row");
            assert_eq!(dk.agreed + dk.documented, KEM_CASES);
        }
        for operation in [
            mlkem::op::DECAPS_VALID,
            mlkem::op::DECAPS_RANDOM,
            mlkem::op::DECAPS_FLIPPED,
            mlkem::op::EK_VERDICT,
            mlkem::op::IMPORT_FOREIGN,
        ] {
            assert_eq!(
                agreed(&report, mlkem::AWS_LC, operation, ps),
                KEM_CASES,
                "AWS-LC / {operation} / {ps}"
            );
        }
        assert_eq!(
            agreed(&report, mlkem::AWS_LC, mlkem::op::DECAPS_FOREIGN, ps),
            2 * KEM_CASES
        );
        assert!(unsupported(
            &report,
            mlkem::AWS_LC,
            mlkem::op::KEYGEN_EK,
            ps
        ));
        assert!(unsupported(
            &report,
            mlkem::AWS_LC,
            mlkem::op::ENCAPS_DET,
            ps
        ));
        assert_eq!(
            agreed(&report, mlkem::HARNESS_SPEC, mlkem::op::EK_VERDICT, ps),
            KEM_CASES
        );
        assert_eq!(
            agreed(&report, mlkem::HARNESS_SPEC, mlkem::op::DK_VERDICT, ps),
            KEM_CASES
        );
    }
}

#[test]
fn mldsa_agrees_with_every_rust_oracle() {
    for (run, ps) in [
        (mldsa::run_mldsa44 as fn(&mut Report, &Cases), "ML-DSA-44"),
        (mldsa::run_mldsa65, "ML-DSA-65"),
        (mldsa::run_mldsa87, "ML-DSA-87"),
    ] {
        let mut report = Report::new();
        run(&mut report, &Cases::Count(DSA_CASES));
        assert_clean(&report);
        for oracle in [mldsa::RUSTCRYPTO, mldsa::LIBCRUX, mldsa::FIPS204] {
            for operation in [
                mldsa::op::KEYGEN_PK,
                mldsa::op::KEYGEN_SK,
                mldsa::op::SIGN_DET_EMPTY,
                mldsa::op::SIGN_DET_CTX,
                mldsa::op::SIGN_HEDGED,
                mldsa::op::SIGN_INTERNAL,
                mldsa::op::VERIFY_THEIRS,
                mldsa::op::VERDICT_PK,
            ] {
                assert_eq!(
                    agreed(&report, oracle, operation, ps),
                    DSA_CASES,
                    "{oracle} / {operation} / {ps}"
                );
            }
            assert_eq!(
                agreed(&report, oracle, mldsa::op::VERIFY_OURS, ps),
                3 * DSA_CASES
            );
            // Three mutated signatures per case, split between the plain
            // mutations and the malformed hint encodings.
            let plain = agreed(&report, oracle, mldsa::op::VERDICT_SIG, ps);
            let hint = agreed(&report, oracle, mldsa::op::VERDICT_SIG_HINT, ps);
            assert!(plain > 0 && hint > 0, "{oracle} / {ps}");
            assert_eq!(plain + hint, 3 * DSA_CASES, "{oracle} / {ps}");
            // Non-canonical hint encodings that keep h: at most two per case,
            // and the same number for every verifier.
            let noncanonical = agreed(&report, oracle, mldsa::op::VERDICT_SIG_NONCANONICAL, ps);
            assert!(noncanonical >= DSA_CASES, "{oracle} / {ps}: {noncanonical}");
            assert_eq!(
                noncanonical,
                agreed(
                    &report,
                    mldsa::HARNESS_SPEC,
                    mldsa::op::VERDICT_SIG_NONCANONICAL,
                    ps
                )
            );
        }
        // Contexts of 256 bytes or more: sign (and HashML-DSA sign where the
        // oracle has it) refused, the truncation trap rejected.
        for (oracle, per_case) in [
            (mldsa::RUSTCRYPTO, 2),
            (mldsa::LIBCRUX, 3),
            (mldsa::FIPS204, 3),
            (mldsa::HARNESS_SPEC, 4),
        ] {
            assert_eq!(
                agreed(&report, oracle, mldsa::op::LONG_CONTEXT, ps),
                per_case * DSA_CASES,
                "{oracle} / long context / {ps}"
            );
        }
        assert!(unsupported(
            &report,
            mlkem::AWS_LC,
            mldsa::op::LONG_CONTEXT,
            ps
        ));
        assert_eq!(
            agreed(&report, mldsa::HARNESS_SPEC, mldsa::op::PREHASH_TABLE, ps),
            DSA_CASES
        );
        for operation in [
            mldsa::op::KEYGEN_PK,
            mldsa::op::KEYGEN_SK,
            mldsa::op::VERIFY_OURS,
            mldsa::op::VERIFY_THEIRS,
            mldsa::op::VERDICT_PK,
        ] {
            assert_eq!(
                agreed(&report, mlkem::AWS_LC, operation, ps),
                DSA_CASES,
                "AWS-LC / {operation} / {ps}"
            );
        }
        assert_eq!(
            agreed(&report, mlkem::AWS_LC, mldsa::op::VERDICT_SIG, ps)
                + agreed(&report, mlkem::AWS_LC, mldsa::op::VERDICT_SIG_HINT, ps),
            3 * DSA_CASES
        );
        assert_eq!(
            agreed(
                &report,
                mlkem::AWS_LC,
                mldsa::op::VERDICT_SIG_NONCANONICAL,
                ps
            ),
            agreed(
                &report,
                mldsa::FIPS204,
                mldsa::op::VERDICT_SIG_NONCANONICAL,
                ps
            )
        );
        assert_eq!(
            agreed(&report, mldsa::FIPS204, mldsa::op::PREHASH_SIGN, ps),
            DSA_CASES
        );
        assert_eq!(
            agreed(&report, mldsa::LIBCRUX, mldsa::op::PREHASH_SIGN, ps),
            DSA_CASES
        );
        assert_eq!(
            agreed(&report, mldsa::RUSTCRYPTO, mldsa::op::MU_SIGN, ps),
            DSA_CASES
        );
        assert_eq!(
            agreed(&report, mldsa::FIPS204, mldsa::op::MU_VERIFY, ps),
            DSA_CASES
        );
        assert_eq!(
            agreed(
                &report,
                mldsa::HARNESS_SPEC,
                mldsa::op::MUTATED_REJECTED,
                ps
            ),
            4 * DSA_CASES
        );
        assert!(unsupported(
            &report,
            mlkem::AWS_LC,
            mldsa::op::SIGN_DET_EMPTY,
            ps
        ));
        assert!(unsupported(&report, mldsa::LIBCRUX, mldsa::op::MU_SIGN, ps));
        assert!(unsupported(
            &report,
            mldsa::RUSTCRYPTO,
            mldsa::op::PREHASH_SIGN,
            ps
        ));
    }
}

/// Every Wycheproof ML-DSA verification vector runs through latticegate (and
/// gets its expected result) and through every oracle (and gets
/// latticegate's verdict); aws-lc-rs only for the empty-context vectors.
#[test]
fn wycheproof_verify_vectors_agree_across_every_verifier() {
    let mut report = Report::new();
    wycheproof::run(&mut report).expect("vector files");
    assert_clean(&report);
    for (ps, tests, empty_context) in [
        ("ML-DSA-44", 180, 173),
        ("ML-DSA-65", 210, 203),
        ("ML-DSA-87", 241, 234),
    ] {
        for implementation in [
            wycheproof::EXPECTED,
            mldsa::RUSTCRYPTO,
            mldsa::LIBCRUX,
            mldsa::FIPS204,
        ] {
            assert_eq!(
                agreed(&report, implementation, wycheproof::OPERATION, ps),
                tests,
                "{implementation} / {ps}"
            );
        }
        assert_eq!(
            agreed(&report, mlkem::AWS_LC, wycheproof::OPERATION, ps),
            empty_context
        );
    }
}

/// The accumulated digests pinned in `crates/mlkem/tests/accumulated.rs` are
/// reproduced by RustCrypto, libcrux and fips203 (100 and 10 000
/// iterations; the 1 000 000-iteration values run from the script with
/// `LATTICEGATE_INTEROP_ACCUMULATED_MILLION=1`).
#[test]
fn accumulated_digests_are_reproduced_by_three_oracles() {
    let mut report = Report::new();
    accumulated::run(&mut report, &[100, 10_000]);
    assert_clean(&report);
    for ps in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        for iterations in [100, 10_000] {
            let operation = accumulated::operation(iterations);
            for implementation in [
                accumulated::SELF,
                mlkem::RUSTCRYPTO,
                mlkem::LIBCRUX,
                mlkem::FIPS203,
            ] {
                assert_eq!(
                    agreed(&report, implementation, &operation, ps),
                    1,
                    "{implementation} / {ps} / {iterations}"
                );
            }
        }
    }
}

/// latticegate's own case file, checked by latticegate through the exchange
/// path, agrees with itself in every row: this tests the file format and the
/// checker that Go's and Node's files go through.
#[test]
fn exchange_round_trip_is_self_consistent() {
    let file = exchange::emit(6, 4);
    let text = file.to_json().expect("serialize");
    let parsed = exchange::CaseFile::from_json(&text).expect("parse");
    let report = exchange::check(&parsed, "self");
    assert_clean(&report);
    for ps in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        for operation in [
            mlkem::op::KEYGEN_EK,
            mlkem::op::ENCAPS_DET,
            mlkem::op::DECAPS_VALID,
            mlkem::op::DECAPS_RANDOM,
            mlkem::op::DECAPS_FLIPPED,
            mlkem::op::EK_VERDICT,
        ] {
            assert_eq!(
                agreed(&report, exchange::LATTICEGATE, operation, ps),
                6,
                "{operation} / {ps}"
            );
        }
    }
    for ps in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        for operation in [
            mldsa::op::KEYGEN_PK,
            mldsa::op::VERIFY_THEIRS,
            mldsa::op::VERDICT_SIG,
            mldsa::op::VERDICT_PK,
        ] {
            assert_eq!(
                agreed(&report, exchange::LATTICEGATE, operation, ps),
                4,
                "{operation} / {ps}"
            );
        }
        let det = agreed(
            &report,
            exchange::LATTICEGATE,
            mldsa::op::SIGN_DET_EMPTY,
            ps,
        ) + agreed(&report, exchange::LATTICEGATE, mldsa::op::SIGN_DET_CTX, ps);
        assert_eq!(det, 4);
    }
}

/// A single case can be re-run on its own and gives the same verdicts as in
/// the full run (the reproduction path printed with every disagreement).
#[test]
fn single_case_reproduction_runs_exactly_one_case() {
    let mut report = Report::new();
    mlkem::run_mlkem768(&mut report, &Cases::Single(17));
    assert_clean(&report);
    assert_eq!(
        agreed(
            &report,
            mlkem::RUSTCRYPTO,
            mlkem::op::KEYGEN_EK,
            "ML-KEM-768"
        ),
        1
    );
    let mut report = Report::new();
    mldsa::run_mldsa65(&mut report, &Cases::Single(3));
    assert_clean(&report);
    assert_eq!(
        agreed(&report, mldsa::FIPS204, mldsa::op::KEYGEN_PK, "ML-DSA-65"),
        1
    );
}
