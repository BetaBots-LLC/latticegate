//! `cargo test` entry to the `backend` step (src/backend.rs) at small case
//! counts: the public API of `latticegate` with the backend this package was
//! built with (the first-party one, or AWS-LC with the `backend-aws-lc`
//! feature), against the first-party primitives and the oracles. Asserts
//! that nothing disagreed and that every comparison ran.

use latticegate_interop::backend::{self, FIRST_PARTY_DSA, FIRST_PARTY_KEM, op};
use latticegate_interop::report::Report;
use latticegate_interop::stream::Cases;
use latticegate_interop::{mldsa, mlkem};

const CASES: u64 = 6;

fn agreed(report: &Report, implementation: &str, operation: &str, parameter_set: &str) -> u64 {
    report
        .get(implementation, operation, parameter_set)
        .map_or(0, |row| row.agreed)
}

#[test]
fn the_api_agrees_with_the_primitives_and_the_oracles() {
    let mut report = Report::new();
    for run in [
        backend::run_mldsa44 as fn(&mut Report, &Cases),
        backend::run_mldsa65,
        backend::run_mldsa87,
        backend::run_mlkem512,
        backend::run_mlkem768,
        backend::run_mlkem1024,
    ] {
        run(&mut report, &Cases::Count(CASES));
    }
    assert_eq!(report.disagreements(), 0, "\n{}", report.render_matrix());
    for ps in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        for (implementation, operation) in [
            (FIRST_PARTY_DSA, op::DSA_KEYGEN),
            (mldsa::FIPS204, op::DSA_KEYGEN),
            (FIRST_PARTY_DSA, op::DSA_VERIFY_OURS),
            (mldsa::RUSTCRYPTO, op::DSA_VERIFY_OURS),
            (mldsa::LIBCRUX, op::DSA_VERIFY_OURS),
            (mldsa::FIPS204, op::DSA_VERIFY_THEIRS),
            (FIRST_PARTY_DSA, op::DSA_MUTATED),
        ] {
            assert_eq!(
                agreed(&report, implementation, operation, ps),
                CASES,
                "{implementation} {operation} {ps}"
            );
        }
    }
    let aws_lc = backend::backend_name() == "aws-lc";
    for ps in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let key_row = if aws_lc {
            op::KEM_IMPORT
        } else {
            op::KEM_KEYGEN
        };
        for (implementation, operation) in [
            (FIRST_PARTY_KEM, key_row),
            (FIRST_PARTY_KEM, op::KEM_DECAPS_OURS),
            (mlkem::FIPS203, op::KEM_DECAPS_OURS),
            (mlkem::LIBCRUX, op::KEM_DECAPS_THEIRS),
            (FIRST_PARTY_KEM, op::KEM_REJECTION),
            (mlkem::HARNESS_SPEC, op::KEM_EK_CHECK),
        ] {
            assert_eq!(
                agreed(&report, implementation, operation, ps),
                CASES,
                "{implementation} {operation} {ps}"
            );
        }
    }
}
