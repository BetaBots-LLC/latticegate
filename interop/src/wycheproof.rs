//! The C2SP Wycheproof ML-DSA signature-verification vectors
//! (`mldsa_{44,65,87}_verify_test.json`, vendored under `vectors/wycheproof/`
//! of this repository at the commit pinned in `vectors/README.md`), run
//! through latticegate and through every oracle.
//!
//! Random mutations of valid signatures almost never reach some rejection
//! paths of FIPS 204 Algorithm 8: a signature whose ‖z‖∞ is at or above
//! γ1 − β but whose c̃ still matches cannot be produced by flipping bits. The
//! Wycheproof files contain such signatures (flag `InfinityNormViolation`),
//! hint encodings at and beyond ω (`InvalidHintsEncoding`,
//! `BoundaryCondition`), contexts of 256 bytes (`InvalidContext`) and keys
//! and signatures of the wrong length. Each verdict is compared with the
//! file's expected result (for latticegate) and with latticegate's verdict
//! (for each oracle).

use serde::Deserialize;

use crate::mldsa::{FIPS204, LIBCRUX, RUSTCRYPTO};
use crate::mlkem::AWS_LC;
use crate::report::Report;

/// The expected results of the Wycheproof files, checked on latticegate.
pub const EXPECTED: &str = "Wycheproof expected result (C2SP vectors)";
/// The row of every comparison in this module.
pub const OPERATION: &str = "verify verdict, Wycheproof ML-DSA verify vectors";

#[derive(Deserialize)]
struct File {
    algorithm: String,
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    #[serde(rename = "testGroups")]
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(rename = "publicKey")]
    public_key: String,
    tests: Vec<Test>,
}

#[derive(Deserialize)]
struct Test {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    msg: String,
    #[serde(default)]
    ctx: Option<String>,
    sig: String,
    result: String,
    flags: Vec<String>,
}

/// Where the vendored vector files are.
#[must_use]
pub fn vector_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/wycheproof")
}

fn load(name: &str) -> Result<File, String> {
    let path = vector_dir().join(name);
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

macro_rules! wycheproof_set {
    (
        $(#[$attr:meta])*
        $run:ident,
        file: $file:literal,
        algorithm: $algorithm:literal,
        name: $name:literal,
        ours: $ours:ident,
        rustcrypto: $rc:ident,
        libcrux: $lc:ident,
        libcrux_sig: $lc_sig:ident,
        libcrux_vk: $lc_vk:ident,
        fips204: $fips:ident,
        aws_verify: $aws_v:ident $(,)?
    ) => {
        $(#[$attr])*
        ///
        /// # Errors
        ///
        /// If the vector file cannot be read or parsed, or does not hold the
        /// expected algorithm and number of tests.
        pub fn $run(report: &mut Report) -> Result<(), String> {
            use fips204::traits::{SerDes as _, Verifier as _};
            use latticegate_mldsa::$ours as ours;
            use libcrux_ml_dsa::$lc as lc;
            use ml_dsa::common::array::Array;
            const PS: &str = $name;
            const SIG_LEN: usize = ours::SIGNATURE_LEN;
            const PK_LEN: usize = ours::VERIFYING_KEY_LEN;

            let data = load($file)?;
            if data.algorithm != $algorithm {
                return Err(format!("{}: algorithm {:?}, expected {:?}", $file, data.algorithm, $algorithm));
            }
            let mut ran = 0;
            for group in &data.test_groups {
                let pk = hex::decode(&group.public_key).map_err(|e| format!("{}: {e}", $file))?;
                for test in &group.tests {
                    ran += 1;
                    let message = hex::decode(&test.msg).map_err(|e| format!("{}: {e}", $file))?;
                    let context = match &test.ctx {
                        Some(ctx) => hex::decode(ctx).map_err(|e| format!("{}: {e}", $file))?,
                        None => Vec::new(),
                    };
                    let signature = hex::decode(&test.sig).map_err(|e| format!("{}: {e}", $file))?;
                    let expected = test.result == "valid";

                    let ours_ok = ours::VerifyingKey::from_bytes(&pk)
                        .is_ok_and(|k| k.verify(&message, &context, &signature).is_ok());
                    let describe = || {
                        format!(
                            "{} tcId {} ({}; flags {}): latticegate {}, expected {}",
                            $file,
                            test.tc_id,
                            test.comment,
                            test.flags.join(","),
                            if ours_ok { "accepts" } else { "rejects" },
                            test.result
                        )
                    };
                    report.check(EXPECTED, OPERATION, PS, ours_ok == expected, describe);

                    let pk_array: Option<[u8; PK_LEN]> = pk.as_slice().try_into().ok();
                    let sig_array: Option<[u8; SIG_LEN]> = signature.as_slice().try_into().ok();

                    let rc_ok = match (Array::try_from(pk.as_slice()), Array::try_from(signature.as_slice())) {
                        (Ok(pk), Ok(sig)) => {
                            let vk = ml_dsa::VerifyingKey::<ml_dsa::$rc>::decode(&pk);
                            ml_dsa::Signature::<ml_dsa::$rc>::decode(&sig)
                                .is_some_and(|s| vk.verify_with_context(&message, &context, &s))
                        }
                        _ => false,
                    };
                    report.check(RUSTCRYPTO, OPERATION, PS, rc_ok == ours_ok, describe);

                    let lc_ok = match (pk_array, sig_array) {
                        (Some(pk), Some(sig)) => lc::verify(
                            &lc::$lc_vk::new(pk),
                            &message,
                            &context,
                            &lc::$lc_sig::new(sig),
                        )
                        .is_ok(),
                        _ => false,
                    };
                    report.check(LIBCRUX, OPERATION, PS, lc_ok == ours_ok, describe);

                    let f_ok = match (pk_array, sig_array) {
                        (Some(pk), Some(sig)) => fips204::$fips::PublicKey::try_from_bytes(pk)
                            .is_ok_and(|k| k.verify(&message, &sig, &context)),
                        _ => false,
                    };
                    report.check(FIPS204, OPERATION, PS, f_ok == ours_ok, describe);

                    // aws-lc-rs verifies with the empty context only.
                    if context.is_empty() {
                        let aws_ok = aws_lc_rs::signature::UnparsedPublicKey::new(
                            &aws_lc_rs::signature::$aws_v,
                            &pk,
                        )
                        .verify(&message, &signature)
                        .is_ok();
                        report.check(AWS_LC, OPERATION, PS, aws_ok == ours_ok, describe);
                    }
                }
            }
            if ran != data.number_of_tests {
                return Err(format!("{}: ran {ran} tests, the file declares {}", $file, data.number_of_tests));
            }
            report.note(AWS_LC, OPERATION, PS, "aws-lc-rs takes no context string: only the vectors with an empty context are compared");
            Ok(())
        }
    };
}

wycheproof_set! {
    /// The ML-DSA-44 verification vectors.
    run_mldsa44,
    file: "mldsa_44_verify_test.json",
    algorithm: "ML-DSA-44",
    name: "ML-DSA-44",
    ours: mldsa44,
    rustcrypto: MlDsa44,
    libcrux: ml_dsa_44,
    libcrux_sig: MLDSA44Signature,
    libcrux_vk: MLDSA44VerificationKey,
    fips204: ml_dsa_44,
    aws_verify: ML_DSA_44,
}

wycheproof_set! {
    /// The ML-DSA-65 verification vectors.
    run_mldsa65,
    file: "mldsa_65_verify_test.json",
    algorithm: "ML-DSA-65",
    name: "ML-DSA-65",
    ours: mldsa65,
    rustcrypto: MlDsa65,
    libcrux: ml_dsa_65,
    libcrux_sig: MLDSA65Signature,
    libcrux_vk: MLDSA65VerificationKey,
    fips204: ml_dsa_65,
    aws_verify: ML_DSA_65,
}

wycheproof_set! {
    /// The ML-DSA-87 verification vectors.
    run_mldsa87,
    file: "mldsa_87_verify_test.json",
    algorithm: "ML-DSA-87",
    name: "ML-DSA-87",
    ours: mldsa87,
    rustcrypto: MlDsa87,
    libcrux: ml_dsa_87,
    libcrux_sig: MLDSA87Signature,
    libcrux_vk: MLDSA87VerificationKey,
    fips204: ml_dsa_87,
    aws_verify: ML_DSA_87,
}

/// Runs all three files. A file that cannot be read is an error, not a skip.
///
/// # Errors
///
/// See [`run_mldsa44`].
pub fn run(report: &mut Report) -> Result<(), String> {
    run_mldsa44(report)?;
    run_mldsa65(report)?;
    run_mldsa87(report)
}
