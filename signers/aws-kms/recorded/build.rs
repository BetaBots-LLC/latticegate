//! Turns on the offline test of the recorded AWS KMS signatures only when
//! one is recorded (`vectors/aws-kms/*.json`); otherwise the test is
//! ignored, with the reason, rather than passed.

use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(latticegate_aws_kms_recorded)");
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default())
        .join("../../../vectors/aws-kms");
    println!("cargo::rerun-if-changed={}", dir.display());
    let recorded = std::fs::read_dir(&dir).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
    });
    if recorded {
        println!("cargo::rustc-cfg=latticegate_aws_kms_recorded");
    }
}
