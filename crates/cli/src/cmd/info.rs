//! `latticegate info`.

use std::fmt::Write as _;

use latticegate::{KemAlgorithm, SignatureAlgorithm};
use serde_json::json;

use crate::error::CliError;
use crate::output::Report;

/// The plain statement `info` makes for the first-party backend.
#[cfg(not(feature = "slh-dsa"))]
const NATIVE_STATEMENT: &str = "The cryptography in this build is unaudited and is not FIPS 140-3 \
validated. It implements FIPS 203 and FIPS 204 and is tested against the NIST ACVP, Wycheproof and \
C2SP CCTV vectors. Do not rely on it to protect production secrets yet.";

/// The plain statement `info` makes for the first-party backend.
#[cfg(feature = "slh-dsa")]
const NATIVE_STATEMENT: &str = "The cryptography in this build is unaudited and is not FIPS 140-3 \
validated. It implements FIPS 203, FIPS 204 and FIPS 205 (the SLH-DSA SHAKE parameter sets) and is \
tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors. Do not rely on it to protect \
production secrets yet.";

/// The plain statement `info` makes for the AWS-LC backend (decision
/// record 0016): whose code runs, and that this project makes no audit or
/// validation claim for it.
const AWS_LC_STATEMENT: &str = "ML-DSA and ML-KEM in this build run in AWS-LC, through aws-lc-rs: \
another project's code, which this project has not reviewed. This project makes no audit or FIPS \
140-3 validation claim for this build, whichever AWS-LC it links; what AWS states about AWS-LC is \
quoted, with its source, in docs/compliance.md. What AWS-LC cannot do here is refused, not done by \
this project's own code (the `refused` list). One check runs in this project's code as well: an \
expanded ML-KEM private key must pass latticegate-mlkem's import checks before AWS-LC receives it, \
so that both backends refuse the same keys.";

/// The plain statement `info` always makes, for the backend the library
/// reports at run time (not this tool's own Cargo features).
pub(crate) fn statement() -> &'static str {
    if latticegate::backend::active().id() == latticegate::backend::BackendId::Native {
        NATIVE_STATEMENT
    } else {
        AWS_LC_STATEMENT
    }
}

/// What `info` says about SLH-DSA in this build.
fn slh_dsa_line() -> &'static str {
    let backend = latticegate::backend::active();
    if cfg!(feature = "slh-dsa") && !backend.slh_dsa_built_in() {
        "refused by the aws-lc backend (aws-lc-rs has no SLH-DSA); build without the `aws-lc` \
         feature"
    } else if backend.slh_dsa_built_in() {
        "built in: the six SHAKE sets, for detached signatures (`sign`, `verify`); no JWK or JWT \
         form"
    } else {
        "not built in (the `slh-dsa` feature)"
    }
}

/// The Cargo features of this tool enabled in this build.
fn features() -> Vec<&'static str> {
    let mut features = Vec::new();
    if cfg!(feature = "hybrid") {
        features.push("hybrid");
    }
    if cfg!(feature = "classical") {
        features.push("classical");
    }
    if cfg!(feature = "dit") {
        features.push("dit");
    }
    if cfg!(feature = "slh-dsa") {
        features.push("slh-dsa");
    }
    if cfg!(feature = "aws-lc") {
        features.push("aws-lc");
    }
    if cfg!(feature = "scan-tls") {
        features.push("scan-tls");
    }
    features
}

/// Classical JWS algorithms this build can verify (migration only).
fn classical_verifiers() -> Vec<&'static str> {
    if cfg!(feature = "classical") {
        vec!["ES256", "Ed25519", "EdDSA", "RS256", "PS256"]
    } else {
        Vec::new()
    }
}

pub(crate) fn run() -> Result<Report, CliError> {
    let backend = latticegate::backend::active();
    let maturity = backend.maturity();
    let signature: Vec<&str> = backend
        .signature_algorithms()
        .iter()
        .map(|a| a.name())
        .collect();
    let kems: Vec<serde_json::Value> = backend
        .kem_algorithms()
        .iter()
        .map(|a| {
            json!({
                "name": a.name(),
                "specification": a.specification(),
                "draft_pinned": a.draft(),
            })
        })
        .collect();
    let components: Vec<serde_json::Value> = backend
        .components()
        .iter()
        .map(|c| json!({"name": c.name, "provides": c.provides, "first_party": c.first_party}))
        .collect();
    let features = features();
    let classical = classical_verifiers();

    let mut human = String::new();
    let _ = writeln!(
        human,
        "latticegate {} (command-line tool)",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        human,
        "backend:    {} ({})",
        backend.name(),
        maturity.label()
    );
    if backend.id() == latticegate::backend::BackendId::Native {
        let _ = writeln!(
            human,
            "audited:    {}   FIPS 140-3 validated: {}",
            if maturity.is_audited() { "yes" } else { "no" },
            if maturity.is_validated() { "yes" } else { "no" }
        );
    } else {
        if backend.fips_mode() {
            let _ = writeln!(
                human,
                "library:    AWS-LC-FIPS {} (aws-lc-fips-sys, in FIPS mode) through aws-lc-rs: a \
                 crate of this build enabled the `fips` feature of aws-lc-rs; latticegate selects \
                 the non-FIPS aws-lc-sys and was tested only with that",
                backend.version()
            );
        } else {
            let _ = writeln!(
                human,
                "library:    AWS-LC {}, the non-FIPS build (aws-lc-sys), through aws-lc-rs; not \
                 an AWS-LC-FIPS module",
                backend.version()
            );
        }
        let _ = writeln!(
            human,
            "claims:     none: this project makes no FIPS 140-3 validation claim and no audit \
             claim for any build"
        );
        let failures = backend.self_test_failures();
        if failures.is_empty() {
            let _ = writeln!(human, "self-test:  passed (ML-DSA, ML-KEM)");
        } else {
            for failure in &failures {
                let _ = writeln!(human, "self-test:  FAILED, refusing {failure}");
            }
        }
    }
    let _ = writeln!(human, "\n{}\n", statement());
    let _ = writeln!(
        human,
        "features:   {}   (available: hybrid, classical, dit, slh-dsa, aws-lc, scan-tls)",
        if features.is_empty() {
            "none".to_owned()
        } else {
            features.join(", ")
        }
    );
    let timing = backend.data_independent_timing();
    let _ = writeln!(human, "timing:     {}", timing.description());
    let default_sig = SignatureAlgorithm::default();
    let _ = writeln!(
        human,
        "signatures: {}",
        backend
            .signature_algorithms()
            .iter()
            .map(|a| if *a == default_sig {
                format!("{a} (default)")
            } else {
                a.to_string()
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(human, "SLH-DSA:    {}", slh_dsa_line());
    let default_kem = KemAlgorithm::default();
    let _ = writeln!(
        human,
        "KEMs:       {}",
        backend
            .kem_algorithms()
            .iter()
            .map(|a| {
                let mut name = a.to_string();
                if *a == default_kem {
                    name.push_str(" (default)");
                }
                if let Some(draft) = a.draft() {
                    let _ = write!(name, " [draft-pinned: {draft}; the wire format may change]");
                }
                name
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(
        human,
        "JWT:        ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9964)"
    );
    let _ = writeln!(
        human,
        "classical:  {}",
        if classical.is_empty() {
            "none (build with the `classical` feature to verify existing tokens during a migration)"
                .to_owned()
        } else {
            format!("verify only, quantum-vulnerable: {}", classical.join(", "))
        }
    );
    let _ = writeln!(
        human,
        "profiles:   {}",
        latticegate_policy::BUILTIN_NAMES.join(", ")
    );
    if !backend.refused().is_empty() {
        let _ = writeln!(human, "\nrefused by the {} backend:", backend.name());
        for capability in backend.refused() {
            let _ = writeln!(human, "  {capability}");
        }
    }
    let _ = writeln!(human, "\ncomponents:");
    for c in backend.components() {
        let origin = if c.first_party {
            "first-party"
        } else {
            "third-party"
        };
        let _ = writeln!(human, "  {} ({origin}): {}", c.name, c.provides);
    }

    let json = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "backend": {
            "name": backend.name(),
            "maturity": maturity.label(),
            "audited": maturity.is_audited(),
            "fips_140_3_validated": maturity.is_validated(),
            "core_version": backend.crate_version(),
            "version": backend.version(),
            "refused": backend.refused(),
            "fips_mode": backend.fips_mode(),
            "self_test_failures": backend.self_test_failures(),
            "core_features": backend.enabled_features(),
            "data_independent_timing": timing.label(),
            "components": components,
        },
        "features": features,
        "algorithms": {
            "signature": signature,
            "default_signature": default_sig.name(),
            "key_encapsulation": kems,
            "default_key_encapsulation": default_kem.name(),
            "jwt": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
            "classical_verification": classical,
        },
        "profiles": latticegate_policy::BUILTIN_NAMES,
        "statement": statement(),
    });
    Ok(Report::new(human, json))
}
