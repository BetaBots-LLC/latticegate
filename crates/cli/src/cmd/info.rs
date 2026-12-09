//! `latticegate info`.

use std::fmt::Write as _;

use latticegate::{KemAlgorithm, SignatureAlgorithm};
use serde_json::json;

use crate::error::CliError;
use crate::output::Report;

/// The plain statement `info` always makes.
#[cfg(not(feature = "slh-dsa"))]
pub(crate) const STATEMENT: &str = "The cryptography in this build is unaudited and is not FIPS 140-3 \
validated. It implements FIPS 203 and FIPS 204 and is tested against the NIST ACVP, Wycheproof and \
C2SP CCTV vectors. Do not rely on it to protect production secrets yet.";

/// The plain statement `info` always makes.
#[cfg(feature = "slh-dsa")]
pub(crate) const STATEMENT: &str = "The cryptography in this build is unaudited and is not FIPS 140-3 \
validated. It implements FIPS 203, FIPS 204 and FIPS 205 (the SLH-DSA SHAKE parameter sets) and is \
tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors. Do not rely on it to protect \
production secrets yet.";

/// What `info` says about SLH-DSA in this build.
fn slh_dsa_line() -> &'static str {
    if cfg!(feature = "slh-dsa") {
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
    let _ = writeln!(
        human,
        "audited:    {}   FIPS 140-3 validated: {}",
        if maturity.is_audited() { "yes" } else { "no" },
        if maturity.is_validated() { "yes" } else { "no" }
    );
    let _ = writeln!(human, "\n{STATEMENT}\n");
    let _ = writeln!(
        human,
        "features:   {}   (available: hybrid, classical, dit, slh-dsa)",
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
        "statement": STATEMENT,
    });
    Ok(Report::new(human, json))
}
