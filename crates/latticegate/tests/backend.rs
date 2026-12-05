//! The backend report says what is true of this build.

#![allow(missing_docs)]

use latticegate::backend::{self, BackendId, Maturity};
use latticegate::{KemAlgorithm, SignatureAlgorithm};

#[test]
fn reports_the_native_experimental_backend() {
    let backend = backend::active();
    assert_eq!(backend.id(), BackendId::Native);
    assert_eq!(backend.name(), "native");
    assert_eq!(backend.maturity(), Maturity::Experimental);
    assert_eq!(backend.maturity().label(), "experimental — unaudited");
    assert!(!backend.maturity().is_audited());
    assert!(!backend.maturity().is_validated());
    assert_eq!(backend.crate_version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(backend.signature_algorithms(), SignatureAlgorithm::ALL);
    assert_eq!(backend.kem_algorithms(), KemAlgorithm::ALL);

    let report = backend.to_string();
    assert!(report.contains("backend: native (experimental — unaudited)"));
    assert!(report.contains("FIPS 140-3 validated: no"));
    assert!(report.contains("ML-DSA-65"));
    assert!(report.contains("ML-KEM-768"));
    for word in ["validated: yes", "certified", "compliant", "quantum-proof"] {
        assert!(!report.contains(word), "report must not claim {word:?}");
    }

    let first_party: Vec<_> = backend
        .components()
        .iter()
        .filter(|c| c.first_party)
        .map(|c| c.name)
        .collect();
    assert!(first_party.contains(&"latticegate-mldsa"));
    assert!(first_party.contains(&"latticegate-mlkem"));
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_build_reports_the_feature_and_the_draft_pin() {
    let backend = backend::active();
    assert_eq!(backend.enabled_features(), ["hybrid"]);
    let report = backend.to_string();
    assert!(report.contains("X25519MLKEM768"));
    assert!(report.contains("X-Wing [draft-pinned: draft-connolly-cfrg-xwing-kem-11]"));
    assert!(report.contains("x25519-dalek (third-party)"));
}

#[cfg(not(feature = "hybrid"))]
#[test]
fn default_build_has_no_hybrids() {
    let backend = backend::active();
    assert!(backend.enabled_features().is_empty());
    let report = backend.to_string();
    assert!(!report.contains("X-Wing ["));
    assert!(!report.contains("x25519-dalek"));
    assert!(!report.contains("for the hybrid"));
}

/// The non-optional and enabled optional `[dependencies]` of this crate's
/// Cargo.toml, read from the manifest itself.
fn manifest_dependencies() -> Vec<String> {
    let manifest = include_str!("../Cargo.toml");
    let mut in_dependencies = false;
    let mut names = Vec::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_dependencies = line == "[dependencies]";
            continue;
        }
        if !in_dependencies || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, spec)) = line.split_once('=') else {
            continue;
        };
        let optional = spec.contains("optional = true");
        if !optional || cfg!(feature = "hybrid") {
            names.push(name.trim().to_owned());
        }
    }
    names
}

/// "A truthful description of what is running": every crate whose code
/// runs in an operation is listed, so the report cannot silently drift
/// from Cargo.toml when a dependency is added.
#[test]
fn every_runtime_dependency_is_a_listed_component() {
    let backend = backend::active();
    let names: Vec<&str> = backend.components().iter().map(|c| c.name).collect();
    let dependencies = manifest_dependencies();
    assert!(dependencies.len() >= 6, "manifest parse: {dependencies:?}");
    for dependency in &dependencies {
        assert!(
            names.contains(&dependency.as_str()),
            "{dependency} is a dependency but not in the backend report: {names:?}"
        );
    }
    // The crates the primitives and the random source run on.
    for indirect in ["latticegate-ct", "getrandom"] {
        assert!(names.contains(&indirect), "{indirect} missing: {names:?}");
    }
    #[cfg(feature = "hybrid")]
    assert!(names.contains(&"curve25519-dalek"));
    // Nothing listed that is not there.
    #[cfg(not(feature = "hybrid"))]
    assert!(!names.iter().any(|n| n.contains("25519")));

    let component = |name: &str| {
        *backend
            .components()
            .iter()
            .find(|c| c.name == name)
            .unwrap()
    };
    // Keccak runs inside both primitives, not only in the hybrids.
    let keccak = component("latticegate-keccak");
    assert!(keccak.provides.contains("ML-KEM and ML-DSA"), "{keccak:?}");
    assert!(keccak.first_party);
    for third_party in ["getrandom", "zeroize", "base64ct"] {
        assert!(!component(third_party).first_party, "{third_party}");
    }
    let report = backend.to_string();
    assert!(report.contains("getrandom (third-party)"));
    assert!(report.contains("base64ct (third-party)"));
    assert!(report.contains("latticegate-rng (first-party)"));
}
