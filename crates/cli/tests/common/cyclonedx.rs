//! Validates the CBOMs `latticegate scan` writes against the vendored
//! CycloneDX 1.7 schema (tests/cyclonedx/), offline: each vendored file is
//! first checked against the SHA-256 recorded in tests/cyclonedx/SOURCE.

#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::Value;
use sha2::Digest as _;

fn directory() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/cyclonedx"))
}

/// The vendored files, after checking their hashes: (file name, contents).
fn vendored() -> Vec<(String, Vec<u8>)> {
    let source = std::fs::read_to_string(directory().join("SOURCE")).expect("SOURCE");
    let mut files = Vec::new();
    for line in source
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let mut parts = line.split_whitespace();
        let (hash, name) = (parts.next().unwrap(), parts.next().unwrap());
        let bytes = std::fs::read(directory().join(name)).expect(name);
        let actual = hex::encode(sha2::Sha256::digest(&bytes));
        assert_eq!(
            actual, hash,
            "tests/cyclonedx/{name} differs from what upstream published"
        );
        files.push((name.to_owned(), bytes));
    }
    files
}

/// Every problem the schema, and the cross-references the schema cannot
/// express, find in `document`; empty when it is valid.
pub fn problems(document: &Value) -> Vec<String> {
    let files = vendored();
    let json = |name: &str| -> Value {
        let (_, bytes) = files.iter().find(|(n, _)| n == name).expect(name);
        serde_json::from_slice(bytes).expect(name)
    };
    let schema = json("bom-1.7.schema.json");
    let registry = jsonschema::Registry::new()
        .add(
            "http://cyclonedx.org/schema/spdx.schema.json",
            json("spdx.schema.json"),
        )
        .unwrap()
        .add(
            "http://cyclonedx.org/schema/jsf-0.82.schema.json",
            json("jsf-0.82.schema.json"),
        )
        .unwrap()
        .add(
            "http://cyclonedx.org/schema/cryptography-defs.schema.json",
            json("cryptography-defs.schema.json"),
        )
        .unwrap()
        .prepare()
        .unwrap();
    let validator = jsonschema::options()
        .offline()
        .with_registry(&registry)
        .with_draft(jsonschema::Draft::Draft7)
        .should_validate_formats(true)
        .build(&schema)
        .expect("the vendored CycloneDX schema compiles");
    let mut problems: Vec<String> = validator
        .iter_errors(document)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();

    // bom-refs are unique, and every reference names one.
    let components = document["components"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut refs = BTreeSet::new();
    for component in &components {
        if let Some(r) = component["bom-ref"].as_str() {
            if !refs.insert(r.to_owned()) {
                problems.push(format!("bom-ref {r} is not unique"));
            }
        }
    }
    let mut check = |value: &Value, what: &str| {
        if let Some(r) = value.as_str() {
            if !refs.contains(r) {
                problems.push(format!("{what} {r} names no component"));
            }
        }
    };
    for component in &components {
        let crypto = &component["cryptoProperties"];
        check(
            &crypto["certificateProperties"]["signatureAlgorithmRef"],
            "signatureAlgorithmRef",
        );
        check(
            &crypto["certificateProperties"]["subjectPublicKeyRef"],
            "subjectPublicKeyRef",
        );
        let protocol = &crypto["protocolProperties"];
        for r in protocol["cryptoRefArray"].as_array().into_iter().flatten() {
            check(r, "cryptoRefArray");
        }
        for suite in protocol["cipherSuites"].as_array().into_iter().flatten() {
            for r in suite["algorithms"].as_array().into_iter().flatten() {
                check(r, "cipherSuites.algorithms");
            }
        }
    }
    problems
}

/// Panics with every problem if `document` is not a valid CycloneDX 1.7 BOM.
#[track_caller]
pub fn assert_valid(document: &Value) {
    let problems = problems(document);
    assert!(
        problems.is_empty(),
        "the CBOM is not valid CycloneDX 1.7:\n{}\n{}",
        problems.join("\n"),
        serde_json::to_string_pretty(document).unwrap()
    );
    assert_eq!(document["specVersion"], "1.7");
    assert_eq!(document["bomFormat"], "CycloneDX");
}
