//! The cryptographic bill of materials `scan` writes with `--cbom`:
//! CycloneDX 1.7 JSON (`bom-1.7.schema.json`), with `cryptographic-asset`
//! components (decision record 0020, "Outputs").
//!
//! - Each classical algorithm found is one component with
//!   `cryptoProperties.assetType` `algorithm`, and every place it was found
//!   is an entry of `evidence.occurrences` (`location`, `line`, `symbol`,
//!   `additionalContext`).
//! - A TLS endpoint is a `protocol` component (TLS, its version, and one
//!   cipher suite with `tlsGroups` and `tlsSignatureSchemes`), with the
//!   algorithms and the certificate it negotiated as components of their own.
//!
//! What the scan covered is in the metadata's `properties`
//! (`latticegate:complete`, `latticegate:excluded`, `latticegate:not-read`,
//! `latticegate:skipped-directory`), and each suppressed occurrence is named
//! by its `bom-ref` in a `latticegate:suppressed-occurrence` property.
//! The profile's judgement is in `properties` (`latticegate:judgement`),
//! never in a field CycloneDX defines for certification: the
//! `certificationLevel` of every algorithm is `none`, because nothing here
//! is certified.

use std::collections::BTreeMap;

use latticegate::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

use super::algorithms::Purpose;
use super::finding::{Alg, Finding};
use super::judge::Judgement;
use super::walk::Paths;
use crate::error::CliError;

/// The CycloneDX version written.
pub(crate) const SPEC_VERSION: &str = "1.7";

/// A random (version 4) UUID URN for `serialNumber`.
fn serial_number() -> Result<String, CliError> {
    let mut b = [0u8; 16];
    SystemRandom.fill(&mut b).map_err(|_| {
        CliError::system(
            "random-source",
            "the operating system's random source failed",
        )
        .hint("try again; if it keeps failing, the operating system's random source is broken")
    })?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = crate::encoding::hex_encode(&b);
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// A `properties` entry.
pub(crate) fn property(name: &str, value: impl Into<String>) -> Value {
    json!({"name": format!("latticegate:{name}"), "value": value.into()})
}

/// What a code scan covered, for the CBOM's metadata: a reader of the CBOM
/// must be able to tell a complete inventory from a partial one.
pub(crate) struct Coverage<'a> {
    pub(crate) complete: bool,
    pub(crate) excluded: &'a Paths,
    pub(crate) excluded_by: Option<&'a str>,
    pub(crate) not_read: &'a BTreeMap<&'static str, Paths>,
    pub(crate) skipped_directories: &'a Paths,
    pub(crate) suppressed: usize,
}

impl Coverage<'_> {
    /// Structured `properties` (CycloneDX allows a name more than once):
    /// `latticegate:complete`, one `latticegate:excluded` per path, one
    /// `latticegate:not-read` per path (`reason: path`), one
    /// `latticegate:skipped-directory` per directory, and the counts.
    fn properties(&self) -> Vec<Value> {
        let mut out = vec![
            property("complete", self.complete.to_string()),
            property("suppressed-count", self.suppressed.to_string()),
            property("excluded-count", self.excluded.total.to_string()),
            property(
                "not-read-count",
                self.not_read
                    .values()
                    .map(|p| p.total)
                    .sum::<usize>()
                    .to_string(),
            ),
            property(
                "skipped-directory-count",
                self.skipped_directories.total.to_string(),
            ),
        ];
        if let Some(by) = self.excluded_by {
            out.push(property("excluded-by", by));
        }
        out.extend(
            self.excluded
                .items
                .iter()
                .map(|p| property("excluded", p.clone())),
        );
        for (reason, paths) in self.not_read {
            out.extend(
                paths
                    .items
                    .iter()
                    .map(|p| property("not-read", format!("{reason}: {p}"))),
            );
        }
        out.extend(
            self.skipped_directories
                .items
                .iter()
                .map(|p| property("skipped-directory", p.clone())),
        );
        out
    }
}

/// The document around `components`.
pub(crate) fn document(
    scan: &str,
    profile: &str,
    date: &str,
    note: &str,
    components: Vec<Value>,
    coverage: Option<&Coverage<'_>>,
) -> Result<Value, CliError> {
    let mut properties = vec![
        property("scan", scan),
        property("profile", profile),
        property("date", date),
        property("note", note),
    ];
    if let Some(coverage) = coverage {
        properties.extend(coverage.properties());
    }
    Ok(json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial_number()?,
        "version": 1,
        "metadata": {
            "timestamp": crate::time::format_unix(crate::time::now()),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "latticegate",
                    "version": env!("CARGO_PKG_VERSION"),
                    "description": "latticegate scan (https://latticegate.dev)",
                }],
            },
            "properties": properties,
        },
        "components": components,
    }))
}

/// The `algorithmProperties` of a classical algorithm.
fn algorithm_properties(alg: Alg, functions: &[&str]) -> Value {
    let mut props = serde_json::Map::new();
    let (family, curve, parameter_set) = match alg {
        Alg::Named(a) => (Some(a.family), a.curve, a.parameter_set),
        Alg::KeyType { family, curve, .. } => (Some(family), curve, None),
        Alg::Unpinned => (None, None, None),
    };
    let primitive = match alg.purpose() {
        Purpose::Signature => "signature",
        Purpose::KeyEstablishment => {
            if family == Some("ECDH") {
                "key-agree"
            } else {
                "pke"
            }
        }
    };
    props.insert("primitive".into(), json!(primitive));
    if let Some(family) = family {
        props.insert("algorithmFamily".into(), json!(family));
    }
    if let Some(curve) = curve {
        props.insert("ellipticCurve".into(), json!(curve));
    }
    if let Some(parameter_set) = parameter_set {
        props.insert("parameterSetIdentifier".into(), json!(parameter_set));
    }
    props.insert("executionEnvironment".into(), json!("unknown"));
    props.insert("implementationPlatform".into(), json!("unknown"));
    props.insert("certificationLevel".into(), json!(["none"]));
    props.insert("cryptoFunctions".into(), json!(functions));
    // CycloneDX: "A value of 0 indicates that none of the categories are
    // met": a quantum-vulnerable algorithm meets none. An unpinned call's
    // algorithm is not known.
    if !matches!(alg, Alg::Unpinned) {
        props.insert("nistQuantumSecurityLevel".into(), json!(0));
    }
    Value::Object(props)
}

fn functions_of(group: &Group<'_>) -> Vec<&'static str> {
    let mut functions = Vec::new();
    for (finding, ..) in &group.occurrences {
        let names: &[&'static str] = match (finding.alg.purpose(), finding.usage.name()) {
            (Purpose::KeyEstablishment, _) => &["encrypt", "decrypt"],
            (_, "sign") => &["sign"],
            (_, "verify") => &["verify"],
            _ => &["sign", "verify"],
        };
        for name in names {
            if !functions.contains(name) {
                functions.push(*name);
            }
        }
    }
    functions
}

/// One algorithm (or key type) and every place it was found.
struct Group<'a> {
    name: &'static str,
    alg: Alg,
    /// (finding, its judgement, the suppression's reason).
    occurrences: Vec<(&'a Finding, &'a Judgement, Option<&'a str>)>,
}

/// The components of a code scan: one per algorithm (or key type), with
/// every occurrence, suppressed ones marked as such.
pub(crate) fn code_components(
    findings: &[(Finding, Judgement)],
    suppressed: &[(Finding, Judgement, String)],
) -> Vec<Value> {
    let mut groups: Vec<Group<'_>> = Vec::new();
    let all = findings
        .iter()
        .map(|(f, j)| (f, j, None))
        .chain(suppressed.iter().map(|(f, j, r)| (f, j, Some(r.as_str()))));
    for (finding, judgement, reason) in all {
        let name = finding.alg.name();
        match groups.iter_mut().find(|g| g.name == name) {
            Some(group) => group.occurrences.push((finding, judgement, reason)),
            None => groups.push(Group {
                name,
                alg: finding.alg,
                occurrences: vec![(finding, judgement, reason)],
            }),
        }
    }
    groups.sort_by_key(|g| g.name);
    groups
        .iter()
        .map(|group| {
            let mut crypto = json!({
                "assetType": "algorithm",
                "algorithmProperties": algorithm_properties(group.alg, &functions_of(group)),
            });
            if let Alg::Named(a) = group.alg {
                if let Some(oid) = a.oid {
                    crypto["oid"] = json!(oid);
                }
            }
            let mut judgements: Vec<String> = Vec::new();
            let mut suppressed_refs: Vec<Value> = Vec::new();
            let occurrences: Vec<Value> = group
                .occurrences
                .iter()
                .enumerate()
                .map(|(index, (f, judgement, reason))| {
                    let occurrence_ref = format!("occurrence/{}/{}", group.name, index + 1);
                    if let Some(reason) = reason {
                        suppressed_refs.push(property(
                            "suppressed-occurrence",
                            format!("{occurrence_ref}: {reason}"),
                        ));
                    }
                    let described = judgement.describe();
                    if !judgements.contains(&described) {
                        judgements.push(described.clone());
                    }
                    let mut context = format!(
                        "{}, {} confidence, use: {}",
                        f.kind.name(),
                        f.confidence.name(),
                        f.usage.name()
                    );
                    if let Some(library) = f.library {
                        context.push_str(&format!(", library: {library}"));
                    }
                    context.push_str(&format!("; judgement: {described}"));
                    if let Some(reason) = reason {
                        context.push_str(&format!("; suppressed: {reason}"));
                    }
                    json!({
                        "bom-ref": occurrence_ref,
                        "location": f.file,
                        "line": f.line,
                        "symbol": f.symbol,
                        "additionalContext": context,
                    })
                })
                .collect();
            let mut properties = vec![
                property(
                    "quantum",
                    if matches!(group.alg, Alg::Unpinned) {
                        "unknown"
                    } else {
                        "vulnerable"
                    },
                ),
                property("judgement", judgements.join(" | ")),
            ];
            properties.extend(suppressed_refs);
            json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("crypto/algorithm/{}", group.name),
                "name": group.name,
                "cryptoProperties": crypto,
                "evidence": {"occurrences": occurrences},
                "properties": properties,
            })
        })
        .collect()
}
