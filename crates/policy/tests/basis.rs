//! Every rule in a built-in profile must be traceable to a primary source.
//!
//! These checks read the profile files as plain TOML, independently of the
//! crate's loader, so a loader bug cannot hide a rule without a basis.

#![allow(missing_docs)]

use std::collections::BTreeSet;

use latticegate_policy::{BUILTIN_NAMES, builtin, builtin_source};

/// The primary sources the built-in profiles may cite. Each was confirmed
/// against the document itself on 2026-12-04, either in this crate's
/// research pass or in the fact-checked research reports. Adding a source to
/// a profile means adding it here, deliberately.
const CONFIRMED_SOURCES: &[&str] = &[
    "https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html",
    "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF",
    "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
    "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf",
    "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf",
    // Confirmed against the document on 2026-12-08 (SLH-DSA, decision 0012).
    "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf",
    "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf",
    "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8587.pdf",
    "https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security",
    "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf",
    "https://www.rfc-editor.org/rfc/rfc6265#section-6.1",
    "https://www.rfc-editor.org/rfc/rfc7518",
    "https://www.rfc-editor.org/rfc/rfc8446",
    "https://www.rfc-editor.org/rfc/rfc9864",
    "https://www.rfc-editor.org/rfc/rfc9881",
    "https://www.rfc-editor.org/rfc/rfc9964",
    "https://www.rfc-editor.org/rfc/rfc10024",
    "https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/",
    "https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/",
    "https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/",
    "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf",
    "https://messervices.cyber.gouv.fr/guides/en-anssi-views-post-quantum-cryptography-transition",
    "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf",
    "https://messervices.cyber.gouv.fr/documents-guides/follow_up_position_paper_on_post_quantum_cryptography.pdf",
    "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf",
    "https://csrc.nist.gov/News/2026/nist-will-revise-tls-guidelines",
    "https://ec.europa.eu/newsroom/dae/redirection/document/117507",
];

/// Walks a TOML value and records every table that states a rule: anything
/// with `algorithm`, `algorithms` or `value`.
fn rules<'a>(path: &str, value: &'a toml::Value, out: &mut Vec<(String, &'a toml::Table)>) {
    match value {
        toml::Value::Table(table) => {
            if ["algorithm", "algorithms", "value"]
                .iter()
                .any(|k| table.contains_key(*k))
            {
                out.push((path.to_owned(), table));
            }
            for (key, child) in table {
                rules(&format!("{path}.{key}"), child, out);
            }
        }
        toml::Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                rules(&format!("{path}[{i}]"), child, out);
            }
        }
        _ => {}
    }
}

#[test]
fn every_rule_in_every_builtin_has_a_basis() {
    for name in BUILTIN_NAMES {
        let text = builtin_source(name).unwrap();
        let root: toml::Value = toml::Value::Table(toml::from_str(text).unwrap());
        let ids: BTreeSet<&str> = root["basis"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["id"].as_str().unwrap())
            .collect();
        let mut found = Vec::new();
        rules(name, &root, &mut found);
        assert!(
            found.len() >= 8,
            "{name}: expected rules, found {}",
            found.len()
        );
        for (path, table) in found {
            let basis = table
                .get("basis")
                .and_then(toml::Value::as_array)
                .unwrap_or_else(|| panic!("{path}: rule without a basis"));
            assert!(!basis.is_empty(), "{path}: empty basis");
            for id in basis {
                let id = id.as_str().unwrap();
                assert!(ids.contains(id), "{path}: cites undefined basis {id:?}");
            }
        }
    }
}

#[test]
fn every_basis_is_a_confirmed_primary_source() {
    for name in BUILTIN_NAMES {
        let profile = builtin(name).unwrap();
        for entry in profile.basis() {
            assert!(
                CONFIRMED_SOURCES.contains(&entry.url.as_str()),
                "{name}: basis {:?} cites {} which is not in the confirmed-source list",
                entry.id,
                entry.url
            );
            assert!(entry.note.len() > 30, "{name}/{}: note too thin", entry.id);
        }
    }
}

#[test]
fn nsa_sources_say_how_they_were_confirmed() {
    for name in BUILTIN_NAMES {
        let profile = builtin(name).unwrap();
        for entry in profile.basis() {
            if entry.url.starts_with("https://media.defense.gov/") {
                assert!(
                    entry
                        .note
                        .contains("confirmed by reading the PDF in a browser")
                        || entry
                            .note
                            .contains("Confirmed by reading the PDF in a browser"),
                    "{name}/{}: say how the blocked NSA PDF was confirmed",
                    entry.id
                );
            }
        }
    }
}

#[test]
fn validated_profiles_resolve_every_cited_id() {
    for profile in latticegate_policy::builtins().unwrap() {
        let ke = profile.key_establishment();
        let sig = profile.signatures();
        let mut cited: Vec<&String> = Vec::new();
        cited.extend(ke.allowed.iter().flat_map(|e| &e.basis));
        cited.extend(ke.transitional.iter().flat_map(|g| &g.basis));
        cited.extend(sig.allowed.iter().flat_map(|e| &e.basis));
        cited.extend(sig.transitional.iter().flat_map(|g| &g.basis));
        cited.extend(&sig.default.basis);
        cited.extend(&sig.prehash.basis);
        cited.extend(&sig.composite.basis);
        cited.extend(&profile.tokens().max_token_bytes.basis);
        cited.extend(&profile.tokens().cookie.basis);
        cited.extend(&profile.tls().min_version.basis);
        for id in cited {
            assert!(
                profile.basis_entry(id).is_some(),
                "{}: {id}",
                profile.name()
            );
        }
    }
}
