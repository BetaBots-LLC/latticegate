//! Markdown tables generated from profile data, so documentation cannot drift
//! from the profiles. `docs/profiles.md` embeds the output of these functions
//! and a test fails if it is stale.

use core::fmt::Write as _;

use crate::date::CivilDate;
use crate::engine::{Decision, Role};
use crate::profile::{DetachedUse, Profile, TransitionalGroup};
use crate::registry::{self, Algorithm, Kind};

fn names(algorithms: impl IntoIterator<Item = &'static Algorithm>) -> String {
    let list: Vec<String> = algorithms
        .into_iter()
        .map(|a| format!("`{}`", a.name))
        .collect();
    if list.is_empty() {
        "none".to_owned()
    } else {
        list.join(", ")
    }
}

fn groups(groups: &[TransitionalGroup]) -> String {
    if groups.is_empty() {
        return "none".to_owned();
    }
    groups
        .iter()
        .map(|g| {
            format!(
                "{} (deprecated after {}, disallowed after {})",
                names(g.algorithms.iter().copied()),
                g.deprecated_after,
                g.disallowed_after
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// The detached-only signature algorithms (SLH-DSA) a profile permits, with
/// what it permits them for.
fn detached(profile: &Profile) -> String {
    let groups: Vec<String> = profile
        .signatures()
        .detached
        .iter()
        .filter(|g| g.usage != DetachedUse::Denied)
        .map(|g| {
            let usage = match g.usage {
                DetachedUse::VerifyOnly => "verify only",
                DetachedUse::SignAndVerify | DetachedUse::Denied => "sign and verify",
            };
            format!("{} ({usage})", names(g.algorithms.iter().copied()))
        })
        .collect();
    if groups.is_empty() {
        "none".to_owned()
    } else {
        groups.join("; ")
    }
}

/// A Markdown table with one column per profile and one row per rule.
#[must_use]
pub fn comparison_table(profiles: &[Profile]) -> String {
    let mut rows: Vec<(&str, Vec<String>)> = vec![
        (
            "Status",
            profiles.iter().map(|p| p.status().to_string()).collect(),
        ),
        (
            "Key establishment, in order of preference",
            profiles
                .iter()
                .map(|p| names(p.key_establishment().allowed.iter().map(|e| e.algorithm)))
                .collect(),
        ),
        (
            "Classical key establishment tolerated",
            profiles
                .iter()
                .map(|p| groups(&p.key_establishment().transitional))
                .collect(),
        ),
        (
            "Signatures",
            profiles
                .iter()
                .map(|p| names(p.signatures().allowed.iter().map(|e| e.algorithm)))
                .collect(),
        ),
        (
            "Default for new signing keys",
            profiles
                .iter()
                .map(|p| format!("`{}`", p.default_signature().name))
                .collect(),
        ),
        (
            "Classical signatures tolerated",
            profiles
                .iter()
                .map(|p| groups(&p.signatures().transitional))
                .collect(),
        ),
        (
            "Detached signatures only, never tokens (SLH-DSA)",
            profiles.iter().map(detached).collect(),
        ),
        (
            "Minimum RSA modulus",
            profiles
                .iter()
                .map(|p| {
                    p.signatures()
                        .rsa_min_modulus_bits
                        .as_ref()
                        .map_or_else(|| "not set".to_owned(), |r| format!("{} bits", r.value))
                })
                .collect(),
        ),
        (
            "Pre-hash (HashML-DSA)",
            profiles
                .iter()
                .map(|p| yes_no(p.signatures().prehash.value).to_owned())
                .collect(),
        ),
        (
            "Composite signatures",
            profiles
                .iter()
                .map(|p| yes_no(p.signatures().composite.value).to_owned())
                .collect(),
        ),
        (
            "Maximum token size",
            profiles
                .iter()
                .map(|p| format!("{} bytes", p.tokens().max_token_bytes.value))
                .collect(),
        ),
        (
            "Cookie may carry",
            profiles
                .iter()
                .map(|p| p.tokens().cookie.value.to_string())
                .collect(),
        ),
        (
            "Minimum TLS version",
            profiles
                .iter()
                .map(|p| p.tls().min_version.value.to_string())
                .collect(),
        ),
    ];
    let mut out = String::new();
    out.push_str("| |");
    for p in profiles {
        let _ = write!(out, " `{}` |", p.name());
    }
    out.push_str("\n| --- |");
    for _ in profiles {
        out.push_str(" --- |");
    }
    out.push('\n');
    for (label, cells) in rows.drain(..) {
        let _ = write!(out, "| {label} |");
        for cell in cells {
            let _ = write!(out, " {cell} |");
        }
        out.push('\n');
    }
    out
}

fn cell(decision: &Decision) -> &'static str {
    match decision {
        Decision::Allowed { .. } => "allowed",
        Decision::AllowedDeprecated { .. } => "deprecated",
        Decision::Denied { .. } => "—",
    }
}

/// A Markdown table of verification and key-establishment decisions for
/// every registry algorithm under each profile on `as_of`. Signature rows
/// show the verify decision; a `(verify only)` suffix marks algorithms that
/// may verify but not sign, and `(detached only)` in the kind column marks
/// SLH-DSA, which signs files and documents, never tokens.
#[must_use]
pub fn decision_table(profiles: &[Profile], as_of: CivilDate) -> String {
    let mut out = String::new();
    out.push_str("| Algorithm | Kind |");
    for p in profiles {
        let _ = write!(out, " `{}` |", p.name());
    }
    out.push_str("\n| --- | --- |");
    for _ in profiles {
        out.push_str(" --- |");
    }
    out.push('\n');
    for algorithm in registry::all() {
        let role = match algorithm.kind {
            Kind::Signature => Role::Verify,
            Kind::KeyEstablishment => Role::KeyEstablishment,
        };
        let detached_only = if algorithm.is_detached_only() {
            " (detached only)"
        } else {
            ""
        };
        let _ = write!(
            out,
            "| `{}` | {}{detached_only} |",
            algorithm.name, algorithm.kind
        );
        for p in profiles {
            let decision = p.decide_algorithm(algorithm, role, as_of);
            let verify_only = role == Role::Verify
                && decision.is_permitted()
                && p.decide_algorithm(algorithm, Role::Sign, as_of).is_denied();
            let suffix = if verify_only { " (verify only)" } else { "" };
            let _ = write!(out, " {}{suffix} |", cell(&decision));
        }
        out.push('\n');
    }
    out
}
