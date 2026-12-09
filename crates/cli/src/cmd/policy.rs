//! `latticegate policy list`, `policy show` and `policy check`.

use std::fmt::Write as _;

use latticegate_policy::profile::{AllowedEntry, TransitionalGroup, TransitionalUse};
use latticegate_policy::{Decision, Kind, Profile, QuantumStatus, Role};
use serde_json::{Value, json};

use crate::cli::{PolicyCheckArgs, PolicyShowArgs, RoleArg};
use crate::cmd::profile;
use crate::error::{CliError, Exit, unknown_algorithm};
use crate::output::Report;
use crate::time::parse_date;

const NOT_COMPLIANCE: &str = "Profiles are this project's reading of published guidance. Adopting \
one does not make a product compliant with, approved under, or certified against any of the \
documents it cites.";

fn all_profiles() -> Result<Vec<Profile>, CliError> {
    latticegate_policy::builtins().map_err(|e| {
        CliError::system(
            "internal",
            format!("a built-in profile failed to load: {e}"),
        )
    })
}

pub(crate) fn list() -> Result<Report, CliError> {
    let profiles = all_profiles()?;
    let mut human = String::new();
    let width = profiles.iter().map(|p| p.name().len()).max().unwrap_or(0);
    for p in &profiles {
        let _ = writeln!(
            human,
            "{:<width$}  {:<19}  {}",
            p.name(),
            p.status().to_string(),
            p.title()
        );
    }
    let _ = writeln!(
        human,
        "\nDetails: latticegate policy show <name>. {NOT_COMPLIANCE}"
    );
    let json = json!({
        "profiles": profiles.iter().map(|p| json!({
            "name": p.name(),
            "title": p.title(),
            "status": p.status().to_string(),
            "revised": p.revised().to_string(),
            "audience": p.audience(),
            "default_signature": p.default_signature().name,
        })).collect::<Vec<_>>(),
        "note": NOT_COMPLIANCE,
    });
    Ok(Report::new(human, json))
}

fn allowed_json(entries: &[AllowedEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|e| json!({"algorithm": e.algorithm.name, "basis": e.basis}))
            .collect(),
    )
}

fn usage_name(usage: TransitionalUse) -> &'static str {
    match usage {
        TransitionalUse::SignAndVerify => "sign-and-verify",
        TransitionalUse::VerifyOnly => "verify-only",
    }
}

fn groups_json(groups: &[TransitionalGroup]) -> Value {
    Value::Array(
        groups
            .iter()
            .map(|g| {
                json!({
                    "algorithms": g.algorithms.iter().map(|a| a.name).collect::<Vec<_>>(),
                    "use": usage_name(g.usage),
                    "deprecated_after": g.deprecated_after.to_string(),
                    "disallowed_after": g.disallowed_after.to_string(),
                    "note": g.note,
                    "basis": g.basis,
                })
            })
            .collect(),
    )
}

fn cite(ids: &[String]) -> String {
    if ids.is_empty() {
        String::new()
    } else {
        format!("  [{}]", ids.join(", "))
    }
}

fn write_wrapped(out: &mut String, text: &str, indent: &str, width: usize) {
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + word.len() > width {
            let _ = writeln!(out, "{indent}{line}");
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        let _ = writeln!(out, "{indent}{line}");
    }
}

fn write_groups(out: &mut String, groups: &[TransitionalGroup]) {
    for g in groups {
        let names: Vec<&str> = g.algorithms.iter().map(|a| a.name).collect();
        let _ = writeln!(
            out,
            "  {}  ({}; deprecated after {}, disallowed after {}){}",
            names.join(", "),
            usage_name(g.usage),
            g.deprecated_after,
            g.disallowed_after,
            cite(&g.basis)
        );
    }
}

pub(crate) fn show(args: &PolicyShowArgs) -> Result<Report, CliError> {
    let p = profile(&args.name)?;
    let ke = p.key_establishment();
    let sig = p.signatures();
    let tokens = p.tokens();
    let tls = p.tls();
    let mut h = String::new();
    let _ = writeln!(h, "{}: {}", p.name(), p.title());
    let _ = writeln!(h, "status: {}   revised: {}", p.status(), p.revised());
    let _ = writeln!(h, "for: {}\n", p.audience());
    write_wrapped(&mut h, p.description(), "", 78);
    let _ = writeln!(h, "\nKey establishment, in order of preference:");
    for e in &ke.allowed {
        let _ = writeln!(h, "  {}{}", e.algorithm.name, cite(&e.basis));
    }
    if !ke.transitional.is_empty() {
        let _ = writeln!(
            h,
            "Classical key establishment, tolerated for now (quantum-vulnerable):"
        );
        write_groups(&mut h, &ke.transitional);
    }
    let _ = writeln!(h, "\nSignatures, in order of preference:");
    for e in &sig.allowed {
        let default = if e.algorithm.name == sig.default.value.name {
            " (default for new keys)"
        } else {
            ""
        };
        let _ = writeln!(h, "  {}{default}{}", e.algorithm.name, cite(&e.basis));
    }
    if !sig.transitional.is_empty() {
        let _ = writeln!(
            h,
            "Classical signatures, tolerated for now (quantum-vulnerable):"
        );
        write_groups(&mut h, &sig.transitional);
    }
    let _ = writeln!(
        h,
        "  pre-hash (HashML-DSA): {}{}",
        if sig.prehash.value {
            "permitted"
        } else {
            "not permitted"
        },
        cite(&sig.prehash.basis)
    );
    let _ = writeln!(
        h,
        "  composite signatures: {}{}",
        if sig.composite.value {
            "permitted"
        } else {
            "not permitted"
        },
        cite(&sig.composite.basis)
    );
    if let Some(rsa) = &sig.rsa_min_modulus_bits {
        let _ = writeln!(
            h,
            "  minimum RSA modulus: {} bits{}",
            rsa.value,
            cite(&rsa.basis)
        );
    }
    let _ = writeln!(h, "\nTokens:");
    let _ = writeln!(
        h,
        "  maximum size: {} bytes{}",
        tokens.max_token_bytes.value,
        cite(&tokens.max_token_bytes.basis)
    );
    let _ = writeln!(
        h,
        "  cookies may carry: {}{}",
        tokens.cookie.value,
        cite(&tokens.cookie.basis)
    );
    if let Some(lifetime) = &tokens.max_lifetime_seconds {
        let _ = writeln!(
            h,
            "  maximum lifetime: {} seconds{}",
            lifetime.value,
            cite(&lifetime.basis)
        );
    }
    let _ = writeln!(
        h,
        "TLS: minimum {}{}",
        tls.min_version.value,
        cite(&tls.min_version.basis)
    );
    let _ = writeln!(h, "\nSources:");
    for b in p.basis() {
        let _ = writeln!(h, "  [{}] {}", b.id, b.source);
        let _ = writeln!(h, "      {}", b.url);
        write_wrapped(&mut h, &b.note, "      ", 72);
    }
    let _ = writeln!(h);
    write_wrapped(&mut h, NOT_COMPLIANCE, "", 78);

    let json = json!({
        "name": p.name(),
        "title": p.title(),
        "status": p.status().to_string(),
        "revised": p.revised().to_string(),
        "audience": p.audience(),
        "description": p.description(),
        "key_establishment": {
            "allowed": allowed_json(&ke.allowed),
            "transitional": groups_json(&ke.transitional),
        },
        "signatures": {
            "allowed": allowed_json(&sig.allowed),
            "default": sig.default.value.name,
            "transitional": groups_json(&sig.transitional),
            "prehash": sig.prehash.value,
            "composite": sig.composite.value,
            "rsa_min_modulus_bits": sig.rsa_min_modulus_bits.as_ref().map(|r| r.value),
        },
        "tokens": {
            "max_token_bytes": tokens.max_token_bytes.value,
            "cookie": match tokens.cookie.value {
                latticegate_policy::CookiePolicy::OpaqueOnly => "opaque-only",
                latticegate_policy::CookiePolicy::SignedTokenAllowed => "signed-token-allowed",
            },
            "max_lifetime_seconds": tokens.max_lifetime_seconds.as_ref().map(|r| r.value),
        },
        "tls": {"min_version": tls.min_version.value.to_string()},
        "basis": p.basis().iter().map(|b| json!({"id": b.id, "source": b.source, "url": b.url, "note": b.note})).collect::<Vec<_>>(),
        "note": NOT_COMPLIANCE,
    });
    Ok(Report::new(h, json))
}

const fn role_of(arg: RoleArg) -> Role {
    match arg {
        RoleArg::Verify => Role::Verify,
        RoleArg::Sign => Role::Sign,
        RoleArg::KeyEstablishment => Role::KeyEstablishment,
    }
}

const fn role_name(role: Role) -> &'static str {
    match role {
        Role::Verify => "verify",
        Role::Sign => "sign",
        Role::KeyEstablishment => "key-establishment",
    }
}

fn decision_json(role: Role, decision: &Decision) -> Value {
    json!({
        "role": role_name(role),
        "decision": decision.label(),
        "reason": decision.reason().map(|r| r.to_string()),
        "until": match decision {
            Decision::AllowedDeprecated { until, .. } => Some(until.to_string()),
            _ => None,
        },
        "basis": decision.basis().iter().map(|b| json!({"id": b.id, "source": b.source, "url": b.url})).collect::<Vec<_>>(),
    })
}

/// The roles `policy check` decides: the one asked for, or every role
/// that applies to the algorithm's kind.
fn decisions_roles(role: Option<RoleArg>, kind: Kind) -> Vec<Role> {
    match (role, kind) {
        (Some(role), _) => vec![role_of(role)],
        (None, Kind::Signature) => vec![Role::Verify, Role::Sign],
        (None, Kind::KeyEstablishment) => vec![Role::KeyEstablishment],
    }
}

/// For an SLH-DSA algorithm: that it signs no tokens, and what its signature
/// would cost as a bearer token and in a cookie, against the limits
/// `latticegate doctor` uses.
fn detached_sizes(
    algorithm: &'static latticegate_policy::Algorithm,
    human: &mut String,
) -> Result<(), CliError> {
    use latticegate_policy::size::{TokenSpec, Transport};
    let _ = writeln!(
        human,
        "  {:<19}{}",
        "detached only:",
        super::doctor::DETACHED_ONLY
    );
    let _ = writeln!(
        human,
        "  {:<19}{} bytes (FIPS 205, Table 2); carried as a token, which it never is:",
        "signature:",
        algorithm.output.max_bytes(0)
    );
    for (name, transport) in [
        ("bearer", Transport::Bearer),
        (
            "cookie",
            Transport::Cookie {
                name_bytes: "session".len(),
                attribute_bytes: "; Path=/; Secure; HttpOnly; SameSite=Lax".len(),
            },
        ),
    ] {
        let spec = TokenSpec::new(super::doctor::ASSUMED_CLAIMS_BYTES, transport)
            .with_header_extra_bytes(super::doctor::header_extra_bytes(43));
        let (report, _, _) = super::doctor::detached(algorithm, &spec)?;
        let exceeded: Vec<String> = report
            .findings()
            .iter()
            .filter(|c| c.limit_bytes.is_some())
            .map(|c| c.component.clone())
            .collect();
        let _ = writeln!(
            human,
            "  {:<19}{name}: {} bytes, over {} limit(s){}{}",
            "",
            report.as_token.token_bytes,
            exceeded.len(),
            if exceeded.is_empty() { "" } else { ": " },
            exceeded.join("; ")
        );
    }
    Ok(())
}

pub(crate) fn check(args: &PolicyCheckArgs) -> Result<Report, CliError> {
    let p = profile(&args.profile)?;
    let date = parse_date(args.date.as_deref())?;
    let algorithm = latticegate_policy::lookup(&args.alg).map_err(|e| {
        unknown_algorithm(
            &e,
            "names are exact: JOSE (ML-DSA-65, ES256), TLS groups (X25519MLKEM768) and KEMs \
             (ML-KEM-768); run `latticegate policy show <profile>` for a profile's names",
        )
    })?;
    let roles = decisions_roles(args.role, algorithm.kind);
    let mut human = String::new();
    let quantum = match algorithm.quantum {
        QuantumStatus::Vulnerable => "quantum-vulnerable",
        QuantumStatus::Resistant => "post-quantum",
        QuantumStatus::Hybrid => "hybrid",
    };
    let _ = writeln!(
        human,
        "{} ({quantum}) under profile {} on {date}:",
        algorithm.name,
        p.name()
    );
    // The explanation is in the text only: JSON schema 1 has no member for
    // it (the decisions and their basis are in `decisions`).
    if algorithm.is_detached_only() {
        detached_sizes(algorithm, &mut human)?;
        if let Some(rule) = p.detached_rule(algorithm) {
            let _ = writeln!(human, "  {:<19}{}", "profile rule:", rule.note);
        }
    }
    let mut exit = Exit::Success;
    let mut decisions = Vec::new();
    let mut sources = Vec::new();
    for role in roles {
        let decision = p.decide_algorithm(algorithm, role, date);
        let failed = decision.is_denied()
            || (args.fail_on_deprecated && matches!(decision, Decision::AllowedDeprecated { .. }));
        if failed {
            exit = Exit::Negative;
        }
        let verdict = match &decision {
            Decision::Allowed { .. } => "ALLOWED".to_owned(),
            Decision::AllowedDeprecated { until, .. } => {
                format!("DEPRECATED (accepted until {until})")
            }
            Decision::Denied { .. } => "DENIED".to_owned(),
        };
        let _ = writeln!(human, "  {:<19}{verdict}", format!("{}:", role_name(role)));
        if let Some(reason) = decision.reason() {
            let _ = writeln!(human, "  {:<19}{reason}", "");
        }
        if decision.basis().is_empty() && decision.is_denied() {
            let _ = writeln!(
                human,
                "  {:<19}the profile denies every algorithm it does not list",
                ""
            );
        }
        for b in decision.basis() {
            if !sources
                .iter()
                .any(|s: &latticegate_policy::BasisEntry| s.id == b.id)
            {
                sources.push(b.clone());
            }
        }
        decisions.push(decision_json(role, &decision));
    }
    if let Some(schedule) = Role::ALL
        .iter()
        .filter_map(|r| p.schedule(algorithm, *r))
        .find(|s| s.disallowed_after.is_some())
    {
        let _ = writeln!(
            human,
            "  {:<19}deprecated after {}, disallowed after {}",
            "schedule:",
            schedule
                .deprecated_after
                .map_or_else(|| "-".to_owned(), |d| d.to_string()),
            schedule
                .disallowed_after
                .map_or_else(|| "-".to_owned(), |d| d.to_string()),
        );
    }
    // Where to go instead, when something was refused.
    let mut allowed_by = Vec::new();
    if exit != Exit::Success {
        for other in all_profiles()? {
            if other.name() != p.name()
                && decisions_roles(args.role, algorithm.kind)
                    .iter()
                    .all(|role| {
                        other
                            .decide_algorithm(algorithm, *role, date)
                            .is_permitted()
                    })
            {
                allowed_by.push(other.name().to_owned());
            }
        }
        if !allowed_by.is_empty() {
            let _ = writeln!(human, "  {:<19}{}", "allowed by:", allowed_by.join(", "));
        }
    }
    if !sources.is_empty() {
        let _ = writeln!(human, "sources:");
        for b in &sources {
            let _ = writeln!(
                human,
                "  [{}] {}
      {}",
                b.id, b.source, b.url
            );
        }
    }
    let json = json!({
        "profile": p.name(),
        "algorithm": algorithm.name,
        "quantum": quantum,
        "date": date.to_string(),
        "decisions": decisions,
        "permitted": exit == Exit::Success,
        "allowed_by": allowed_by,
    });
    Ok(Report::new(human, json).exit(exit))
}
