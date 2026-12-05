//! Policy decisions and token size budgets over `latticegate-policy`.
//!
//! The library never reads the clock: every call takes the date it should
//! decide for (the JavaScript wrapper passes today's UTC date by default).

use latticegate_policy::profile::TransitionalUse;
use latticegate_policy::size::{CheckSource, Severity, TokenSpec, Transport, check_token};
use latticegate_policy::{
    BUILTIN_NAMES, BasisEntry, CivilDate, Decision, Profile, QuantumStatus, Reason, Role, builtin,
    lookup,
};
use serde_json::{Value, json};

use crate::BindingError;

/// Which profile to use, as JSON from the JavaScript wrapper.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProfileSpec {
    name: Option<String>,
    toml: Option<String>,
}

/// Loads a built-in profile by name (`{"name":"pq-web"}`) or a custom one
/// from TOML text (`{"toml":"…"}`), with the full validation of
/// `latticegate-policy`.
///
/// # Errors
///
/// `ERR_UNKNOWN_PROFILE`, `ERR_PROFILE_INVALID`, or `ERR_INVALID_ARGUMENT`
/// if neither or both are given.
pub fn load_profile(spec_json: &str) -> Result<Profile, BindingError> {
    let spec: ProfileSpec = serde_json::from_str(spec_json).map_err(|_| {
        BindingError::argument("profile must be a built-in profile name or { toml: \"...\" }")
    })?;
    match (spec.name, spec.toml) {
        (Some(name), None) => Ok(builtin(&name)?),
        (None, Some(text)) => Ok(Profile::from_toml_str(&text)?),
        _ => Err(BindingError::argument(
            "profile must be a built-in profile name or { toml: \"...\" }",
        )),
    }
}

fn role(name: &str) -> Result<Role, BindingError> {
    match name {
        "sign" => Ok(Role::Sign),
        "verify" => Ok(Role::Verify),
        "key-establishment" => Ok(Role::KeyEstablishment),
        other => Err(BindingError::argument(format!(
            "unknown use {:?}; expected \"sign\", \"verify\" or \"key-establishment\"",
            crate::error::truncate(other)
        ))),
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Sign => "sign",
        Role::Verify => "verify",
        Role::KeyEstablishment => "key-establishment",
    }
}

fn reason_code(reason: Reason) -> &'static str {
    match reason {
        Reason::NotListed => "not-listed",
        Reason::WrongKind => "wrong-kind",
        Reason::QuantumVulnerable => "quantum-vulnerable",
        Reason::Deprecated => "deprecated",
        Reason::Disallowed => "disallowed",
        Reason::VerifyOnly => "verify-only",
        Reason::PrehashNotPermitted => "prehash-not-permitted",
        Reason::CompositeNotPermitted => "composite-not-permitted",
        Reason::RsaModulusTooSmall => "rsa-modulus-too-small",
        Reason::TlsVersionTooLow => "tls-version-too-low",
        Reason::NoKeyEstablishmentForVersion => "no-key-establishment-for-version",
    }
}

fn basis_json(basis: &[BasisEntry]) -> Value {
    Value::Array(
        basis
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.id,
                    "source": entry.source,
                    "url": entry.url,
                    "note": entry.note,
                })
            })
            .collect(),
    )
}

fn quantum_label(status: QuantumStatus) -> &'static str {
    match status {
        QuantumStatus::Vulnerable => "vulnerable",
        QuantumStatus::Resistant => "resistant",
        QuantumStatus::Hybrid => "hybrid",
    }
}

/// Decides whether `algorithm` may be used for `use_` (`"sign"`,
/// `"verify"`, `"key-establishment"`) under the profile on `date`
/// (`YYYY-MM-DD`). Returns JSON:
/// `{"profile","algorithm","use","date","decision","permitted","reason",
/// "reasonText","until","quantum","basis","message"}`.
///
/// # Errors
///
/// An unknown profile, algorithm, use or date.
pub fn policy_check(
    profile_json: &str,
    algorithm: &str,
    use_: &str,
    date: &str,
) -> Result<String, BindingError> {
    let profile = load_profile(profile_json)?;
    let role = role(use_)?;
    let as_of = CivilDate::parse(date)?;
    let entry = lookup(algorithm)?;
    let decision = profile.decide_algorithm(entry, role, as_of);
    let until = match &decision {
        Decision::AllowedDeprecated { until, .. } => Some(until.to_string()),
        _ => None,
    };
    let reason = decision.reason();
    Ok(json!({
        "profile": profile.name(),
        "algorithm": entry.name,
        "use": role_name(role),
        "date": as_of.to_string(),
        "decision": decision.label(),
        "permitted": decision.is_permitted(),
        "reason": reason.map(reason_code),
        "reasonText": reason.map(|r| r.to_string()),
        "until": until,
        "quantum": quantum_label(entry.quantum),
        "basis": basis_json(decision.basis()),
        "message": format!("{} for {} under {} on {}: {decision}", entry.name, role_name(role), profile.name(), as_of),
    })
    .to_string())
}

/// The token description, as JSON from the JavaScript wrapper.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenInput {
    payload_bytes: usize,
    transport: String,
    #[serde(default)]
    header_extra_bytes: Option<usize>,
    #[serde(default)]
    cookie_name_bytes: Option<usize>,
    #[serde(default)]
    cookie_attribute_bytes: Option<usize>,
    #[serde(default)]
    dpop_proof_payload_bytes: Option<usize>,
    #[serde(default)]
    request_line_bytes: Option<usize>,
    #[serde(default)]
    other_header_bytes: Option<usize>,
    #[serde(default)]
    rsa_modulus_bits: Option<u32>,
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Error => "error",
    }
}

/// Computes the worst-case size of a token under the profile on `date`
/// and checks it against documented limits (cookies, nginx, Apache,
/// Node.js, proxies, CDNs) and the profile's own `max_token_bytes`.
///
/// # Errors
///
/// An unknown profile or date, malformed input, an unknown transport, or
/// the errors of `check_token` (`ERR_TOKEN_BUDGET`).
pub fn policy_token_budget(
    profile_json: &str,
    token_json: &str,
    date: &str,
) -> Result<String, BindingError> {
    let profile = load_profile(profile_json)?;
    let as_of = CivilDate::parse(date)?;
    let input: TokenInput = serde_json::from_str(token_json)
        .map_err(|error| BindingError::argument(format!("invalid token description: {error}")))?;
    let transport = match input.transport.as_str() {
        "bearer" => Transport::Bearer,
        "dpop" => Transport::Dpop,
        "cookie" => Transport::Cookie {
            name_bytes: input.cookie_name_bytes.unwrap_or(0),
            attribute_bytes: input.cookie_attribute_bytes.unwrap_or(0),
        },
        other => {
            return Err(BindingError::argument(format!(
                "unknown transport {:?}; expected \"bearer\", \"dpop\" or \"cookie\"",
                crate::error::truncate(other)
            )));
        }
    };
    let mut spec = TokenSpec::new(input.payload_bytes, transport)
        .with_header_extra_bytes(input.header_extra_bytes.unwrap_or(0))
        .with_other_request_bytes(
            input.request_line_bytes.unwrap_or(0),
            input.other_header_bytes.unwrap_or(0),
        );
    if let Some(bytes) = input.dpop_proof_payload_bytes {
        spec = spec.with_dpop_proof_payload_bytes(bytes);
    }
    if let Some(bits) = input.rsa_modulus_bits {
        spec = spec.with_rsa_modulus_bits(bits);
    }
    let report = check_token(&profile, &spec, as_of)?;
    let check_json = |check: &latticegate_policy::Check| {
        let source = match &check.source {
            CheckSource::Limit(limit) => json!({ "type": "limit", "id": limit.id }),
            CheckSource::Profile { rule, .. } => json!({ "type": "profile", "rule": rule }),
        };
        json!({
            "component": check.component,
            "severity": severity_label(check.severity),
            "limitBytes": check.limit_bytes,
            "measuredBytes": check.measured_bytes,
            "excessBytes": check.excess_bytes(),
            "algorithm": check.algorithm.name,
            "exceeded": check.exceeded,
            "explanation": check.explanation,
            "url": check.url(),
            "source": source,
        })
    };
    let findings: Vec<Value> = report.findings().into_iter().map(check_json).collect();
    let fits = !report
        .findings()
        .iter()
        .any(|check| check.severity == Severity::Error);
    Ok(json!({
        "profile": report.profile,
        "date": report.as_of.to_string(),
        "fits": fits,
        "worst": report.worst().map(|size| json!({
            "algorithm": size.algorithm.name,
            "tokenBytes": size.token_bytes,
            "proofBytes": size.proof_bytes,
        })),
        "sizes": report.sizes.iter().map(|size| json!({
            "algorithm": size.algorithm.name,
            "tokenBytes": size.token_bytes,
            "proofBytes": size.proof_bytes,
            "headerLines": size.header_lines.iter().map(|(name, bytes)| json!({ "name": name, "valueBytes": bytes })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "findings": findings,
        "checks": report.checks.iter().map(check_json).collect::<Vec<_>>(),
    })
    .to_string())
}

/// A summary of a profile as JSON: name, title, status, revision date,
/// audience, description, the algorithm lists with their transition dates,
/// and the token and TLS rules.
///
/// # Errors
///
/// An unknown or invalid profile.
pub fn policy_profile(profile_json: &str) -> Result<String, BindingError> {
    let profile = load_profile(profile_json)?;
    let transitional = |groups: &[latticegate_policy::profile::TransitionalGroup]| {
        groups
            .iter()
            .map(|group| {
                json!({
                    "algorithms": group.algorithms.iter().map(|a| a.name).collect::<Vec<_>>(),
                    "deprecatedAfter": group.deprecated_after.to_string(),
                    "disallowedAfter": group.disallowed_after.to_string(),
                    "use": match group.usage {
                        TransitionalUse::SignAndVerify => "sign-and-verify",
                        TransitionalUse::VerifyOnly => "verify-only",
                    },
                    "note": group.note,
                })
            })
            .collect::<Vec<_>>()
    };
    let signatures = profile.signatures();
    let key_establishment = profile.key_establishment();
    let tokens = profile.tokens();
    Ok(json!({
        "name": profile.name(),
        "title": profile.title(),
        "status": profile.status().to_string(),
        "revised": profile.revised().to_string(),
        "audience": profile.audience(),
        "description": profile.description(),
        "builtin": profile.is_builtin(),
        "signatures": {
            "allowed": signatures.allowed.iter().map(|e| e.algorithm.name).collect::<Vec<_>>(),
            "default": signatures.default.value.name,
            "transitional": transitional(&signatures.transitional),
        },
        "keyEstablishment": {
            "allowed": key_establishment.allowed.iter().map(|e| e.algorithm.name).collect::<Vec<_>>(),
            "transitional": transitional(&key_establishment.transitional),
        },
        "tokens": {
            "maxTokenBytes": tokens.max_token_bytes.value,
            "cookie": tokens.cookie.value.to_string(),
            "maxLifetimeSeconds": tokens.max_lifetime_seconds.as_ref().map(|rule| rule.value),
        },
        "tls": { "minVersion": profile.tls().min_version.value.to_string() },
    })
    .to_string())
}

/// The names of the built-in profiles.
#[must_use]
pub fn policy_profile_names() -> Vec<&'static str> {
    BUILTIN_NAMES.to_vec()
}
