//! `latticegate doctor`: will these tokens fit through the infrastructure?
//!
//! With a profile, this is `latticegate_policy::check_token`. With `--alg`,
//! the same measurements are made for one algorithm against the same limits
//! table, without the profile's own rules (the policy crate has no
//! single-algorithm entry point; `tests/policy_doctor.rs` checks that both paths
//! agree for a profile with a single JOSE algorithm).

use std::fmt::Write as _;

use latticegate_policy::size::{self, CheckSource, Scope, Severity, TokenSpec, Transport};
use latticegate_policy::{CivilDate, Kind};
use serde_json::{Value, json};

use crate::cli::{DoctorArgs, TransportArg};
use crate::cmd::{jwt, profile};
use crate::error::{CliError, Exit, unknown_algorithm};
use crate::files::Location;
use crate::output::Report;
use crate::time::{now, parse_date};

/// The claims size assumed when none is given: the OIDC-style payload of
/// the project's research (docs/profiles.md, "Token size budgets").
pub(crate) const ASSUMED_CLAIMS_BYTES: usize = 369;

/// Header members besides `alg` that `jwt sign` writes:
/// `,"kid":"<kid>","typ":"JWT"`.
pub(crate) const fn header_extra_bytes(kid_len: usize) -> usize {
    r#","kid":"""#.len().saturating_add(kid_len).saturating_add(r#","typ":"JWT""#.len())
}

/// One measured size, for one algorithm.
pub(crate) struct Size {
    algorithm: &'static str,
    token_bytes: usize,
    proof_bytes: Option<usize>,
    header_lines: Vec<(&'static str, usize)>,
}

/// One limit checked against the worst case.
pub(crate) struct Checked {
    id: String,
    component: String,
    severity: Severity,
    limit_bytes: Option<usize>,
    measured_bytes: usize,
    algorithm: &'static str,
    exceeded: bool,
    explanation: String,
    source: String,
    url: Option<String>,
}

const fn header_line_len(name: &str, value: usize) -> usize {
    name.len()
        .saturating_add(2)
        .saturating_add(value)
        .saturating_add(2)
}

fn header_total(size: &Size) -> usize {
    size.header_lines
        .iter()
        .map(|(name, value)| header_line_len(name, *value))
        .fold(0, usize::saturating_add)
}

/// The same measurement `latticegate_policy::size::check_token` makes.
fn measure(scope: Scope, size: &Size, spec: &TokenSpec) -> Option<usize> {
    match scope {
        Scope::Cookie => match spec.transport {
            Transport::Cookie {
                name_bytes,
                attribute_bytes,
            } => Some(
                name_bytes
                    .saturating_add(1)
                    .saturating_add(size.token_bytes)
                    .saturating_add(attribute_bytes),
            ),
            _ => None,
        },
        Scope::HeaderField => size
            .header_lines
            .iter()
            .map(|(n, v)| header_line_len(n, *v))
            .max(),
        Scope::RequestHeaders => Some(header_total(size).saturating_add(spec.other_header_bytes)),
        Scope::RequestLineAndHeaders => Some(
            spec.request_line_bytes
                .saturating_add(header_total(size))
                .saturating_add(spec.other_header_bytes),
        ),
        Scope::HpackEntry => size
            .header_lines
            .iter()
            .map(|(n, v)| n.len().saturating_add(*v).saturating_add(32))
            .max(),
    }
}

/// The limit checks of the policy crate, in this command's form.
fn map_checks(checks: Vec<size::Check>) -> Vec<Checked> {
    checks
        .into_iter()
        .map(|c| {
            let (id, source, url) = match &c.source {
                CheckSource::Limit(limit) => (
                    limit.id.clone(),
                    limit.source.clone(),
                    Some(limit.url.clone()),
                ),
                CheckSource::Profile { rule, basis } => (
                    format!("profile:{rule}"),
                    basis
                        .iter()
                        .map(|b| b.source.as_str())
                        .collect::<Vec<_>>()
                        .join("; "),
                    basis.first().map(|b| b.url.clone()),
                ),
            };
            Checked {
                id,
                component: c.component,
                severity: c.severity,
                limit_bytes: c.limit_bytes,
                measured_bytes: c.measured_bytes,
                algorithm: c.algorithm.name,
                exceeded: c.exceeded,
                explanation: c.explanation,
                source,
                url,
            }
        })
        .collect()
}

/// Why a detached-only algorithm (SLH-DSA) is no token algorithm.
pub(crate) const DETACHED_ONLY: &str = "for detached signatures only (files, releases, firmware, \
     documents): no JWS or JWK identifier is registered for SLH-DSA, so latticegate signs no token \
     with it";

/// What an SLH-DSA signature would cost as a token, which it never is:
/// `latticegate_policy::size::check_detached`.
pub(crate) fn detached(
    algorithm: &'static latticegate_policy::Algorithm,
    spec: &TokenSpec,
) -> Result<(size::DetachedReport, Vec<Size>, Vec<Checked>), CliError> {
    let report = size::check_detached(algorithm, spec).map_err(|e| {
        CliError::usage(e.to_string()).hint(
            "SLH-DSA has no JWK, so there is no DPoP proof to measure; use --transport bearer or \
             cookie",
        )
    })?;
    let sizes = vec![Size {
        algorithm: algorithm.name,
        token_bytes: report.as_token.token_bytes,
        proof_bytes: report.as_token.proof_bytes,
        header_lines: report.as_token.header_lines.clone(),
    }];
    let checks = map_checks(report.checks.clone());
    Ok((report, sizes, checks))
}

fn single_algorithm(name: &str, spec: &TokenSpec) -> Result<(Vec<Size>, Vec<Checked>), CliError> {
    let algorithm = latticegate_policy::lookup(name).map_err(|e| {
        unknown_algorithm(
            &e,
            "doctor measures JOSE signature algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87, ES256, \
             RS256 ...",
        )
    })?;
    if algorithm.kind != Kind::Signature {
        return Err(CliError::usage(format!(
            "{} is a key-establishment algorithm; tokens are signed",
            algorithm.name
        )));
    }
    let not_jose = |e: size::SizeError| CliError::usage(e.to_string());
    if !(size::RFC7518_MIN_RSA_MODULUS_BITS..=size::MAX_RSA_MODULUS_BITS)
        .contains(&spec.rsa_modulus_bits)
    {
        return Err(CliError::usage(format!(
            "--rsa-bits must be between {} and {}",
            size::RFC7518_MIN_RSA_MODULUS_BITS,
            size::MAX_RSA_MODULUS_BITS
        )));
    }
    let token = size::jwt_len(
        algorithm,
        spec.payload_bytes,
        spec.header_extra_bytes,
        spec.rsa_modulus_bits,
    )
    .map_err(not_jose)?;
    let (proof, header_lines) = match spec.transport {
        Transport::Bearer => (
            None,
            vec![("Authorization", "Bearer ".len().saturating_add(token))],
        ),
        Transport::Dpop => {
            let proof = size::dpop_proof_len(
                algorithm,
                spec.dpop_proof_payload_bytes,
                spec.rsa_modulus_bits,
            )
            .map_err(not_jose)?;
            (
                Some(proof),
                vec![
                    ("Authorization", "DPoP ".len().saturating_add(token)),
                    ("DPoP", proof),
                ],
            )
        }
        Transport::Cookie { name_bytes, .. } => (
            None,
            vec![("Cookie", name_bytes.saturating_add(1).saturating_add(token))],
        ),
    };
    let measured = Size {
        algorithm: algorithm.name,
        token_bytes: token,
        proof_bytes: proof,
        header_lines,
    };
    // The arithmetic saturates; a saturated size is an overflow, refused as
    // `check_token` refuses it on the profile path.
    let all_scopes = [
        Scope::Cookie,
        Scope::HeaderField,
        Scope::RequestHeaders,
        Scope::RequestLineAndHeaders,
        Scope::HpackEntry,
    ];
    if measured.token_bytes == usize::MAX
        || measured.proof_bytes == Some(usize::MAX)
        || header_total(&measured) == usize::MAX
        || all_scopes
            .into_iter()
            .any(|scope| measure(scope, &measured, spec) == Some(usize::MAX))
    {
        return Err(CliError::usage(size::SizeError::TooLarge.to_string()).hint(
            "check --claims-bytes, --kid-len, --other-headers-bytes and --request-line-bytes",
        ));
    }
    let limits = size::limits().map_err(|e| CliError::system("internal", e.to_string()))?;
    let mut checks = Vec::new();
    for limit in limits {
        let Some(bytes) = measure(limit.scope, &measured, spec) else {
            continue;
        };
        let exceeded = bytes > limit.bytes;
        checks.push(Checked {
            id: limit.id.clone(),
            component: limit.component.clone(),
            severity: limit.severity,
            limit_bytes: Some(limit.bytes),
            measured_bytes: bytes,
            algorithm: algorithm.name,
            exceeded,
            explanation: if exceeded {
                format!(
                    "{bytes} bytes with {} exceeds {} by {} bytes: {}",
                    algorithm.name,
                    limit.bytes,
                    bytes - limit.bytes,
                    limit.on_exceed
                )
            } else {
                format!(
                    "{bytes} bytes with {} is within {}",
                    algorithm.name, limit.bytes
                )
            },
            source: limit.source.clone(),
            url: Some(limit.url.clone()),
        });
    }
    Ok((vec![measured], checks))
}

fn with_profile(
    name: &str,
    spec: &TokenSpec,
    date: CivilDate,
) -> Result<(Vec<Size>, Vec<Checked>), CliError> {
    let p = profile(name)?;
    let report = size::check_token(&p, spec, date).map_err(|e| CliError::usage(e.to_string()))?;
    let sizes = report
        .sizes
        .iter()
        .map(|s| Size {
            algorithm: s.algorithm.name,
            token_bytes: s.token_bytes,
            proof_bytes: s.proof_bytes,
            header_lines: s.header_lines.clone(),
        })
        .collect();
    Ok((sizes, map_checks(report.checks)))
}

const fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Error => "error",
    }
}

pub(crate) fn run(args: &DoctorArgs) -> Result<Report, CliError> {
    let date = parse_date(args.date.as_deref())?;
    let (claims_bytes, claims_source) = match (&args.claims, args.claims_bytes) {
        (Some(path), _) => {
            let location = Location::parse(path);
            let (claims, _) = jwt::prepare_claims(jwt::read_claims(&location)?, None, now())?;
            let bytes = serde_json::to_vec(&claims)
                .map_err(|e| CliError::input("invalid-claims", e.to_string()))?;
            (
                bytes.len(),
                format!(
                    "{} (with iat and exp as `jwt sign` adds them)",
                    location.describe("standard input")
                ),
            )
        }
        (None, Some(bytes)) => (
            usize::try_from(bytes).unwrap_or(usize::MAX),
            "--claims-bytes".to_owned(),
        ),
        (None, None) => (
            ASSUMED_CLAIMS_BYTES,
            "assumed: an OIDC-style claims set; describe yours with --claims or --claims-bytes"
                .to_owned(),
        ),
    };
    let transport = match args.transport {
        TransportArg::Bearer => Transport::Bearer,
        TransportArg::Dpop => Transport::Dpop,
        TransportArg::Cookie => Transport::Cookie {
            name_bytes: args.cookie_name.len(),
            attribute_bytes: args.cookie_attributes.len(),
        },
    };
    let header_extra = header_extra_bytes(args.kid_len);
    let spec = TokenSpec::new(claims_bytes, transport)
        .with_header_extra_bytes(header_extra)
        .with_other_request_bytes(args.request_line_bytes, args.other_headers_bytes)
        .with_rsa_modulus_bits(args.rsa_bits);
    let profile_name = match (&args.alg, &args.profile) {
        (Some(_), _) => None,
        (None, Some(name)) => Some(name.clone()),
        (None, None) => Some("pq-web".to_owned()),
    };
    // SLH-DSA: what its signature would cost as a token, which it never is.
    let detached_algorithm = args
        .alg
        .as_deref()
        .and_then(|name| latticegate_policy::lookup(name).ok())
        .filter(|a| a.is_detached_only());
    let mut detached_report = None;
    let (sizes, checks) = match (&args.alg, detached_algorithm) {
        (Some(_), Some(algorithm)) => {
            let (report, sizes, checks) = detached(algorithm, &spec)?;
            detached_report = Some(report);
            (sizes, checks)
        }
        (Some(alg), None) => single_algorithm(alg, &spec)?,
        (None, _) => with_profile(profile_name.as_deref().unwrap_or("pq-web"), &spec, date)?,
    };

    let errors = checks
        .iter()
        .filter(|c| c.exceeded && c.severity == Severity::Error)
        .count();
    let infos = checks
        .iter()
        .filter(|c| c.exceeded && c.severity == Severity::Info)
        .count();
    let transport_name = match args.transport {
        TransportArg::Bearer => "Authorization: Bearer",
        TransportArg::Cookie => "cookie",
        TransportArg::Dpop => "Authorization: DPoP + DPoP proof",
    };

    let mut h = String::new();
    let scope = match (&args.alg, &profile_name) {
        (Some(alg), _) => format!("algorithm {alg}"),
        (None, Some(name)) => format!("profile {name} on {date}"),
        (None, None) => String::new(),
    };
    let _ = writeln!(h, "Token size check: {scope}, sent as {transport_name}");
    if let Some(report) = &detached_report {
        let _ = writeln!(
            h,
            "{} is {DETACHED_ONLY}.\nIts signature is {} bytes and its public key {} bytes \
             (FIPS 205, Table 2). The sizes below are for a hypothetical compact JWS with \
             \"alg\":\"{}\", to show why.",
            report.algorithm.name,
            report.signature_bytes,
            report.public_key_bytes,
            report.algorithm.name
        );
    }
    let _ = writeln!(h, "claims: {claims_bytes} bytes ({claims_source})");
    let _ = writeln!(
        h,
        "header: {{\"alg\",\"kid\",\"typ\":\"JWT\"}} with a {}-character kid\n",
        args.kid_len
    );
    let _ = writeln!(h, "Sizes, largest first:");
    for s in &sizes {
        let _ = write!(h, "  {:<12} token {:>6} bytes", s.algorithm, s.token_bytes);
        if let Some(proof) = s.proof_bytes {
            let _ = write!(h, ", DPoP proof {proof:>6} bytes");
        }
        let _ = writeln!(h);
    }
    let width = checks
        .iter()
        .map(|c| c.component.chars().count())
        .max()
        .unwrap_or(0);
    let _ = writeln!(h, "\nLimits:");
    for c in &checks {
        let status = match (c.exceeded, c.severity) {
            (false, _) => "ok      ",
            (true, Severity::Error) => "EXCEEDED",
            (true, Severity::Info) => "note    ",
        };
        let numbers = match c.limit_bytes {
            Some(limit) if c.exceeded => format!("{} > {limit} bytes", c.measured_bytes),
            Some(limit) => format!("{} <= {limit} bytes", c.measured_bytes),
            None => String::new(),
        };
        let _ = writeln!(h, "  {status}  {:<width$}  {numbers}", c.component);
        if c.exceeded {
            let _ = writeln!(h, "            {}", c.explanation);
            let _ = writeln!(
                h,
                "            source: {}{}",
                c.source,
                c.url
                    .as_ref()
                    .map(|u| format!(" <{u}>"))
                    .unwrap_or_default()
            );
        }
    }
    let _ = writeln!(h);
    if let Some(report) = &detached_report {
        let _ = writeln!(
            h,
            "Result: {} is not a token algorithm{}. Sign files with `latticegate sign` and verify \
             with `latticegate verify`; use ML-DSA for tokens.",
            report.algorithm.name,
            if errors == 0 {
                String::new()
            } else {
                format!("; as one it would exceed {errors} limit(s) that reject requests")
            }
        );
    } else if errors == 0 {
        let _ = writeln!(
            h,
            "Result: fits. The worst case is within every limit that rejects requests."
        );
    } else {
        let _ = writeln!(
            h,
            "Result: DOES NOT FIT. {errors} limit(s) exceeded. Keep large tokens out of cookies (use an \
             opaque session reference), raise the server limits shown, or use a smaller parameter set."
        );
    }
    if infos > 0 {
        let _ = writeln!(
            h,
            "{infos} informational limit(s) exceeded (slower, not rejected)."
        );
    }

    let json = json!({
        "profile": profile_name,
        "algorithm": args.alg,
        "date": date.to_string(),
        "transport": match args.transport {
            TransportArg::Bearer => "bearer",
            TransportArg::Cookie => "cookie",
            TransportArg::Dpop => "dpop",
        },
        "claims_bytes": claims_bytes,
        "claims_source": claims_source,
        "header_extra_bytes": header_extra,
        "sizes": sizes.iter().map(|s| json!({
            "algorithm": s.algorithm,
            "token_bytes": s.token_bytes,
            "proof_bytes": s.proof_bytes,
            "header_lines": s.header_lines.iter().map(|(name, value)| json!({"name": name, "value_bytes": value})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "worst_case": sizes.first().map(|s| json!({"algorithm": s.algorithm, "token_bytes": s.token_bytes})),
        "checks": checks.iter().map(|c| json!({
            "id": c.id,
            "component": c.component,
            "severity": severity_name(c.severity),
            "limit_bytes": c.limit_bytes,
            "measured_bytes": c.measured_bytes,
            "excess_bytes": c.limit_bytes.map(|l| c.measured_bytes.saturating_sub(l)),
            "algorithm": c.algorithm,
            "exceeded": c.exceeded,
            "explanation": c.explanation,
            "source": c.source,
            "url": c.url,
        })).collect::<Vec<Value>>(),
        "exceeded_errors": errors,
        "exceeded_info": infos,
        // JSON schema 1 has no member for the explanation: `sizes` and
        // `checks` hold the hypothetical token, and `fits` is false.
        "fits": errors == 0 && detached_report.is_none(),
    });
    // An SLH-DSA algorithm is never a fitting token algorithm.
    let exit = if errors == 0 && detached_report.is_none() {
        Exit::Success
    } else {
        Exit::Negative
    };
    Ok(Report::new(h, json).exit(exit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_extra_matches_what_jwt_sign_writes() {
        // {"alg":"ML-DSA-65","kid":"<43>","typ":"JWT"} minus {"alg":"ML-DSA-65"}
        let kid = "k".repeat(43);
        let full = format!(r#"{{"alg":"ML-DSA-65","kid":"{kid}","typ":"JWT"}}"#);
        let base = r#"{"alg":"ML-DSA-65"}"#;
        assert_eq!(header_extra_bytes(43), full.len() - base.len());
    }
}
