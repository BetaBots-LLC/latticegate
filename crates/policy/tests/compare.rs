//! Migration planning: what moving from one profile to another would change.

#![allow(missing_docs)]

mod common;

use common::date;
use latticegate_policy::{Role, TlsVersion, builtin, compare};

#[test]
fn compat_to_pq_web_breaks_classical_clients() {
    let compat = builtin("compat").unwrap();
    let pq_web = builtin("pq-web").unwrap();
    let report = compare(&compat, &pq_web, date("2026-12-04"));
    assert!(report.breaks_anything());
    let denied: Vec<(&str, Role)> = report
        .newly_denied
        .iter()
        .map(|c| (c.algorithm.name, c.role))
        .collect();
    for expected in [
        ("ES256", Role::Verify),
        ("ES256", Role::Sign),
        ("RS256", Role::Verify),
        ("x25519", Role::KeyEstablishment),
    ] {
        assert!(denied.contains(&expected), "{expected:?} in {denied:?}");
    }
    assert!(denied.iter().all(|(name, _)| !name.starts_with("ML-")));
    assert_eq!(
        report.tls_min_raised,
        Some((TlsVersion::Tls12, TlsVersion::Tls13))
    );
    assert!(report.cookie_tightened);
    assert!(report.newly_permitted.is_empty());
}

#[test]
fn pq_web_to_compat_breaks_nothing() {
    let report = compare(
        &builtin("pq-web").unwrap(),
        &builtin("compat").unwrap(),
        date("2026-12-04"),
    );
    assert!(!report.breaks_anything(), "{report:?}");
    assert!(!report.newly_permitted.is_empty());
}

#[test]
fn nist_default_to_cnsa2_strict() {
    let report = compare(
        &builtin("nist-default").unwrap(),
        &builtin("cnsa2-strict").unwrap(),
        date("2026-12-04"),
    );
    let denied: Vec<&str> = report
        .newly_denied
        .iter()
        .map(|c| c.algorithm.name)
        .collect();
    for name in [
        "X25519MLKEM768",
        "ML-DSA-65",
        "ML-DSA-44",
        "ML-KEM-768",
        "ES256",
    ] {
        assert!(denied.contains(&name), "{name}");
    }
    assert!(!denied.contains(&"ML-DSA-87"));
    assert!(!denied.contains(&"MLKEM1024"));
    // Each change carries both decisions, so a tool can cite the reason.
    let change = report
        .newly_denied
        .iter()
        .find(|c| c.algorithm.name == "X25519MLKEM768")
        .unwrap();
    assert!(change.before.is_permitted() && change.after.is_denied());
    assert!(!change.after.basis().is_empty());
}

#[test]
fn deprecation_shows_up_over_time() {
    // Same profile, compared with itself across the deprecation boundary,
    // via two dates: before 2031 nothing is deprecated, after it the
    // classical algorithms are.
    let nist = builtin("nist-default").unwrap();
    let before = nist.accepted_for_verification(date("2030-12-31"));
    let after = nist.accepted_for_verification(date("2031-01-01"));
    assert_eq!(before.len(), after.len());
    // Deprecated algorithms sort after allowed ones.
    assert_eq!(after[0].name, "ML-DSA-65");
    let es256 = after.iter().position(|a| a.name == "ES256").unwrap();
    let mldsa = after.iter().position(|a| a.name == "ML-DSA-44").unwrap();
    assert!(mldsa < es256);
}

#[test]
fn rsa_minimum_raise_is_reported() {
    let report = compare(
        &builtin("nist-default").unwrap(),
        &builtin("cnsa2-transitional").unwrap(),
        date("2026-12-04"),
    );
    assert_eq!(report.rsa_min_raised, Some((Some(2048), 3072)));
}

fn es256_dates(deprecated_after: &str, disallowed_after: &str) -> latticegate_policy::Profile {
    latticegate_policy::Profile::from_toml_str(&common::variant(
        "algorithms = [\"ES256\"]\nuse = \"verify-only\"\ndeprecated_after = \"2030-12-31\"\ndisallowed_after = \"2035-12-31\"",
        &format!(
            "algorithms = [\"ES256\"]\nuse = \"verify-only\"\ndeprecated_after = \"{deprecated_after}\"\ndisallowed_after = \"{disallowed_after}\""
        ),
    ))
    .unwrap()
}

fn fixture() -> latticegate_policy::Profile {
    latticegate_policy::Profile::from_toml_str(common::VALID).unwrap()
}

/// Both profiles accept ES256 today, but the target rejects it in eight
/// weeks: the move breaks ES256 clients later, so it must be reported.
#[test]
fn an_earlier_sunset_is_reported_and_breaks() {
    let report = compare(
        &fixture(),
        &es256_dates("2027-01-31", "2027-01-31"),
        date("2026-12-04"),
    );
    assert!(report.newly_denied.is_empty());
    assert!(report.breaks_anything(), "{report:?}");
    let [change] = report.sunset_earlier.as_slice() else {
        panic!("{report:?}");
    };
    assert_eq!(
        (change.algorithm.name, change.role),
        ("ES256", Role::Verify)
    );
    assert_eq!(change.before.disallowed_after, Some(date("2035-12-31")));
    assert_eq!(change.after.disallowed_after, Some(date("2027-01-31")));
    assert!(!change.after_decision.basis().is_empty());
}

/// Both deprecated on the date, but the target's deadline is years earlier.
#[test]
fn a_shortened_deprecation_window_is_reported() {
    let report = compare(
        &fixture(),
        &es256_dates("2030-12-31", "2031-01-31"),
        date("2031-01-10"),
    );
    assert!(report.breaks_anything(), "{report:?}");
    assert_eq!(report.sunset_earlier.len(), 1, "{report:?}");
    assert!(report.newly_deprecated.is_empty());
}

/// An earlier warning date, with the same rejection date, is reported but
/// breaks nothing.
#[test]
fn an_earlier_deprecation_is_reported_without_breaking() {
    let report = compare(
        &fixture(),
        &es256_dates("2028-12-31", "2035-12-31"),
        date("2026-12-04"),
    );
    assert!(!report.breaks_anything(), "{report:?}");
    assert_eq!(report.deprecation_earlier.len(), 1, "{report:?}");
    assert!(report.sunset_earlier.is_empty());
    // Once the target already warns, the change is a newly_deprecated one.
    let later = compare(
        &fixture(),
        &es256_dates("2028-12-31", "2035-12-31"),
        date("2029-06-01"),
    );
    assert!(later.deprecation_earlier.is_empty());
    assert_eq!(later.newly_deprecated.len(), 1, "{later:?}");
}

/// A built-in example: compat tolerates ES384 until 2035, cnsa2-transitional
/// until 2031.
#[test]
fn compat_to_cnsa2_transitional_moves_es384_earlier() {
    let report = compare(
        &builtin("compat").unwrap(),
        &builtin("cnsa2-transitional").unwrap(),
        date("2031-06-01"),
    );
    let es384: Vec<_> = report
        .sunset_earlier
        .iter()
        .filter(|c| c.algorithm.name == "ES384")
        .collect();
    assert_eq!(es384.len(), 2, "verify and sign: {report:?}");
    assert!(es384.iter().all(|c| {
        c.before.disallowed_after == Some(date("2035-12-31"))
            && c.after.disallowed_after == Some(date("2031-12-31"))
    }));
}

/// The schedule of an allowed algorithm has no dates; a verify-only
/// algorithm has no schedule for signing.
#[test]
fn schedules_of_allowed_and_verify_only_algorithms() {
    let base = fixture();
    assert!(
        base.schedule(latticegate_policy::lookup("ML-DSA-65").unwrap(), Role::Sign)
            .is_some_and(|s| s.disallowed_after.is_none())
    );
    assert!(
        base.schedule(latticegate_policy::lookup("ES256").unwrap(), Role::Sign)
            .is_none(),
        "verify-only: never permitted for signing"
    );
}

#[test]
fn a_shorter_token_lifetime_is_reported() {
    let cookie = "cookie = { value = \"opaque-only\", basis = [\"src\"] }";
    let with_lifetime = |seconds: u64| {
        latticegate_policy::Profile::from_toml_str(&common::variant(
            cookie,
            &format!("{cookie}\nmax_lifetime_seconds = {{ value = {seconds}, basis = [\"src\"] }}"),
        ))
        .unwrap()
    };
    let today = date("2026-12-04");
    let report = compare(&with_lifetime(86_400), &with_lifetime(300), today);
    assert_eq!(report.max_lifetime_reduced, Some((Some(86_400), 300)));
    assert!(report.breaks_anything());
    let report = compare(&fixture(), &with_lifetime(300), today);
    assert_eq!(report.max_lifetime_reduced, Some((None, 300)));
    let report = compare(&with_lifetime(300), &with_lifetime(86_400), today);
    assert_eq!(report.max_lifetime_reduced, None);
    assert!(!report.breaks_anything());
}
