//! Property-style checks of the intent behind the built-in profiles, over
//! many dates, every registry algorithm and every role.

#![allow(missing_docs)]

mod common;

use common::date;
use latticegate_policy::registry::{self, Curve, QuantumStatus};
use latticegate_policy::{CivilDate, Profile, Role, builtin, builtins, compare};

/// Every 30 days from 2026 to 2041, the boundary dates and their
/// neighbours, and the ends of the supported range.
fn sample_dates() -> Vec<CivilDate> {
    let mut dates = vec![CivilDate::MIN, CivilDate::MAX];
    let mut d = date("2026-01-01");
    while d < date("2041-01-01") {
        dates.push(d);
        d = CivilDate::from_days_since_unix_epoch(d.days_since_unix_epoch() + 30).unwrap();
    }
    for boundary in ["2026-12-31", "2030-12-31", "2031-12-31", "2035-12-31"] {
        let b = date(boundary);
        dates.extend([b.previous_day().unwrap(), b, b.next_day().unwrap()]);
    }
    dates
}

fn for_all(
    profile: &Profile,
    mut check: impl FnMut(&'static registry::Algorithm, Role, CivilDate, bool),
) {
    for as_of in sample_dates() {
        for algorithm in registry::all() {
            for role in Role::ALL {
                let permitted = profile
                    .decide_algorithm(algorithm, role, as_of)
                    .is_permitted();
                check(algorithm, role, as_of, permitted);
            }
        }
    }
}

#[test]
fn cnsa2_profiles_never_allow_x25519_p256_eddsa_prehash_or_composite() {
    for name in ["cnsa2-strict", "cnsa2-transitional"] {
        let profile = builtin(name).unwrap();
        for_all(&profile, |algorithm, role, as_of, permitted| {
            if !permitted {
                return;
            }
            let at = format!("{name} permits {} for {role} on {as_of}", algorithm.name);
            assert!(
                !matches!(
                    algorithm.curve,
                    Some(Curve::X25519 | Curve::P256 | Curve::Ed25519 | Curve::Ed448)
                ),
                "{at}: curve not approved in CNSA 2.0 or 1.0"
            );
            assert!(!algorithm.prehash, "{at}: pre-hash");
            assert!(!algorithm.composite, "{at}: composite");
            if algorithm.quantum != QuantumStatus::Vulnerable {
                assert!(
                    algorithm.nist_category == Some(5) || algorithm.name == "SecP384r1MLKEM1024",
                    "{at}: below category 5"
                );
            }
        });
        assert!(!profile.signatures().prehash.value);
        assert!(!profile.signatures().composite.value);
    }
}

#[test]
fn cnsa2_strict_allows_only_ml_kem_1024_and_ml_dsa_87_at_any_date() {
    let profile = builtin("cnsa2-strict").unwrap();
    for_all(&profile, |algorithm, role, as_of, permitted| {
        let expected = matches!(
            (algorithm.name, role),
            ("MLKEM1024" | "ML-KEM-1024", Role::KeyEstablishment)
                | ("ML-DSA-87", Role::Verify | Role::Sign)
        );
        assert_eq!(permitted, expected, "{} {role} {as_of}", algorithm.name);
    });
    assert_eq!(
        profile.tls().min_version.value,
        latticegate_policy::TlsVersion::Tls13
    );
}

#[test]
fn cnsa2_transitional_tolerates_classical_only_until_the_cnsa_dates() {
    let profile = builtin("cnsa2-transitional").unwrap();
    for_all(&profile, |algorithm, role, as_of, permitted| {
        if permitted && algorithm.quantum == QuantumStatus::Vulnerable {
            assert!(
                as_of <= date("2031-12-31"),
                "{} {role} {as_of}",
                algorithm.name
            );
            assert!(
                matches!(algorithm.curve, Some(Curve::P384) | None),
                "{}",
                algorithm.name
            );
        }
    });
    let rsa = profile.signatures().rsa_min_modulus_bits.as_ref().unwrap();
    assert_eq!(rsa.value, 3072);
}

#[test]
fn nothing_quantum_vulnerable_is_permitted_after_2035_by_any_profile() {
    for profile in builtins().unwrap() {
        for algorithm in registry::all()
            .iter()
            .filter(|a| a.quantum == QuantumStatus::Vulnerable)
        {
            for role in Role::ALL {
                for as_of in [date("2036-01-01"), CivilDate::MAX] {
                    assert!(
                        profile.decide_algorithm(algorithm, role, as_of).is_denied(),
                        "{} {} {role} {as_of}",
                        profile.name(),
                        algorithm.name
                    );
                }
            }
        }
    }
}

#[test]
fn pq_web_and_eu_hybrid_key_establishment_is_never_classical() {
    for name in ["pq-web", "eu-hybrid"] {
        let profile = builtin(name).unwrap();
        for_all(&profile, |algorithm, role, as_of, permitted| {
            if role == Role::KeyEstablishment && permitted {
                assert_ne!(
                    algorithm.quantum,
                    QuantumStatus::Vulnerable,
                    "{name} {} {as_of}",
                    algorithm.name
                );
            }
        });
    }
    // pq-web: nothing classical at all, for any role.
    let profile = builtin("pq-web").unwrap();
    for_all(&profile, |algorithm, role, as_of, permitted| {
        if permitted {
            assert_ne!(
                algorithm.quantum,
                QuantumStatus::Vulnerable,
                "{} {role} {as_of}",
                algorithm.name
            );
        }
    });
}

#[test]
fn eu_hybrid_key_establishment_is_hybrid_only_with_ml_kem_768_or_more() {
    let profile = builtin("eu-hybrid").unwrap();
    for_all(&profile, |algorithm, role, as_of, permitted| {
        if role == Role::KeyEstablishment && permitted {
            assert_eq!(
                algorithm.quantum,
                QuantumStatus::Hybrid,
                "{} {as_of}",
                algorithm.name
            );
            assert_ne!(algorithm.name, "MLKEM512");
        }
        if role != Role::KeyEstablishment
            && permitted
            && algorithm.quantum == QuantumStatus::Resistant
        {
            assert!(
                algorithm.nist_category >= Some(3),
                "{} {as_of}",
                algorithm.name
            );
        }
    });
}

#[test]
fn compat_never_denies_what_pq_web_allows() {
    let pq_web = builtin("pq-web").unwrap();
    let compat = builtin("compat").unwrap();
    for as_of in sample_dates() {
        let report = compare(&pq_web, &compat, as_of);
        assert!(
            report.newly_denied.is_empty(),
            "{as_of}: {:?}",
            report.newly_denied
        );
    }
}

#[test]
fn a_denied_vulnerable_algorithm_never_comes_back_later() {
    for profile in builtins().unwrap() {
        for algorithm in registry::all()
            .iter()
            .filter(|a| a.quantum == QuantumStatus::Vulnerable)
        {
            for role in Role::ALL {
                let mut denied_since: Option<CivilDate> = None;
                let mut dates = sample_dates();
                dates.sort();
                for as_of in dates {
                    let permitted = profile
                        .decide_algorithm(algorithm, role, as_of)
                        .is_permitted();
                    if let Some(since) = denied_since {
                        assert!(
                            !permitted,
                            "{} {} {role}: denied on {since} but permitted on {as_of}",
                            profile.name(),
                            algorithm.name
                        );
                    } else if !permitted && as_of > date("2026-12-04") {
                        denied_since = Some(as_of);
                    }
                }
            }
        }
    }
}

#[test]
fn every_permitted_decision_cites_a_source() {
    for profile in builtins().unwrap() {
        for_all(&profile, |algorithm, role, as_of, permitted| {
            if permitted {
                let decision = profile.decide_algorithm(algorithm, role, as_of);
                assert!(
                    !decision.basis().is_empty(),
                    "{} {} {role} {as_of}",
                    profile.name(),
                    algorithm.name
                );
            }
        });
    }
}

/// The undated RSA check and the dated TLS check also answer with a
/// citation, whatever they decide.
#[test]
fn rsa_and_tls_checks_always_cite_a_source() {
    use latticegate_policy::TlsVersion;
    for profile in builtins().unwrap() {
        for bits in [0, 512, 2047, 2048, 3000, 3072, 4096, u32::MAX] {
            let decision = profile.check_rsa_modulus(bits);
            assert!(
                !decision.basis().is_empty(),
                "{} rsa {bits}: {decision}",
                profile.name()
            );
        }
        for as_of in sample_dates() {
            for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
                let decision = profile.check_tls_version(version, as_of);
                assert!(
                    !decision.basis().is_empty(),
                    "{} {version} {as_of}: {decision}",
                    profile.name()
                );
            }
        }
    }
}

#[test]
fn descriptions_say_what_the_profile_is_not() {
    for profile in builtins().unwrap() {
        assert!(
            profile.description().contains("What this profile is NOT"),
            "{} must say plainly what it is not",
            profile.name()
        );
        let lower = profile.description().to_lowercase();
        for claim in [
            "is compliant",
            "makes it compliant",
            "achieves compliance",
            "ensures compliance",
            "is approved",
            "is certified",
        ] {
            assert!(!lower.contains(claim), "{}: {claim:?}", profile.name());
        }
    }
    let strict = builtin("cnsa2-strict").unwrap();
    assert!(
        strict
            .description()
            .contains("shall not be used for advertising")
    );
    let transitional = builtin("cnsa2-transitional").unwrap();
    assert!(
        transitional
            .description()
            .contains("it is not itself \"CNSA 2.0")
    );
    let eu = builtin("eu-hybrid").unwrap();
    assert!(
        eu.description()
            .contains("does not implement composite signatures")
    );
    assert_eq!(eu.status(), latticegate_policy::Status::Experimental);
    let nist = builtin("nist-default").unwrap();
    assert_eq!(nist.status(), latticegate_policy::Status::Provisional);
    assert!(nist.description().contains("more aggressive"));
}
