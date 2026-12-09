//! Pins the decision for every (built-in profile, registry algorithm, role)
//! on the revision date and on the day before and after every date boundary
//! any built-in profile uses.
//!
//! The expectations below are written out by hand from the sources cited in
//! each profile; they are deliberately not derived from the profile files, so
//! that an accidental edit to a file fails here.

#![allow(missing_docs, clippy::too_many_lines)]

mod common;

use common::date;
use latticegate_policy::registry::{self, Algorithm, Kind, QuantumStatus};
use latticegate_policy::{CivilDate, Decision, Reason, Role, builtin};

use latticegate_policy::profile::TransitionalUse as Use;

struct Transitional {
    algorithms: &'static [&'static str],
    deprecated_after: &'static str,
    disallowed_after: &'static str,
    usage: Use,
}

struct Expected {
    name: &'static str,
    ke_allowed: &'static [&'static str],
    ke_transitional: &'static [Transitional],
    sig_allowed: &'static [&'static str],
    sig_transitional: &'static [Transitional],
    prehash: bool,
    composite: bool,
    /// SLH-DSA parameter sets permitted for detached signatures (sign and
    /// verify); every other SLH-DSA set is denied.
    detached_allowed: &'static [&'static str],
}

const SLH_DSA_ALL: &[&str] = &[
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

const NIST_CLASSICAL_SIGS: &[&str] = &[
    "ES256", "ES384", "ES512", "Ed25519", "Ed448", "PS256", "PS384", "PS512", "RS256", "RS384",
    "RS512",
];

const EXPECTED: &[Expected] = &[
    Expected {
        name: "cnsa2-strict",
        ke_allowed: &["MLKEM1024", "ML-KEM-1024"],
        ke_transitional: &[],
        sig_allowed: &["ML-DSA-87"],
        sig_transitional: &[],
        prehash: false,
        composite: false,
        detached_allowed: &[],
    },
    Expected {
        name: "cnsa2-transitional",
        ke_allowed: &["MLKEM1024", "SecP384r1MLKEM1024", "ML-KEM-1024"],
        ke_transitional: &[Transitional {
            algorithms: &["secp384r1"],
            deprecated_after: "2026-12-31",
            disallowed_after: "2030-12-31",
            usage: Use::SignAndVerify,
        }],
        sig_allowed: &["ML-DSA-87"],
        sig_transitional: &[Transitional {
            algorithms: &["ES384", "RS384", "PS384"],
            deprecated_after: "2026-12-31",
            disallowed_after: "2031-12-31",
            usage: Use::SignAndVerify,
        }],
        prehash: false,
        composite: false,
        detached_allowed: &[],
    },
    Expected {
        name: "nist-default",
        ke_allowed: &[
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "MLKEM768",
            "MLKEM1024",
            "ML-KEM-768",
            "ML-KEM-1024",
        ],
        ke_transitional: &[Transitional {
            algorithms: &["secp256r1", "secp384r1", "secp521r1"],
            deprecated_after: "2030-12-31",
            disallowed_after: "2035-12-31",
            usage: Use::SignAndVerify,
        }],
        sig_allowed: &["ML-DSA-65", "ML-DSA-87", "ML-DSA-44"],
        sig_transitional: &[Transitional {
            algorithms: NIST_CLASSICAL_SIGS,
            deprecated_after: "2030-12-31",
            disallowed_after: "2035-12-31",
            usage: Use::SignAndVerify,
        }],
        prehash: false,
        composite: false,
        detached_allowed: SLH_DSA_ALL,
    },
    Expected {
        name: "eu-hybrid",
        // BSI TR-02102-2 names the two NIST-curve hybrids; X25519MLKEM768 last.
        ke_allowed: &["SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768"],
        ke_transitional: &[],
        sig_allowed: &["ML-DSA-87", "ML-DSA-65"],
        sig_transitional: &[Transitional {
            algorithms: &["PS256", "PS384", "PS512"],
            deprecated_after: "2030-12-31",
            disallowed_after: "2035-12-31",
            usage: Use::SignAndVerify,
        }],
        prehash: false,
        composite: true,
        detached_allowed: &[
            "SLH-DSA-SHAKE-192s",
            "SLH-DSA-SHAKE-192f",
            "SLH-DSA-SHAKE-256s",
            "SLH-DSA-SHAKE-256f",
        ],
    },
    Expected {
        name: "pq-web",
        ke_allowed: &[
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "X-Wing",
            "ML-KEM-768",
            "ML-KEM-1024",
        ],
        ke_transitional: &[],
        sig_allowed: &["ML-DSA-65", "ML-DSA-44"],
        sig_transitional: &[],
        prehash: false,
        composite: false,
        detached_allowed: SLH_DSA_ALL,
    },
    Expected {
        name: "compat",
        ke_allowed: &[
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "X-Wing",
            "ML-KEM-768",
            "ML-KEM-1024",
        ],
        ke_transitional: &[Transitional {
            algorithms: &["x25519", "secp256r1", "secp384r1", "secp521r1"],
            deprecated_after: "2030-12-31",
            disallowed_after: "2035-12-31",
            usage: Use::SignAndVerify,
        }],
        sig_allowed: &["ML-DSA-65", "ML-DSA-44"],
        sig_transitional: &[Transitional {
            algorithms: NIST_CLASSICAL_SIGS,
            deprecated_after: "2030-12-31",
            disallowed_after: "2035-12-31",
            usage: Use::SignAndVerify,
        }],
        prehash: false,
        composite: false,
        detached_allowed: SLH_DSA_ALL,
    },
];

/// The revision date, plus the day of and the day after every boundary.
fn probe_dates() -> Vec<CivilDate> {
    let mut dates = vec![date("2026-12-04")];
    for boundary in ["2026-12-31", "2030-12-31", "2031-12-31", "2035-12-31"] {
        let d = date(boundary);
        dates.push(d);
        dates.push(d.next_day().unwrap());
    }
    dates
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Allowed,
    Deprecated(CivilDate),
    Denied(Reason),
}

fn outcome(decision: &Decision) -> Outcome {
    match decision {
        Decision::Allowed { .. } => Outcome::Allowed,
        Decision::AllowedDeprecated { until, reason, .. } => {
            assert_eq!(*reason, Reason::Deprecated);
            Outcome::Deprecated(*until)
        }
        Decision::Denied { reason, .. } => Outcome::Denied(*reason),
    }
}

fn expected_outcome(e: &Expected, algorithm: &Algorithm, role: Role, as_of: CivilDate) -> Outcome {
    if algorithm.kind != role.kind() {
        return Outcome::Denied(Reason::WrongKind);
    }
    let (allowed, transitional) = match algorithm.kind {
        Kind::KeyEstablishment => (e.ke_allowed, e.ke_transitional),
        Kind::Signature => (e.sig_allowed, e.sig_transitional),
    };
    if algorithm.is_detached_only() {
        // SLH-DSA: the profile's [[signatures.detached]] rule, no dates.
        return if e.detached_allowed.contains(&algorithm.name) {
            Outcome::Allowed
        } else {
            Outcome::Denied(Reason::NotListed)
        };
    }
    if allowed.contains(&algorithm.name) {
        return Outcome::Allowed;
    }
    if let Some(group) = transitional
        .iter()
        .find(|g| g.algorithms.contains(&algorithm.name))
    {
        let (dep, dis) = (date(group.deprecated_after), date(group.disallowed_after));
        return if as_of > dis {
            Outcome::Denied(Reason::Disallowed)
        } else if as_of > dep {
            Outcome::Deprecated(dis)
        } else {
            Outcome::Allowed
        };
    }
    if algorithm.prehash && !e.prehash {
        Outcome::Denied(Reason::PrehashNotPermitted)
    } else if algorithm.composite && !e.composite {
        Outcome::Denied(Reason::CompositeNotPermitted)
    } else if algorithm.quantum == QuantumStatus::Vulnerable {
        Outcome::Denied(Reason::QuantumVulnerable)
    } else {
        Outcome::Denied(Reason::NotListed)
    }
}

#[test]
fn every_profile_algorithm_role_and_boundary_date() {
    let mut checked = 0usize;
    for e in EXPECTED {
        let profile = builtin(e.name).unwrap();
        for algorithm in registry::all() {
            for role in Role::ALL {
                for as_of in probe_dates() {
                    let got = profile
                        .decide(algorithm.name, role, as_of)
                        .unwrap_or_else(|err| panic!("{err}"));
                    let want = expected_outcome(e, algorithm, role, as_of);
                    assert_eq!(
                        outcome(&got),
                        want,
                        "{} / {} / {role} / {as_of}",
                        e.name,
                        algorithm.name
                    );
                    if got.is_permitted() {
                        assert!(
                            !got.basis().is_empty(),
                            "{} permits {} for {role} without citing a basis",
                            e.name,
                            algorithm.name
                        );
                    }
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(
        checked,
        EXPECTED.len() * registry::all().len() * Role::ALL.len() * probe_dates().len()
    );
}

#[test]
fn transitional_groups_match_by_algorithm_dates_and_use() {
    for e in EXPECTED {
        let profile = builtin(e.name).unwrap();
        for (kind, expected) in [
            (Kind::KeyEstablishment, e.ke_transitional),
            (Kind::Signature, e.sig_transitional),
        ] {
            let actual = match kind {
                Kind::KeyEstablishment => &profile.key_establishment().transitional,
                Kind::Signature => &profile.signatures().transitional,
            };
            assert_eq!(actual.len(), expected.len(), "{} {kind}", e.name);
            for (group, want) in actual.iter().zip(expected) {
                let names: Vec<&str> = group.algorithms.iter().map(|a| a.name).collect();
                assert_eq!(names, want.algorithms, "{}", e.name);
                assert_eq!(group.deprecated_after, date(want.deprecated_after));
                assert_eq!(group.disallowed_after, date(want.disallowed_after));
                assert_eq!(group.usage, want.usage, "{}", e.name);
            }
        }
    }
}

#[test]
fn expectations_cover_every_builtin() {
    let names: Vec<&str> = EXPECTED.iter().map(|e| e.name).collect();
    assert_eq!(names, latticegate_policy::BUILTIN_NAMES);
}

#[test]
fn allowed_lists_keep_their_preference_order() {
    let as_of = date("2026-12-04");
    for e in EXPECTED {
        let profile = builtin(e.name).unwrap();
        let ke: Vec<&str> = profile
            .preferred_key_establishment(as_of)
            .iter()
            .map(|a| a.name)
            .collect();
        assert_eq!(&ke[..e.ke_allowed.len()], e.ke_allowed, "{}", e.name);
        let sig: Vec<&str> = profile
            .preferred_signatures(as_of)
            .iter()
            .map(|a| a.name)
            .collect();
        assert_eq!(sig[0], profile.default_signature().name);
    }
}

#[test]
fn literal_spot_checks() {
    let nist = builtin("nist-default").unwrap();
    // IR 8547: "Deprecated after 2030" means 2030-12-31 is still fine.
    assert_eq!(
        nist.may_verify("ES256", date("2030-12-31"))
            .unwrap()
            .label(),
        "allowed"
    );
    assert_eq!(
        nist.may_verify("ES256", date("2031-01-01")).unwrap(),
        nist.may_verify("ES256", date("2035-12-31")).unwrap()
    );
    match nist.may_verify("ES256", date("2031-01-01")).unwrap() {
        Decision::AllowedDeprecated {
            until,
            reason,
            basis,
        } => {
            assert_eq!(until, date("2035-12-31"));
            assert_eq!(reason, Reason::Deprecated);
            assert!(basis.iter().any(|b| b.id == "nist-ir-8547"));
            assert!(basis.iter().any(|b| b.id == "nist-statement-2026-12-03"));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        nist.may_verify("ES256", date("2036-01-01"))
            .unwrap()
            .is_denied()
    );

    let strict = builtin("cnsa2-strict").unwrap();
    let decision = strict
        .may_establish_keys("X25519MLKEM768", date("2026-12-04"))
        .unwrap();
    assert_eq!(decision.reason(), Some(Reason::NotListed));
    assert_eq!(decision.basis()[0].id, "nsa-cnsa2-tls-draft");
    assert_eq!(
        strict
            .may_sign("HashML-DSA-87", date("2026-12-04"))
            .unwrap()
            .reason(),
        Some(Reason::PrehashNotPermitted)
    );

    let transitional = builtin("cnsa2-transitional").unwrap();
    assert_eq!(
        transitional
            .may_establish_keys("secp384r1", date("2027-01-01"))
            .unwrap()
            .label(),
        "deprecated"
    );
    assert!(transitional.check_rsa_modulus(2048).is_denied());
    assert!(transitional.check_rsa_modulus(3072).is_permitted());
}

#[test]
fn verify_only_groups_deny_signing() {
    let profile = latticegate_policy::Profile::from_toml_str(common::VALID).unwrap();
    let today = date("2026-12-04");
    assert!(profile.may_verify("ES256", today).unwrap().is_permitted());
    assert_eq!(
        profile.may_sign("ES256", today).unwrap().reason(),
        Some(Reason::VerifyOnly)
    );
    assert!(
        !profile
            .preferred_signatures(today)
            .iter()
            .any(|a| a.name == "ES256")
    );
    assert!(
        profile
            .accepted_for_verification(today)
            .iter()
            .any(|a| a.name == "ES256")
    );
}

#[test]
fn unknown_names_are_errors_not_denials() {
    let profile = builtin("compat").unwrap();
    let error = profile
        .may_verify("ml-dsa-65", date("2026-12-04"))
        .unwrap_err();
    assert_eq!(error.suggestion, Some("ML-DSA-65"));
    assert!(error.to_string().contains("did you mean \"ML-DSA-65\""));
    // The pre-standard and draft names must never resolve to a registry entry.
    for name in [
        "EdDSA",
        "Dilithium3",
        "Kyber768",
        "X25519Kyber768Draft00",
        "HS256",
        "",
    ] {
        assert!(
            profile.may_verify(name, date("2026-12-04")).is_err(),
            "{name}"
        );
    }
}

#[test]
fn tls_version_checks() {
    use latticegate_policy::TlsVersion;
    let today = date("2026-12-04");
    let strict = builtin("cnsa2-strict").unwrap();
    assert_eq!(
        strict.check_tls_version(TlsVersion::Tls12, today).reason(),
        Some(Reason::TlsVersionTooLow)
    );
    assert!(
        strict
            .check_tls_version(TlsVersion::Tls13, today)
            .is_permitted()
    );
    assert!(
        builtin("cnsa2-transitional")
            .unwrap()
            .check_tls_version(TlsVersion::Tls12, today)
            .is_permitted()
    );
}

/// TLS 1.2 can only negotiate the classical elliptic-curve groups (the
/// hybrid and ML-KEM groups are TLS 1.3 only), so it follows their dates:
/// deprecated when they are, denied once none is permitted.
#[test]
fn tls12_follows_the_classical_key_exchange_dates() {
    use latticegate_policy::TlsVersion::{Tls12, Tls13};
    for (name, deprecated_after, disallowed_after) in [
        ("cnsa2-transitional", "2026-12-31", "2030-12-31"),
        ("nist-default", "2030-12-31", "2035-12-31"),
        ("compat", "2030-12-31", "2035-12-31"),
    ] {
        let profile = builtin(name).unwrap();
        let dep = date(deprecated_after);
        let dis = date(disallowed_after);
        let tls12 = |d| profile.check_tls_version(Tls12, d);
        assert_eq!(tls12(dep).label(), "allowed", "{name} on {dep}");
        assert!(
            !tls12(dep).basis().is_empty(),
            "{name}: TLS 1.2 allowed without a basis"
        );
        match tls12(dep.next_day().unwrap()) {
            Decision::AllowedDeprecated { until, basis, .. } => {
                assert_eq!(until, dis, "{name}");
                assert!(!basis.is_empty(), "{name}");
            }
            other => panic!("{name}: TLS 1.2 after {dep} is {other}"),
        }
        assert_eq!(tls12(dis).label(), "deprecated", "{name} on {dis}");
        let after = tls12(dis.next_day().unwrap());
        assert_eq!(
            after.reason(),
            Some(Reason::NoKeyEstablishmentForVersion),
            "{name}: {after}"
        );
        assert!(!after.basis().is_empty(), "{name}: {after}");
        // TLS 1.3 is unaffected.
        assert!(
            profile
                .check_tls_version(Tls13, dis.next_day().unwrap())
                .is_permitted()
        );
    }
}

#[test]
fn aliases_resolve_to_the_same_decision() {
    let profile = builtin("pq-web").unwrap();
    let today = date("2026-12-04");
    assert_eq!(
        profile
            .may_establish_keys("MLKEM768-X25519", today)
            .unwrap(),
        profile.may_establish_keys("X-Wing", today).unwrap()
    );
}

/// A profile that sets no RSA minimum lists no RSA algorithm (loading
/// enforces that), so every RSA key is denied, with the profile's basis for
/// denying unlisted algorithms. Before this was fixed, a 512-bit key was
/// "allowed" with no citation.
#[test]
fn rsa_keys_are_denied_when_the_profile_has_no_rsa() {
    for name in ["cnsa2-strict", "pq-web"] {
        let profile = builtin(name).unwrap();
        assert!(profile.signatures().rsa_min_modulus_bits.is_none());
        for bits in [512, 2048, 4096] {
            let decision = profile.check_rsa_modulus(bits);
            assert_eq!(decision.reason(), Some(Reason::NotListed), "{name} {bits}");
            assert!(!decision.basis().is_empty(), "{name} {bits}: {decision}");
        }
    }
    let compat = builtin("compat").unwrap();
    assert_eq!(
        compat.check_rsa_modulus(2047).reason(),
        Some(Reason::RsaModulusTooSmall)
    );
    assert!(compat.check_rsa_modulus(2048).is_permitted());
    assert!(!compat.check_rsa_modulus(2048).basis().is_empty());
}

/// `decide_with_rsa_modulus` checks the algorithm's date rule and the key
/// size together, so a caller cannot skip the size check.
#[test]
fn rsa_decisions_include_the_key_size() {
    let profile = builtin("cnsa2-transitional").unwrap();
    let today = date("2026-12-04");
    let decide = |name: &str, bits| {
        profile
            .decide_with_rsa_modulus(name, Role::Sign, today, bits)
            .unwrap()
    };
    assert_eq!(
        decide("RS384", 2048).reason(),
        Some(Reason::RsaModulusTooSmall)
    );
    assert!(decide("RS384", 3072).is_permitted());
    // The date rule still applies to a large key.
    assert_eq!(
        profile
            .decide_with_rsa_modulus("RS384", Role::Sign, date("2032-01-01"), 4096)
            .unwrap()
            .reason(),
        Some(Reason::Disallowed)
    );
    // An RSA algorithm the profile does not list stays denied for its own
    // reason, and non-RSA algorithms ignore the size.
    assert_eq!(
        decide("RS256", 4096).reason(),
        Some(Reason::QuantumVulnerable)
    );
    assert!(decide("ML-DSA-87", 0).is_permitted());
    assert!(
        profile
            .decide_with_rsa_modulus("rs384", Role::Sign, today, 4096)
            .is_err()
    );
}

/// The verifier's list starts with exactly the signer's list, so both sides
/// prefer the same algorithms; verify-only algorithms follow.
#[test]
fn verification_order_extends_the_signing_order() {
    let profile = latticegate_policy::Profile::from_toml_str(&common::variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = [{ algorithm = \"ML-DSA-44\", basis = [\"src\"] }, { algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
    ))
    .unwrap();
    let names = |list: Vec<&'static Algorithm>| list.iter().map(|a| a.name).collect::<Vec<_>>();
    for as_of in [date("2026-12-04"), date("2031-01-01")] {
        let sign = names(profile.preferred_signatures(as_of));
        let verify = names(profile.accepted_for_verification(as_of));
        assert_eq!(sign, ["ML-DSA-65", "ML-DSA-44"], "{as_of}");
        assert_eq!(verify, ["ML-DSA-65", "ML-DSA-44", "ES256"], "{as_of}");
    }
    for profile in latticegate_policy::builtins().unwrap() {
        for as_of in [date("2026-12-04"), date("2031-06-01")] {
            let sign = profile.preferred_signatures(as_of);
            let verify = profile.accepted_for_verification(as_of);
            assert!(verify.starts_with(&sign), "{}", profile.name());
        }
    }
}
