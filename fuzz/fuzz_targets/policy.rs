//! Policy profiles written in TOML (latticegate-policy): `Profile::from_toml_str`
//! is public, so an application may load a profile from a file it does not
//! control. Then everything computed from a profile: decisions for every
//! algorithm, role and a few dates, schedules, the RSA and TLS checks, the
//! token-size report, comparisons and tables.
//!
//! Input: the TOML text.
//!
//! Checked beyond "no panic": parsing is deterministic (the same text gives
//! an equal profile); a profile that says it is built in is the built-in
//! text, byte for byte (a custom profile cannot pass for one).

#![no_main]

use std::sync::LazyLock;

use latticegate_policy::{
    CivilDate, Profile, Role, TlsVersion, TokenSpec, Transport, builtin, builtin_source,
    check_token, compare, registry, table,
};
use libfuzzer_sys::fuzz_target;

static REFERENCE: LazyLock<Profile> =
    LazyLock::new(|| builtin("pq-web").expect("the built-in pq-web profile"));

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(profile) = Profile::from_toml_str(text) else {
        return;
    };
    assert_eq!(
        Profile::from_toml_str(text).ok().as_ref(),
        Some(&profile),
        "parsing is deterministic"
    );
    if profile.is_builtin() {
        assert_eq!(
            builtin_source(profile.name()),
            Some(text),
            "only the built-in text may carry a built-in name"
        );
    }

    let dates = [
        CivilDate::new(2026, 1, 1).expect("a date"),
        CivilDate::new(2030, 12, 31).expect("a date"),
        CivilDate::new(2035, 1, 1).expect("a date"),
    ];
    for algorithm in registry::all() {
        for role in Role::ALL {
            for date in dates {
                let _ = profile.decide_algorithm(algorithm, role, date);
            }
            let _ = profile.schedule(algorithm, role);
        }
    }
    for bits in [1024, 2048, 3072, 4096, 16384] {
        let _ = profile.check_rsa_modulus(bits);
    }
    for date in dates {
        for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
            let _ = profile.check_tls_version(version, date);
        }
        let _ = profile.preferred_key_establishment(date);
        let _ = profile.preferred_signatures(date);
        let _ = profile.accepted_for_verification(date);
        let _ = compare(&REFERENCE, &profile, date).breaks_anything();
        let _ = compare(&profile, &REFERENCE, date).breaks_anything();
    }
    let _ = profile.default_signature();
    let spec = TokenSpec::new(300, Transport::Bearer)
        .with_header_extra_bytes(40)
        .with_other_request_bytes(30, 400)
        .with_rsa_modulus_bits(2048);
    let _ = check_token(&profile, &spec, dates[0]);
    let both = [REFERENCE.clone(), profile];
    let _ = table::comparison_table(&both);
    let _ = table::decision_table(&both, dates[0]);
});
