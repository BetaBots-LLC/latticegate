//! Negative tests: every validation error, with its message.

#![allow(missing_docs)]

mod common;

use common::{VALID, variant};
use latticegate_policy::profile::ProfileError;
use latticegate_policy::registry::Kind;
use latticegate_policy::{Profile, builtin};

fn error(text: &str) -> ProfileError {
    match Profile::from_toml_str(text) {
        Ok(_) => panic!("expected an error for:\n{text}"),
        Err(e) => e,
    }
}

#[test]
fn fixture_is_valid() {
    let profile = Profile::from_toml_str(VALID).unwrap();
    assert_eq!(profile.name(), "custom");
}

#[test]
fn syntax_error() {
    let e = error("schema = 1\nname = ");
    assert!(matches!(e, ProfileError::Syntax(_)), "{e:?}");
    assert!(e.to_string().starts_with("profile is not valid TOML"));
}

#[test]
fn missing_schema() {
    let e = error(&variant("schema = 1\n", ""));
    assert_eq!(e, ProfileError::MissingSchema);
    assert!(e.to_string().contains("schema = 1"));
}

#[test]
fn unsupported_schema_versions() {
    let e = error(&variant("schema = 1\n", "schema = 2\n"));
    assert_eq!(e, ProfileError::UnsupportedSchema { found: "2".into() });
    assert!(
        e.to_string()
            .contains("unsupported profile schema version 2")
    );
    let e = error(&variant("schema = 1\n", "schema = \"1\"\n"));
    assert!(matches!(e, ProfileError::UnsupportedSchema { .. }), "{e:?}");
}

#[test]
fn unknown_key_is_rejected() {
    let e = error(&variant(
        "[tls]\n",
        "[tls]\nmax_version = { value = \"1.3\", basis = [\"src\"] }\n",
    ));
    assert!(
        matches!(&e, ProfileError::Structure(m) if m.contains("max_version")),
        "{e:?}"
    );
}

#[test]
fn bad_date() {
    let e = error(&variant(
        "deprecated_after = \"2030-12-31\"\ndisallowed_after = \"2035-12-31\"\nnote = \"Classical.\"",
        "deprecated_after = \"2030-02-30\"\ndisallowed_after = \"2035-12-31\"\nnote = \"Classical.\"",
    ));
    assert!(
        matches!(&e, ProfileError::Structure(m) if m.contains("2030-02-30")),
        "{e:?}"
    );
}

#[test]
fn unquoted_date_gets_a_helpful_message() {
    let e = error(&variant("revised = \"2026-12-04\"", "revised = 2026-12-04"));
    assert!(
        matches!(&e, ProfileError::Structure(m) if m.contains("quoted string")),
        "{e:?}"
    );
}

#[test]
fn invalid_name() {
    let e = error(&variant("name = \"custom\"", "name = \"Custom Profile\""));
    assert_eq!(e, ProfileError::InvalidName("Custom Profile".into()));
}

#[test]
fn unknown_algorithm_with_suggestion() {
    let e = error(&variant(
        "{ algorithm = \"ML-KEM-768\"",
        "{ algorithm = \"ml-kem-768\"",
    ));
    match &e {
        ProfileError::UnknownAlgorithm { rule, error } => {
            assert_eq!(rule, "key_establishment.allowed[1] (ml-kem-768)");
            assert_eq!(error.suggestion, Some("ML-KEM-768"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        e.to_string(),
        "key_establishment.allowed[1] (ml-kem-768): unknown algorithm \"ml-kem-768\"; did you mean \
         \"ML-KEM-768\"? Names are exact, as JOSE alg values are: letter case, hyphens and digits \
         all count"
    );
}

#[test]
fn unknown_algorithm_without_suggestion() {
    let e = error(&variant(
        "algorithms = [\"ES256\"]",
        "algorithms = [\"Dilithium3\"]",
    ));
    assert!(
        matches!(&e, ProfileError::UnknownAlgorithm { error, .. } if error.suggestion.is_none()),
        "{e:?}"
    );
}

#[test]
fn wrong_kind_in_signature_list() {
    let e = error(&variant(
        "allowed = [{ algorithm = \"ML-DSA-65\"",
        "allowed = [{ algorithm = \"ML-KEM-768\"",
    ));
    assert_eq!(
        e,
        ProfileError::WrongKind {
            rule: "signatures.allowed[0] (ML-KEM-768)".into(),
            algorithm: "ML-KEM-768",
            expected: Kind::Signature,
        }
    );
    assert!(e.to_string().contains("is not a signature algorithm"));
}

#[test]
fn wrong_kind_in_key_establishment_transitional() {
    let e = error(&variant(
        "algorithms = [\"x25519\"]",
        "algorithms = [\"ES256\"]",
    ));
    assert!(
        matches!(
            &e,
            ProfileError::WrongKind {
                expected: Kind::KeyEstablishment,
                algorithm: "ES256",
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn both_allowed_and_transitional() {
    let e = error(&variant(
        "algorithms = [\"x25519\"]",
        "algorithms = [\"x25519\", \"X25519MLKEM768\"]",
    ));
    assert_eq!(
        e,
        ProfileError::AllowedAndTransitional {
            rule: "key_establishment.transitional[0] (X25519MLKEM768)".into(),
            algorithm: "X25519MLKEM768",
        }
    );
    assert!(e.to_string().contains("both allowed and transitional"));
}

#[test]
fn transitional_must_be_quantum_vulnerable() {
    let e = error(&variant(
        "algorithms = [\"x25519\"]",
        "algorithms = [\"MLKEM768\"]",
    ));
    assert!(
        matches!(
            &e,
            ProfileError::TransitionalNotVulnerable {
                algorithm: "MLKEM768",
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn duplicate_in_transitional_group() {
    let e = error(&variant(
        "algorithms = [\"ES256\"]",
        "algorithms = [\"ES256\", \"ES256\"]",
    ));
    assert_eq!(
        e,
        ProfileError::DuplicateAlgorithm {
            rule: "signatures.transitional[0] (ES256)".into(),
            algorithm: "ES256",
        }
    );
}

#[test]
fn duplicate_algorithm_in_allowed() {
    let e = error(&variant(
        "{ algorithm = \"ML-KEM-768\", basis = [\"src\"] },",
        "{ algorithm = \"ML-KEM-768\", basis = [\"src\"] },\n  { algorithm = \"ML-KEM-768\", basis = [\"src\"] },",
    ));
    assert!(
        matches!(
            &e,
            ProfileError::DuplicateAlgorithm {
                algorithm: "ML-KEM-768",
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn alias_counts_as_duplicate() {
    let e = error(&variant(
        "{ algorithm = \"ML-KEM-768\", basis = [\"src\"] },",
        "{ algorithm = \"X-Wing\", basis = [\"src\"] },\n  { algorithm = \"MLKEM768-X25519\", basis = [\"src\"] },",
    ));
    assert!(
        matches!(
            &e,
            ProfileError::DuplicateAlgorithm {
                algorithm: "X-Wing",
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn vulnerable_algorithm_cannot_be_allowed() {
    let e = error(&variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }, { algorithm = \"ES256\", basis = [\"src\"] }]",
    ));
    assert!(
        matches!(
            &e,
            ProfileError::VulnerableWithoutSunset {
                algorithm: "ES256",
                ..
            }
        ),
        "{e:?}"
    );
    assert!(
        e.to_string()
            .contains("only appear in a transitional group")
    );
}

#[test]
fn dates_out_of_order() {
    let e = error(&variant(
        "deprecated_after = \"2030-12-31\"\ndisallowed_after = \"2035-12-31\"\nnote = \"Classical.\"",
        "deprecated_after = \"2035-12-31\"\ndisallowed_after = \"2030-12-31\"\nnote = \"Classical.\"",
    ));
    assert_eq!(
        e.to_string(),
        "key_establishment.transitional[0]: disallowed_after (2030-12-31) is earlier than \
         deprecated_after (2035-12-31)"
    );
}

#[test]
fn equal_dates_are_allowed() {
    let text = variant(
        "deprecated_after = \"2030-12-31\"\ndisallowed_after = \"2035-12-31\"\nnote = \"Classical.\"",
        "deprecated_after = \"2030-12-31\"\ndisallowed_after = \"2030-12-31\"\nnote = \"Classical.\"",
    );
    assert!(Profile::from_toml_str(&text).is_ok());
}

#[test]
fn no_basis_entries() {
    let text = VALID.replacen(
        "[[basis]]\nid = \"src\"\nsource = \"A source\"\nurl = \"https://example.org/source\"\nnote = \"What it says.\"\n",
        "",
        1,
    );
    assert_ne!(text, VALID);
    assert_eq!(error(&text), ProfileError::NoBasis);
}

#[test]
fn rule_without_basis() {
    let e = error(&variant(
        "prehash = { value = false, basis = [\"src\"] }",
        "prehash = { value = false }",
    ));
    assert_eq!(
        e,
        ProfileError::MissingBasis {
            rule: "signatures.prehash".into()
        }
    );
    let e = error(&variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [] }]",
    ));
    assert_eq!(
        e,
        ProfileError::MissingBasis {
            rule: "signatures.allowed[0] (ML-DSA-65)".into()
        }
    );
    let e = error(&variant(
        "note = \"Classical, verify only.\"\nbasis = [\"src\"]",
        "note = \"Classical, verify only.\"",
    ));
    assert_eq!(
        e,
        ProfileError::MissingBasis {
            rule: "signatures.transitional[0]".into()
        }
    );
}

#[test]
fn unknown_basis_id() {
    let e = error(&variant(
        "min_version = { value = \"1.3\", basis = [\"src\"] }",
        "min_version = { value = \"1.3\", basis = [\"src\", \"nowhere\"] }",
    ));
    assert_eq!(
        e,
        ProfileError::UnknownBasisId {
            rule: "tls.min_version".into(),
            id: "nowhere".into()
        }
    );
}

#[test]
fn duplicate_basis_id() {
    let e = error(&variant(
        "[key_establishment]",
        "[[basis]]\nid = \"src\"\nsource = \"Again\"\nurl = \"https://example.org/again\"\nnote = \"n\"\n\n[key_establishment]",
    ));
    assert_eq!(e, ProfileError::DuplicateBasisId("src".into()));
}

#[test]
fn unused_basis() {
    let e = error(&variant(
        "[key_establishment]",
        "[[basis]]\nid = \"extra\"\nsource = \"Unused\"\nurl = \"https://example.org/extra\"\nnote = \"n\"\n\n[key_establishment]",
    ));
    assert_eq!(e, ProfileError::UnusedBasis("extra".into()));
}

#[test]
fn basis_url_must_be_https() {
    let e = error(&variant(
        "url = \"https://example.org/source\"",
        "url = \"http://example.org/source\"",
    ));
    assert!(
        matches!(&e, ProfileError::InvalidBasis { id, .. } if id == "src"),
        "{e:?}"
    );
    let e = error(&variant("note = \"What it says.\"", "note = \"\""));
    assert!(matches!(&e, ProfileError::InvalidBasis { .. }), "{e:?}");
}

#[test]
fn default_must_be_allowed() {
    let e = error(&variant(
        "default = { value = \"ML-DSA-65\"",
        "default = { value = \"ML-DSA-87\"",
    ));
    assert_eq!(e, ProfileError::DefaultNotAllowed("ML-DSA-87"));
}

#[test]
fn prehash_listed_but_not_permitted() {
    let e = error(&variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }, { algorithm = \"HashML-DSA-65\", basis = [\"src\"] }]",
    ));
    assert!(
        matches!(
            &e,
            ProfileError::PrehashNotPermitted {
                algorithm: "id-hash-ml-dsa-65-with-sha512",
                ..
            }
        ),
        "{e:?}"
    );
    // Permitted when the flag says so.
    let ok = variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }, { algorithm = \"HashML-DSA-65\", basis = [\"src\"] }]",
    )
    .replacen("prehash = { value = false", "prehash = { value = true", 1);
    assert!(Profile::from_toml_str(&ok).is_ok());
}

#[test]
fn composite_listed_but_not_permitted() {
    let e = error(&variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }, { algorithm = \"ML-DSA-65-ES256\", basis = [\"src\"] }]",
    ));
    assert!(
        matches!(
            &e,
            ProfileError::CompositeNotPermitted {
                algorithm: "ML-DSA-65-ES256",
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn empty_lists() {
    let e = error(&variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = []",
    ));
    assert_eq!(
        e,
        ProfileError::Empty {
            rule: "signatures.allowed".into()
        }
    );
    let e = error(&variant("algorithms = [\"x25519\"]", "algorithms = []"));
    assert_eq!(
        e,
        ProfileError::Empty {
            rule: "key_establishment.transitional[0].algorithms".into()
        }
    );
}

#[test]
fn out_of_range_values() {
    let e = error(&variant(
        "max_token_bytes = { value = 8000",
        "max_token_bytes = { value = 0",
    ));
    assert!(
        matches!(&e, ProfileError::InvalidValue { rule, .. } if rule == "tokens.max_token_bytes")
    );
    let e = error(&variant(
        "composite = { value = false, basis = [\"src\"] }",
        "composite = { value = false, basis = [\"src\"] }\nrsa_min_modulus_bits = { value = 1024, basis = [\"src\"] }",
    ));
    assert!(
        matches!(&e, ProfileError::InvalidValue { rule, .. } if rule == "signatures.rsa_min_modulus_bits")
    );
}

#[test]
fn unknown_enum_values() {
    let e = error(&variant(
        "status = \"experimental\"",
        "status = \"approved\"",
    ));
    assert!(matches!(e, ProfileError::Structure(_)), "{e:?}");
    let e = error(&variant(
        "cookie = { value = \"opaque-only\"",
        "cookie = { value = \"jwt\"",
    ));
    assert!(matches!(e, ProfileError::Structure(_)), "{e:?}");
    let e = error(&variant(
        "min_version = { value = \"1.3\"",
        "min_version = { value = \"1.1\"",
    ));
    assert!(matches!(e, ProfileError::Structure(_)), "{e:?}");
}

#[test]
fn unknown_builtin() {
    let e = builtin("cnsa3").unwrap_err();
    assert_eq!(e, ProfileError::UnknownBuiltin("cnsa3".into()));
    assert!(e.to_string().contains("cnsa2-strict"));
}

#[test]
fn syntax_error_reports_line_and_column() {
    let e = error(&VALID.replacen("[tls]", "[tls", 1));
    assert!(matches!(e, ProfileError::Syntax(_)), "{e:?}");
    let shown = e.to_string();
    assert!(
        shown.contains("line") && shown.contains("column"),
        "{shown}"
    );
}

#[test]
fn custom_profile_cannot_take_a_builtin_name() {
    // A custom file named cnsa2-strict that allows X25519MLKEM768 would be
    // shown under the built-in's name in every report.
    let e = error(&variant("name = \"custom\"", "name = \"cnsa2-strict\""));
    assert_eq!(e, ProfileError::ReservedName("cnsa2-strict".into()));
    assert!(e.to_string().contains("built-in"));
    // The embedded text itself still loads, and is marked as built in.
    for name in latticegate_policy::BUILTIN_NAMES {
        let text = latticegate_policy::builtin_source(name).unwrap();
        assert!(Profile::from_toml_str(text).unwrap().is_builtin());
        // Any edit to it, however small, makes it a custom profile that must
        // be renamed.
        let edited = format!("{text}\n# local edit\n");
        assert_eq!(
            Profile::from_toml_str(&edited).unwrap_err(),
            ProfileError::ReservedName((*name).into())
        );
    }
    assert!(!Profile::from_toml_str(VALID).unwrap().is_builtin());
}

#[test]
fn identity_fields_and_notes_must_not_be_blank() {
    for (from, to, field) in [
        (
            "description = \"What this profile is NOT: anything but a test fixture.\"",
            "description = \"  \"",
            "description",
        ),
        (
            "title = \"A custom profile used by tests\"",
            "title = \"\"",
            "title",
        ),
        ("audience = \"tests\"", "audience = \"\"", "audience"),
        (
            "note = \"Classical.\"",
            "note = \"\"",
            "key_establishment.transitional[0].note",
        ),
        (
            "note = \"Classical, verify only.\"",
            "note = \" \"",
            "signatures.transitional[0].note",
        ),
    ] {
        let e = error(&variant(from, to));
        assert_eq!(e, ProfileError::Empty { rule: field.into() }, "{to}");
        assert!(e.to_string().contains("must not be empty"));
    }
}

#[test]
fn basis_url_must_have_a_host_and_no_spaces() {
    for url in [
        "https:// not a url",
        "https://example.org/a b",
        "https:///path",
        "https://localhost/x",
        "https://.example.org/",
        "https://exa mple.org",
    ] {
        let e = error(&variant(
            "url = \"https://example.org/source\"",
            &format!("url = \"{url}\""),
        ));
        assert!(
            matches!(&e, ProfileError::InvalidBasis { id, .. } if id == "src"),
            "{url}: {e:?}"
        );
    }
    // Paths, fragments and queries are fine.
    for url in [
        "https://www.rfc-editor.org/rfc/rfc6265#section-6.1",
        "https://example.org:8443/a?b=c",
    ] {
        Profile::from_toml_str(&variant(
            "url = \"https://example.org/source\"",
            &format!("url = \"{url}\""),
        ))
        .unwrap();
    }
}

#[test]
fn a_rule_cannot_cite_the_same_source_twice() {
    let e = error(&variant(
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\"] }]",
        "allowed = [{ algorithm = \"ML-DSA-65\", basis = [\"src\", \"src\"] }]",
    ));
    assert!(
        matches!(&e, ProfileError::DuplicateCitation { rule, id }
            if rule.starts_with("signatures.allowed[0]") && id == "src"),
        "{e:?}"
    );
    assert!(e.to_string().contains("more than once"));
}

fn es256_group(deprecated_after: &str, disallowed_after: &str) -> String {
    variant(
        "algorithms = [\"ES256\"]\nuse = \"verify-only\"\ndeprecated_after = \"2030-12-31\"\ndisallowed_after = \"2035-12-31\"",
        &format!(
            "algorithms = [\"ES256\"]\nuse = \"verify-only\"\ndeprecated_after = \"{deprecated_after}\"\ndisallowed_after = \"{disallowed_after}\""
        ),
    )
}

#[test]
fn a_transition_cannot_last_forever() {
    // With disallowed_after at the largest representable date no as-of date
    // is ever after it, so the algorithm would be tolerated forever.
    let e = error(&es256_group("9999-12-31", "9999-12-31"));
    assert!(
        matches!(&e, ProfileError::SunsetTooFar { rule, latest, .. }
            if rule == "signatures.transitional[0]" && latest.to_string() == "2041-12-31"),
        "{e:?}"
    );
    assert!(e.to_string().contains("fifteen years"));
    // The horizon is 31 December of the fifteenth year after `revised`.
    Profile::from_toml_str(&es256_group("2030-12-31", "2041-12-31")).unwrap();
    assert!(matches!(
        error(&es256_group("2030-12-31", "2042-01-01")),
        ProfileError::SunsetTooFar { .. }
    ));
    // Even a profile revised in the year 9999 cannot reach CivilDate::MAX.
    let late = es256_group("9999-12-30", "9999-12-31").replacen(
        "revised = \"2026-12-04\"",
        "revised = \"9999-01-01\"",
        1,
    );
    assert!(matches!(error(&late), ProfileError::SunsetTooFar { .. }));
    let late_ok = es256_group("9999-12-30", "9999-12-30").replacen(
        "revised = \"2026-12-04\"",
        "revised = \"9999-01-01\"",
        1,
    );
    let profile = Profile::from_toml_str(&late_ok).unwrap();
    assert!(
        profile
            .decide(
                "ES256",
                latticegate_policy::Role::Verify,
                latticegate_policy::CivilDate::MAX
            )
            .unwrap()
            .is_denied()
    );
}

#[test]
fn listing_rsa_requires_a_minimum_modulus() {
    let e = error(&variant(
        "algorithms = [\"ES256\"]\nuse = \"verify-only\"",
        "algorithms = [\"ES256\", \"PS256\"]\nuse = \"verify-only\"",
    ));
    assert_eq!(e, ProfileError::RsaMinimumMissing { algorithm: "PS256" });
    assert!(e.to_string().contains("rsa_min_modulus_bits"));
    Profile::from_toml_str(&variant(
        "algorithms = [\"ES256\"]\nuse = \"verify-only\"",
        "algorithms = [\"ES256\", \"PS256\"]\nuse = \"verify-only\"",
    ).replacen(
        "composite = { value = false, basis = [\"src\"] }",
        "composite = { value = false, basis = [\"src\"] }\nrsa_min_modulus_bits = { value = 3072, basis = [\"src\"] }",
        1,
    ))
    .unwrap();
}
