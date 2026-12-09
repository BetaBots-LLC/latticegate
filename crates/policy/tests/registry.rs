//! Registry consistency, and sizes cross-checked against the FIPS 203/204
//! size formulas and the component sizes of each hybrid.

#![allow(missing_docs)]

use std::collections::BTreeSet;

use latticegate_policy::registry::{
    self, ByteSize, Family, Kind, Protocol, QuantumStatus, Standard, lookup,
};

#[test]
fn names_and_aliases_are_unique() {
    let mut seen = BTreeSet::new();
    for a in registry::all() {
        assert!(seen.insert(a.name), "duplicate name {}", a.name);
        for alias in a.aliases {
            assert!(seen.insert(*alias), "duplicate alias {alias}");
        }
    }
    let codepoints: Vec<u16> = registry::all()
        .iter()
        .filter_map(|a| a.tls_codepoint)
        .collect();
    let unique: BTreeSet<u16> = codepoints.iter().copied().collect();
    assert_eq!(codepoints.len(), unique.len());
}

#[test]
fn every_lookup_round_trips() {
    for a in registry::all() {
        assert!(core::ptr::eq(lookup(a.name).unwrap(), a));
        for alias in a.aliases {
            assert!(core::ptr::eq(lookup(alias).unwrap(), a));
        }
    }
}

#[test]
fn categories_and_quantum_status_agree() {
    let mut slh_dsa = Vec::new();
    for a in registry::all()
        .iter()
        .filter(|a| a.family == Family::HashBased)
    {
        // FIPS 205, Table 2: (category, public key, signature).
        let want = match a.name {
            "SLH-DSA-SHAKE-128s" => (1, 32, 7_856),
            "SLH-DSA-SHAKE-128f" => (1, 32, 17_088),
            "SLH-DSA-SHAKE-192s" => (3, 48, 16_224),
            "SLH-DSA-SHAKE-192f" => (3, 48, 35_664),
            "SLH-DSA-SHAKE-256s" => (5, 64, 29_792),
            "SLH-DSA-SHAKE-256f" => (5, 64, 49_856),
            other => panic!("unexpected hash-based algorithm {other}"),
        };
        assert_eq!(a.nist_category, Some(want.0), "{}", a.name);
        assert_eq!(a.public_key.max_bytes(0), want.1, "{}", a.name);
        assert_eq!(a.output.max_bytes(0), want.2, "{}", a.name);
        assert_eq!(a.kind, Kind::Signature);
        assert!(a.jwk.is_none() && a.tls_codepoint.is_none(), "{}", a.name);
        slh_dsa.push(a.name);
    }
    assert_eq!(slh_dsa.len(), 6, "the six SHAKE sets: {slh_dsa:?}");
    for a in registry::all() {
        match a.quantum {
            QuantumStatus::Vulnerable => {
                assert_eq!(a.nist_category, None, "{}", a.name);
                assert!(
                    matches!(a.family, Family::EllipticCurve | Family::Rsa),
                    "{}",
                    a.name
                );
            }
            QuantumStatus::Resistant => {
                assert!(a.nist_category.is_some(), "{}", a.name);
                assert!(
                    matches!(a.family, Family::ModuleLattice | Family::HashBased),
                    "{}",
                    a.name
                );
                assert!(a.curve.is_none(), "{}", a.name);
                // Hash-based means SLH-DSA, which is for detached
                // signatures only: no JOSE `alg`, no JWK, no TLS group.
                assert_eq!(
                    a.family == Family::HashBased,
                    a.is_detached_only(),
                    "{}",
                    a.name
                );
            }
            QuantumStatus::Hybrid => {
                assert_eq!(a.family, Family::Hybrid, "{}", a.name);
                assert!(a.curve.is_some(), "{}", a.name);
            }
        }
        assert_eq!(
            a.protocol == Protocol::Tls,
            a.tls_codepoint.is_some(),
            "{}",
            a.name
        );
        if a.protocol == Protocol::Jose {
            assert_eq!(a.kind, Kind::Signature);
            assert!(a.jwk.is_some(), "{}", a.name);
        }
        if a.prehash || a.composite {
            assert_eq!(a.kind, Kind::Signature);
        }
        if !a.standard.is_final() {
            assert!(matches!(a.standard, Standard::Draft(d) if d.starts_with("draft-")));
        }
    }
}

fn exact(size: ByteSize) -> usize {
    match size {
        ByteSize::Exact(n) => n,
        other => panic!("expected an exact size, got {other:?}"),
    }
}

/// FIPS 203 §8: ek = 384k + 32, ct = 32(d_u·k + d_v).
fn ml_kem(k: usize, du: usize, dv: usize) -> (usize, usize) {
    (384 * k + 32, 32 * (du * k + dv))
}

/// FIPS 204 Table 2 formulas: pk = 32 + 32k(bitlen(q−1) − d),
/// σ = λ/4 + 32ℓ(1 + bitlen(γ1 − 1)) + ω + k.
fn ml_dsa(k: usize, l: usize, lambda: usize, gamma1_bits: usize, omega: usize) -> (usize, usize) {
    let bitlen_q_minus_1 = 23;
    let d = 13;
    (
        32 + 32 * k * (bitlen_q_minus_1 - d),
        lambda / 4 + 32 * l * (1 + gamma1_bits) + omega + k,
    )
}

#[test]
fn ml_kem_sizes_match_fips_203_formulas() {
    for (names, (ek, ct)) in [
        (["ML-KEM-512", "MLKEM512"], ml_kem(2, 10, 4)),
        (["ML-KEM-768", "MLKEM768"], ml_kem(3, 10, 4)),
        (["ML-KEM-1024", "MLKEM1024"], ml_kem(4, 11, 5)),
    ] {
        for name in names {
            let a = lookup(name).unwrap();
            assert_eq!((exact(a.public_key), exact(a.output)), (ek, ct), "{name}");
        }
    }
}

#[test]
fn ml_dsa_sizes_match_fips_204_formulas() {
    // (k, ℓ, λ, bitlen(γ1 − 1), ω) from FIPS 204 Table 1.
    for (names, (pk, sig)) in [
        (["ML-DSA-44", "HashML-DSA-44"], ml_dsa(4, 4, 128, 17, 80)),
        (["ML-DSA-65", "HashML-DSA-65"], ml_dsa(6, 5, 192, 19, 55)),
        (["ML-DSA-87", "HashML-DSA-87"], ml_dsa(8, 7, 256, 19, 75)),
    ] {
        for name in names {
            let a = lookup(name).unwrap();
            assert_eq!((exact(a.public_key), exact(a.output)), (pk, sig), "{name}");
        }
    }
    assert_eq!(ml_dsa(4, 4, 128, 17, 80), (1312, 2420));
    assert_eq!(ml_dsa(6, 5, 192, 19, 55), (1952, 3309));
    assert_eq!(ml_dsa(8, 7, 256, 19, 75), (2592, 4627));
}

#[test]
fn hybrid_sizes_are_component_sums() {
    let size = |name: &str| {
        let a = lookup(name).unwrap();
        (exact(a.public_key), exact(a.output))
    };
    let (x25519, _) = size("x25519");
    let (p256, _) = size("secp256r1");
    let (p384, _) = size("secp384r1");
    let (ek768, ct768) = size("ML-KEM-768");
    let (ek1024, ct1024) = size("ML-KEM-1024");
    assert_eq!(size("X25519MLKEM768"), (ek768 + x25519, ct768 + x25519));
    assert_eq!(size("X-Wing"), (ek768 + x25519, ct768 + x25519));
    assert_eq!(size("SecP256r1MLKEM768"), (p256 + ek768, p256 + ct768));
    assert_eq!(size("SecP384r1MLKEM1024"), (p384 + ek1024, p384 + ct1024));

    // Composite JOSE: ML-DSA part, then the classical part (RFC 10073).
    let dsa = |name: &str| {
        let a = lookup(name).unwrap();
        (exact(a.public_key), exact(a.output))
    };
    let (pk44, sig44) = dsa("ML-DSA-44");
    let c = lookup("ML-DSA-44-ES256").unwrap();
    assert_eq!(exact(c.public_key), pk44 + 65);
    // DER Ecdsa-Sig-Value for P-256: SEQUENCE(2) + 2 × INTEGER(2 + up to 33).
    assert_eq!(c.output, ByteSize::AtMost(sig44 + 2 + 2 * (2 + 33)));
    let c = lookup("ML-DSA-87-ES384").unwrap();
    assert_eq!(c.output, ByteSize::AtMost(4627 + 2 + 2 * (2 + 49)));
    assert_eq!(
        exact(lookup("ML-DSA-44-Ed25519").unwrap().output),
        sig44 + 64
    );
}

#[test]
fn rfc_10024_codepoints() {
    for (name, codepoint) in [
        ("X25519MLKEM768", 0x11EC),
        ("SecP256r1MLKEM768", 0x11EB),
        ("SecP384r1MLKEM1024", 0x11ED),
        ("MLKEM1024", 0x0202),
        ("x25519", 0x001D),
        ("secp384r1", 0x0018),
    ] {
        assert_eq!(
            lookup(name).unwrap().tls_codepoint,
            Some(codepoint),
            "{name}"
        );
    }
}

#[test]
fn unknown_and_near_miss_names() {
    let e = lookup("x25519mlkem768").unwrap_err();
    assert_eq!(e.suggestion, Some("X25519MLKEM768"));
    let e = lookup("hashml-dsa-87").unwrap_err();
    assert_eq!(e.suggestion, Some("id-hash-ml-dsa-87-with-sha512"));
    // Polymorphic or pre-standard names are deliberately absent.
    for name in [
        "EdDSA",
        "Kyber1024",
        "Dilithium5",
        "X25519Kyber768Draft00",
        "HS256",
    ] {
        assert!(lookup(name).is_err(), "{name}");
    }
}

/// Issue #10: one did-you-mean rule for every name the registry knows.
#[test]
fn every_registered_spelling_suggests_its_own_entry() {
    for a in registry::all() {
        for spelling in core::iter::once(a.name).chain(a.aliases.iter().copied()) {
            assert_eq!(registry::suggest(spelling), Some(a.name), "{spelling}");
            let variants = [
                spelling.to_ascii_lowercase(),
                spelling.to_ascii_uppercase(),
                spelling.replace('-', "_"),
                spelling.replace('-', " "),
            ];
            for variant in variants {
                if lookup(&variant).is_ok() {
                    continue;
                }
                let error = lookup(&variant).unwrap_err();
                assert_eq!(error.suggestion, Some(a.name), "{variant} for {spelling}");
            }
        }
    }
}

#[test]
fn near_misses_get_the_closest_registered_name() {
    for (typo, expected) in [
        // Case and separators.
        ("mldsa65", "ML-DSA-65"),
        ("ml_dsa_65", "ML-DSA-65"),
        ("ML DSA 65", "ML-DSA-65"),
        ("Ml-Dsa-87", "ML-DSA-87"),
        ("es-256", "ES256"),
        ("mlkem512", "MLKEM512"),
        ("ml-kem-512", "ML-KEM-512"),
        ("ML-DSA-44-ed25519", "ML-DSA-44-Ed25519"),
        ("x25519-mlkem768", "X25519MLKEM768"),
        ("XWING", "X-Wing"),
        ("hashml-dsa-87", "id-hash-ml-dsa-87-with-sha512"),
        // A small edit distance.
        ("RS257", "RS256"),
        ("ML-KEM-786", "ML-KEM-768"),
        ("mlkem786", "MLKEM768"),
        ("secp256r", "secp256r1"),
        ("Ed2519", "Ed25519"),
        ("id-hash-ml-dsa-44", "id-hash-ml-dsa-44-with-sha512"),
        // MLKEM768 (TLS) and ML-KEM-768 (KEM) differ only in hyphens: the
        // spelling decides.
        ("mlkem768", "MLKEM768"),
        ("ml_kem_768", "ML-KEM-768"),
        ("ml kem 1024", "ML-KEM-1024"),
    ] {
        let error = lookup(typo).unwrap_err();
        assert_eq!(error.suggestion, Some(expected), "{typo}");
        let message = error.to_string();
        assert!(
            message.contains(&format!("did you mean \"{expected}\"?")),
            "{message}"
        );
    }
}

#[test]
fn names_that_are_not_typos_get_no_suggestion() {
    for name in [
        // Real algorithms the registry leaves out on purpose, a typo away
        // from registered ones.
        "HS256",
        "HS384",
        "HS512",
        "hs-256",
        "ES256K",
        "secp256k1",
        // Pre-standard, polymorphic or unrelated names.
        "none",
        "EdDSA",
        "Dilithium3",
        "Kyber768",
        "X25519Kyber768Draft00",
        "RSA-OAEP",
        "A128KW",
        // Equally close to two different algorithms.
        "ML-DSA-45",
        "Ml-Kem768",
        // Too short or too far.
        "",
        " ",
        "-_-",
        "ES2",
        "ML-DSA-128",
        "id-hash-ml-dsa-87-with-sha256",
    ] {
        let error = lookup(name).unwrap_err();
        assert_eq!(error.suggestion, None, "{name:?}");
        let message = error.to_string();
        assert!(!message.contains("did you mean"), "{message}");
        assert!(message.contains("exactly as written"), "{message}");
    }
    // Long input: no suggestion, and the message quotes only the start.
    let long = "ML-DSA-65".repeat(1000);
    let error = lookup(&long).unwrap_err();
    assert_eq!(error.suggestion, None);
    assert_eq!(error.name, long);
    let message = error.to_string();
    assert!(message.len() < 400, "{message}");
    assert!(message.contains("...\";"), "{message}");
}

/// Names of four characters or fewer get a suggestion only one edit away:
/// two edits are most of such a name.
#[test]
fn short_names_get_a_suggestion_only_one_edit_away() {
    assert_eq!(registry::suggest("Ed44"), Some("Ed448")); // one edit
    for name in ["x255", "P2", "Ed4", "ES2"] {
        // Two edits from x25519, P-256, Ed448, ES256: no suggestion.
        assert_eq!(registry::suggest(name), None, "{name}");
    }
    // Five characters may be two edits away.
    assert_eq!(registry::suggest("x2551"), Some("x25519"));
    assert_eq!(registry::suggest("ML-DSA-6"), Some("ML-DSA-65"));
}

/// Above 128 bytes no name is close to a registered one: nothing is
/// compared, so even a huge input costs only its length.
#[test]
fn names_over_128_bytes_get_no_suggestion_and_return_at_once() {
    let at_limit = format!("ML-DSA-65{}", "-".repeat(128 - "ML-DSA-65".len()));
    assert_eq!(at_limit.len(), 128);
    assert_eq!(registry::suggest(&at_limit), Some("ML-DSA-65"));
    let over = format!("{at_limit}-");
    assert_eq!(over.len(), 129);
    assert_eq!(registry::suggest(&over), None);
    let huge = format!("ML-DSA-65{}", "-".repeat(10 * 1024 * 1024));
    let started = std::time::Instant::now();
    assert_eq!(registry::suggest(&huge), None);
    let error = lookup(&huge).unwrap_err();
    assert_eq!(error.suggestion, None);
    assert!(error.to_string().len() < 400);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

/// An unknown name is quoted with every character that is not visible
/// ASCII escaped: no terminal escape, line break or bidirectional override
/// reaches a log through the message.
#[test]
fn unknown_names_are_quoted_without_control_or_bidi_characters() {
    for (name, escaped) in [
        ("ML\u{1b}[2J-DSA", "ML\\u{1b}[2J-DSA"),
        (
            "ES256\nERROR forged log line",
            "ES256\\u{a}ERROR forged log line",
        ),
        ("ES\u{202e}652", "ES\\u{202e}652"),
        ("ES\u{2066}256\u{2069}", "ES\\u{2066}256\\u{2069}"),
        ("a\"b\\c", "a\\u{22}b\\u{5c}c"),
        ("caf\u{e9}", "caf\\u{e9}"),
    ] {
        let message = lookup(name).unwrap_err().to_string();
        assert!(
            message.starts_with(&format!("unknown algorithm \"{escaped}\"")),
            "{message}"
        );
        assert!(
            message.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "{message:?}"
        );
    }
}
