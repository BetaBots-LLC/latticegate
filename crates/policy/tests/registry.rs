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
                assert_eq!(a.family, Family::ModuleLattice, "{}", a.name);
                assert!(a.curve.is_none(), "{}", a.name);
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
