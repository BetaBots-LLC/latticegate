//! PKCS#8 and SubjectPublicKeyInfo against the example keys of RFC 9881
//! (ML-DSA, Appendix C) and RFC 9935 (ML-KEM, Appendix C), including the
//! deliberately inconsistent keys of Appendix C.4, plus structural negative
//! cases built by hand.
//!
//! These run under either backend. The `aws-lc` backend refuses ML-KEM keys
//! in seed form (and so the `both` form, whose check expands the seed) and
//! the hybrids (decision record 0016): there the tests assert the refusal.

#![allow(missing_docs)]

mod common;

use common::{AWS_LC, assert_refused, data, fresh_kem_key, mlkem_key, pem_to_der};
use latticegate::{
    DecapsulationKey, EncapsulationKey, Error, KemAlgorithm, SignatureAlgorithm, SigningKey,
    VerifyingKey,
};

/// Every RFC example derives from the seed 000102….
fn example_seed(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i).unwrap()).collect()
}

const ML_DSA: [(SignatureAlgorithm, &str); 3] = [
    (SignatureAlgorithm::MlDsa44, "1_1"),
    (SignatureAlgorithm::MlDsa65, "1_2"),
    (SignatureAlgorithm::MlDsa87, "1_3"),
];

const ML_KEM: [(KemAlgorithm, &str); 3] = [
    (KemAlgorithm::MlKem512, "1_1"),
    (KemAlgorithm::MlKem768, "1_2"),
    (KemAlgorithm::MlKem1024, "1_3"),
];

#[test]
fn rfc_9881_appendix_c_ml_dsa_examples() {
    for (index, (algorithm, section)) in ML_DSA.iter().enumerate() {
        let seed = example_seed(32);
        let expected = SigningKey::from_seed(*algorithm, &seed).unwrap();
        let public_pem = data(&format!("rfc9881/rfc9881-C_2-{}-public-key.pem", index + 1));
        let public = VerifyingKey::from_public_key_pem(*algorithm, &public_pem).unwrap();
        assert_eq!(public.algorithm(), *algorithm);
        assert_eq!(
            public,
            expected.verifying_key(),
            "C.2 public key, {algorithm}"
        );
        assert_eq!(expected.verifying_key().to_public_key_pem(), public_pem);

        // C.1.x.1, seed form: import, and our export is byte-identical.
        let seed_pem = data(&format!("rfc9881/rfc9881-C_{section}_1-1-private-key.pem"));
        let key = SigningKey::from_pkcs8_pem(*algorithm, &seed_pem).unwrap();
        assert_eq!(key.algorithm(), *algorithm);
        assert_eq!(key.to_seed().unwrap().as_bytes(), &seed[..]);
        assert_eq!(expected.to_pkcs8_pem().unwrap().as_str(), seed_pem);
        assert_eq!(expected.to_pkcs8_der().unwrap().len(), 54);

        // C.1.x.2, expanded form: validated import, no seed.
        let expanded_pem = data(&format!("rfc9881/rfc9881-C_{section}_2-1-private-key.pem"));
        let key = SigningKey::from_pkcs8_pem(*algorithm, &expanded_pem).unwrap();
        assert_eq!(key.verifying_key(), public);
        assert_eq!(key.to_seed().unwrap_err(), Error::SeedUnavailable);

        // C.1.x.3, both: consistent, keeps the seed.
        let both_pem = data(&format!("rfc9881/rfc9881-C_{section}_3-1-private-key.pem"));
        let key = SigningKey::from_pkcs8_pem(*algorithm, &both_pem).unwrap();
        assert_eq!(key.to_seed().unwrap().as_bytes(), &seed[..]);
        assert_eq!(key.verifying_key(), public);

        // The DER entry points accept the same bytes.
        SigningKey::from_pkcs8_der(*algorithm, &pem_to_der(&both_pem)).unwrap();
        VerifyingKey::from_public_key_der(*algorithm, &pem_to_der(&public_pem)).unwrap();
    }
}

#[test]
fn rfc_9881_appendix_c4_inconsistent_keys_are_rejected() {
    // 1: both, seed and expandedKey disagree.
    let pem = data("rfc9881/rfc9881-C_4-1-private-key.pem");
    assert_eq!(
        SigningKey::from_pkcs8_pem_any_algorithm(&pem).unwrap_err(),
        Error::InconsistentPrivateKey
    );
    // 2: expandedKey whose tr does not match its public key.
    let pem = data("rfc9881/rfc9881-C_4-2-private-key.pem");
    assert_eq!(
        SigningKey::from_pkcs8_pem_any_algorithm(&pem).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // 3: expandedKey whose t0 does not match s1 and s2.
    let pem = data("rfc9881/rfc9881-C_4-3-private-key.pem");
    assert_eq!(
        SigningKey::from_pkcs8_pem_any_algorithm(&pem).unwrap_err(),
        Error::InvalidPrivateKey
    );
}

#[test]
fn rfc_9935_appendix_c_ml_kem_examples() {
    for (index, (algorithm, section)) in ML_KEM.iter().enumerate() {
        let seed = example_seed(64);
        if AWS_LC {
            aws_lc_rfc_9935_example(*algorithm, index, section, &seed);
            continue;
        }
        let expected = DecapsulationKey::from_seed(*algorithm, &seed).unwrap();
        let public_pem = data(&format!("rfc9935/rfc9935-C_2-{}-public-key.pem", index + 1));
        let public = EncapsulationKey::from_public_key_pem(*algorithm, &public_pem).unwrap();
        assert_eq!(public.algorithm(), *algorithm);
        assert_eq!(
            public,
            expected.encapsulation_key(),
            "C.2 public key, {algorithm}"
        );
        assert_eq!(
            expected.encapsulation_key().to_public_key_pem().unwrap(),
            public_pem
        );

        let seed_pem = data(&format!("rfc9935/rfc9935-C_{section}_1-1-private-key.pem"));
        let key = DecapsulationKey::from_pkcs8_pem(*algorithm, &seed_pem).unwrap();
        assert_eq!(key.algorithm(), *algorithm);
        assert_eq!(key.to_seed().unwrap().as_bytes(), &seed[..]);
        assert_eq!(expected.to_pkcs8_pem().unwrap().as_str(), seed_pem);
        assert_eq!(expected.to_pkcs8_der().unwrap().len(), 86);

        let expanded_pem = data(&format!("rfc9935/rfc9935-C_{section}_2-1-private-key.pem"));
        let key = DecapsulationKey::from_pkcs8_pem(*algorithm, &expanded_pem).unwrap();
        assert_eq!(key.encapsulation_key(), public);
        assert_eq!(key.to_seed().unwrap_err(), Error::SeedUnavailable);

        let both_pem = data(&format!("rfc9935/rfc9935-C_{section}_3-1-private-key.pem"));
        let key = DecapsulationKey::from_pkcs8_pem(*algorithm, &both_pem).unwrap();
        assert_eq!(key.to_seed().unwrap().as_bytes(), &seed[..]);

        // The imported keys work.
        let (ct, ss) = public.encapsulate().unwrap();
        assert!(key.decapsulate(&ct).unwrap().ct_eq(&ss));
    }
}

/// RFC 9935, Appendix C, under the `aws-lc` backend: the public key and the
/// expanded form import (and agree with the first-party primitive's key for
/// the example seed); the seed and `both` forms are refused.
fn aws_lc_rfc_9935_example(algorithm: KemAlgorithm, index: usize, section: &str, seed: &[u8]) {
    let public_pem = data(&format!("rfc9935/rfc9935-C_2-{}-public-key.pem", index + 1));
    let public = EncapsulationKey::from_public_key_pem(algorithm, &public_pem).unwrap();
    assert_eq!(public.to_public_key_pem().unwrap(), public_pem);
    let first_party = mlkem_key(algorithm, &seed.try_into().unwrap());
    assert_eq!(first_party.encapsulation_key(), public, "C.2, {algorithm}");

    let seed_pem = data(&format!("rfc9935/rfc9935-C_{section}_1-1-private-key.pem"));
    assert_refused(DecapsulationKey::from_pkcs8_pem(algorithm, &seed_pem));
    let both_pem = data(&format!("rfc9935/rfc9935-C_{section}_3-1-private-key.pem"));
    assert_refused(DecapsulationKey::from_pkcs8_pem(algorithm, &both_pem));

    let expanded_pem = data(&format!("rfc9935/rfc9935-C_{section}_2-1-private-key.pem"));
    let key = DecapsulationKey::from_pkcs8_pem(algorithm, &expanded_pem).unwrap();
    assert_eq!(key.encapsulation_key(), public);
    assert_eq!(key.to_seed().unwrap_err(), Error::SeedUnavailable);
    assert_eq!(key.to_pkcs8_pem().unwrap_err(), Error::SeedUnavailable);
    let (ct, ss) = public.encapsulate().unwrap();
    assert!(key.decapsulate(&ct).unwrap().ct_eq(&ss));
}

#[test]
fn rfc_9935_appendix_c41_inconsistent_keys_are_rejected() {
    // 1: both, seed and expandedKey disagree. (The `aws-lc` backend refuses
    // every `both` key: checking it means expanding the seed.)
    let pem = data("rfc9935/rfc9935-C_4_1-1-private-key.pem");
    if AWS_LC {
        assert_refused(DecapsulationKey::from_pkcs8_pem_any_algorithm(&pem));
    } else {
        assert_eq!(
            DecapsulationKey::from_pkcs8_pem_any_algorithm(&pem).unwrap_err(),
            Error::InconsistentPrivateKey
        );
    }
    // 2: expandedKey with a mutated s_0 and a valid H(ek): passes FIPS 203
    // Section 7.3, caught by the pairwise-consistency test on import.
    let pem = data("rfc9935/rfc9935-C_4_1-2-private-key.pem");
    assert_eq!(
        DecapsulationKey::from_pkcs8_pem_any_algorithm(&pem).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // 3: expandedKey with a mutated H(ek): the hash check fails.
    let pem = data("rfc9935/rfc9935-C_4_1-3-private-key.pem");
    assert_eq!(
        DecapsulationKey::from_pkcs8_pem_any_algorithm(&pem).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // 4: both, differing only in z: the byte comparison catches it.
    let pem = data("rfc9935/rfc9935-C_4_1-4-private-key.pem");
    if AWS_LC {
        assert_refused(DecapsulationKey::from_pkcs8_pem_any_algorithm(&pem));
    } else {
        assert_eq!(
            DecapsulationKey::from_pkcs8_pem_any_algorithm(&pem).unwrap_err(),
            Error::InconsistentPrivateKey
        );
    }
}

// ---- Hand-built structures -------------------------------------------------

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else if len < 0x100 {
        out.extend([0x81, u8::try_from(len).unwrap()]);
    } else {
        out.extend([
            0x82,
            u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]);
    }
    out.extend_from_slice(contents);
    out
}

const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_KEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];

fn algorithm_identifier(oid: &[u8], parameters: Option<&[u8]>) -> Vec<u8> {
    let mut contents = tlv(0x06, oid);
    if let Some(parameters) = parameters {
        contents.extend_from_slice(parameters);
    }
    tlv(0x30, &contents)
}

fn pkcs8(version: u8, oid: &[u8], private_key: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut contents = tlv(0x02, &[version]);
    contents.extend(algorithm_identifier(oid, None));
    contents.extend(tlv(0x04, private_key));
    contents.extend_from_slice(extra);
    tlv(0x30, &contents)
}

fn spki(oid: &[u8], parameters: Option<&[u8]>, bits: &[u8]) -> Vec<u8> {
    let mut contents = algorithm_identifier(oid, parameters);
    contents.extend(tlv(0x03, bits));
    tlv(0x30, &contents)
}

#[test]
fn hand_built_pkcs8_cases() {
    let seed = example_seed(32);
    let reference = SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &seed).unwrap();
    let good = pkcs8(0, OID_ML_DSA_65, &tlv(0x80, &seed), &[]);
    assert_eq!(good, reference.to_pkcs8_der().unwrap().as_bytes());
    SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &good).unwrap();

    let public_bits = [&[0u8][..], &reference.verifying_key().to_bytes()].concat();

    // Version 2 with the matching publicKey: accepted.
    let v2 = pkcs8(
        1,
        OID_ML_DSA_65,
        &tlv(0x80, &seed),
        &tlv(0x81, &public_bits),
    );
    SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &v2).unwrap();
    // Version 2 with a publicKey that belongs to another key: rejected.
    let mut wrong_bits = public_bits.clone();
    wrong_bits[10] ^= 1;
    let mismatch = pkcs8(1, OID_ML_DSA_65, &tlv(0x80, &seed), &tlv(0x81, &wrong_bits));
    assert_eq!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &mismatch).unwrap_err(),
        Error::InconsistentPrivateKey
    );
    // RFC 5958: v2 exactly when publicKey is present.
    let v2_without = pkcs8(1, OID_ML_DSA_65, &tlv(0x80, &seed), &[]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &v2_without),
        Err(Error::InvalidEncoding { .. })
    ));
    let v1_with = pkcs8(
        0,
        OID_ML_DSA_65,
        &tlv(0x80, &seed),
        &tlv(0x81, &public_bits),
    );
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &v1_with),
        Err(Error::InvalidEncoding { .. })
    ));
    // Version 2 (value 2) does not exist.
    let v3 = pkcs8(2, OID_ML_DSA_65, &tlv(0x80, &seed), &[]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &v3),
        Err(Error::InvalidEncoding { .. })
    ));
    // Attributes are not supported.
    let attributes = pkcs8(0, OID_ML_DSA_65, &tlv(0x80, &seed), &tlv(0xa0, &[]));
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &attributes),
        Err(Error::UnsupportedEncoding { .. })
    ));
    // Trailing bytes, after the outer SEQUENCE and inside the CHOICE.
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &trailing),
        Err(Error::InvalidEncoding { .. })
    ));
    let inner_trailing = pkcs8(0, OID_ML_DSA_65, &[tlv(0x80, &seed), vec![0]].concat(), &[]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &inner_trailing),
        Err(Error::InvalidEncoding { .. })
    ));
    // Seed of the wrong length, and a seed-sized value under the expanded
    // tag: the form is chosen by tag, never by length.
    let short = pkcs8(0, OID_ML_DSA_65, &tlv(0x80, &seed[..31]), &[]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &short),
        Err(Error::InvalidLength { .. })
    ));
    let wrong_tag = pkcs8(0, OID_ML_DSA_65, &tlv(0x04, &seed), &[]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &wrong_tag),
        Err(Error::InvalidLength { .. })
    ));
    let bare = pkcs8(0, OID_ML_DSA_65, &seed, &[]);
    assert!(SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &bare).is_err());
    // Parameters present (NULL) in the AlgorithmIdentifier.
    let mut contents = tlv(0x02, &[0]);
    contents.extend(algorithm_identifier(OID_ML_DSA_65, Some(&[0x05, 0x00])));
    contents.extend(tlv(0x04, &tlv(0x80, &seed)));
    let with_null = tlv(0x30, &contents);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &with_null),
        Err(Error::InvalidEncoding { .. })
    ));
    // An unknown algorithm (Ed25519, 1.3.101.112) and the wrong kind.
    let ed25519 = pkcs8(0, &[0x2b, 0x65, 0x70], &tlv(0x04, &[0u8; 32]), &[]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &ed25519),
        Err(Error::UnsupportedEncoding { .. })
    ));
    let kem = pkcs8(0, OID_ML_KEM_768, &tlv(0x80, &example_seed(64)), &[]);
    assert_eq!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &kem).unwrap_err(),
        Error::WrongAlgorithmKind {
            algorithm: "ML-KEM-768",
            expected: "signature"
        }
    );
    if AWS_LC {
        assert_refused(DecapsulationKey::from_pkcs8_der(
            KemAlgorithm::MlKem768,
            &kem,
        ));
    } else {
        DecapsulationKey::from_pkcs8_der(KemAlgorithm::MlKem768, &kem).unwrap();
    }
    assert!(matches!(
        DecapsulationKey::from_pkcs8_der(KemAlgorithm::MlKem768, &good),
        Err(Error::WrongAlgorithmKind { .. })
    ));
    // A non-minimal length encoding of the outer SEQUENCE.
    let mut non_minimal = vec![0x30, 0x81, good[1]];
    non_minimal.extend_from_slice(&good[2..]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &non_minimal),
        Err(Error::InvalidEncoding { .. })
    ));
}

#[test]
fn hand_built_spki_cases() {
    let reference = mlkem_key(
        KemAlgorithm::MlKem768,
        &example_seed(64).try_into().unwrap(),
    );
    let key = reference.encapsulation_key().to_bytes();
    let bits = [&[0u8][..], &key].concat();
    let good = spki(OID_ML_KEM_768, None, &bits);
    assert_eq!(
        good,
        reference.encapsulation_key().to_public_key_der().unwrap()
    );
    EncapsulationKey::from_public_key_der(KemAlgorithm::MlKem768, &good).unwrap();

    // Unused bits other than 0.
    let mut odd_bits = bits.clone();
    odd_bits[0] = 1;
    assert!(matches!(
        EncapsulationKey::from_public_key_der(
            KemAlgorithm::MlKem768,
            &spki(OID_ML_KEM_768, None, &odd_bits)
        ),
        Err(Error::InvalidEncoding { .. })
    ));
    // Parameters present.
    assert!(matches!(
        EncapsulationKey::from_public_key_der(
            KemAlgorithm::MlKem768,
            &spki(OID_ML_KEM_768, Some(&[0x05, 0x00]), &bits)
        ),
        Err(Error::InvalidEncoding { .. })
    ));
    // The FIPS 203 Section 7.2 check runs on import.
    let mut bad = bits.clone();
    bad[1] = 0xff;
    bad[2] |= 0x0f;
    assert_eq!(
        EncapsulationKey::from_public_key_der(
            KemAlgorithm::MlKem768,
            &spki(OID_ML_KEM_768, None, &bad)
        ),
        Err(Error::InvalidEncapsulationKey)
    );
    // A key of the wrong size for its OID.
    assert!(matches!(
        EncapsulationKey::from_public_key_der(
            KemAlgorithm::MlKem768,
            &spki(OID_ML_KEM_768, None, &bits[..bits.len() - 1])
        ),
        Err(Error::InvalidLength { .. })
    ));
    // A signature OID with a KEM key.
    assert!(matches!(
        EncapsulationKey::from_public_key_der(
            KemAlgorithm::MlKem768,
            &spki(OID_ML_DSA_65, None, &bits)
        ),
        Err(Error::WrongAlgorithmKind { .. })
    ));
    assert!(matches!(
        VerifyingKey::from_public_key_der(SignatureAlgorithm::MlDsa65, &good),
        Err(Error::WrongAlgorithmKind { .. })
    ));
    // PEM labels are checked.
    let public_pem = reference.encapsulation_key().to_public_key_pem().unwrap();
    assert!(matches!(
        DecapsulationKey::from_pkcs8_pem(KemAlgorithm::MlKem768, &public_pem),
        Err(Error::InvalidEncoding { .. })
    ));
    let private_pem = data("rfc9935/rfc9935-C_1_2_1-1-private-key.pem");
    assert!(matches!(
        EncapsulationKey::from_public_key_pem(KemAlgorithm::MlKem768, &private_pem),
        Err(Error::InvalidEncoding { .. })
    ));
}

#[test]
fn generated_keys_round_trip() {
    for &algorithm in latticegate::backend::active().signature_algorithms() {
        let key = SigningKey::generate(algorithm).unwrap();
        let restored =
            SigningKey::from_pkcs8_pem(algorithm, key.to_pkcs8_pem().unwrap().as_str()).unwrap();
        assert_eq!(restored.verifying_key(), key.verifying_key());
        let public =
            VerifyingKey::from_public_key_pem(algorithm, &key.verifying_key().to_public_key_pem())
                .unwrap();
        assert_eq!(public, key.verifying_key());
    }
    for &algorithm in latticegate::backend::active().kem_algorithms() {
        let key = fresh_kem_key(algorithm);
        if AWS_LC {
            // An imported expanded key has no seed, so no PKCS#8 export;
            // the public key round-trips.
            assert_eq!(key.to_pkcs8_pem().unwrap_err(), Error::SeedUnavailable);
            let public_pem = key.encapsulation_key().to_public_key_pem().unwrap();
            assert_eq!(
                EncapsulationKey::from_public_key_pem(algorithm, &public_pem).unwrap(),
                key.encapsulation_key()
            );
            continue;
        }
        match key.to_pkcs8_pem() {
            Ok(pem) => {
                let restored = DecapsulationKey::from_pkcs8_pem(algorithm, pem.as_str()).unwrap();
                assert_eq!(restored.encapsulation_key(), key.encapsulation_key());
                let public_pem = key.encapsulation_key().to_public_key_pem().unwrap();
                assert_eq!(
                    EncapsulationKey::from_public_key_pem(algorithm, &public_pem).unwrap(),
                    key.encapsulation_key()
                );
            }
            Err(error) => {
                assert!(
                    matches!(error, Error::NoEncoding { .. }),
                    "{algorithm}: {error}"
                );
                assert!(algorithm.seed_len().is_none());
            }
        }
    }
}

/// Under `aws-lc` X-Wing is refused (`tests/aws_lc.rs`).
#[cfg(all(feature = "hybrid", not(feature = "aws-lc")))]
#[test]
fn xwing_pkcs8_rules() {
    // draft-connolly-cfrg-xwing-kem-11, Section 5.8.2: raw 32-byte key,
    // publicKey MUST be absent.
    const OID_XWING: &[u8] = &[
        0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xe6, 0x2d, 0x81, 0xc8, 0x7a,
    ];
    let seed = example_seed(32);
    let good = pkcs8(0, OID_XWING, &seed, &[]);
    let key = DecapsulationKey::from_pkcs8_der(KemAlgorithm::XWing, &good).unwrap();
    assert_eq!(key.algorithm(), KemAlgorithm::XWing);
    let bits = [&[0u8][..], &key.encapsulation_key().to_bytes()].concat();
    let with_public = pkcs8(1, OID_XWING, &seed, &tlv(0x81, &bits));
    assert!(matches!(
        DecapsulationKey::from_pkcs8_der(KemAlgorithm::XWing, &with_public),
        Err(Error::InvalidEncoding { .. })
    ));
    let seed_choice = pkcs8(0, OID_XWING, &tlv(0x80, &seed), &[]);
    assert!(matches!(
        DecapsulationKey::from_pkcs8_der(KemAlgorithm::XWing, &seed_choice),
        Err(Error::InvalidLength { .. })
    ));
}

// ---- Strict DER inside the nested SEQUENCEs ---------------------------------

/// Splits a DER element into (tag, contents); test data only.
fn untlv(der: &[u8]) -> (u8, Vec<u8>) {
    let (len, start) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        0x81 => (usize::from(der[2]), 3),
        0x82 => (usize::from(der[3]) | (usize::from(der[2]) << 8), 4),
        _ => unreachable!("test data uses at most two length octets"),
    };
    (der[0], der[start..start + len].to_vec())
}

/// An extra element after the BIT STRING, inside the SubjectPublicKeyInfo
/// SEQUENCE, is rejected (not only bytes after the outer SEQUENCE).
#[test]
fn spki_rejects_an_extra_element_inside_the_sequence() {
    let key = SigningKey::from_seed(SignatureAlgorithm::MlDsa44, &[7u8; 32]).unwrap();
    let (tag, mut contents) = untlv(&key.verifying_key().to_public_key_der());
    assert_eq!(tag, 0x30);
    contents.extend_from_slice(&[0x05, 0x00]); // NULL after the BIT STRING
    let bad = tlv(0x30, &contents);
    assert!(matches!(
        VerifyingKey::from_public_key_der(SignatureAlgorithm::MlDsa44, &bad),
        Err(Error::InvalidEncoding { .. })
    ));
    assert!(matches!(
        VerifyingKey::from_public_key_der_any_algorithm(&bad),
        Err(Error::InvalidEncoding { .. })
    ));
}

/// An element other than `[0]` attributes or `[1]` publicKey after the
/// privateKey, inside the OneAsymmetricKey SEQUENCE, is rejected.
#[test]
fn pkcs8_rejects_an_extra_element_after_the_private_key() {
    let key = SigningKey::from_seed(SignatureAlgorithm::MlDsa44, &[7u8; 32]).unwrap();
    let (_, mut contents) = untlv(key.to_pkcs8_der().unwrap().as_bytes());
    contents.extend_from_slice(&[0x05, 0x00]);
    let bad = tlv(0x30, &contents);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa44, &bad),
        Err(Error::InvalidEncoding { .. })
    ));
    // The same after a valid publicKey (version 2).
    let bits = [&[0u8][..], &key.verifying_key().to_bytes()].concat();
    let oid = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
    let v2 = pkcs8(1, oid, &tlv(0x80, &[7u8; 32]), &tlv(0x81, &bits));
    SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa44, &v2).unwrap();
    let mut extra = tlv(0x81, &bits);
    extra.extend_from_slice(&[0x05, 0x00]);
    let v2_extra = pkcs8(1, oid, &tlv(0x80, &[7u8; 32]), &extra);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa44, &v2_extra),
        Err(Error::InvalidEncoding { .. })
    ));
}

/// An extra element inside the `both` SEQUENCE of the private-key CHOICE is
/// rejected, for ML-KEM (RFC 9935 C.1.1.3) and ML-DSA (RFC 9881 C.1.1.3).
#[test]
fn pkcs8_both_rejects_an_extra_element() {
    for (file, kem) in [
        ("rfc9935/rfc9935-C_1_1_3-1-private-key.pem", true),
        ("rfc9881/rfc9881-C_1_1_3-1-private-key.pem", false),
    ] {
        let der = pem_to_der(&data(file));
        let (_, outer) = untlv(&der);
        // outer = INTEGER(3 bytes), AlgorithmIdentifier, OCTET STRING(privateKey)
        let version = &outer[..3];
        let algorithm_len = 2 + usize::from(outer[4]);
        let algorithm = &outer[3..3 + algorithm_len];
        let (octet_tag, choice) = untlv(&outer[3 + algorithm_len..]);
        assert_eq!(octet_tag, 0x04);
        let (both_tag, mut both) = untlv(&choice);
        assert_eq!(both_tag, 0x30, "{file} is the 'both' form");
        both.extend_from_slice(&[0x05, 0x00]);
        let mut contents = version.to_vec();
        contents.extend_from_slice(algorithm);
        contents.extend(tlv(0x04, &tlv(0x30, &both)));
        let bad = tlv(0x30, &contents);
        let result = if kem {
            DecapsulationKey::from_pkcs8_der(KemAlgorithm::MlKem512, &bad).map(drop)
        } else {
            SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa44, &bad).map(drop)
        };
        assert!(
            matches!(result, Err(Error::InvalidEncoding { .. })),
            "{file}: {result:?}"
        );
    }
}

// ---- Expected algorithm ----------------------------------------------------

/// The default importers take the expected algorithm and refuse a key of
/// another parameter set: an application configured for ML-DSA-87 must not
/// silently load an ML-DSA-44 key. `*_any_algorithm` accepts it.
#[test]
fn import_refuses_a_key_of_another_parameter_set() {
    let weak = SigningKey::from_seed(SignatureAlgorithm::MlDsa44, &[1u8; 32]).unwrap();
    let public_pem = weak.verifying_key().to_public_key_pem();
    let unexpected = Error::UnexpectedAlgorithm {
        expected: "ML-DSA-87",
        found: "ML-DSA-44",
    };
    assert_eq!(
        VerifyingKey::from_public_key_pem(SignatureAlgorithm::MlDsa87, &public_pem).unwrap_err(),
        unexpected
    );
    assert_eq!(
        VerifyingKey::from_public_key_der(
            SignatureAlgorithm::MlDsa87,
            &weak.verifying_key().to_public_key_der()
        )
        .unwrap_err(),
        unexpected
    );
    let private_pem = weak.to_pkcs8_pem().unwrap();
    assert_eq!(
        SigningKey::from_pkcs8_pem(SignatureAlgorithm::MlDsa87, private_pem.as_str()).unwrap_err(),
        unexpected
    );
    assert_eq!(
        SigningKey::from_pkcs8_der(
            SignatureAlgorithm::MlDsa87,
            weak.to_pkcs8_der().unwrap().as_bytes()
        )
        .unwrap_err(),
        unexpected
    );
    // The message names both algorithms and the way out.
    let message = unexpected.to_string();
    assert!(message.contains("ML-DSA-44") && message.contains("ML-DSA-87"));
    assert!(message.contains("_any_algorithm"));
    // One level down, the caller's own allow-list decides.
    let any = VerifyingKey::from_public_key_pem_any_algorithm(&public_pem).unwrap();
    assert_eq!(any.algorithm(), SignatureAlgorithm::MlDsa44);
    let any = SigningKey::from_pkcs8_pem_any_algorithm(private_pem.as_str()).unwrap();
    assert_eq!(any.algorithm(), SignatureAlgorithm::MlDsa44);

    let unexpected = Error::UnexpectedAlgorithm {
        expected: "ML-KEM-1024",
        found: "ML-KEM-512",
    };
    // Under `aws-lc`, which cannot export an ML-KEM key, the RFC 9935
    // example key files.
    let (public_pem, private_pem) = if AWS_LC {
        (
            data("rfc9935/rfc9935-C_2-1-public-key.pem"),
            data("rfc9935/rfc9935-C_1_1_1-1-private-key.pem"),
        )
    } else {
        let kem = DecapsulationKey::from_seed(KemAlgorithm::MlKem512, &[1u8; 64]).unwrap();
        (
            kem.encapsulation_key().to_public_key_pem().unwrap(),
            kem.to_pkcs8_pem().unwrap().as_str().to_owned(),
        )
    };
    assert_eq!(
        EncapsulationKey::from_public_key_pem(KemAlgorithm::MlKem1024, &public_pem).unwrap_err(),
        unexpected
    );
    assert_eq!(
        DecapsulationKey::from_pkcs8_pem(KemAlgorithm::MlKem1024, &private_pem).unwrap_err(),
        unexpected
    );
    assert_eq!(
        EncapsulationKey::from_public_key_pem_any_algorithm(&public_pem)
            .unwrap()
            .algorithm(),
        KemAlgorithm::MlKem512
    );
    let any = DecapsulationKey::from_pkcs8_pem_any_algorithm(&private_pem);
    if AWS_LC {
        assert_refused(any);
    } else {
        assert_eq!(any.unwrap().algorithm(), KemAlgorithm::MlKem512);
    }
}

/// The expected-algorithm check runs on the AlgorithmIdentifier, before the
/// key material is parsed: a malformed key of another parameter set is
/// reported as the wrong algorithm, not as a length error.
#[test]
fn expected_algorithm_is_checked_before_the_key_material() {
    let oid_ml_dsa_44 = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
    let short = pkcs8(0, oid_ml_dsa_44, &tlv(0x80, &[0u8; 5]), &[]);
    assert_eq!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &short).unwrap_err(),
        Error::UnexpectedAlgorithm {
            expected: "ML-DSA-65",
            found: "ML-DSA-44",
        }
    );
    assert!(matches!(
        SigningKey::from_pkcs8_der_any_algorithm(&short),
        Err(Error::InvalidLength { .. })
    ));
    // The kind is checked first: an ML-KEM key given to SigningKey.
    let kem = pkcs8(0, OID_ML_KEM_768, &tlv(0x80, &example_seed(64)), &[]);
    assert!(matches!(
        SigningKey::from_pkcs8_der(SignatureAlgorithm::MlDsa65, &kem),
        Err(Error::WrongAlgorithmKind { .. })
    ));
}

/// Without the `hybrid` feature an X-Wing key (draft -11 Appendix D) is
/// recognised and refused with the feature that would enable it, not with
/// a generic "unknown algorithm" message.
#[cfg(not(feature = "hybrid"))]
#[test]
fn xwing_key_without_the_hybrid_feature_names_the_feature() {
    let not_enabled = Error::AlgorithmNotEnabled {
        algorithm: "X-Wing",
        feature: "hybrid",
    };
    let private_pem = data("xwing/xwing11-D-1-private-key.pem");
    assert_eq!(
        DecapsulationKey::from_pkcs8_pem_any_algorithm(&private_pem).unwrap_err(),
        not_enabled
    );
    assert_eq!(
        DecapsulationKey::from_pkcs8_pem(KemAlgorithm::MlKem768, &private_pem).unwrap_err(),
        not_enabled
    );
    let public_pem = data("xwing/xwing11-D-2-public-key.pem");
    assert_eq!(
        EncapsulationKey::from_public_key_pem_any_algorithm(&public_pem).unwrap_err(),
        not_enabled
    );
    assert!(not_enabled.to_string().contains("\"hybrid\""));
    // The same answer as the name parser gives.
    assert_eq!(KemAlgorithm::from_name("X-Wing").unwrap_err(), not_enabled);
}
