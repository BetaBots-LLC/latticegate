//! Key import from PKCS#8 (RFC 5958) and SubjectPublicKeyInfo (RFC 5280),
//! in DER and PEM (RFC 7468), for ML-DSA (RFC 9881), SLH-DSA (RFC 9909,
//! feature `slh-dsa`), ML-KEM (RFC 9935) and X-Wing (feature `hybrid`): the
//! `latticegate` crate.
//!
//! Input: one mode byte, then
//!
//! - mode 0 / 4: a signature private key (ML-DSA, SLH-DSA), DER / PEM;
//! - mode 1 / 5: a signature public key, DER / PEM;
//! - mode 2 / 6: a KEM private key, DER / PEM;
//! - mode 3 / 7: a KEM public key, DER / PEM.
//!
//! Checked beyond "no panic": an accepted SubjectPublicKeyInfo encodes back
//! to the same DER (one encoding per key: the importer refuses BER, absent
//! or extra parameters and trailing data); an accepted private key exports
//! to PKCS#8 that imports to the same key, and exporting again gives the
//! same bytes; the importer for the key's own algorithm accepts it and the
//! one for another algorithm refuses it; an accepted PEM block holds DER
//! that the DER importer accepts as the same key.

#![no_main]

use latticegate::{
    DecapsulationKey, EncapsulationKey, KemAlgorithm, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use latticegate_fuzz_fixtures::base64_decode;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, input)) = data.split_first() else {
        return;
    };
    match mode % 8 {
        0 => signature_private(input),
        1 => signature_public(input),
        2 => kem_private(input),
        3 => kem_public(input),
        pem_mode => {
            let Ok(text) = core::str::from_utf8(input) else {
                return;
            };
            match pem_mode {
                4 => signature_private_pem(text),
                5 => signature_public_pem(text),
                6 => kem_private_pem(text),
                _ => kem_public_pem(text),
            }
        }
    }
});

/// Another algorithm of the same kind, for the "wrong algorithm" check: for
/// an SLH-DSA set, another SLH-DSA set (the two 128 sets have keys of the
/// same size, so only the object identifier tells them apart).
fn other_signature(algorithm: SignatureAlgorithm) -> SignatureAlgorithm {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::SlhDsaShake128s => SignatureAlgorithm::SlhDsaShake128f,
        other if other.is_slh_dsa() => SignatureAlgorithm::SlhDsaShake128s,
        _ => SignatureAlgorithm::MlDsa44,
    }
}

fn other_kem(algorithm: KemAlgorithm) -> KemAlgorithm {
    if algorithm == KemAlgorithm::MlKem512 {
        KemAlgorithm::MlKem768
    } else {
        KemAlgorithm::MlKem512
    }
}

fn signature_private(der: &[u8]) {
    let Ok(key) = SigningKey::from_pkcs8_der_any_algorithm(der) else {
        return;
    };
    let algorithm = key.algorithm();
    let own = SigningKey::from_pkcs8_der(algorithm, der).expect("the key's own algorithm");
    assert_eq!(own.verifying_key(), key.verifying_key());
    assert!(SigningKey::from_pkcs8_der(other_signature(algorithm), der).is_err());
    let public_der = key.verifying_key().to_public_key_der();
    let public = VerifyingKey::from_public_key_der(algorithm, &public_der)
        .expect("a key's own public key imports");
    assert_eq!(public, key.verifying_key());
    // A key imported in expanded form has no seed to export.
    let Ok(exported) = key.to_pkcs8_der() else {
        return;
    };
    let again = SigningKey::from_pkcs8_der(algorithm, exported.as_bytes())
        .expect("a key's own PKCS#8 imports");
    assert_eq!(again.verifying_key(), key.verifying_key());
    let twice = again.to_pkcs8_der().expect("a seed key exports");
    assert_eq!(
        twice.as_bytes(),
        exported.as_bytes(),
        "export is deterministic"
    );
}

fn signature_public(der: &[u8]) {
    let Ok(key) = VerifyingKey::from_public_key_der_any_algorithm(der) else {
        return;
    };
    assert_eq!(key.to_public_key_der(), der, "one DER encoding per key");
    let algorithm = key.algorithm();
    assert!(VerifyingKey::from_public_key_der(algorithm, der).is_ok());
    assert!(VerifyingKey::from_public_key_der(other_signature(algorithm), der).is_err());
    let raw = VerifyingKey::from_bytes(algorithm, &key.to_bytes()).expect("its own bytes");
    assert_eq!(raw, key);
}

fn kem_private(der: &[u8]) {
    let Ok(key) = DecapsulationKey::from_pkcs8_der_any_algorithm(der) else {
        return;
    };
    let algorithm = key.algorithm();
    let own = DecapsulationKey::from_pkcs8_der(algorithm, der).expect("the key's own algorithm");
    assert_eq!(own.encapsulation_key(), key.encapsulation_key());
    assert!(DecapsulationKey::from_pkcs8_der(other_kem(algorithm), der).is_err());
    let Ok(exported) = key.to_pkcs8_der() else {
        return;
    };
    let again = DecapsulationKey::from_pkcs8_der(algorithm, exported.as_bytes())
        .expect("a key's own PKCS#8 imports");
    assert_eq!(again.encapsulation_key(), key.encapsulation_key());
    let twice = again.to_pkcs8_der().expect("a seed key exports");
    assert_eq!(
        twice.as_bytes(),
        exported.as_bytes(),
        "export is deterministic"
    );
}

fn kem_public(der: &[u8]) {
    let Ok(key) = EncapsulationKey::from_public_key_der_any_algorithm(der) else {
        return;
    };
    let encoded = key
        .to_public_key_der()
        .expect("a key imported from SubjectPublicKeyInfo has one");
    assert_eq!(encoded, der, "one DER encoding per key");
    let algorithm = key.algorithm();
    assert!(EncapsulationKey::from_public_key_der(algorithm, der).is_ok());
    assert!(EncapsulationKey::from_public_key_der(other_kem(algorithm), der).is_err());
    let raw = EncapsulationKey::from_bytes(algorithm, &key.to_bytes()).expect("its own bytes");
    assert_eq!(raw, key);
}

/// The DER inside the single PEM block of `text`, decoded independently of
/// the importer; `None` if it cannot be found.
fn pem_body(text: &str) -> Option<Vec<u8>> {
    let after_begin = text.split_once("-----BEGIN ")?.1;
    let body = after_begin.split_once("-----")?.1;
    let body = body.split_once("-----END ")?.0;
    base64_decode(body)
}

fn signature_private_pem(text: &str) {
    let Ok(key) = SigningKey::from_pkcs8_pem_any_algorithm(text) else {
        return;
    };
    let der = pem_body(text).expect("an accepted PEM block has a Base64 body");
    let from_der = SigningKey::from_pkcs8_der_any_algorithm(&der).expect("its DER imports");
    assert_eq!(from_der.verifying_key(), key.verifying_key());
}

fn signature_public_pem(text: &str) {
    let Ok(key) = VerifyingKey::from_public_key_pem_any_algorithm(text) else {
        return;
    };
    let der = pem_body(text).expect("an accepted PEM block has a Base64 body");
    assert_eq!(
        key.to_public_key_der(),
        der,
        "the PEM body is the key's DER"
    );
    let again = VerifyingKey::from_public_key_pem(key.algorithm(), &key.to_public_key_pem())
        .expect("a key's own PEM imports");
    assert_eq!(again, key);
}

fn kem_private_pem(text: &str) {
    let Ok(key) = DecapsulationKey::from_pkcs8_pem_any_algorithm(text) else {
        return;
    };
    let der = pem_body(text).expect("an accepted PEM block has a Base64 body");
    let from_der = DecapsulationKey::from_pkcs8_der_any_algorithm(&der).expect("its DER imports");
    assert_eq!(from_der.encapsulation_key(), key.encapsulation_key());
}

fn kem_public_pem(text: &str) {
    let Ok(key) = EncapsulationKey::from_public_key_pem_any_algorithm(text) else {
        return;
    };
    let der = pem_body(text).expect("an accepted PEM block has a Base64 body");
    assert_eq!(
        key.to_public_key_der().expect("it has one"),
        der,
        "the PEM body is the key's DER"
    );
    let pem = key.to_public_key_pem().expect("it has one");
    let again = EncapsulationKey::from_public_key_pem(key.algorithm(), &pem)
        .expect("a key's own PEM imports");
    assert_eq!(again, key);
}
