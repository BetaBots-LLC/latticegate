//! Arbitrary bytes into every parsing entry point: none may panic, and none
//! may accept garbage silently. Inputs are random lengths and contents,
//! exact-length random contents, and mutations (bit flips, truncations,
//! extensions) of valid encodings, from a fixed-seed generator so that a
//! failure reproduces.

#![allow(missing_docs)]

mod common;

use common::{AWS_LC, data, fresh_kem_key, next_u64, pem_to_der, random_bytes};
use latticegate::{
    DecapsulationKey, EncapsulationKey, KemAlgorithm, SignatureAlgorithm, SigningKey, VerifyingKey,
};

/// Feeds `input` to every DER parser, both the expected-algorithm entry
/// points and the `*_any_algorithm` ones. Results are ignored: the test is
/// that nothing panics.
fn parse_everything(input: &[u8]) {
    let sig = SignatureAlgorithm::default();
    let kem = KemAlgorithm::default();
    let _ = SigningKey::from_pkcs8_der(sig, input);
    let _ = DecapsulationKey::from_pkcs8_der(kem, input);
    let _ = VerifyingKey::from_public_key_der(sig, input);
    let _ = EncapsulationKey::from_public_key_der(kem, input);
    let _ = SigningKey::from_pkcs8_der_any_algorithm(input);
    let _ = DecapsulationKey::from_pkcs8_der_any_algorithm(input);
    let _ = VerifyingKey::from_public_key_der_any_algorithm(input);
    let _ = EncapsulationKey::from_public_key_der_any_algorithm(input);
    if let Ok(text) = core::str::from_utf8(input) {
        parse_text(text);
    }
}

/// Feeds `text` to every text parser.
fn parse_text(text: &str) {
    let sig = SignatureAlgorithm::default();
    let kem = KemAlgorithm::default();
    let _ = SigningKey::from_pkcs8_pem(sig, text);
    let _ = DecapsulationKey::from_pkcs8_pem(kem, text);
    let _ = VerifyingKey::from_public_key_pem(sig, text);
    let _ = EncapsulationKey::from_public_key_pem(kem, text);
    let _ = SigningKey::from_pkcs8_pem_any_algorithm(text);
    let _ = DecapsulationKey::from_pkcs8_pem_any_algorithm(text);
    let _ = VerifyingKey::from_public_key_pem_any_algorithm(text);
    let _ = EncapsulationKey::from_public_key_pem_any_algorithm(text);
    let _ = SignatureAlgorithm::from_name(text);
    let _ = KemAlgorithm::from_name(text);
}

/// Mutations of `valid`: every truncation, a few extensions, and random
/// bit flips.
fn mutations(valid: &[u8], state: &mut u64, flips: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for len in 0..valid.len().min(200) {
        out.push(valid[..len].to_vec());
    }
    for extra in [1usize, 2, 7] {
        let mut longer = valid.to_vec();
        longer.extend(random_bytes(state, extra));
        out.push(longer);
    }
    for _ in 0..flips {
        let mut flipped = valid.to_vec();
        let position = usize::try_from(next_u64(state) % valid.len() as u64).unwrap();
        flipped[position] ^= 1 << (next_u64(state) % 8);
        out.push(flipped);
    }
    out
}

#[test]
fn random_bytes_into_every_der_and_pem_parser() {
    let mut state = 0x5eed_0001u64;
    for _ in 0..3000 {
        let len = usize::try_from(next_u64(&mut state) % 300).unwrap();
        parse_everything(&random_bytes(&mut state, len));
    }
    // Random bytes behind a plausible DER header of every small length.
    for header in [
        [0x30u8, 0x34],
        [0x30, 0x54],
        [0x30, 0x81],
        [0x30, 0x82],
        [0x04, 0x20],
        [0x80, 0x20],
    ] {
        for _ in 0..300 {
            let len = usize::try_from(next_u64(&mut state) % 100).unwrap();
            let mut input = header.to_vec();
            input.extend(random_bytes(&mut state, len));
            parse_everything(&input);
        }
    }
    // Random printable text with PEM armour.
    for label in ["PRIVATE KEY", "PUBLIC KEY", "ENCRYPTED PRIVATE KEY", "X"] {
        for _ in 0..200 {
            let len = usize::try_from(next_u64(&mut state) % 200).unwrap();
            let body: String = random_bytes(&mut state, len)
                .into_iter()
                .map(|b| char::from(0x20 + b % 0x5f))
                .collect();
            parse_text(&format!(
                "-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"
            ));
        }
    }
}

/// The algorithm name a DER private key or public key parses to, if any.
fn parsed_algorithm(der: &[u8]) -> Option<&'static str> {
    if let Ok(key) = SigningKey::from_pkcs8_der_any_algorithm(der) {
        return Some(key.algorithm().name());
    }
    if let Ok(key) = DecapsulationKey::from_pkcs8_der_any_algorithm(der) {
        return Some(key.algorithm().name());
    }
    if let Ok(key) = VerifyingKey::from_public_key_der_any_algorithm(der) {
        return Some(key.algorithm().name());
    }
    EncapsulationKey::from_public_key_der_any_algorithm(der)
        .ok()
        .map(|key| key.algorithm().name())
}

#[test]
fn mutations_of_valid_encodings() {
    let mut state = 0x5eed_0002u64;
    // (encoding, length of the key material at its end, algorithm name)
    let mut valid: Vec<(Vec<u8>, usize, &'static str)> = Vec::new();
    for &algorithm in latticegate::backend::active().signature_algorithms() {
        let key = SigningKey::from_seed(algorithm, &vec![1u8; algorithm.seed_len()]).unwrap();
        // ML-DSA keys are stored as the 32-byte seed; SLH-DSA keys as the
        // 4n-byte FIPS 205 key (RFC 9909).
        let material = if algorithm.is_slh_dsa() {
            algorithm.expanded_signing_key_len()
        } else {
            32
        };
        valid.push((
            key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            material,
            algorithm.name(),
        ));
        let public = key.verifying_key();
        valid.push((
            public.to_public_key_der(),
            public.to_bytes().len(),
            algorithm.name(),
        ));
    }
    for &algorithm in latticegate::backend::active().kem_algorithms() {
        let Some(seed_len) = algorithm.seed_len() else {
            continue;
        };
        if AWS_LC {
            // No ML-KEM seeds under `aws-lc`: the RFC 9935 expanded-form
            // example keys instead.
            let section = match algorithm {
                KemAlgorithm::MlKem512 => "1_1",
                KemAlgorithm::MlKem768 => "1_2",
                _ => "1_3",
            };
            let pem = data(&format!("rfc9935/rfc9935-C_{section}_2-1-private-key.pem"));
            let der = pem_to_der(&pem);
            let key = DecapsulationKey::from_pkcs8_der(algorithm, &der).unwrap();
            let material = algorithm.encapsulation_key_len() * 2 - 32 + 64;
            valid.push((der, material, algorithm.name()));
            let public = key.encapsulation_key();
            valid.push((
                public.to_public_key_der().unwrap(),
                public.to_bytes().len(),
                algorithm.name(),
            ));
            continue;
        }
        let key = DecapsulationKey::from_seed(algorithm, &vec![1u8; seed_len]).unwrap();
        valid.push((
            key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            seed_len,
            algorithm.name(),
        ));
        let public = key.encapsulation_key();
        valid.push((
            public.to_public_key_der().unwrap(),
            public.to_bytes().len(),
            algorithm.name(),
        ));
    }
    for (encoding, payload, name) in &valid {
        assert_eq!(parsed_algorithm(encoding), Some(*name));
        // Truncations, extensions and random flips anywhere: no panic. A
        // well-formed SLH-DSA private key is checked by recomputing its top
        // tree, so those get fewer random flips.
        let flips = if name.starts_with("SLH-DSA") { 30 } else { 200 };
        for mutated in mutations(encoding, &mut state, flips) {
            parse_everything(&mutated);
        }
        // Every single-bit flip in the DER structure (everything before the
        // key material): rejected, unless it turns one object identifier
        // into another valid one, in which case the key is read as that
        // algorithm (a different, valid key), never as the original.
        let header = encoding.len() - payload;
        for position in 0..header {
            for bit in 0..8 {
                let mut flipped = encoding.clone();
                flipped[position] ^= 1 << bit;
                if let Some(parsed) = parsed_algorithm(&flipped) {
                    assert_ne!(
                        parsed, *name,
                        "{name}: flip at byte {position} bit {bit} accepted"
                    );
                }
            }
        }
    }
}

#[test]
fn random_bytes_into_every_raw_parser() {
    let mut state = 0x5eed_0003u64;
    for &algorithm in latticegate::backend::active().signature_algorithms() {
        let signer = SigningKey::from_seed(algorithm, &vec![2u8; algorithm.seed_len()]).unwrap();
        let verifier = signer.verifying_key();
        for _ in 0..200 {
            let len = usize::try_from(next_u64(&mut state) % 5000).unwrap();
            let bytes = random_bytes(&mut state, len);
            let _ = VerifyingKey::from_bytes(algorithm, &bytes);
            let _ = SigningKey::from_seed(algorithm, &bytes);
            assert!(verifier.verify(b"m", b"", &bytes).is_err());
            assert!(verifier.verify_mu(&[0u8; 64], &bytes).is_err());
        }
        // An SLH-DSA import recomputes the top XMSS tree: fewer rounds.
        let rounds = if algorithm.is_slh_dsa() { 5 } else { 50 };
        for _ in 0..rounds {
            // Exact lengths: public keys always decode; random expanded keys
            // and signatures must be rejected.
            let public = random_bytes(&mut state, algorithm.verifying_key_len());
            let key = VerifyingKey::from_bytes(algorithm, &public).unwrap();
            let signature = random_bytes(&mut state, algorithm.signature_len());
            assert!(key.verify(b"m", b"", &signature).is_err());
            let expanded = random_bytes(&mut state, algorithm.expanded_signing_key_len());
            assert!(SigningKey::from_expanded_bytes(algorithm, &expanded).is_err());
        }
    }
    for &algorithm in latticegate::backend::active().kem_algorithms() {
        let receiver = fresh_kem_key(algorithm);
        for _ in 0..200 {
            let len = usize::try_from(next_u64(&mut state) % 4000).unwrap();
            let bytes = random_bytes(&mut state, len);
            let _ = EncapsulationKey::from_bytes(algorithm, &bytes);
            let _ = DecapsulationKey::from_seed(algorithm, &bytes);
            let _ = DecapsulationKey::from_expanded_bytes(algorithm, &bytes);
            let _ = receiver.decapsulate(&bytes);
        }
        for _ in 0..50 {
            // Exact-length ciphertexts: decapsulation answers (implicit
            // rejection), or for X25519MLKEM768 may reject an all-zero
            // X25519 output; it never panics.
            let ciphertext = random_bytes(&mut state, algorithm.ciphertext_len());
            let _ = receiver.decapsulate(&ciphertext);
            let public = random_bytes(&mut state, algorithm.encapsulation_key_len());
            // Uniform random bytes almost never pass the modulus check.
            assert!(EncapsulationKey::from_bytes(algorithm, &public).is_err());
            if !algorithm.is_hybrid() {
                let expanded_len = match algorithm {
                    KemAlgorithm::MlKem512 => 1632,
                    KemAlgorithm::MlKem768 => 2400,
                    _ => 3168,
                };
                let expanded = random_bytes(&mut state, expanded_len);
                assert!(DecapsulationKey::from_expanded_bytes(algorithm, &expanded).is_err());
            }
        }
    }
}
