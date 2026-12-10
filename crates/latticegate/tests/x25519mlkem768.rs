//! X25519MLKEM768 (RFC 10024): an independent recomputation of the client
//! share, the server share and the 64-byte shared secret from separately
//! obtained components (RustCrypto `ml-kem` 0.3 for ML-KEM-768 and
//! `x25519-dalek` used directly for X25519), and the checks RFC 10024
//! Section 4 requires.
//!
//! No official known-answer vectors for X25519MLKEM768 were found: RFC 10024
//! has no test-vector appendix, and a search on 2026-12-04 found none
//! published elsewhere. The recomputation below is the substitute.

// With the `aws-lc` backend the hybrids are refused; tests/aws_lc.rs
// asserts it (decision record 0016).
#![cfg(all(feature = "hybrid", not(feature = "aws-lc")))]
#![allow(missing_docs)]

mod common;

use common::{Recording, Scripted};
use latticegate::{DecapsulationKey, EncapsulationKey, Error, KemAlgorithm};
use ml_kem::{Decapsulate, KeyExport};
use x25519_dalek::{PublicKey, StaticSecret};

const ALG: KemAlgorithm = KemAlgorithm::X25519MlKem768;

fn x25519_public(scalar: &[u8]) -> [u8; 32] {
    let scalar: [u8; 32] = scalar.try_into().unwrap();
    PublicKey::from(&StaticSecret::from(scalar)).to_bytes()
}

#[test]
fn independent_recomputation() {
    for run in 0..8u64 {
        // Client: ML-KEM-768 key generation draws d, z and the self-test
        // message; then the X25519 private key is drawn.
        let mut client_rng = Recording::new(0x1000 + run);
        let client = DecapsulationKey::generate_with_rng(ALG, &mut client_rng).unwrap();
        let draws = client_rng.draws.clone();
        assert_eq!(
            draws.iter().map(Vec::len).collect::<Vec<_>>(),
            [32, 32, 32, 32]
        );
        let (d, z, x25519_scalar) = (&draws[0], &draws[1], &draws[3]);

        let seed = ml_kem::Seed::try_from(&[d.as_slice(), z.as_slice()].concat()[..]).unwrap();
        let reference = ml_kem::DecapsulationKey768::from_seed(seed);
        let reference_ek = reference.encapsulation_key().to_bytes();
        let client_x25519 = x25519_public(x25519_scalar);

        // RFC 10024 Section 4.1: client share = ML-KEM ek (1184) ‖ X25519 (32).
        let client_share = client.encapsulation_key().to_bytes();
        let mut expected_share = reference_ek.to_vec();
        expected_share.extend_from_slice(&client_x25519);
        assert_eq!(client_share.len(), 1216);
        assert_eq!(client_share, expected_share);

        // Server: ML-KEM encapsulation randomness m, then the X25519
        // ephemeral private key.
        let run_byte = u8::try_from(run).unwrap();
        let m = [run_byte ^ 0x3c; 32];
        let e = [run_byte ^ 0xc3; 32];
        let server_key = EncapsulationKey::from_bytes(ALG, &client_share).unwrap();
        let (server_share, server_secret) = server_key
            .encapsulate_with_rng(&mut Scripted::new(&[m, e].concat()))
            .unwrap();

        let (reference_ct, reference_ss) = reference
            .encapsulation_key()
            .encapsulate_deterministic(&m.into());
        let server_x25519 = x25519_public(&e);
        let x25519_secret = x25519_dalek::x25519(e, client_x25519);

        // Section 4.2: server share = ML-KEM ciphertext (1088) ‖ X25519 (32).
        let mut expected_server_share = reference_ct.to_vec();
        expected_server_share.extend_from_slice(&server_x25519);
        assert_eq!(server_share.len(), 1120);
        assert_eq!(server_share, expected_server_share);

        // Section 4.3: secret = ML-KEM secret (32) ‖ X25519 secret (32).
        let mut expected_secret = reference_ss.to_vec();
        expected_secret.extend_from_slice(&x25519_secret);
        assert_eq!(server_secret.len(), 64);
        assert_eq!(server_secret.as_bytes(), &expected_secret[..]);

        // The client derives the same 64 bytes; so does the reference.
        let client_secret = client.decapsulate(&server_share).unwrap();
        assert_eq!(client_secret.as_bytes(), &expected_secret[..]);
        assert_eq!(
            reference.decapsulate(&reference_ct).to_vec(),
            reference_ss.to_vec()
        );
    }
}

/// Low-order X25519 points (RFC 7748 Section 6.1; the u-coordinates listed
/// in the Curve25519 literature): every one yields the all-zero output.
const LOW_ORDER: [[u8; 32]; 3] = [
    [0u8; 32],
    {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    },
    // A point of order 8 (little-endian u-coordinate, as in libsodium's
    // list of low-order points).
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
];

#[test]
fn all_zero_x25519_output_is_rejected_on_both_sides() {
    let client = DecapsulationKey::generate(ALG).unwrap();
    let share = client.encapsulation_key().to_bytes();
    let (server_share, _) = EncapsulationKey::from_bytes(ALG, &share)
        .unwrap()
        .encapsulate()
        .unwrap();
    for point in LOW_ORDER {
        // Server side: the client's X25519 share is a low-order point.
        let mut bad_client = share.clone();
        bad_client[1184..].copy_from_slice(&point);
        let key = EncapsulationKey::from_bytes(ALG, &bad_client).unwrap();
        assert_eq!(key.encapsulate().unwrap_err(), Error::NonContributoryX25519);

        // Client side: the server's X25519 share is a low-order point.
        let mut bad_server = server_share.clone();
        bad_server[1088..].copy_from_slice(&point);
        assert_eq!(
            client.decapsulate(&bad_server).unwrap_err(),
            Error::NonContributoryX25519
        );
    }
}

#[test]
fn rfc_10024_checks() {
    let client = DecapsulationKey::generate(ALG).unwrap();
    let share = client.encapsulation_key().to_bytes();

    // Section 4.2: the server MUST run the FIPS 203 Section 7.2 check on the
    // ML-KEM part (here: a coefficient encoded as 4095).
    let mut bad = share.clone();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    assert_eq!(
        EncapsulationKey::from_bytes(ALG, &bad),
        Err(Error::InvalidEncapsulationKey)
    );
    // The order matters: the ML-KEM part is first. Moving the X25519 share
    // to the front breaks the ML-KEM key (overwhelmingly likely to fail the
    // modulus check or, failing that, to encapsulate to the wrong key).
    let mut swapped = share[1184..].to_vec();
    swapped.extend_from_slice(&share[..1184]);
    if let Ok(key) = EncapsulationKey::from_bytes(ALG, &swapped) {
        let (ct, ss) = key.encapsulate().unwrap();
        let other = client.decapsulate(&ct);
        assert!(other.is_err() || !other.unwrap().ct_eq(&ss));
    }

    // Section 4.2: the client MUST check the server share's length.
    let (server_share, _) = EncapsulationKey::from_bytes(ALG, &share)
        .unwrap()
        .encapsulate()
        .unwrap();
    for len in [0, 32, 1088, 1119, 1121, 1216] {
        let mut wrong = server_share.clone();
        wrong.resize(len, 0);
        assert!(matches!(
            client.decapsulate(&wrong),
            Err(Error::InvalidLength { .. })
        ));
    }
    for len in [0, 32, 1184, 1215, 1217] {
        let mut wrong = share.clone();
        wrong.resize(len, 0);
        assert!(matches!(
            EncapsulationKey::from_bytes(ALG, &wrong),
            Err(Error::InvalidLength { .. })
        ));
    }

    // Keys are ephemeral: no seed, no stored form, no PKIX encoding.
    assert_eq!(
        client.to_seed().unwrap_err(),
        Error::SeedNotDefined {
            algorithm: "X25519MLKEM768"
        }
    );
    assert!(matches!(
        client.to_pkcs8_der(),
        Err(Error::NoEncoding { .. })
    ));
    assert!(matches!(
        client.encapsulation_key().to_public_key_der(),
        Err(Error::NoEncoding { .. })
    ));
    assert!(matches!(
        DecapsulationKey::from_seed(ALG, &[0u8; 96]),
        Err(Error::SeedNotDefined { .. })
    ));
}
