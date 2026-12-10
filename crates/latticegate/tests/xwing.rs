//! X-Wing against draft-connolly-cfrg-xwing-kem-11: the draft's own test
//! vectors (Appendix C) and X.509 example (Appendix D), plus a differential
//! test against the independent RustCrypto `x-wing` crate.

// With the `aws-lc` backend the hybrids are refused; tests/aws_lc.rs
// asserts it (decision record 0016).
#![cfg(all(feature = "hybrid", not(feature = "aws-lc")))]
#![allow(missing_docs)]

mod common;

use common::{Scripted, data, hex};
use latticegate::{DecapsulationKey, EncapsulationKey, Error, KemAlgorithm};
use x_wing::{Decapsulate, Decapsulator, KeyExport};

const ALG: KemAlgorithm = KemAlgorithm::XWing;

struct Vector {
    seed: Vec<u8>,
    sk: Vec<u8>,
    pk: Vec<u8>,
    eseed: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

/// The three vectors of draft-connolly-cfrg-xwing-kem-11, Appendix C,
/// extracted by `tests/data/scripts/xwing_vectors.py`.
fn vectors() -> Vec<Vector> {
    let text = data("xwing/xwing11-C-test-vectors.txt");
    let mut vectors = Vec::new();
    for block in text.split("\n\n").filter(|b| !b.trim().is_empty()) {
        let field = |name: &str| {
            block
                .lines()
                .find_map(|line| {
                    line.strip_prefix(name)
                        .and_then(|rest| rest.strip_prefix(' '))
                })
                .map(hex)
                .unwrap_or_else(|| panic!("missing {name}"))
        };
        vectors.push(Vector {
            seed: field("seed"),
            sk: field("sk"),
            pk: field("pk"),
            eseed: field("eseed"),
            ct: field("ct"),
            ss: field("ss"),
        });
    }
    vectors
}

#[test]
fn draft_11_appendix_c_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 3, "Appendix C has three vectors");
    for (i, v) in vectors.iter().enumerate() {
        // Section 5.2.1: GenerateKeyPairDerand(seed) = (seed, pk).
        assert_eq!(v.sk, v.seed);
        let key = DecapsulationKey::from_seed(ALG, &v.seed).unwrap();
        assert_eq!(key.encapsulation_key().to_bytes(), v.pk, "pk of vector {i}");
        assert_eq!(key.to_seed().unwrap().as_bytes(), &v.sk[..]);

        // Section 5.4.1: EncapsulateDerand(pk, eseed). The runtime API
        // draws the ML-KEM randomness first and the X25519 key second, which
        // is eseed[0:32] ‖ eseed[32:64].
        let public = EncapsulationKey::from_bytes(ALG, &v.pk).unwrap();
        let mut script = Scripted::new(&v.eseed);
        let (ct, ss) = public.encapsulate_with_rng(&mut script).unwrap();
        assert!(script.exhausted());
        assert_eq!(script.calls, [32, 32]);
        assert_eq!(ct, v.ct, "ct of vector {i}");
        assert_eq!(ss.as_bytes(), &v.ss[..], "ss of vector {i}");

        // Section 5.5: Decapsulate(ct, sk).
        assert_eq!(key.decapsulate(&v.ct).unwrap().as_bytes(), &v.ss[..]);
    }
}

#[test]
fn generate_draws_a_32_byte_seed_then_tests_the_key() {
    let seed = [0x61u8; 32];
    let mut script = Scripted::new(&[&seed[..], &[0x62u8; 32]].concat());
    let key = DecapsulationKey::generate_with_rng(ALG, &mut script).unwrap();
    assert!(script.exhausted());
    assert_eq!(script.calls, [32, 32], "seed, then the self-test message");
    assert_eq!(key.to_seed().unwrap().as_bytes(), &seed[..]);
}

/// Differential test against RustCrypto `x-wing` 0.1 (an independent
/// implementation, used only as an oracle).
#[test]
fn agrees_with_the_x_wing_crate() {
    for i in 0u8..16 {
        let seed = [i.wrapping_mul(37).wrapping_add(1); 32];
        let ours = DecapsulationKey::from_seed(ALG, &seed).unwrap();
        let theirs = x_wing::DecapsulationKey::from(seed);
        let their_public = theirs.encapsulation_key().to_bytes();
        assert_eq!(ours.encapsulation_key().to_bytes(), their_public.as_slice());

        // Ours encapsulates, theirs decapsulates.
        let (ct, ss) = ours.encapsulation_key().encapsulate().unwrap();
        let ct_array = x_wing::Ciphertext::try_from(&ct[..]).unwrap();
        assert_eq!(theirs.decapsulate(&ct_array).as_slice(), ss.as_bytes());

        // Theirs encapsulates (derandomized), ours decapsulates.
        let eseed = [i ^ 0xa5; 64];
        let their_key = x_wing::EncapsulationKey::try_from(&their_public[..]).unwrap();
        let (their_ct, their_ss) = their_key.encapsulate_deterministic(&eseed.into());
        assert_eq!(
            ours.decapsulate(their_ct.as_slice()).unwrap().as_bytes(),
            their_ss.as_slice()
        );

        // And our derandomized encapsulation matches theirs byte for byte.
        let (our_ct, our_ss) = ours
            .encapsulation_key()
            .encapsulate_with_rng(&mut Scripted::new(&eseed))
            .unwrap();
        assert_eq!(our_ct, their_ct.as_slice());
        assert_eq!(our_ss.as_bytes(), their_ss.as_slice());
    }
}

#[test]
fn appendix_d_x509_example() {
    // Appendix D: the keypair "with private key 0001…1f".
    let seed: Vec<u8> = (0u8..32).collect();
    let key = DecapsulationKey::from_seed(ALG, &seed).unwrap();

    let private_pem = data("xwing/xwing11-D-1-private-key.pem");
    let imported = DecapsulationKey::from_pkcs8_pem(KemAlgorithm::XWing, &private_pem).unwrap();
    assert_eq!(imported.algorithm(), ALG);
    assert_eq!(imported.to_seed().unwrap().as_bytes(), &seed[..]);
    // Our export is byte-identical to the draft's example.
    assert_eq!(key.to_pkcs8_pem().unwrap().as_str(), private_pem);

    let public_pem = data("xwing/xwing11-D-2-public-key.pem");
    let public = EncapsulationKey::from_public_key_pem(KemAlgorithm::XWing, &public_pem).unwrap();
    assert_eq!(public, key.encapsulation_key());
    assert_eq!(
        key.encapsulation_key().to_public_key_pem().unwrap(),
        public_pem
    );
}

#[test]
fn rejection_paths() {
    let v = &vectors()[0];
    let key = DecapsulationKey::from_seed(ALG, &v.seed).unwrap();
    // The ML-KEM half of the encapsulation key must pass FIPS 203 Section
    // 7.2 (draft Section 4: "MUST perform the encapsulation key check").
    let mut bad = v.pk.clone();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    assert_eq!(
        EncapsulationKey::from_bytes(ALG, &bad),
        Err(Error::InvalidEncapsulationKey)
    );
    // Any 32 bytes are an X25519 public value.
    let mut other_x = v.pk.clone();
    other_x[1184..].fill(0);
    EncapsulationKey::from_bytes(ALG, &other_x).unwrap();
    // Wrong lengths.
    assert!(matches!(
        key.decapsulate(&v.ct[1..]),
        Err(Error::InvalidLength { .. })
    ));
    assert!(matches!(
        EncapsulationKey::from_bytes(ALG, &v.pk[..1184]),
        Err(Error::InvalidLength { .. })
    ));
    assert!(matches!(
        DecapsulationKey::from_seed(ALG, &[0u8; 64]),
        Err(Error::InvalidLength { .. })
    ));
    // A modified ML-KEM ciphertext yields a different secret (implicit
    // rejection), not an error; so does a modified X25519 part.
    for position in [0, 1087, 1088, 1119] {
        let mut ct = v.ct.clone();
        ct[position] ^= 1;
        let ss = key.decapsulate(&ct).unwrap();
        assert_ne!(ss.as_bytes(), &v.ss[..], "position {position}");
    }
    // X-Wing specifies no all-zero check (the X25519 values are hashed into
    // the secret): a small-order X25519 ciphertext is not an error.
    let mut ct = v.ct.clone();
    ct[1088..].fill(0);
    key.decapsulate(&ct).unwrap();
}
