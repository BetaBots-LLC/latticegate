//! The message representative μ and the formatted message M′, re-derived
//! directly from the text of FIPS 204, independently of `src/hash.rs` (added
//! from the independent specification review).
//!
//! * Pure ML-DSA, Algorithm 2 line 10 and Algorithm 7 line 6:
//!   μ = H(H(pk, 64) ‖ 0x00 ‖ |ctx| ‖ ctx ‖ M, 64).
//! * HashML-DSA, Algorithm 4 line 23:
//!   μ = H(H(pk, 64) ‖ 0x01 ‖ |ctx| ‖ ctx ‖ DER(OID) ‖ PH(M), 64), with the
//!   DER OIDs written out here from the NIST CSOR arc 2.16.840.1.101.3.4.2
//!   (not taken from `PreHash::oid_der`).
//!
//! Each derived μ is fed to the external-μ signer with the same rnd, and the
//! result must equal the signature of the corresponding high-level API.
//! Context lengths 0, 1, 254 and 255 and empty, all-zero and all-0xff
//! messages are covered for all three parameter sets.

#![allow(missing_docs, clippy::print_stdout, clippy::cast_possible_truncation)]

mod common;

use common::FixedRandom;
use latticegate_keccak::Shake256;
use latticegate_mldsa::PreHash;

/// H(str, ℓ) = SHAKE256(str, 8ℓ) over the concatenation of `parts`.
fn h(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut xof = Shake256::new();
    for p in parts {
        xof.absorb(p);
    }
    let mut out = vec![0u8; out_len];
    xof.finalize().squeeze(&mut out);
    out
}

/// The NIST CSOR OID 2.16.840.1.101.3.4.2.`arc`, DER encoded with tag and
/// length, and the digest length of each pre-hash, written out
/// independently of `src/prehash.rs`.
fn expected_oid_and_len(prehash: PreHash) -> ([u8; 11], usize) {
    let (arc, len) = match prehash {
        PreHash::Sha2_256 => (1, 32),
        PreHash::Sha2_384 => (2, 48),
        PreHash::Sha2_512 => (3, 64),
        PreHash::Sha2_224 => (4, 28),
        PreHash::Sha2_512_224 => (5, 28),
        PreHash::Sha2_512_256 => (6, 32),
        PreHash::Sha3_224 => (7, 28),
        PreHash::Sha3_256 => (8, 32),
        PreHash::Sha3_384 => (9, 48),
        PreHash::Sha3_512 => (10, 64),
        PreHash::Shake128 => (11, 32),
        PreHash::Shake256 => (12, 64),
        _ => panic!("new PreHash variant: extend this test"),
    };
    (
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc,
        ],
        len,
    )
}

macro_rules! mu_tests {
    ($name:ident, $module:ident) => {
        #[test]
        fn $name() {
            use latticegate_mldsa::$module::SigningKey;
            let mut checked = 0usize;
            for seed in [[0u8; 32], [0xff; 32], [0x5a; 32]] {
                let sk = SigningKey::from_seed(&seed);
                let vk = sk.verifying_key();
                let pk = vk.to_bytes();
                let tr = h(&[&pk], 64);
                let messages: [Vec<u8>; 4] = [
                    Vec::new(),
                    vec![0u8; 200],
                    vec![0xff; 137],
                    (0..5000u32).map(|i| (i * 31 + 7) as u8).collect(),
                ];
                for ctx_len in [0usize, 1, 254, 255] {
                    let ctx: Vec<u8> = (0..ctx_len).map(|i| (i as u8) ^ 0xa5).collect();
                    for message in &messages {
                        let rnd = [ctx_len as u8; 32];
                        // Pure ML-DSA.
                        let mu = h(&[&tr, &[0, ctx_len as u8], &ctx, message], 64);
                        let mu: [u8; 64] = mu.try_into().unwrap();
                        let mut hasher = vk.mu_hasher(&ctx).unwrap();
                        hasher.update(message);
                        assert_eq!(hasher.finalize(), mu, "μ (pure), ctx {ctx_len}");
                        let via_mu = sk.sign_mu(&mut FixedRandom::new(&rnd), &mu).unwrap();
                        let via_api = sk.sign(&mut FixedRandom::new(&rnd), message, &ctx).unwrap();
                        assert_eq!(via_mu, via_api, "pure, ctx {ctx_len}");
                        assert!(vk.verify_mu(&mu, &via_api).is_ok());
                        checked += 1;
                    }
                    // HashML-DSA, every pre-hash, digest = arbitrary bytes of
                    // the right length (Algorithm 4 signs PH(M) as given).
                    for prehash in PreHash::ALL {
                        let (oid, len) = expected_oid_and_len(prehash);
                        assert_eq!(prehash.oid_der(), oid, "{prehash:?} OID");
                        assert_eq!(prehash.digest_len(), len, "{prehash:?} length");
                        let digest: Vec<u8> =
                            (0..len).map(|i| (i as u8).wrapping_mul(29)).collect();
                        let mu = h(&[&tr, &[1, ctx_len as u8], &ctx, &oid, &digest], 64);
                        let mu: [u8; 64] = mu.try_into().unwrap();
                        let via_mu = sk
                            .sign_mu(&mut FixedRandom::new(&rnd_for(prehash)), &mu)
                            .unwrap();
                        // Every function with every set: the hazmat variant
                        // without the strength check; the default API
                        // gives the same bytes where the function is
                        // adequate for the set (FIPS 204, Section 5.4).
                        let via_api = sk
                            .sign_prehashed_unchecked(
                                &mut FixedRandom::new(&rnd_for(prehash)),
                                prehash,
                                &digest,
                                &ctx,
                            )
                            .unwrap();
                        assert_eq!(via_mu, via_api, "{prehash:?}, ctx {ctx_len}");
                        assert!(
                            vk.verify_prehashed_unchecked(prehash, &digest, &ctx, &via_api)
                                .is_ok()
                        );
                        if prehash.is_adequate_for(latticegate_mldsa::$module::LAMBDA) {
                            let checked = sk.sign_prehashed(
                                &mut FixedRandom::new(&rnd_for(prehash)),
                                prehash,
                                &digest,
                                &ctx,
                            );
                            assert_eq!(checked, Ok(via_api), "{prehash:?}, ctx {ctx_len}");
                            assert!(
                                vk.verify_prehashed(prehash, &digest, &ctx, &via_api)
                                    .is_ok()
                            );
                        }
                        // A HashML-DSA signature never verifies as pure ML-DSA
                        // over the bytes OID ‖ PH(M) (domain separator 1 vs 0).
                        let mut as_message = oid.to_vec();
                        as_message.extend_from_slice(&digest);
                        assert!(vk.verify(&as_message, &ctx, &via_api).is_err());
                        checked += 1;
                    }
                }
            }
            println!("{}: {checked} μ derivations checked", stringify!($module));
            assert_eq!(checked, 3 * 4 * (4 + 12));
        }
    };
}

fn rnd_for(prehash: PreHash) -> [u8; 32] {
    [expected_oid_and_len(prehash).0[10]; 32]
}

mu_tests!(mu_matches_fips_204_formula_mldsa44, mldsa44);
mu_tests!(mu_matches_fips_204_formula_mldsa65, mldsa65);
mu_tests!(mu_matches_fips_204_formula_mldsa87, mldsa87);
