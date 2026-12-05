//! Rejection-path coverage of the signing loop (FIPS 204, Algorithm 7,
//! lines 23 and 28), measured with the `scheme::coverage` counters that
//! exist only in unit-test builds.
//!
//! FIPS 140-3 IG 10.3.A, Note 23: signing self-tests "should cover all
//! applicable rejection sampling loop paths" — the z norm, the r0 norm, the
//! number of ones in h, and the ct0 norm for ML-DSA-44 only. This test
//! asserts that the vectors this crate is tested with reach each of them:
//! the corner-case KATs of the ACVP specification (Table 1, "KATs for
//! rejection cases", as distributed in Wycheproof `sign_seed` files), plus
//! a run of ordinary deterministic signatures.
//!
//! The ct0 check is unreachable for ML-DSA-65 and ML-DSA-87: c has τ
//! coefficients ±1 and every t0 coefficient lies in [−2^12 + 1, 2^12], so
//! ‖c·t0‖∞ ≤ τ·2^12, which is 49·4096 = 200 704 and 60·4096 = 245 760, both
//! below γ2 = 261 888. For ML-DSA-44, τ·2^12 = 159 744 ≥ γ2 = 95 232.

use std::string::String;
use std::vec::Vec;

use crate::params::{Params, Params44, Params65, Params87, SEED_BYTES};
use crate::scheme::{PublicKeyState, SecretKeyState, coverage, keygen_internal, sign};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

fn load(file: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/wycheproof")
        .join(file);
    serde_json::from_str(&std::fs::read_to_string(&path).expect("read vector file")).expect("parse")
}

/// Signs every Wycheproof "Internal" KAT of `file` and the CCTV-style seed
/// stream for `extra` keys, returning the rejection counts and the number
/// of Table-1 cases run.
fn run<P: Params, const K: usize, const L: usize>(
    file: &str,
    extra: u8,
) -> (coverage::Counts, usize) {
    let data = load(file);
    let _ = coverage::take();
    let mut table1 = 0usize;
    for group in data["testGroups"].as_array().expect("groups") {
        let seed = unhex(group["privateSeed"].as_str().unwrap_or_default());
        let Ok(seed) = <[u8; SEED_BYTES]>::try_from(&seed[..]) else {
            continue;
        };
        let mut pk = std::vec![0u8; P::PK_LEN];
        let mut sk = std::vec![0u8; P::SK_LEN];
        let mut public = PublicKeyState::<K, L>::zeroed();
        let mut secret = SecretKeyState::<K, L>::zeroed();
        keygen_internal::<P, K, L>(&seed, &mut public, &mut secret, &mut pk, &mut sk);
        for case in group["tests"].as_array().expect("tests") {
            let comment = case["comment"].as_str().unwrap_or_default();
            if !comment.contains("Table-1") {
                continue;
            }
            let mu: [u8; 64] = unhex(case["mu"].as_str().expect("mu"))
                .try_into()
                .expect("64 bytes");
            let mut sigma = std::vec![0u8; P::SIG_LEN];
            sign::<P, K, L>(&public, &secret, &mu, &[0; 32], &mut sigma);
            assert_eq!(
                hex::encode(&sigma),
                case["sig"].as_str().expect("sig"),
                "{file} {comment}"
            );
            table1 += 1;
        }
    }
    // Ordinary signatures under a few keys, for volume.
    for key in 0..extra {
        let mut pk = std::vec![0u8; P::PK_LEN];
        let mut sk = std::vec![0u8; P::SK_LEN];
        let mut public = PublicKeyState::<K, L>::zeroed();
        let mut secret = SecretKeyState::<K, L>::zeroed();
        keygen_internal::<P, K, L>(&[key; 32], &mut public, &mut secret, &mut pk, &mut sk);
        for message in 0u8..50 {
            let mut sigma = std::vec![0u8; P::SIG_LEN];
            sign::<P, K, L>(&public, &secret, &[message; 64], &[key; 32], &mut sigma);
        }
    }
    (coverage::take(), table1)
}

fn report(name: &str, counts: coverage::Counts, table1: usize) -> String {
    std::format!("{name}: {counts:?} after {table1} Table-1 KATs")
}

#[test]
#[allow(clippy::print_stdout)] // reports the counts
fn every_reachable_rejection_path_is_exercised() {
    let (c44, n44) = run::<Params44, 4, 4>("mldsa_44_sign_seed_test.json", 4);
    let (c65, n65) = run::<Params65, 6, 5>("mldsa_65_sign_seed_test.json", 4);
    let (c87, n87) = run::<Params87, 8, 7>("mldsa_87_sign_seed_test.json", 4);
    std::println!("{}", report("ML-DSA-44", c44, n44));
    std::println!("{}", report("ML-DSA-65", c65, n65));
    std::println!("{}", report("ML-DSA-87", c87, n87));

    // ML-DSA-44: all four paths.
    assert!(n44 > 0);
    assert!(
        c44.z > 0 && c44.r0 > 0 && c44.ct0 > 0 && c44.hint > 0,
        "{c44:?}"
    );
    // ML-DSA-65 and ML-DSA-87: z, r0 and hint; ct0 is unreachable (module
    // documentation) and must never fire.
    assert!(n65 > 0 && n87 > 0);
    assert!(c65.z > 0 && c65.r0 > 0 && c65.hint > 0, "{c65:?}");
    assert!(c87.z > 0 && c87.r0 > 0 && c87.hint > 0, "{c87:?}");
    assert_eq!((c65.ct0, c87.ct0), (0, 0));
    // The unreachability bound itself.
    for (tau, gamma2) in [
        (Params65::TAU, Params65::GAMMA2),
        (Params87::TAU, Params87::GAMMA2),
    ] {
        assert!(u32::try_from(tau).unwrap() * 4096 < gamma2);
    }
    assert!(u32::try_from(Params44::TAU).unwrap() * 4096 >= Params44::GAMMA2);
}
