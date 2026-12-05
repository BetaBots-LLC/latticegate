//! Fixed-input regression tests for rejection paths that random mutation
//! reaches rarely or not at all. They were written by the independent review
//! of this harness (each one fails on a one-line mutation of a primitive that
//! the differential suites did not detect at the time); the suites now cover
//! the same classes on every run (boundary coefficients in `src/mlkem.rs`,
//! non-canonical hints, long contexts and the harness's own pre-hash table in
//! `src/mldsa.rs`), and these stay as small deterministic witnesses.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use latticegate_interop::mlkem::set_coefficient;
use ml_dsa::common::array::Array;

const Q: u16 = 3329;

/// FIPS 203 Section 7.2: a coefficient equal to q fails the modulus check,
/// q − 1 passes. (latticegate checks ek by re-encoding, so the off-by-one
/// mutation `lt_u32(value, Q)` -> `lt_u32(value, Q + 1)` in
/// crates/mlkem/src/encode.rs does not reach this path; it reaches the ŝ
/// check of expanded-key import, which the boundary cases 0-11 of every
/// ML-KEM suite now cover.)
#[test]
fn ek_coefficient_exactly_q_is_rejected_by_everyone() {
    use fips203::traits::{KeyGen as _, SerDes as _};
    use latticegate_mlkem::mlkem768 as ours;
    let (f_ek, _) = fips203::ml_kem_768::KG::keygen_from_seed([7; 32], [9; 32]);
    let ek = f_ek.into_bytes();
    for index in [0usize, 1, 255, 256, 767] {
        for (value, valid) in [(Q - 1, true), (Q, false)] {
            let mut mek = ek;
            set_coefficient(&mut mek[..384 * 3], index, value);
            let ours_ok = ours::EncapsulationKey::from_bytes(&mek).is_ok();
            let f_ok = fips203::ml_kem_768::EncapsKey::try_from_bytes(mek).is_ok();
            let lc_ok = libcrux_ml_kem::mlkem768::validate_public_key(
                &libcrux_ml_kem::MlKemPublicKey::from(mek),
            );
            assert_eq!(f_ok, valid, "fips203, index {index} value {value}");
            assert_eq!(lc_ok, valid, "libcrux, index {index} value {value}");
            assert_eq!(ours_ok, valid, "latticegate, index {index} value {value}");
        }
    }
}

/// Inserts a duplicate of the last hint index without changing the decoded
/// hint vector: the encoding that FIPS 204 Algorithm 21 line 9 (strictly
/// increasing indices) exists to reject (strong unforgeability; the
/// CVE-2026-24850 `<`/`<=` regression cited in crates/mldsa/src/encode.rs).
fn duplicate_last_hint(sig: &mut [u8], omega: usize, k: usize) -> bool {
    let h = sig.len() - (omega + k);
    let total = usize::from(sig[sig.len() - 1]);
    if total == 0 || total >= omega {
        return false;
    }
    let p = (0..k)
        .find(|&j| usize::from(sig[h + omega + j]) == total)
        .unwrap();
    sig[h + total] = sig[h + total - 1];
    for j in p..k {
        sig[h + omega + j] = u8::try_from(total + 1).unwrap();
    }
    true
}

macro_rules! hint_dup_test {
    ($name:ident, $ours:ident, $rc:ident, $lc:ident, $lc_vk:ident, $lc_sig:ident, $fips:ident, $omega:literal, $k:literal) => {
        /// Mutation that used to survive the harness: `y[index - 1] >= y[index]`
        /// -> `y[index - 1] > y[index]` in crates/mldsa/src/encode.rs.
        #[test]
        fn $name() {
            use latticegate_mldsa::$ours as ours;
            let mut tried = 0;
            for seed in 0u8..20 {
                let key = ours::SigningKey::from_seed(&[seed; 32]);
                let pk = key.verifying_key().to_bytes();
                let msg = [seed; 33];
                let mut sig = key.sign_deterministic(&msg, b"").unwrap();
                if !duplicate_last_hint(&mut sig, $omega, $k) {
                    continue;
                }
                tried += 1;
                let rc_ok = {
                    let vk = ml_dsa::VerifyingKey::<ml_dsa::$rc>::decode(
                        &Array::try_from(&pk[..]).unwrap(),
                    );
                    ml_dsa::Signature::<ml_dsa::$rc>::decode(&Array::try_from(&sig[..]).unwrap())
                        .is_some_and(|s| vk.verify_with_context(&msg, b"", &s))
                };
                let lc_ok = libcrux_ml_dsa::$lc::verify(
                    &libcrux_ml_dsa::$lc::$lc_vk::new(pk),
                    &msg,
                    b"",
                    &libcrux_ml_dsa::$lc::$lc_sig::new(sig),
                )
                .is_ok();
                let f_ok = fips204::$fips::PublicKey::try_from_bytes(pk)
                    .is_ok_and(|k| k.verify(&msg, &sig, b""));
                let ours_ok = key.verifying_key().verify(&msg, b"", &sig).is_ok();
                assert!(
                    !rc_ok && !lc_ok && !f_ok,
                    "an oracle accepted (rc {rc_ok} lc {lc_ok} fips {f_ok}), seed {seed}"
                );
                assert!(
                    !ours_ok,
                    "latticegate accepts a duplicated hint index, seed {seed}"
                );
            }
            assert!(tried > 0);
        }
    };
}

hint_dup_test!(
    duplicated_hint_index_is_rejected_mldsa44,
    mldsa44,
    MlDsa44,
    ml_dsa_44,
    MLDSA44VerificationKey,
    MLDSA44Signature,
    ml_dsa_44,
    80,
    4
);
hint_dup_test!(
    duplicated_hint_index_is_rejected_mldsa65,
    mldsa65,
    MlDsa65,
    ml_dsa_65,
    MLDSA65VerificationKey,
    MLDSA65Signature,
    ml_dsa_65,
    55,
    6
);
hint_dup_test!(
    duplicated_hint_index_is_rejected_mldsa87,
    mldsa87,
    MlDsa87,
    ml_dsa_87,
    MLDSA87VerificationKey,
    MLDSA87Signature,
    ml_dsa_87,
    75,
    8
);

/// FIPS 204 Algorithms 2 and 3: a context longer than 255 bytes is an error.
/// Mutation that used to survive the harness: `u8::try_from(context.len())...` ->
/// `Ok(context.len().to_le_bytes()[0])` in crates/mldsa/src/hash.rs.
#[test]
fn context_of_256_bytes_is_rejected() {
    use latticegate_mldsa::mldsa65 as ours;
    let key = ours::SigningKey::from_seed(&[3; 32]);
    let (_, f_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[3; 32]);
    let ctx = [0u8; 256];
    assert!(f_sk.try_sign_with_seed(&[0; 32], b"m", &ctx).is_err());
    assert!(
        key.sign_deterministic(b"m", &ctx).is_err(),
        "latticegate signs with a 256-byte context"
    );
    // A signature under the empty context must not verify under a
    // 256-byte context whose length byte wraps to 0.
    let sig = key.sign_deterministic(b"m", b"").unwrap();
    assert!(key.verifying_key().verify(b"m", &ctx, &sig).is_err());
}

/// The HashML-DSA OIDs latticegate uses, compared with the NIST CSOR
/// encodings as an independent implementation spells them. (The harness
/// used to pass latticegate's own `oid_der()` into fips204, so a wrong OID
/// was signed identically on both sides.) Mutation that used to survive:
/// `Self::Sha2_224 => 0x04` -> `0x14` in crates/mldsa/src/prehash.rs.
#[test]
fn latticegate_prehash_oids_match_fips204_table() {
    use fips204::pre_hash as p;
    use latticegate_mldsa::PreHash;
    let theirs = [
        p::SHA2_224,
        p::SHA2_256,
        p::SHA2_384,
        p::SHA2_512,
        p::SHA2_512_224,
        p::SHA2_512_256,
        p::SHA3_224,
        p::SHA3_256,
        p::SHA3_384,
        p::SHA3_512,
        p::SHAKE_128,
        p::SHAKE_256,
    ];
    for (ours, theirs) in PreHash::ALL.iter().zip(theirs) {
        assert_eq!(ours.oid_der(), theirs, "{ours:?}");
    }
}
