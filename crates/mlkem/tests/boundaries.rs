//! Boundary inputs that no vector file reaches, pinned against two
//! independent implementations, and the one place where the expanded-key
//! import is deliberately stricter than FIPS 203.
//!
//! # Provenance of the digests
//!
//! The expected digests were produced by **libcrux-ml-kem 0.0.12** and by
//! **fips203 0.5.0**, which give identical values, with the harness in
//! `cross-check/oracles` (run it with
//! `cargo test --manifest-path crates/mlkem/cross-check/oracles/Cargo.toml -- --nocapture`;
//! it needs those two crates from crates.io). They were first computed
//! during the independent specification review and reproduced with the same
//! harness on 2026-12-04. They are regression values confirmed by two other
//! implementations, not values published by NIST.
//!
//! # What is covered
//!
//! * Encapsulation keys whose every coefficient is 0, 1, 1664, 1665, 3327 or
//!   3328 (`q − 1`, the largest reduced value), with all-zero and all-0xff
//!   `ρ` and `m`.
//! * Expanded decapsulation keys whose every `ŝ` coefficient is 0, 1, 1664,
//!   1665 or 3328 and whose embedded `t̂` is all 0 or all 3328 (with a
//!   correct `H(ek)` and an `ŝ` unrelated to `t̂`), decapsulating the
//!   all-0x00, all-0xff, 0x55… and 0xaa… ciphertexts: every `u'` and `v'`
//!   coefficient at 0 or `2^d − 1`, and alternating patterns, which is where
//!   an off-by-one in `Decompress_d` or a missing reduction would show.
//! * The all-0x00 and all-0xff seeds.

#![allow(missing_docs, clippy::cast_possible_truncation)]

mod common;

use latticegate_keccak::{Sha3_256, Shake128};
use latticegate_mlkem::{Error, mlkem512, mlkem768, mlkem1024};

/// Packs the 12-bit value `v` into every coefficient slot of `out`
/// (ByteEncode_12 of a constant polynomial).
fn fill_coeffs(out: &mut [u8], v: u16) {
    for chunk in out.chunks_exact_mut(3) {
        chunk[0] = (v & 0xff) as u8;
        chunk[1] = ((v >> 8) as u8) | (((v & 0xf) as u8) << 4);
        chunk[2] = (v >> 4) as u8;
    }
}

macro_rules! boundary_digest {
    ($test:ident, $module:ident, $k:literal, $expected:literal) => {
        #[test]
        fn $test() {
            use $module::{
                CIPHERTEXT_LEN, DECAPSULATION_KEY_LEN, DecapsulationKey, ENCAPSULATION_KEY_LEN,
                EncapsulationKey,
            };
            let mut o = Shake128::new();
            let mut cases = 0;
            for v in [0u16, 1, 1664, 1665, 3327, 3328] {
                for rho in [[0u8; 32], [0xffu8; 32]] {
                    for m in [[0u8; 32], [0xffu8; 32]] {
                        let mut ek = [0u8; ENCAPSULATION_KEY_LEN];
                        fill_coeffs(&mut ek[..384 * $k], v);
                        ek[384 * $k..].copy_from_slice(&rho);
                        let ek = EncapsulationKey::from_bytes(&ek).expect("all coefficients < q");
                        let (c, k) = ek.encapsulate_deterministic(&m);
                        o.absorb(&c);
                        o.absorb(k.as_bytes());
                        cases += 1;
                    }
                }
            }
            for sv in [0u16, 1, 1664, 1665, 3328] {
                for ev in [0u16, 3328] {
                    let mut dk = [0u8; DECAPSULATION_KEY_LEN];
                    fill_coeffs(&mut dk[..384 * $k], sv);
                    fill_coeffs(&mut dk[384 * $k..768 * $k], ev);
                    dk[768 * $k..768 * $k + 32].copy_from_slice(&[0xa5; 32]);
                    let h = Sha3_256::digest(&dk[384 * $k..768 * $k + 32]);
                    dk[768 * $k + 32..768 * $k + 64].copy_from_slice(&h);
                    dk[DECAPSULATION_KEY_LEN - 32..].copy_from_slice(&[0x3c; 32]);
                    let key = DecapsulationKey::from_expanded_bytes(&dk)
                        .expect("passes the FIPS 203 Section 7.3 checks");
                    for cb in [0x00u8, 0xff, 0x55, 0xaa] {
                        let c = [cb; CIPHERTEXT_LEN];
                        o.absorb(key.decapsulate(&c).as_bytes());
                        cases += 1;
                    }
                }
            }
            for seed in [[0u8; 64], [0xffu8; 64]] {
                let key = DecapsulationKey::from_seed(&seed);
                o.absorb(&key.encapsulation_key().to_bytes());
                o.absorb(&*key.to_expanded_bytes());
                cases += 1;
            }
            assert_eq!(cases, 24 + 40 + 2);
            let mut digest = [0u8; 32];
            o.finalize().squeeze(&mut digest);
            assert_eq!(hex::encode(digest), $expected, "{}", stringify!($module));
        }
    };
}

// Expected values: libcrux-ml-kem 0.0.12 and fips203 0.5.0 (identical).
boundary_digest!(
    boundary_inputs_agree_with_two_independent_implementations_512,
    mlkem512,
    2,
    "19dcb8a5085deeab241216358fa6bb4369e1fde10adc51219fe4ab523dcbb46e"
);
boundary_digest!(
    boundary_inputs_agree_with_two_independent_implementations_768,
    mlkem768,
    3,
    "5f2a586fb4983912902e47b666a89963c9610f5e8a91634b7b5d3be99950e187"
);
boundary_digest!(
    boundary_inputs_agree_with_two_independent_implementations_1024,
    mlkem1024,
    4,
    "ddccc93744be882ed89ca45e56639b9a949eae011cbf5676498b1867f36fa4f7"
);

/// FIPS 203 Section 7.3 checks only the lengths and `H(ek)`; `ByteDecode_12`
/// reduces an `ŝ` coefficient in `[q, 4096)` modulo `q`, so Algorithm 18
/// has a defined output for such a key (libcrux-ml-kem 0.0.12 accepts it and
/// returns that output). This crate, like fips203 0.5.0, rejects it, as its
/// documentation states ("rejects some inputs that FIPS 203 Section 7.3
/// accepts"). Pinned so that a change of this behaviour is deliberate; to be
/// re-checked whenever new ACVP `decapsulationKeyCheck` vectors are vendored.
#[test]
fn expanded_key_with_unreduced_s_hat_is_rejected_beyond_section_7_3() {
    let mut checked = 0;
    for ops in &common::ALL {
        let (_, mut dk) = (ops.keygen)(&[9; 64]).expect("seed");
        // Coefficient 0 of ŝ[0] := q (3329 = 0xd01); the hash is unaffected.
        dk[0] = 0x01;
        dk[1] = (dk[1] & 0xf0) | 0x0d;
        let k = 384 * ops.k;
        let h = Sha3_256::digest(&dk[k..2 * k + 32]);
        assert_eq!(dk[2 * k + 32..2 * k + 64], h, "hash check passes");
        assert_eq!(
            (ops.import_dk)(&dk).map(|_| ()),
            Err(Error::InvalidDecapsulationKey),
            "{}",
            ops.name
        );
        checked += 1;
    }
    assert_eq!(checked, 3);
}
