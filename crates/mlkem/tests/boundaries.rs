//! Boundary inputs that no vector file reaches, and the places where the
//! expanded-key import is deliberately stricter than FIPS 203.
//!
//! # The boundary digests
//!
//! Encapsulation keys whose every coefficient is 0, 1, 1664, 1665, 3327 or
//! 3328 (`q − 1`, the largest reduced value), with all-zero and all-0xff `ρ`
//! and `m`; expanded decapsulation keys whose every `ŝ` coefficient is 0, 1,
//! 1664, 1665 or 3328 and whose embedded `t̂` is all 0 or all 3328 (with a
//! correct `H(ek)` and an `ŝ` unrelated to `t̂`), decapsulating the
//! all-0x00, all-0xff, 0x55… and 0xaa… ciphertexts (every `u'` and `v'`
//! coefficient at 0 or `2^d − 1`, and alternating patterns, which is where
//! an off-by-one in `Decompress_d` or a missing reduction would show); and
//! the all-0x00 and all-0xff seeds. The import refuses eight of those ten
//! decapsulation keys (below), so the digests, unchanged, are computed by
//! the unit test `tests_import::boundary_digests_agree_with_two_independent_implementations`
//! in `src/tests_import.rs`, which runs Algorithm 18 on them directly.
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

#![allow(missing_docs, clippy::cast_possible_truncation)]

mod common;

use common::relation::relation;
use common::{coefficient12, set_coefficient12};
use latticegate_keccak::Sha3_256;
use latticegate_mlkem::Error;

/// Packs the 12-bit value `v` into every coefficient slot of `out`
/// (ByteEncode_12 of a constant polynomial).
fn fill_coeffs(out: &mut [u8], v: u16) {
    for chunk in out.chunks_exact_mut(3) {
        chunk[0] = (v & 0xff) as u8;
        chunk[1] = ((v >> 8) as u8) | (((v & 0xf) as u8) << 4);
        chunk[2] = (v >> 4) as u8;
    }
}

/// The ten boundary decapsulation keys of the digests: every `ŝ`
/// coefficient `sv`, every `t̂` coefficient `ev`, a correct `H(ek)`. The
/// import accepts exactly the two whose `ŝ` belongs to `t̂`: `ŝ = 0` gives
/// `s = 0` and `e = NTT⁻¹(t̂)`, which is `0` for `t̂ = 0` and `−1 − X` for
/// `t̂` all `q − 1` (a constant NTT representation `c` is the polynomial
/// `c + c·X`), both within `[−η1, η1]`. Every other `ŝ` here is unrelated to
/// `t̂`: refused, with the reference relation check agreeing.
#[test]
fn boundary_decapsulation_keys_import_exactly_when_s_hat_belongs_to_t_hat() {
    let mut checked = 0;
    for ops in &common::ALL {
        let k = ops.k;
        for sv in [0u16, 1, 1664, 1665, 3328] {
            for ev in [0u16, 3328] {
                let mut dk = vec![0u8; ops.dk_len];
                fill_coeffs(&mut dk[..384 * k], sv);
                fill_coeffs(&mut dk[384 * k..768 * k], ev);
                dk[768 * k..768 * k + 32].copy_from_slice(&[0xa5; 32]);
                let h = Sha3_256::digest(&dk[384 * k..768 * k + 32]);
                dk[768 * k + 32..768 * k + 64].copy_from_slice(&h);
                let len = dk.len();
                dk[len - 32..].copy_from_slice(&[0x3c; 32]);
                let (s_within, e_within) = relation(&dk, k, ops.eta1);
                let expected = sv == 0;
                assert_eq!(
                    s_within && e_within,
                    expected,
                    "{} sv {sv} ev {ev}",
                    ops.name
                );
                // ŝ constant ±1 is s = ±(1 + X), within the range; its e is not.
                assert_eq!(s_within, matches!(sv, 0 | 1 | 3328), "{} sv {sv}", ops.name);
                let result = (ops.import_dk)(&dk).map(|_| ());
                if expected {
                    assert_eq!(result, Ok(()), "{} sv {sv} ev {ev}", ops.name);
                } else {
                    assert_eq!(
                        result,
                        Err(Error::InvalidDecapsulationKey),
                        "{} sv {sv} ev {ev}",
                        ops.name
                    );
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 30);
}

/// The boundary encapsulation keys and seeds of the digests through the
/// public API: every key imports, and the seeds' keys pass the import.
#[test]
fn boundary_encapsulation_keys_and_seeds_import() {
    for ops in &common::ALL {
        for v in [0u16, 1, 1664, 1665, 3327, 3328] {
            for rho in [[0u8; 32], [0xffu8; 32]] {
                let mut ek = vec![0u8; ops.ek_len];
                fill_coeffs(&mut ek[..384 * ops.k], v);
                ek[384 * ops.k..].copy_from_slice(&rho);
                assert_eq!((ops.import_ek)(&ek), Ok(ek.clone()), "{} v {v}", ops.name);
            }
        }
        for seed in [[0u8; 64], [0xffu8; 64]] {
            let (ek, dk) = (ops.keygen)(&seed).expect("seed");
            assert_eq!((ops.import_dk)(&dk), Ok((ek, dk)), "{}", ops.name);
        }
    }
}

/// FIPS 203 Section 7.3 checks only the lengths and `H(ek)`; `ByteDecode_12`
/// reduces an `ŝ` coefficient in `[q, 4096)` modulo `q`, so Algorithm 18
/// has a defined output for such a key (libcrux-ml-kem 0.0.12 accepts it and
/// returns that output). This crate, like fips203 0.5.0, rejects it, as its
/// documentation states ("rejects some inputs that FIPS 203 Section 7.3
/// accepts"). Pinned so that a change of this behaviour is deliberate; to be
/// re-checked whenever new ACVP `decapsulationKeyCheck` vectors are vendored.
///
/// Each key here is a valid key with one coefficient `v` of `ŝ` written as
/// `v + q`: the same key modulo `q`, so the relation check holds (the
/// reference confirms it) and only the range check on `ŝ` can refuse it.
/// Two cases per parameter set: `v + q` for the first coefficient
/// `v < 4096 − q`, and `q` itself over a coefficient equal to 0 (in the
/// first seed whose `ŝ` has one), which catches a bound off by one.
#[test]
fn expanded_key_with_unreduced_s_hat_is_rejected_beyond_section_7_3() {
    const Q: u16 = 3329;
    let mut checked = 0;
    for ops in &common::ALL {
        let k = ops.k;
        let s_coefficients = 256 * k;
        let (_, dk) = (ops.keygen)(&[9; 64]).expect("seed");
        let index = (0..s_coefficients)
            .find(|&i| coefficient12(&dk, i) < 4096 - Q)
            .expect("a coefficient below 767");
        let mut alias = dk.clone();
        set_coefficient12(&mut alias, index, coefficient12(&dk, index) + Q);
        // A zero coefficient of ŝ: about one key in five has one.
        let (zero_index, mut at_q) = (0u8..=255)
            .find_map(|seed| {
                let (_, dk) = (ops.keygen)(&[seed; 64]).expect("seed");
                (0..s_coefficients)
                    .find(|&i| coefficient12(&dk, i) == 0)
                    .map(|i| (i, dk))
            })
            .expect("a seed whose ŝ has a zero coefficient");
        set_coefficient12(&mut at_q, zero_index, Q);
        for (bad, what) in [(&alias, "v + q"), (&at_q, "q over 0")] {
            let ek_part = &bad[384 * k..768 * k + 32];
            assert_eq!(
                bad[768 * k + 32..768 * k + 64],
                Sha3_256::digest(ek_part),
                "hash check passes"
            );
            assert_eq!(
                relation(bad, k, ops.eta1),
                (true, true),
                "{} {what}",
                ops.name
            );
            assert_eq!(
                (ops.import_dk)(bad).map(|_| ()),
                Err(Error::InvalidDecapsulationKey),
                "{} {what}",
                ops.name
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 6);
}
