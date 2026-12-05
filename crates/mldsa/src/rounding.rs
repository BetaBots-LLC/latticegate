//! High-order and low-order bits and hints (FIPS 204, Section 7.4,
//! Algorithms 35–40).
//!
//! Every function here may be called on secret coefficients (w, w − cs2,
//! t) and therefore contains no division, no remainder, no comparison
//! operator and no branch on its inputs:
//!
//! * division by the power of two 2^d is a shift;
//! * division by 2γ2 is a multiply-and-shift whose exactness over the whole
//!   input range is checked exhaustively by
//!   `tests::decompose_quotient_is_exact`;
//! * the single conditional adjustment of Decompose (line 3) and the
//!   adjustments of UseHint are selections through [`latticegate_ct::Choice`].

use latticegate_ct::{self as ct, Choice};

use crate::ct_util::{at_least_bit, nonzero_bit_u8};
use crate::field::{Elem, i32_to_u32, low_u32, u32_to_i32};
use crate::params::{D, Params};

/// 2^(d−1) − 1 = 4095: added before the shift in Power2Round.
const POWER2ROUND_OFFSET: u32 = (1 << (D - 1)) - 1;

/// FIPS 204, Algorithm 35 (Power2Round).
///
/// Input: `r ∈ [0, q)`. Output `(r1, r0)` with `r ≡ r1·2^d + r0 (mod q)`,
/// `r0 = r mod± 2^d ∈ [−(2^(d−1) − 1), 2^(d−1)] = [−4095, 4096]` and
/// `r1 ∈ [0, 1023]`.
///
/// `r1 = ⌊(r + 2^(d−1) − 1) / 2^d⌋` is the unique integer with
/// `r − r1·2^d ∈ (−2^(d−1), 2^(d−1)]`; the division is a shift.
#[inline]
pub(crate) const fn power2round(r: Elem) -> (u32, i32) {
    let r = r.value();
    let r1 = (r + POWER2ROUND_OFFSET) >> D;
    // Both operands are below 2^24: the subtraction is exact in i32.
    let r0 = u32_to_i32(r) - u32_to_i32(r1 << D);
    (r1, r0)
}

/// FIPS 204, Algorithm 36 (Decompose).
///
/// Input: `r ∈ [0, q)`. Output `(r1, r0)` with `r ≡ r1·2γ2 + r0 (mod q)`,
/// `r1 ∈ [0, m − 1]` where `m = (q − 1)/2γ2`, and `r0 ∈ [−γ2, γ2]`
/// (`r0 = −γ2` only in the wrap-around case of line 3).
///
/// Line 2: `r0 = r mod± 2γ2 ∈ (−γ2, γ2]`, so `r1' = (r − r0)/2γ2` is the
/// unique integer with `r − r1'·2γ2 ∈ (−γ2, γ2]`, namely
/// `r1' = ⌊(r + γ2 − 1) / 2γ2⌋ ∈ [0, m]`, computed by multiply-and-shift.
/// Line 3: `r − r0 = q − 1` holds exactly when `r1' = m`; then the result is
/// `(0, r0 − 1)`. That case is selected in constant time.
#[inline]
pub(crate) fn decompose<P: Params>(r: Elem) -> (u32, i32) {
    let r = r.value();
    // x ≤ q − 1 + γ2 − 1 < 2^24; x·M < 2^24·2^24 = 2^48.
    let x = u64::from(r + P::GAMMA2 - 1);
    let quotient = (x * P::DECOMPOSE_MULTIPLIER) >> P::DECOMPOSE_SHIFT;
    // quotient ≤ m ≤ 44 fits in 32 bits.
    let r1_prime = low_u32(quotient);
    let r0_prime = u32_to_i32(r) - u32_to_i32(r1_prime * 2 * P::GAMMA2);
    // Line 3: r+ − r0 = q − 1  ⇔  r1' = m.
    let wraps = ct::eq_u32(r1_prime, P::W1_MAX);
    let r1 = wraps.select_u32(0, r1_prime);
    let r0 = r0_prime - u32_to_i32(wraps.mask_u32() & 1);
    (r1, r0)
}

/// FIPS 204, Algorithm 37 (HighBits). Range: output in `[0, m − 1]`.
#[inline]
pub(crate) fn high_bits<P: Params>(r: Elem) -> u32 {
    decompose::<P>(r).0
}

/// FIPS 204, Algorithm 38 (LowBits). Range: output in `[−γ2, γ2]`.
#[inline]
pub(crate) fn low_bits<P: Params>(r: Elem) -> i32 {
    decompose::<P>(r).1
}

/// `1` if `‖LowBits(r)‖∞ ≥ bound`, `0` otherwise (FIPS 204, Algorithm 7,
/// line 23, second condition, for one coefficient).
///
/// Range: `r ∈ [0, q)`, `1 ≤ bound ≤ γ2`; output `0` or `1`.
///
/// Like [`Elem::norm_at_least_bit`], this never forms the sign or the
/// absolute value of r0. With `v = r0 + γ2 ∈ [0, 2γ2]` (LowBits lies in
/// `[−γ2, γ2]`), `|r0| ≥ bound ⇔ v ≥ γ2 + bound or v ≤ γ2 − bound`, and
/// both ends are subtract-and-shift borrows on a non-negative value below
/// 2^31. Checked for every `r ∈ [0, q)` by
/// `tests::low_bits_norm_bit_matches_definition`.
#[inline]
pub(crate) fn low_bits_at_least_bit<P: Params>(r: Elem, bound: u32) -> u32 {
    debug_assert!(bound >= 1 && bound <= P::GAMMA2);
    let r0 = low_bits::<P>(r);
    // r0 + γ2 ∈ [0, 2γ2]: non-negative, so the reinterpretation is exact.
    let v = i32_to_u32(r0 + u32_to_i32(P::GAMMA2));
    at_least_bit(v, P::GAMMA2 + bound) | (1 ^ at_least_bit(v, P::GAMMA2 + 1 - bound))
}

/// FIPS 204, Algorithm 39 (MakeHint): `1` if adding `z` to `r` changes the
/// high bits of `r`, `0` otherwise.
///
/// Both high-bit values are below `m ≤ 44 < 256`, so their XOR is a
/// byte-sized value that is non-zero exactly when they differ.
#[inline]
pub(crate) fn make_hint<P: Params>(z: Elem, r: Elem) -> u32 {
    let r1 = high_bits::<P>(r);
    let v1 = high_bits::<P>(r + z);
    nonzero_bit_u8(r1 ^ v1)
}

/// FIPS 204, Algorithm 40 (UseHint), including the case `r0 ≤ 0` of line 4
/// and the output range `0 ≤ r1 ≤ (q − 1)/2γ2 − 1` from the FIPS 204 errata
/// of 2026-02-27.
///
/// Input: `h ∈ {0, 1}`, `r ∈ [0, q)`. Output in `[0, m − 1]`.
///
/// Only verification calls this, on public data; it is nevertheless written
/// without branches, like the other functions of this section.
#[inline]
pub(crate) fn use_hint<P: Params>(h: u32, r: Elem) -> u32 {
    debug_assert!(h <= 1);
    let m = P::W1_MAX;
    // Line 1–2.
    let (r1, r0) = decompose::<P>(r);
    let hint = Choice::from_lsb(h.to_le_bytes()[0]);
    // r0 > 0  ⇔  −r0 < 0 (|r0| ≤ γ2, so the negation cannot overflow).
    let r0_positive = ct::is_negative_i32(-r0);
    // Line 3: (r1 + 1) mod m, for r1 ∈ [0, m − 1].
    let up = ct::eq_u32(r1, m - 1).select_u32(0, r1 + 1);
    // Line 4: (r1 − 1) mod m, for r1 ∈ [0, m − 1].
    let down = ct::eq_u32(r1, 0).select_u32(m - 1, r1.wrapping_sub(1));
    let adjusted = r0_positive.select_u32(up, down);
    // Line 5: without a hint, r1 is returned unchanged.
    hint.select_u32(adjusted, r1)
}

#[cfg(test)]
mod tests {
    use std::format;
    use std::string::String;

    use latticegate_keccak::Shake128;

    use super::*;
    use crate::field::Q;
    use crate::params::{Params44, Params65, Params87};

    fn q_i64() -> i64 {
        i64::from(Q)
    }

    /// `m mod± alpha` straight from the definition in FIPS 204, Section 2.3.
    fn mod_pm(m: i64, alpha: i64) -> i64 {
        let r = m.rem_euclid(alpha);
        if r > alpha / 2 { r - alpha } else { r }
    }

    /// Algorithm 36 written literally with `/` and `%` (test code only).
    fn reference_decompose(r: i64, gamma2: i64) -> (i64, i64) {
        let r_plus = r.rem_euclid(q_i64());
        let mut r0 = mod_pm(r_plus, 2 * gamma2);
        let r1;
        if r_plus - r0 == q_i64() - 1 {
            r1 = 0;
            r0 -= 1;
        } else {
            r1 = (r_plus - r0) / (2 * gamma2);
        }
        (r1, r0)
    }

    /// Algorithm 40 written literally.
    fn reference_use_hint(h: bool, r: i64, gamma2: i64) -> i64 {
        let m = (q_i64() - 1) / (2 * gamma2);
        let (r1, r0) = reference_decompose(r, gamma2);
        if h && r0 > 0 {
            return (r1 + 1).rem_euclid(m);
        }
        if h && r0 <= 0 {
            return (r1 - 1).rem_euclid(m);
        }
        r1
    }

    #[test]
    fn decompose_quotient_is_exact() {
        fn check<P: Params>() {
            let alpha = u64::from(2 * P::GAMMA2);
            for r in 0..u64::from(Q) {
                let x = r + u64::from(P::GAMMA2) - 1;
                assert_eq!(
                    (x * P::DECOMPOSE_MULTIPLIER) >> P::DECOMPOSE_SHIFT,
                    x / alpha,
                    "{} r = {r}",
                    P::NAME
                );
            }
        }
        check::<Params44>();
        check::<Params65>();
    }

    #[test]
    fn rounding_matches_reference_for_every_field_element() {
        fn check<P: Params>() {
            let gamma2 = i64::from(P::GAMMA2);
            let mut wraps = 0u32;
            for r in 0..Q {
                let e = Elem::new(r);
                let (r1, r0) = decompose::<P>(e);
                let expected = reference_decompose(i64::from(r), gamma2);
                assert_eq!((i64::from(r1), i64::from(r0)), expected, "{} {r}", P::NAME);
                assert_eq!(high_bits::<P>(e), r1);
                assert_eq!(low_bits::<P>(e), r0);
                assert!(r1 < P::W1_MAX);
                if expected.0 == 0 && r > P::GAMMA2 {
                    wraps += 1;
                }
                for h in [false, true] {
                    assert_eq!(
                        i64::from(use_hint::<P>(u32::from(h), e)),
                        reference_use_hint(h, i64::from(r), gamma2),
                        "{} h = {h} r = {r}",
                        P::NAME
                    );
                }
            }
            // The wrap-around case of line 3 covers r ∈ [q − γ2, q − 1].
            assert_eq!(wraps, P::GAMMA2, "{}", P::NAME);
        }
        check::<Params44>();
        check::<Params65>();
        check::<Params87>();
    }

    /// `low_bits_at_least_bit` equals `|LowBits(r)| ≥ bound` for every
    /// field element, for the bound γ2 − β of each parameter set and for
    /// both ends of its documented range.
    #[test]
    fn low_bits_norm_bit_matches_definition() {
        fn check<P: Params>(bounds: &[u32]) {
            for &bound in bounds {
                let mut count = 0u32;
                for r in 0..Q {
                    let e = Elem::new(r);
                    let expected = u32::from(low_bits::<P>(e).unsigned_abs() >= bound);
                    assert_eq!(
                        low_bits_at_least_bit::<P>(e, bound),
                        expected,
                        "{} r = {r}, bound = {bound}",
                        P::NAME
                    );
                    count += expected;
                }
                assert!(count > 0, "{} bound = {bound}", P::NAME);
            }
        }
        check::<Params44>(&[Params44::GAMMA2 - Params44::BETA, 1, Params44::GAMMA2]);
        check::<Params65>(&[Params65::GAMMA2 - Params65::BETA, 1, Params65::GAMMA2]);
        check::<Params87>(&[Params87::GAMMA2 - Params87::BETA]);
    }

    #[test]
    fn power2round_matches_reference_for_every_field_element() {
        let two_d = 1i64 << D;
        for r in 0..Q {
            let (r1, r0) = power2round(Elem::new(r));
            let expected_r0 = mod_pm(i64::from(r), two_d);
            assert_eq!(i64::from(r0), expected_r0, "{r}");
            assert_eq!(i64::from(r1), (i64::from(r) - expected_r0) / two_d, "{r}");
            assert!(r1 < 1 << 10);
        }
    }

    #[test]
    fn make_hint_matches_definition() {
        fn check<P: Params>(z_values: &[u32]) {
            for r in (0..Q).step_by(97).chain(Q - 300..Q) {
                for &z in z_values {
                    let (er, ez) = (Elem::new(r), Elem::new(z));
                    let expected = u32::from(high_bits::<P>(er) != high_bits::<P>(er + ez));
                    assert_eq!(make_hint::<P>(ez, er), expected);
                }
            }
        }
        let zs = [0, 1, 2, 1000, 95_232, 261_888, Q - 1, Q - 1000, Q - 95_232];
        check::<Params44>(&zs);
        check::<Params65>(&zs);
    }

    /// The UseHint bug class of GHSA-h37v-hp6w-2pp8: for r0 = 0 the hint
    /// must move r1 down (Algorithm 40, line 4), so UseHint(1, 0) = m − 1.
    #[test]
    fn use_hint_at_zero_moves_down() {
        assert_eq!(use_hint::<Params44>(1, Elem::new(0)), 43);
        assert_eq!(use_hint::<Params65>(1, Elem::new(0)), 15);
        assert_eq!(use_hint::<Params44>(0, Elem::new(0)), 0);
    }

    /// The exhaustive field-operation vector of C2SP CCTV
    /// (`vectors/cctv/ML-DSA/accumulated/README.md`): for every r in [0, q),
    /// twelve values are written to SHAKE128 as ASCII decimals, one per line,
    /// and the first 32 output bytes must equal the published digest.
    #[test]
    fn cctv_exhaustive_field_operations() {
        // The README's worked example for r = 6 010 000.
        assert_eq!(
            field_operation_lines(6_010_000),
            "-2370417\n2370417\n734\n8377489\n32\n31\n-84848\n84848\n11\n12\n248464\n248464\n"
        );

        let mut xof = Shake128::new();
        let mut lines = 0u64;
        for r in 0..Q {
            let text = field_operation_lines(r);
            lines += u64::try_from(text.matches('\n').count()).unwrap();
            xof.absorb(text.as_bytes());
        }
        assert_eq!(lines, 12 * u64::from(Q));
        let mut digest = [0u8; 32];
        xof.finalize().squeeze(&mut digest);
        assert_eq!(
            hex_string(&digest),
            "f930663417278156ab05d940294a77210a809c924d8ab63ec72f4526247602c7"
        );
    }

    /// The twelve lines of the CCTV field-operation vector for one r.
    fn field_operation_lines(r: u32) -> String {
        let e = Elem::new(r);
        let (t1, t0) = power2round(e);
        let t0_mod_q = Elem::from_i32(t0).value();
        let mut out = format!(
            "{}\n{}\n{}\n{}\n",
            e.centered(),
            e.infinity_norm(),
            t1,
            t0_mod_q
        );
        // ML-DSA-44 (γ2 = (q − 1)/88), then γ2 = (q − 1)/32 (ML-DSA-65/87).
        for (high, hinted, low) in [
            (
                high_bits::<Params44>(e),
                use_hint::<Params44>(1, e),
                low_bits::<Params44>(e),
            ),
            (
                high_bits::<Params65>(e),
                use_hint::<Params65>(1, e),
                low_bits::<Params65>(e),
            ),
        ] {
            out.push_str(&format!(
                "{high}\n{hinted}\n{low}\n{}\n",
                low.unsigned_abs()
            ));
        }
        assert_eq!(use_hint::<Params44>(0, e), high_bits::<Params44>(e));
        assert_eq!(use_hint::<Params65>(0, e), high_bits::<Params65>(e));
        assert_eq!(use_hint::<Params87>(1, e), use_hint::<Params65>(1, e));
        out
    }

    fn hex_string(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
