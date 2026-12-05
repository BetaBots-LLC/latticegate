//! Arithmetic in ℤ_q for q = 8380417 = 2^23 − 2^13 + 1 (FIPS 204, Section 2.3).
//!
//! # Representation
//!
//! An [`Elem`] always holds the canonical representative of its residue
//! class, an integer in `[0, q)`. Every value in this crate can therefore be
//! compared directly with the pseudocode of FIPS 204, which is written over
//! the canonical representatives (the zetas table of Appendix B, `mod q`,
//! `mod± q`). There is no Montgomery domain and no conversion to forget.
//!
//! # Reduction strategy, and why not Montgomery
//!
//! Every reduction is built from two steps, **neither of which compares,
//! selects or divides**:
//!
//! 1. **Folding.** Because q = 2^23 − 2^13 + 1, we have 2^23 ≡ 2^13 − 1
//!    (mod q). Writing `x = hi·2^23 + lo` with `lo < 2^23`,
//!    `fold(x) = hi·8191 + lo ≡ x (mod q)` and is much smaller than `x`.
//! 2. **Exact quotient by multiply-and-shift.** For every `0 ≤ x < 2^27`,
//!    `⌊x / q⌋ = ⌊x·M / 2^50⌋` with `M = ⌈2^50 / q⌉ = 134348913`. Then
//!    `x − q·⌊x/q⌋` is the canonical remainder. Sufficient condition: with
//!    `e = M·q − 2^50 = 7594097`, `x·M/2^50 = x/q + x·e/(q·2^50)` and
//!    `x·e < 2^27·2^23 = 2^50`, so the error term is below `1/q` and cannot
//!    carry the quotient past the next integer. The test
//!    `tests::quotient_is_exact_on_the_whole_domain` checks all 2^27 inputs.
//!
//! Montgomery multiplication (the reference design, FIPS 204 Appendix A)
//! returns a value in `(−q, q)` that must be normalised with a conditional
//! addition. Conditional corrections of exactly that shape are what LLVM has
//! compiled back into secret-dependent jumps (RUSTSEC-2026-0426, orion's
//! `conditional_sub_u32`, on i586, s390x and x86-64). The folding design has
//! no such step anywhere in the field arithmetic: the quotient is an ordinary
//! product, so the compiler has no select to rediscover. It costs one extra
//! multiplication per reduction, which the NTT can afford.
//!
//! There is no floating-point arithmetic anywhere in this crate (FIPS 204,
//! Section 3.6.4; DSA-R13). No function here uses `/` or `%`. All bounds below are stated for the
//! inputs the callers guarantee and are checked by `debug_assert!` in test
//! builds (the workspace test profile keeps debug assertions on).

use core::ops::{Add, Mul, Neg, Sub};

use zeroize::DefaultIsZeroes;

use crate::ct_util::at_least_bit;

/// The modulus q = 2^23 − 2^13 + 1 = 8380417 (FIPS 204, Section 2.3).
pub(crate) const Q: u32 = 8_380_417;

/// `Q` widened, for 64-bit intermediate arithmetic.
const Q64: u64 = Q as u64;

/// 2^23 mod q = 2^13 − 1.
const FOLD_FACTOR: u64 = 8191;

/// Mask selecting the 23 low bits of a value.
const LOW23: u64 = (1 << 23) - 1;

/// `M = ⌈2^50 / q⌉`; see the module documentation for the exactness proof.
const QUOTIENT_MULTIPLIER: u64 = 134_348_913;

/// Shift paired with [`QUOTIENT_MULTIPLIER`].
const QUOTIENT_SHIFT: u32 = 50;

/// (q − 1) / 2, the largest value of `|x mod± q|`.
pub(crate) const HALF_Q: u32 = (Q - 1) >> 1;

/// `Q` as a signed integer.
const Q_I32: i32 = 8_380_417;

/// `HALF_Q` as a signed integer (used only by the test-only `centered`).
#[cfg(test)]
const HALF_Q_I32: i32 = 4_190_208;

const _: () = assert!(i32_to_u32(Q_I32) == Q && Q == 2 * HALF_Q + 1);
#[cfg(test)]
const _: () = assert!(i32_to_u32(HALF_Q_I32) == HALF_Q);

/// One folding step: returns a value congruent to `x` modulo q.
///
/// Range: for every `x < 2^64` the result is at most
/// `⌊x / 2^23⌋·8191 + 2^23 − 1`. The callers rely on these instances:
///
/// | input bound | output bound |
/// |---|---|
/// | `x < 2^46` | `< 2^36` (`(2^23 − 1)·8192`) |
/// | `x < 2^36` | `< 75 481 089 < 2^27` |
/// | `x < 2^52` | `< 2^42` |
/// | `x < 2^42` | `< 4 302 831 617 < 2^33` |
/// | `x < 2^33` | `< 12 590 592 < 2^24` |
///
/// The product `(x >> 23)·8191` is below `2^41·2^13 = 2^54`, so the
/// computation cannot overflow for any `u64` input.
#[inline(always)]
const fn fold(x: u64) -> u64 {
    (x >> 23) * FOLD_FACTOR + (x & LOW23)
}

/// Canonical remainder of `x` modulo q, for `x < 2^27`.
///
/// Range: input `x < 2^27`; output in `[0, q)`. The quotient estimate is
/// exact on the whole input range (module documentation and
/// `tests::quotient_is_exact_on_the_whole_domain`), so the result is the
/// true remainder and fits in 23 bits.
#[inline(always)]
const fn reduce27(x: u64) -> u32 {
    debug_assert!(x < 1 << 27);
    // x·M < 2^27 · 2^27.002 < 2^55: no overflow.
    let quotient = (x * QUOTIENT_MULTIPLIER) >> QUOTIENT_SHIFT;
    // The remainder is below q < 2^23.
    low_u32(x - quotient * Q64)
}

/// Canonical `(a + b) mod q` for canonical `a`, `b`.
///
/// Range: `a, b < q` ⇒ `a + b < 2q < 2^25 < 2^27`.
#[inline(always)]
const fn add_mod(a: u32, b: u32) -> u32 {
    reduce27(a as u64 + b as u64)
}

/// Canonical `(a − b) mod q` for canonical `a`, `b`.
///
/// Range: `a, b < q` ⇒ `a + q − b ∈ [1, 2q)`, below `2^27`.
#[inline(always)]
const fn sub_mod(a: u32, b: u32) -> u32 {
    reduce27(a as u64 + Q64 - b as u64)
}

/// Canonical `(a · b) mod q` for canonical `a`, `b`.
///
/// Range: `a, b < q` ⇒ `a·b ≤ (q − 1)^2 < 2^46`; two folds bring it below
/// `2^27` (see [`fold`]), and [`reduce27`] finishes.
#[inline(always)]
const fn mul_mod(a: u32, b: u32) -> u32 {
    reduce27(fold(fold(a as u64 * b as u64)))
}

/// An element of ℤ_q in canonical form.
///
/// Invariant: the wrapped value is in `[0, q)`. Every constructor and every
/// operation preserves it.
///
/// Deliberately implements neither `PartialEq`, `PartialOrd`, `Debug`, `Div`
/// nor `Rem`: comparing or printing a coefficient that may be secret must be
/// a visible, reviewed decision, not an accident of a derived trait.
#[derive(Clone, Copy, Default)]
pub(crate) struct Elem(u32);

impl DefaultIsZeroes for Elem {}

impl Elem {
    /// The zero element.
    pub(crate) const ZERO: Self = Self(0);

    /// Wraps a value that is already canonical.
    ///
    /// Range: `value < q`, checked in debug builds.
    #[inline(always)]
    pub(crate) const fn new(value: u32) -> Self {
        debug_assert!(value < Q);
        Self(value)
    }

    /// The canonical representative, in `[0, q)`.
    #[inline(always)]
    pub(crate) const fn value(self) -> u32 {
        self.0
    }

    /// The residue class of a small signed integer.
    ///
    /// Range: `−q < value < q`. Then `value + q ∈ (0, 2q)`, which
    /// [`reduce27`] maps to `[0, q)` without any comparison.
    #[inline(always)]
    pub(crate) const fn from_i32(value: i32) -> Self {
        debug_assert!(value > -Q_I32 && value < Q_I32);
        let shifted = value.wrapping_add(Q_I32);
        Self(reduce27(u32::from_ne_bytes(shifted.to_ne_bytes()) as u64))
    }

    /// The residue class of `value < 2^27`.
    #[inline(always)]
    pub(crate) const fn from_u32(value: u32) -> Self {
        Self(reduce27(value as u64))
    }

    /// The residue class of a wide accumulator.
    ///
    /// Range: `value < 2^52` (three folds give `< 2^24`, see [`fold`]). The
    /// lazy sums of [`Elem::mul_wide`] products in this crate have at most
    /// seven terms, `< 7·2^46 < 2^49`.
    #[inline(always)]
    pub(crate) const fn reduce_wide(value: u64) -> Self {
        debug_assert!(value < 1 << 52);
        Self(reduce27(fold(fold(fold(value)))))
    }

    /// The unreduced integer product of two canonical elements.
    ///
    /// Range: `≤ (q − 1)^2 < 2^46`.
    #[inline(always)]
    pub(crate) const fn mul_wide(self, rhs: Self) -> u64 {
        self.0 as u64 * rhs.0 as u64
    }

    /// `self · rhs mod q`, usable in constant evaluation.
    #[inline(always)]
    pub(crate) const fn const_mul(self, rhs: Self) -> Self {
        Self(mul_mod(self.0, rhs.0))
    }

    /// `1` if the infinity norm `‖x‖∞ = |x mod± q|` (FIPS 204, Section 2.3)
    /// is at least `bound`, `0` otherwise.
    ///
    /// Range: `1 ≤ bound ≤ (q + 1)/2`; output `0` or `1`.
    ///
    /// Works on the canonical representative `x ∈ [0, q)` directly. `‖x‖∞`
    /// is `x` for `x ≤ (q − 1)/2` and `q − x` above, so
    /// `‖x‖∞ ≥ bound ⇔ bound ≤ x ≤ q − bound`, and the two ends are two
    /// subtract-and-shift borrows ([`at_least_bit`]). No sign is extracted
    /// and no absolute value is formed. The earlier formulation,
    /// `|x mod± q| ≥ bound` with a branch-free absolute value, was
    /// recognised by LLVM as `abs` followed by a compare, merged into a
    /// select, and lowered to a branch on the sign of the (secret)
    /// coefficient on RISC-V, which has no conditional move (review finding
    /// SC-1). The exhaustive test `tests::norm_bit_matches_definition`
    /// checks every `x ∈ [0, q)` against the definition for every bound the
    /// crate uses, and `scripts/asm-scan.py` checks the compiled code.
    #[inline(always)]
    pub(crate) const fn norm_at_least_bit(self, bound: u32) -> u32 {
        debug_assert!(bound >= 1 && bound <= HALF_Q + 1);
        // x ≥ bound, and not x ≥ q − bound + 1.
        at_least_bit(self.0, bound) & (1 ^ at_least_bit(self.0, Q + 1 - bound))
    }

    /// The representative `x mod± q` in `[−(q − 1)/2, (q − 1)/2]`
    /// (FIPS 204, Section 2.3, "mod±"). Test code only: the library never
    /// needs the sign of a coefficient (see [`Elem::norm_at_least_bit`]).
    #[cfg(test)]
    pub(crate) const fn centered(self) -> i32 {
        let shifted = reduce27(self.0 as u64 + HALF_Q as u64);
        // Both operands are below 2^23, so the subtraction is exact in i32.
        u32_to_i32(shifted) - HALF_Q_I32
    }

    /// The infinity norm `‖x‖∞ = |x mod± q|` (FIPS 204, Section 2.3), in
    /// `[0, (q − 1)/2]`. Test code only: the reference for
    /// [`Elem::norm_at_least_bit`] and the CCTV field-operation digest.
    #[cfg(test)]
    pub(crate) const fn infinity_norm(self) -> u32 {
        self.centered().unsigned_abs()
    }
}

/// The low 32 bits of `value`. Callers use it only on values they have
/// shown to be below 2^32, where it is the identity.
#[inline(always)]
#[allow(clippy::cast_possible_truncation)] // intentional: callers bound the value
pub(crate) const fn low_u32(value: u64) -> u32 {
    value as u32
}

/// Reinterprets the bits of a `u32` as an `i32`. Callers use it only on
/// values below 2^31, where it is the identity on the integer value.
#[inline(always)]
pub(crate) const fn u32_to_i32(value: u32) -> i32 {
    i32::from_ne_bytes(value.to_ne_bytes())
}

/// Reinterprets the bits of an `i32` as a `u32` (two's complement).
#[inline(always)]
pub(crate) const fn i32_to_u32(value: i32) -> u32 {
    u32::from_ne_bytes(value.to_ne_bytes())
}

impl Add for Elem {
    type Output = Self;

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod(self.0, rhs.0))
    }
}

impl Sub for Elem {
    type Output = Self;

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(sub_mod(self.0, rhs.0))
    }
}

impl Mul for Elem {
    type Output = Self;

    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self(mul_mod(self.0, rhs.0))
    }
}

impl Neg for Elem {
    type Output = Self;

    #[inline(always)]
    fn neg(self) -> Self {
        Self(sub_mod(0, self.0))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// SplitMix64, for reproducible random test inputs.
    pub(crate) struct TestRng(pub(crate) u64);

    impl TestRng {
        pub(crate) fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        pub(crate) fn below_q(&mut self) -> u32 {
            u32::try_from(self.next_u64() % u64::from(Q)).unwrap()
        }
    }

    /// The multiply-and-shift quotient is exact for every input the
    /// reduction accepts: all 2^27 of them.
    #[test]
    fn quotient_is_exact_on_the_whole_domain() {
        for x in 0..1u64 << 27 {
            let quotient = (x * QUOTIENT_MULTIPLIER) >> QUOTIENT_SHIFT;
            assert_eq!(quotient, x / Q64, "x = {x}");
        }
        // The constant is the one the documentation derives.
        assert_eq!(QUOTIENT_MULTIPLIER, (1u64 << 50).div_ceil(Q64));
        let error = QUOTIENT_MULTIPLIER * Q64 - (1 << 50);
        assert!(((1u64 << 27) - 1) * error < 1 << 50);
    }

    #[test]
    fn fold_bounds_hold_at_the_extremes() {
        let max_product = u64::from(Q - 1) * u64::from(Q - 1);
        assert!(max_product < 1 << 46);
        assert!(fold(max_product) < 1 << 36);
        assert!(fold((1 << 46) - 1) < 1 << 36);
        assert!(fold((1 << 36) - 1) < 75_481_089);
        assert!(fold((1 << 52) - 1) < 1 << 42);
        assert!(fold((1 << 42) - 1) < 4_302_831_617);
        assert!(fold(4_302_831_616) < 12_590_592);
        assert!(fold(fold(fold((1 << 52) - 1))) < 1 << 24);
        // fold preserves the residue for any input.
        let mut rng = TestRng(7);
        for _ in 0..1_000_000 {
            let x = rng.next_u64();
            assert_eq!(fold(x) % Q64, x % Q64);
        }
    }

    #[test]
    fn add_and_sub_are_exact_for_every_left_operand_against_edges() {
        let edges = [0, 1, 2, HALF_Q, HALF_Q + 1, Q - 2, Q - 1];
        for a in 0..Q {
            for &b in &edges {
                let (ea, eb) = (Elem::new(a), Elem::new(b));
                assert_eq!((ea + eb).value(), (a + b) % Q);
                assert_eq!((ea - eb).value(), (a + Q - b) % Q);
                assert_eq!((eb - ea).value(), (b + Q - a) % Q);
            }
            assert_eq!((-Elem::new(a)).value(), (Q - a) % Q);
        }
    }

    #[test]
    fn multiplication_matches_reference() {
        let mut rng = TestRng(11);
        let edges = [0, 1, 2, 8191, 1 << 22, HALF_Q, HALF_Q + 1, Q - 2, Q - 1];
        for &a in &edges {
            for b in 0..Q {
                let expected = u64::from(a) * u64::from(b) % Q64;
                assert_eq!(u64::from((Elem::new(a) * Elem::new(b)).value()), expected);
            }
        }
        for _ in 0..2_000_000 {
            let (a, b) = (rng.below_q(), rng.below_q());
            let expected = u64::from(a) * u64::from(b) % Q64;
            assert_eq!(u64::from((Elem::new(a) * Elem::new(b)).value()), expected);
            assert_eq!(
                Elem::new(a).const_mul(Elem::new(b)).value(),
                (Elem::new(a) * Elem::new(b)).value()
            );
        }
    }

    #[test]
    fn wide_reduction_matches_reference() {
        let mut rng = TestRng(13);
        for x in [
            0,
            1,
            Q64 - 1,
            Q64,
            (1 << 46) - 1,
            (1 << 49) - 1,
            (1 << 52) - 1,
        ] {
            assert_eq!(u64::from(Elem::reduce_wide(x).value()), x % Q64);
        }
        for _ in 0..2_000_000 {
            let x = rng.next_u64() >> 12;
            assert_eq!(u64::from(Elem::reduce_wide(x).value()), x % Q64);
        }
    }

    #[test]
    fn signed_conversions_and_norms_are_exact() {
        for v in -(i32::try_from(Q).unwrap() - 1)..i32::try_from(Q).unwrap() {
            let expected = i64::from(v).rem_euclid(i64::from(Q));
            assert_eq!(i64::from(Elem::from_i32(v).value()), expected);
        }
        let half = i64::from(HALF_Q);
        for x in 0..Q {
            let centered = if i64::from(x) > half {
                i64::from(x) - i64::from(Q)
            } else {
                i64::from(x)
            };
            let e = Elem::new(x);
            assert_eq!(i64::from(e.centered()), centered);
            assert_eq!(i64::from(e.infinity_norm()), centered.abs());
        }
    }

    /// `norm_at_least_bit` equals `‖x‖∞ ≥ bound` for every field element
    /// and every bound the crate uses (γ1 − β of the three parameter sets,
    /// γ2 of both rounding ranges), plus both ends of its documented range
    /// and the values next to each bound.
    #[test]
    fn norm_bit_matches_definition() {
        use crate::params::{Params, Params44, Params65, Params87};
        let bounds = [
            Params44::GAMMA1 - Params44::BETA,
            Params65::GAMMA1 - Params65::BETA,
            Params87::GAMMA1 - Params87::BETA,
            Params44::GAMMA2,
            Params65::GAMMA2,
            1,
            2,
            HALF_Q,
            HALF_Q + 1,
        ];
        for bound in bounds {
            let mut count = 0u32;
            for x in 0..Q {
                let e = Elem::new(x);
                let expected = u32::from(e.infinity_norm() >= bound);
                assert_eq!(
                    e.norm_at_least_bit(bound),
                    expected,
                    "x = {x}, bound = {bound}"
                );
                count += expected;
            }
            // Exactly the 2·((q − 1)/2 − bound + 1) values with
            // bound ≤ |x mod± q| ≤ (q − 1)/2 qualify.
            assert_eq!(count, 2 * (HALF_Q + 1 - bound), "bound = {bound}");
        }
    }
}
