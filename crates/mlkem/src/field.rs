//! Arithmetic in the field `Z_q`, `q = 3329` (FIPS 203, Sections 2.3 and
//! 4.2.1), and the compression functions of FIPS 203, equations (4.7) and
//! (4.8).
//!
//! No floating-point arithmetic is used anywhere (FIPS 203 Section 3.3,
//! requirement KEM-R14; enforced by the workspace lint
//! `clippy::float_arithmetic = "deny"`).
//!
//! # Representation
//!
//! A field element is a [`Fe`] holding its canonical representative in
//! `[0, q)`. Every constructor establishes that invariant and every operation
//! preserves it, so there is exactly one invariant to check in review.
//!
//! # Side channels
//!
//! Field elements are routinely secret (coefficients of `s`, `e`, `y`, the
//! decrypted message, …). Therefore nothing in this module branches on a
//! value, indexes memory with a value, or divides one (KyberSlash, ePrint
//! 2024/1049): reductions are multiply-and-shift with public constants, and
//! the one data-dependent decision — "is this intermediate at least `q`?" —
//! is a masked select built on [`latticegate_ct`]. The exactness of every
//! multiply-and-shift constant is proved by the exhaustive tests at the end of
//! this file.

use core::ops::{Add, Mul, Sub};

use latticegate_ct::lt_u32;
use zeroize::Zeroize;

/// The modulus `q = 3329` (FIPS 203, Section 2.3 / Table 2).
pub(crate) const Q: u32 = 3329;

/// Barrett reduction: `floor(x * BARRETT_MULTIPLIER / 2^BARRETT_SHIFT)` is
/// `floor(x / q)` or one less for every `x < 2^BARRETT_SHIFT`, because
/// `BARRETT_MULTIPLIER = floor(2^26 / q)` under-approximates `2^26 / q` by
/// less than one. Checked by `tests::barrett_constants`.
pub(crate) const BARRETT_SHIFT: u32 = 26;
pub(crate) const BARRETT_MULTIPLIER: u64 = 20_158;

/// Exact division by `2q` for numerators up to `COMPRESS_NUMERATOR_MAX`:
/// `floor(n * COMPRESS_MULTIPLIER / 2^COMPRESS_SHIFT) = floor(n / 2q)` with
/// `COMPRESS_MULTIPLIER = ceil(2^40 / 2q)`. The rounding error
/// `n * (COMPRESS_MULTIPLIER * 2q - 2^40)` stays below `2^40` for every `n` in
/// range, which is the textbook sufficient condition (Granlund and
/// Montgomery, PLDI 1994, Theorem 4.2); `tests::divide_by_2q_is_exact`
/// confirms it for every numerator.
const COMPRESS_SHIFT: u32 = 40;
const COMPRESS_MULTIPLIER: u64 = 165_141_429;

/// The largest numerator [`divide_by_2q`] receives:
/// `2^12 * (q - 1) + q`, from `Compress_11` of `q - 1`.
#[cfg(test)]
const COMPRESS_NUMERATOR_MAX: u32 = (4096 * (Q - 1)) + Q;

/// An element of `Z_q`.
///
/// Invariant: the held value is in `[0, q)`.
///
/// Deliberately implements neither `PartialEq`, `PartialOrd`, `Debug`, `Div`
/// nor `Rem`: field elements are often secret, and comparing, printing or
/// dividing them is never needed by the algorithms of FIPS 203.
#[derive(Clone, Copy)]
pub(crate) struct Fe(u16);

impl Fe {
    /// The zero element.
    pub(crate) const ZERO: Self = Self(0);

    /// Builds a field element from a compile-time constant.
    ///
    /// Range: `value` must be in `[0, q)`; this is enforced at compile time
    /// for the constant tables that use it (a violation is a const-evaluation
    /// panic).
    pub(crate) const fn from_const(value: u32) -> Self {
        assert!(value < Q, "constant is not reduced modulo q");
        Self(low_u16(value))
    }

    /// The canonical representative, in `[0, q)`.
    #[inline]
    pub(crate) const fn value(self) -> u32 {
        self.0 as u32
    }

    /// Reduces `x` from `[0, 2q)` to `[0, q)` by one conditional subtraction
    /// of `q`.
    ///
    /// Range: input `x < 2q`; output `x mod q`. Constant time: the decision
    /// "`x < q`" is a [`latticegate_ct::Choice`] consumed by a masked select.
    #[inline]
    pub(crate) fn reduce_once(x: u32) -> Self {
        let keep = lt_u32(x, Q);
        Self(low_u16(keep.select_u32(x, x.wrapping_sub(Q))))
    }

    /// Barrett reduction of `x` modulo `q`.
    ///
    /// Range: input `x < 2^26` (products of two field elements are below
    /// `q^2 < 2^24`); output `x mod q`. Constant time: one multiplication,
    /// one shift, one multiplication, one subtraction, then
    /// [`Fe::reduce_once`].
    #[inline]
    pub(crate) fn reduce(x: u32) -> Self {
        // `quotient` is floor(x / q) or floor(x / q) - 1, so `remainder` is in
        // [0, 2q). The product fits in 41 bits.
        let quotient = low_u32((u64::from(x) * BARRETT_MULTIPLIER) >> BARRETT_SHIFT);
        let remainder = x - quotient * Q;
        Self::reduce_once(remainder)
    }
}

impl Fe {
    /// Returns the element unchanged, as a statement that its value is
    /// public from here on (see [`crate::ct_util::declassify_u16`], which
    /// goes through memory so that the Valgrind check sees the declassified
    /// copy at every optimisation level). Every caller carries a
    /// `DECLASSIFY:` comment.
    #[inline]
    pub(crate) fn declassify(self) -> Self {
        Self(crate::ct_util::declassify_u16(self.0))
    }
}

impl Zeroize for Fe {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Add for Fe {
    type Output = Self;

    /// Addition modulo `q`. Range: inputs in `[0, q)`, sum in `[0, 2q)`,
    /// output in `[0, q)`.
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::reduce_once(self.value() + rhs.value())
    }
}

impl Sub for Fe {
    type Output = Self;

    /// Subtraction modulo `q`. Range: inputs in `[0, q)`; `a + q - b` is in
    /// `(0, 2q)`; output in `[0, q)`.
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self::reduce_once(self.value() + Q - rhs.value())
    }
}

impl Mul for Fe {
    type Output = Self;

    /// Multiplication modulo `q`. Range: inputs in `[0, q)`, product below
    /// `q^2 < 2^24`, output in `[0, q)`.
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::reduce(self.value() * rhs.value())
    }
}

/// `floor(n / 2q)` without a division instruction.
///
/// Range: `n <= 2^12 * (q - 1) + q` (checked exhaustively by
/// `tests::divide_by_2q_is_exact`); output below `2^12`.
#[inline]
fn divide_by_2q(n: u32) -> u32 {
    low_u32((u64::from(n) * COMPRESS_MULTIPLIER) >> COMPRESS_SHIFT)
}

/// `Compress_d` (FIPS 203, equation (4.7)): `x ↦ ⌈(2^d / q) · x⌋ mod 2^d`.
///
/// Range: `1 <= D <= 11`; output in `[0, 2^D)`.
///
/// Computed as `floor((2^(d+1) · x + q) / 2q) mod 2^d`, which equals the
/// rounded quotient because `q` is odd (no ties can occur). The division by
/// `2q` is [`divide_by_2q`]; there is no `/` or `%` on the secret `x`
/// (KyberSlash2). The `mod 2^d` is a mask.
#[inline]
pub(crate) fn compress<const D: usize>(x: Fe) -> u32 {
    let numerator = (x.value() << (D + 1)) + Q;
    divide_by_2q(numerator) & ((1 << D) - 1)
}

/// `Decompress_d` (FIPS 203, equation (4.8)): `y ↦ ⌈(q / 2^d) · y⌋`.
///
/// Range: `1 <= D <= 11` and input `y < 2^D`; output in `[0, q)`.
///
/// Computed as `floor((q · y + 2^(d-1)) / 2^d)`, i.e. a shift: rounding half
/// up as FIPS 203 Section 2.3 defines `⌈·⌋`. For `y < 2^d` the result is at
/// most `q - 1`, so [`Fe::reduce_once`] never changes it; it is kept as a
/// cheap guard of the type invariant.
#[inline]
pub(crate) fn decompress<const D: usize>(y: u32) -> Fe {
    Fe::reduce_once(((Q * y) + (1 << (D - 1))) >> D)
}

/// The low 16 bits of `x`. Every caller passes a value below `2^16` (a
/// reduced field element); the truncation is a representation change, not a
/// reduction.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn low_u16(x: u32) -> u16 {
    x as u16
}

/// The low 32 bits of `x`. Callers pass products already shifted below
/// `2^32`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(crate) const fn low_u32(x: u64) -> u32 {
    x as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barrett_constants() {
        // floor(2^26 / q), and the shift leaves room for every input below
        // 2^26.
        assert_eq!(BARRETT_MULTIPLIER, (1u64 << BARRETT_SHIFT) / u64::from(Q));
        assert!(BARRETT_MULTIPLIER * u64::from(Q) <= 1 << BARRETT_SHIFT);
        assert!((BARRETT_MULTIPLIER + 1) * u64::from(Q) > 1 << BARRETT_SHIFT);
        // ceil(2^40 / 2q) and the Granlund–Montgomery error bound.
        let two_q = 2 * u64::from(Q);
        assert_eq!(
            COMPRESS_MULTIPLIER,
            (1u64 << COMPRESS_SHIFT).div_ceil(two_q)
        );
        let error = COMPRESS_MULTIPLIER * two_q - (1 << COMPRESS_SHIFT);
        assert!(u64::from(COMPRESS_NUMERATOR_MAX) * error < 1 << COMPRESS_SHIFT);
    }

    /// Every input the Barrett reduction can receive (and more: the whole
    /// documented domain `[0, 2^26)`).
    #[test]
    fn barrett_reduction_is_exact_on_its_whole_domain() {
        for x in 0..(1u32 << BARRETT_SHIFT) {
            assert_eq!(Fe::reduce(x).value(), x % Q, "x = {x}");
        }
    }

    #[test]
    fn single_reduction_is_exact_on_its_whole_domain() {
        for x in 0..2 * Q {
            assert_eq!(Fe::reduce_once(x).value(), x % Q, "x = {x}");
        }
    }

    #[test]
    fn divide_by_2q_is_exact() {
        for n in 0..=COMPRESS_NUMERATOR_MAX {
            assert_eq!(divide_by_2q(n), n / (2 * Q), "n = {n}");
        }
    }

    /// Addition, subtraction and multiplication of every pair of field
    /// elements.
    #[test]
    fn field_operations_exhaustive() {
        for a in 0..Q {
            let fa = Fe::reduce_once(a);
            for b in 0..Q {
                let fb = Fe::reduce_once(b);
                assert_eq!((fa + fb).value(), (a + b) % Q);
                assert_eq!((fa - fb).value(), (a + Q - b) % Q);
                assert_eq!((fa * fb).value(), (a * b) % Q);
            }
        }
    }

    /// `⌈(2^d / q) · x⌋ mod 2^d` evaluated literally with rational
    /// arithmetic on integers: the quotient, plus one if the remainder is at
    /// least half the divisor (FIPS 203, Section 2.3: ties round up).
    fn compress_reference(d: u32, x: u32) -> u32 {
        let numerator = (1u64 << d) * u64::from(x);
        let denominator = u64::from(Q);
        let mut rounded = numerator / denominator;
        if 2 * (numerator % denominator) >= denominator {
            rounded += 1;
        }
        u32::try_from(rounded % (1u64 << d)).expect("fits")
    }

    /// `⌈(q / 2^d) · y⌋` evaluated literally.
    fn decompress_reference(d: u32, y: u32) -> u32 {
        let numerator = u64::from(Q) * u64::from(y);
        let denominator = 1u64 << d;
        let mut rounded = numerator / denominator;
        if 2 * (numerator % denominator) >= denominator {
            rounded += 1;
        }
        u32::try_from(rounded).expect("fits")
    }

    fn check_compression<const D: usize>() {
        let d = u32::try_from(D).expect("small");
        for x in 0..Q {
            assert_eq!(
                compress::<D>(Fe::reduce_once(x)),
                compress_reference(d, x),
                "Compress_{d}({x})"
            );
        }
        for y in 0..(1u32 << d) {
            let decompressed = decompress::<D>(y);
            assert_eq!(
                decompressed.value(),
                decompress_reference(d, y),
                "Decompress_{d}({y})"
            );
            assert!(decompressed.value() < Q);
            // FIPS 203, Section 4.2.1: Compress_d(Decompress_d(y)) = y.
            assert_eq!(
                compress::<D>(decompressed),
                y,
                "round trip d = {d}, y = {y}"
            );
        }
    }

    /// Every `x` in `Z_q` and every `y` in `Z_{2^d}`, for every `d` FIPS 203
    /// uses (`d_u`, `d_v` of all parameter sets, and 1 for the message).
    #[test]
    fn compression_is_exact_for_every_input_and_every_d() {
        check_compression::<1>();
        check_compression::<4>();
        check_compression::<5>();
        check_compression::<10>();
        check_compression::<11>();
    }
}
