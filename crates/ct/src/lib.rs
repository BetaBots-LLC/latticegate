//! Constant-time selection and comparison helpers.
//!
//! Everything in the latticegate primitives that decides something from
//! secret data goes through this crate, so that the technique used to keep
//! the compiler from turning such a decision into a branch lives in one small
//! place that can be reviewed, tested, and — when better tools arrive —
//! replaced.
//!
//! # What this crate does
//!
//! * [`Choice`] is a boolean that may depend on secret data. It can be
//!   combined with other choices and used to select between two values, but
//!   it cannot be branched on without an explicit, greppable call to
//!   [`Choice::declassify`].
//! * Comparison functions ([`eq_u32`], [`lt_u32`], [`eq_bytes`], …) produce a
//!   `Choice` using only arithmetic and bitwise operations.
//! * Selection ([`Choice::select_u32`], [`select_bytes`], …) is a masked XOR.
//! * Declassification ([`Choice::declassify`], [`declassify_bytes`],
//!   [`declassify_u32`], …) marks the few places where a value computed from
//!   secrets is deliberately revealed. These calls do nothing in an ordinary
//!   build; with the test-only `valgrind` feature they inform Valgrind, which
//!   is how compiled binaries are checked for secret-dependent branches and
//!   memory accesses.
//!
//! # What this crate cannot promise
//!
//! Neither Rust nor LLVM offers a guarantee that source-level branch-free
//! code stays branch-free after optimisation. The standard library says so
//! in the documentation of [`core::hint::black_box`], the very function this
//! crate uses as its optimisation barrier. Compilers have turned masked
//! selects of exactly this shape back into conditional jumps in real
//! cryptographic libraries.
//!
//! The barrier makes that transformation much less likely; it does not make
//! it impossible. The assurance that matters is obtained on *binaries*: the
//! latticegate test suite checks compiled code for secret-dependent branches
//! on each supported target. Treat this crate as the single place where the
//! source-level discipline is implemented, not as a proof.
//!
//! # Design notes
//!
//! * Safe Rust only, no dependencies, `no_std`.
//! * No function here divides, indexes memory by a secret, or loops a
//!   secret-dependent number of times. Lengths of byte strings are treated as
//!   public.

#![no_std]

use core::hint::black_box;
use core::ops::{BitAnd, BitOr, BitXor, Not};

/// A boolean that may depend on secret data.
///
/// Internally `0` (false) or `1` (true). The value is passed through an
/// optimisation barrier at the moment it is expanded into a mask, so that the
/// compiler cannot easily recognise a select built from it as a conditional
/// and compile it to a branch. One barrier per select keeps the cost to a
/// single store and load; see the crate documentation for what the barrier
/// does and does not guarantee.
///
/// `Choice` deliberately implements neither `PartialEq` nor `Debug`, and does
/// not convert to `bool` implicitly.
#[derive(Clone, Copy)]
#[must_use]
pub struct Choice(u8);

impl Choice {
    /// The constant false choice.
    pub const FALSE: Self = Self(0);

    /// The constant true choice.
    pub const TRUE: Self = Self(1);

    /// Creates a choice from the least significant bit of `value`.
    /// All other bits are ignored.
    #[inline]
    pub fn from_lsb(value: u8) -> Self {
        Self(value & 1)
    }

    /// Returns `0xff` if the choice is true and `0x00` otherwise.
    #[inline]
    #[must_use]
    pub fn mask_u8(self) -> u8 {
        black_box(self.0).wrapping_neg()
    }

    /// Returns a mask of sixteen one bits if the choice is true and zero
    /// otherwise.
    #[inline]
    #[must_use]
    pub fn mask_u16(self) -> u16 {
        u16::from(black_box(self.0)).wrapping_neg()
    }

    /// Returns a mask of thirty-two one bits if the choice is true and zero
    /// otherwise.
    #[inline]
    #[must_use]
    pub fn mask_u32(self) -> u32 {
        u32::from(black_box(self.0)).wrapping_neg()
    }

    /// Returns a mask of sixty-four one bits if the choice is true and zero
    /// otherwise.
    #[inline]
    #[must_use]
    pub fn mask_u64(self) -> u64 {
        u64::from(black_box(self.0)).wrapping_neg()
    }

    /// Returns `if_true` if the choice is true and `if_false` otherwise.
    #[inline]
    #[must_use]
    pub fn select_u8(self, if_true: u8, if_false: u8) -> u8 {
        if_false ^ (self.mask_u8() & (if_true ^ if_false))
    }

    /// Returns `if_true` if the choice is true and `if_false` otherwise.
    #[inline]
    #[must_use]
    pub fn select_u16(self, if_true: u16, if_false: u16) -> u16 {
        if_false ^ (self.mask_u16() & (if_true ^ if_false))
    }

    /// Returns `if_true` if the choice is true and `if_false` otherwise.
    #[inline]
    #[must_use]
    pub fn select_u32(self, if_true: u32, if_false: u32) -> u32 {
        if_false ^ (self.mask_u32() & (if_true ^ if_false))
    }

    /// Returns `if_true` if the choice is true and `if_false` otherwise.
    #[inline]
    #[must_use]
    pub fn select_u64(self, if_true: u64, if_false: u64) -> u64 {
        if_false ^ (self.mask_u64() & (if_true ^ if_false))
    }

    /// Reveals the choice as an ordinary `bool` that the program may branch
    /// on.
    ///
    /// Calling this is a statement that the value is safe to disclose through
    /// timing. Every call site must carry a comment explaining why (for
    /// example: "the outcome of the ML-DSA rejection test is public"). The
    /// distinctive name makes the complete list of such decisions easy to
    /// audit with a text search.
    #[inline]
    #[must_use]
    pub fn declassify(self) -> bool {
        declassify_u8(self.0) != 0
    }
}

impl BitAnd for Choice {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitOr for Choice {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitXor for Choice {
    type Output = Self;

    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl Not for Choice {
    type Output = Self;

    #[inline]
    fn not(self) -> Self {
        Self(self.0 ^ 1)
    }
}

macro_rules! declassify_value {
    ($name:ident, $t:ty) => {
        /// Returns `value` unchanged, as a statement that it is public from
        /// here on even though it was computed from secret data.
        ///
        /// In an ordinary build this is the identity function. Built with the
        /// test-only `valgrind` feature it also tells Valgrind that the
        /// returned value is public, so that the constant-time checks accept
        /// branches on it. As with [`Choice::declassify`], every call site
        /// must carry a `DECLASSIFY:` comment that justifies the disclosure.
        #[inline(always)]
        #[must_use]
        pub fn $name(value: $t) -> $t {
            #[cfg(feature = "valgrind")]
            {
                // The value is stored to memory, the memory is marked public,
                // and the result is loaded back through an opaque pointer.
                // Reading it from a register copy instead would return the
                // still-secret shadow state, so the load must not be elided:
                // `black_box` on the reference hides from the compiler that
                // it points at the cell it just wrote.
                let mut cell = [value];
                latticegate_ct_grind::unpoison(&cell);
                black_box(&mut cell)[0]
            }
            #[cfg(not(feature = "valgrind"))]
            {
                value
            }
        }
    };
}

declassify_value!(declassify_u8, u8);
declassify_value!(declassify_u16, u16);
declassify_value!(declassify_u32, u32);
declassify_value!(declassify_u64, u64);
declassify_value!(declassify_i32, i32);

/// Declares the contents of `bytes` public from here on, even though they
/// were computed from secret data (for example an encapsulation key, a
/// ciphertext or a finished signature).
///
/// In an ordinary build this does nothing. Built with the test-only
/// `valgrind` feature it tells Valgrind that the bytes are public. Every call
/// site must carry a `DECLASSIFY:` comment that justifies the disclosure.
#[inline(always)]
pub fn declassify_bytes(bytes: &[u8]) {
    #[cfg(feature = "valgrind")]
    latticegate_ct_grind::unpoison(bytes);
    #[cfg(not(feature = "valgrind"))]
    let _ = bytes;
}

/// The top bit of a 64-bit value as a choice.
#[inline]
fn top_bit(value: u64) -> Choice {
    Choice::from_lsb((value >> 63).to_le_bytes()[0])
}

/// True if and only if `value` is zero.
#[inline]
pub fn is_zero_u64(value: u64) -> Choice {
    // `value | -value` has its top bit set exactly when `value` is non-zero.
    top_bit(!(value | value.wrapping_neg()))
}

/// True if and only if `value` is zero.
#[inline]
pub fn is_zero_u32(value: u32) -> Choice {
    is_zero_u64(u64::from(value))
}

/// True if and only if `a == b`.
#[inline]
pub fn eq_u64(a: u64, b: u64) -> Choice {
    is_zero_u64(a ^ b)
}

/// True if and only if `a == b`.
#[inline]
pub fn eq_u32(a: u32, b: u32) -> Choice {
    is_zero_u64(u64::from(a ^ b))
}

/// True if and only if `a == b`.
#[inline]
pub fn eq_u8(a: u8, b: u8) -> Choice {
    is_zero_u64(u64::from(a ^ b))
}

/// True if and only if `a < b`, comparing as unsigned integers.
#[inline]
pub fn lt_u64(a: u64, b: u64) -> Choice {
    // The borrow out of the 64-bit subtraction `a - b`
    // (Hacker's Delight, 2nd edition, Section 2-12).
    top_bit((!a & b) | ((!a | b) & a.wrapping_sub(b)))
}

/// True if and only if `a < b`, comparing as unsigned integers.
#[inline]
pub fn lt_u32(a: u32, b: u32) -> Choice {
    // Widened to 64 bits the subtraction cannot wrap past the sign bit, so
    // the top bit of the difference is the borrow.
    top_bit(u64::from(a).wrapping_sub(u64::from(b)))
}

/// True if and only if `a >= b`, comparing as unsigned integers.
#[inline]
pub fn ge_u32(a: u32, b: u32) -> Choice {
    !lt_u32(a, b)
}

/// True if and only if `a > b`, comparing as unsigned integers.
#[inline]
pub fn gt_u32(a: u32, b: u32) -> Choice {
    lt_u32(b, a)
}

/// True if and only if `a <= b`, comparing as unsigned integers.
#[inline]
pub fn le_u32(a: u32, b: u32) -> Choice {
    !lt_u32(b, a)
}

/// True if and only if `value` is negative.
#[inline]
pub fn is_negative_i32(value: i32) -> Choice {
    Choice::from_lsb(value.to_be_bytes()[0] >> 7)
}

/// True if and only if the two byte strings are equal.
///
/// The running time depends only on the lengths, which are treated as public.
/// Strings of different lengths compare unequal. Every byte of both inputs is
/// read regardless of where the first difference lies.
#[inline]
pub fn eq_bytes(a: &[u8], b: &[u8]) -> Choice {
    if a.len() != b.len() {
        return Choice::FALSE;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        difference |= x ^ y;
    }
    eq_u8(black_box(difference), 0)
}

/// Returns `if_true` if the choice is true and `if_false` otherwise, for
/// byte arrays.
#[inline]
#[must_use]
pub fn select_bytes<const N: usize>(
    choice: Choice,
    if_true: &[u8; N],
    if_false: &[u8; N],
) -> [u8; N] {
    let mask = choice.mask_u8();
    let mut out = [0u8; N];
    for ((o, t), f) in out.iter_mut().zip(if_true.iter()).zip(if_false.iter()) {
        *o = f ^ (mask & (t ^ f));
    }
    out
}

/// Overwrites `destination` with `source` if the choice is true and leaves it
/// unchanged otherwise. Both slices are fully read and `destination` is fully
/// written in either case.
///
/// # Panics
///
/// Panics if the slices have different lengths. Lengths are public.
#[inline]
pub fn conditional_assign_bytes(choice: Choice, destination: &mut [u8], source: &[u8]) {
    assert_eq!(destination.len(), source.len());
    let mask = choice.mask_u8();
    for (d, s) in destination.iter_mut().zip(source.iter()) {
        *d ^= mask & (*d ^ s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDGES_U32: [u32; 12] = [
        0,
        1,
        2,
        0x7f,
        0x80,
        0xff,
        0x7fff_ffff,
        0x8000_0000,
        0x8000_0001,
        0xffff_fffe,
        0xffff_ffff,
        3329,
    ];

    const EDGES_U64: [u64; 12] = [
        0,
        1,
        2,
        0xffff_ffff,
        0x1_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0001,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        8_380_417,
        0x0123_4567_89ab_cdef,
    ];

    /// A small deterministic generator for test inputs (SplitMix64).
    struct TestRng(u64);

    impl TestRng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn masks_and_selects() {
        for (choice, expected) in [(Choice::FALSE, false), (Choice::TRUE, true)] {
            assert_eq!(choice.declassify(), expected);
            assert_eq!(choice.mask_u8(), if expected { 0xff } else { 0 });
            assert_eq!(choice.mask_u16(), if expected { 0xffff } else { 0 });
            assert_eq!(choice.mask_u32(), if expected { u32::MAX } else { 0 });
            assert_eq!(choice.mask_u64(), if expected { u64::MAX } else { 0 });
            assert_eq!(
                choice.select_u8(0xa5, 0x5a),
                if expected { 0xa5 } else { 0x5a }
            );
            assert_eq!(
                choice.select_u16(0xa5a5, 0x5a5a),
                if expected { 0xa5a5 } else { 0x5a5a }
            );
            assert_eq!(
                choice.select_u32(7, u32::MAX),
                if expected { 7 } else { u32::MAX }
            );
            assert_eq!(
                choice.select_u64(u64::MAX, 9),
                if expected { u64::MAX } else { 9 }
            );
        }
    }

    #[test]
    fn declassification_is_the_identity() {
        assert_eq!(declassify_u8(0xa5), 0xa5);
        assert_eq!(declassify_u16(0xa5a5), 0xa5a5);
        assert_eq!(declassify_u32(0xdead_beef), 0xdead_beef);
        assert_eq!(declassify_u64(u64::MAX - 1), u64::MAX - 1);
        assert_eq!(declassify_i32(-8_380_417), -8_380_417);
        let bytes = [1u8, 2, 3];
        declassify_bytes(&bytes);
        assert_eq!(bytes, [1, 2, 3]);
    }

    #[test]
    fn from_lsb_ignores_high_bits() {
        for value in 0..=u8::MAX {
            assert_eq!(Choice::from_lsb(value).declassify(), value & 1 == 1);
        }
    }

    #[test]
    fn boolean_operators() {
        for a in [false, true] {
            for b in [false, true] {
                let ca = Choice::from_lsb(u8::from(a));
                let cb = Choice::from_lsb(u8::from(b));
                assert_eq!((ca & cb).declassify(), a & b);
                assert_eq!((ca | cb).declassify(), a | b);
                assert_eq!((ca ^ cb).declassify(), a ^ b);
                assert_eq!((!ca).declassify(), !a);
            }
        }
    }

    #[test]
    fn u8_comparisons_exhaustive() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                assert_eq!(eq_u8(a, b).declassify(), a == b);
                assert_eq!(lt_u32(u32::from(a), u32::from(b)).declassify(), a < b);
            }
        }
    }

    #[test]
    fn u32_comparisons() {
        let mut rng = TestRng(1);
        let check = |a: u32, b: u32| {
            assert_eq!(eq_u32(a, b).declassify(), a == b, "eq {a} {b}");
            assert_eq!(lt_u32(a, b).declassify(), a < b, "lt {a} {b}");
            assert_eq!(le_u32(a, b).declassify(), a <= b, "le {a} {b}");
            assert_eq!(gt_u32(a, b).declassify(), a > b, "gt {a} {b}");
            assert_eq!(ge_u32(a, b).declassify(), a >= b, "ge {a} {b}");
            assert_eq!(is_zero_u32(a).declassify(), a == 0, "is_zero {a}");
        };
        for a in EDGES_U32 {
            for b in EDGES_U32 {
                check(a, b);
            }
        }
        for _ in 0..100_000 {
            let [a0, a1, a2, a3, b0, b1, b2, b3] = rng.next().to_le_bytes();
            let a = u32::from_le_bytes([a0, a1, a2, a3]);
            let b = u32::from_le_bytes([b0, b1, b2, b3]);
            check(a, b);
            check(a, a);
            check(a, a.wrapping_add(1));
        }
    }

    #[test]
    fn u64_comparisons() {
        let mut rng = TestRng(2);
        let check = |a: u64, b: u64| {
            assert_eq!(eq_u64(a, b).declassify(), a == b, "eq {a} {b}");
            assert_eq!(lt_u64(a, b).declassify(), a < b, "lt {a} {b}");
            assert_eq!(is_zero_u64(a).declassify(), a == 0, "is_zero {a}");
        };
        for a in EDGES_U64 {
            for b in EDGES_U64 {
                check(a, b);
            }
        }
        for _ in 0..100_000 {
            let a = rng.next();
            let b = rng.next();
            check(a, b);
            check(a, a);
            check(a, a.wrapping_add(1));
            // Values that differ only in their upper or lower halves.
            check(a, a ^ 0x8000_0000_0000_0000);
            check(a, a ^ 1);
        }
    }

    #[test]
    fn sign_test() {
        for value in [
            i32::MIN,
            i32::MIN + 1,
            -8_380_417,
            -1,
            0,
            1,
            8_380_417,
            i32::MAX,
        ] {
            assert_eq!(is_negative_i32(value).declassify(), value < 0, "{value}");
        }
    }

    #[test]
    fn byte_string_equality_detects_every_single_bit_difference() {
        let mut rng = TestRng(3);
        let mut a = [0u8; 97];
        for byte in &mut a {
            *byte = rng.next().to_le_bytes()[0];
        }
        assert!(eq_bytes(&a, &a).declassify());
        assert!(eq_bytes(&[], &[]).declassify());
        for position in 0..a.len() {
            for bit in 0..8 {
                let mut b = a;
                b[position] ^= 1 << bit;
                assert!(!eq_bytes(&a, &b).declassify(), "byte {position} bit {bit}");
            }
        }
    }

    #[test]
    fn byte_string_equality_is_not_fooled_by_zero_bytes_or_length() {
        // A comparison that stops at the first zero byte would call these equal.
        assert!(!eq_bytes(&[1, 0, 2], &[1, 0, 3]).declassify());
        assert!(!eq_bytes(&[0, 0, 0], &[0, 0, 1]).declassify());
        assert!(!eq_bytes(&[1, 2, 3], &[1, 2]).declassify());
        assert!(!eq_bytes(&[], &[0]).declassify());
    }

    #[test]
    fn byte_selection_and_assignment() {
        let a = [0x11u8; 33];
        let b = [0xeeu8; 33];
        assert_eq!(select_bytes(Choice::TRUE, &a, &b), a);
        assert_eq!(select_bytes(Choice::FALSE, &a, &b), b);

        let mut destination = b;
        conditional_assign_bytes(Choice::FALSE, &mut destination, &a);
        assert_eq!(destination, b);
        conditional_assign_bytes(Choice::TRUE, &mut destination, &a);
        assert_eq!(destination, a);
    }
}
