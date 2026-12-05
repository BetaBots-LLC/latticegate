//! Constant-time helpers that `latticegate-ct` does not (yet) provide.
//!
//! They follow the discipline of `latticegate-ct`: per-element work is plain
//! arithmetic with no comparison operator, no branch and no table lookup, and
//! the single bit that results is turned into a [`Choice`] through
//! [`Choice::from_lsb`], whose optimisation barrier hides from the compiler
//! that the value is a boolean (the step that lets LLVM rebuild a branch).
//!
//! Candidates for moving into `latticegate-ct`: [`at_least_bit`],
//! [`choice_from_bit`] and [`nonzero_bit_u8`].

use latticegate_ct::Choice;

/// Returns `1` if `value ≥ bound` and `0` otherwise, using only a
/// subtraction and a shift.
///
/// Range: `value < 2^31` and `1 ≤ bound ≤ 2^31`. Then `bound − 1 − value`
/// is in `[0, 2^31)` exactly when `value < bound`, and wraps to a number
/// with its top bit set exactly when `value ≥ bound`.
#[inline(always)]
pub(crate) const fn at_least_bit(value: u32, bound: u32) -> u32 {
    debug_assert!(value < 1 << 31 && bound >= 1 && bound <= 1 << 31);
    (bound - 1).wrapping_sub(value) >> 31
}

/// Returns `1` if `value ≠ 0` and `0` otherwise, for a byte-sized value,
/// using only an addition and a shift: `⌊(value + 255) / 256⌋`.
///
/// Range: `value < 256`.
#[inline(always)]
pub(crate) const fn nonzero_bit_u8(value: u32) -> u32 {
    debug_assert!(value < 256);
    (value + 255) >> 8
}

/// Converts a bit (`0` or `1`, as produced by the helpers above or by an OR
/// of them) into a [`Choice`], through the optimisation barrier of
/// [`Choice::from_lsb`].
#[inline]
pub(crate) fn choice_from_bit(bit: u32) -> Choice {
    debug_assert!(bit <= 1);
    Choice::from_lsb(bit.to_le_bytes()[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_least_bit_is_exact_for_every_value_and_bound_used() {
        // Every bound used by the crate: γ1 − β, γ2 − β and γ2 for the three
        // parameter sets, 2η + 1, the 13-bit t0 range, and the extremes of
        // the documented range. Values: every infinity norm a canonical
        // coefficient can have, [0, (q − 1)/2] (exhaustive), and raw packed
        // values up to 2^22, plus the top of the documented range.
        let bounds = [
            1 << 13,
            (1 << 17) - 78,
            95_232 - 78,
            95_232,
            (1 << 19) - 196,
            261_888 - 196,
            (1 << 19) - 120,
            261_888 - 120,
            261_888,
            5,
            9,
            1,
            1 << 31,
        ];
        for bound in bounds {
            let edges = [(1 << 31) - 1, bound, bound - 1];
            for value in (0..=crate::field::HALF_Q.max(1 << 22))
                .chain(edges)
                .filter(|&v| v < 1 << 31)
            {
                assert_eq!(
                    at_least_bit(value, bound),
                    u32::from(value >= bound),
                    "{value} {bound}"
                );
            }
        }
    }

    #[test]
    fn nonzero_bit_is_exact() {
        for value in 0..256 {
            assert_eq!(nonzero_bit_u8(value), u32::from(value != 0));
        }
    }

    #[test]
    fn choice_round_trip() {
        assert!(choice_from_bit(1).declassify());
        assert!(!choice_from_bit(0).declassify());
    }
}
