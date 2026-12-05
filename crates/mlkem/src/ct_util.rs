//! Constant-time helpers that `latticegate-ct` does not (yet) provide.
//!
//! Each helper follows the barrier discipline of `latticegate-ct`
//! ([`core::hint::black_box`] between a secret-dependent value and the place
//! where the compiler could turn it into a branch), with two differences that
//! are the reason this module exists. Both are candidates to move into
//! `latticegate-ct`.
//!
//! 1. **Barrier values live in explicit storage that is wiped.** The
//!    barriers here go through a local array passed to `black_box` by `&mut`,
//!    and that array is zeroized before the function returns.
//!    `latticegate-ct` passes values to `black_box` by value, which spills
//!    them to a stack slot the compiler chooses and never clears. For the
//!    implicit-rejection flag of FIPS 203 Algorithm 18 that matters: the
//!    standard requires the flag to be "destroyed prior to
//!    ML-KEM.Decaps_internal terminating" (Section 6.3, requirement KEM-R16).
//! 2. **Declassification goes through memory.** In Valgrind builds,
//!    `latticegate-ct`'s value declassification (`Choice::declassify`,
//!    `declassify_u16`) marks a local copy as defined but lets the compiler
//!    keep using the register that still holds the undefined value, so at
//!    opt-levels 1, `s` and `z` every branch after it is reported as
//!    secret-dependent (a false positive that hides real reports). The
//!    helpers below store the value, make the store visible to the Valgrind
//!    request with a `&mut` barrier, issue the request, and reload the value
//!    after a second `&mut` barrier, so the branch uses the defined copy.
//!
//! As everywhere in latticegate, the barrier makes branch reconstruction
//! unlikely, not impossible; the evidence is the binary checks
//! (`tests/ct_valgrind.rs` under Valgrind at every opt-level, disassembly).

use core::hint::black_box;

use latticegate_ct::Choice;
use zeroize::Zeroize;

/// Overwrites `destination` with `source` if and only if `a` and `b` are
/// equal, comparing every byte of both; otherwise leaves `destination`
/// unchanged. Every byte of all four slices is read and every byte of
/// `destination` is written in either case.
///
/// This is lines 9–11 of FIPS 203 Algorithm 18 ("if `c ≠ c'` then
/// `K' ← K_bar`") in the form `K_out ← K_bar; if c = c' then K_out ← K'`:
/// `destination` holds `K_bar`, `source` holds `K'`.
///
/// The OR of all byte differences (zero exactly when the inputs match, that
/// is, the negated implicit-reject flag) and the select mask derived from it
/// are each written to one byte of a local array, passed through
/// `black_box(&mut …)`, and the array is zeroized before returning
/// (requirement KEM-R16). The first barrier makes the comparison result an
/// opaque value, so the compiler cannot stop the comparison early or turn
/// the select into a branch; the second does the same for the mask.
///
/// # Panics
///
/// If `a` and `b`, or `destination` and `source`, differ in length. Lengths
/// are public.
pub(crate) fn conditional_assign_if_equal(
    a: &[u8],
    b: &[u8],
    destination: &mut [u8],
    source: &[u8],
) {
    assert_eq!(a.len(), b.len(), "compared lengths");
    assert_eq!(destination.len(), source.len(), "assigned lengths");
    // scratch[0]: OR of a[i] ^ b[i]; scratch[1]: the select mask.
    let mut scratch = [0u8; 2];
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    scratch[0] = difference;
    let difference = black_box(&mut scratch)[0];
    // 0xff if difference == 0, else 0x00: subtracting 1 from a value in
    // [0, 255] borrows into bit 8 only when the value is 0.
    let wide = u16::from(difference).wrapping_sub(1) >> 8;
    scratch[1] = wide.to_le_bytes()[0];
    let mask = black_box(&mut scratch)[1];
    for (d, s) in destination.iter_mut().zip(source) {
        *d ^= mask & (*d ^ s);
    }
    scratch.zeroize();
}

/// Returns `value` unchanged, as a statement that it is public from here on
/// although it was computed from secret data. Every caller carries a
/// `DECLASSIFY:` comment.
///
/// In an ordinary build this costs a store and a load. With the test-only
/// `valgrind` feature the stored copy is marked defined and the result is
/// reloaded from it (see the module documentation for why the reload is
/// forced).
#[inline]
pub(crate) fn declassify_u8(value: u8) -> u8 {
    let mut cell = [value];
    // The store must reach memory before the Valgrind request below; the
    // request receives the address only as an integer, so without this
    // barrier the compiler could delay the store past it.
    let _ = black_box(&mut cell);
    latticegate_ct::declassify_bytes(&cell);
    // Reload from the (now defined) memory instead of reusing a register.
    black_box(&mut cell)[0]
}

/// [`declassify_u8`] for a 16-bit value.
#[inline]
pub(crate) fn declassify_u16(value: u16) -> u16 {
    let mut cell = value.to_le_bytes();
    let _ = black_box(&mut cell);
    latticegate_ct::declassify_bytes(&cell);
    u16::from_le_bytes(*black_box(&mut cell))
}

/// Reveals a [`Choice`] as a `bool` through [`declassify_u8`]. Every caller
/// carries a `DECLASSIFY:` comment.
#[inline]
#[must_use]
pub(crate) fn declassify_choice(choice: Choice) -> bool {
    declassify_u8(choice.mask_u8() & 1) != 0
}

/// Declares the bytes of `bytes` public from here on, in place. As
/// [`latticegate_ct::declassify_bytes`], with `&mut` barriers on both sides
/// of the Valgrind request so that every later read of `bytes` is a load of
/// the marked memory rather than a register that held a value before the
/// request. Every caller carries a `DECLASSIFY:` comment.
#[inline]
pub(crate) fn declassify_bytes_in_place(bytes: &mut [u8]) {
    let _ = black_box(&mut *bytes);
    latticegate_ct::declassify_bytes(bytes);
    let _ = black_box(&mut *bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestRng;

    fn random_bytes(rng: &mut TestRng, out: &mut [u8]) {
        for byte in out {
            *byte = rng.next_u64().to_le_bytes()[0];
        }
    }

    #[test]
    fn conditional_assign_if_equal_matches_the_definition() {
        let mut rng = TestRng(11);
        for length in [0usize, 1, 2, 31, 32, 33, 768, 1088, 1568] {
            let mut a = std::vec![0u8; length];
            random_bytes(&mut rng, &mut a);
            let mut k_bar = [0u8; 32];
            let mut k_prime = [0u8; 32];
            random_bytes(&mut rng, &mut k_bar);
            random_bytes(&mut rng, &mut k_prime);

            // Equal inputs select the source.
            let mut out = k_bar;
            conditional_assign_if_equal(&a, &a.clone(), &mut out, &k_prime);
            assert_eq!(out, k_prime, "length {length}, equal");

            // Every single-bit difference, at every position, keeps the
            // destination.
            for position in 0..length {
                for bit in 0..8 {
                    let mut b = a.clone();
                    b[position] ^= 1 << bit;
                    let mut out = k_bar;
                    conditional_assign_if_equal(&a, &b, &mut out, &k_prime);
                    assert_eq!(out, k_bar, "length {length}, byte {position}, bit {bit}");
                }
            }
        }
    }

    /// Differences that cancel in a sum, or that only a full scan finds.
    #[test]
    fn conditional_assign_if_equal_reads_every_byte() {
        let source = [0x5au8; 32];
        let original = [0xa5u8; 32];
        for (a, b) in [
            (&[1u8, 0, 2][..], &[1u8, 0, 3][..]),
            (&[0, 0, 0], &[0, 0, 1]),
            (&[0xff, 0x01], &[0x01, 0xff]),
            (&[0x80; 64], &[0x7f; 64]),
        ] {
            let mut out = original;
            conditional_assign_if_equal(a, b, &mut out, &source);
            assert_eq!(out, original);
        }
    }

    /// Every possible accumulated difference: the mask is 0xff exactly for 0.
    #[test]
    fn mask_is_exact_for_every_difference_byte() {
        for difference in 0..=u8::MAX {
            let a = [difference];
            let b = [0u8];
            let mut out = [0u8];
            conditional_assign_if_equal(&a, &b, &mut out, &[0xff]);
            assert_eq!(
                out[0],
                if difference == 0 { 0xff } else { 0 },
                "{difference}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "compared lengths")]
    fn conditional_assign_if_equal_rejects_unequal_lengths() {
        let mut out = [0u8; 32];
        conditional_assign_if_equal(&[0; 3], &[0; 4], &mut out, &[0; 32]);
    }

    #[test]
    fn declassification_is_the_identity() {
        for value in 0..=u8::MAX {
            assert_eq!(declassify_u8(value), value);
        }
        for value in 0..=u16::MAX {
            assert_eq!(declassify_u16(value), value);
        }
        assert!(declassify_choice(Choice::TRUE));
        assert!(!declassify_choice(Choice::FALSE));
        let mut bytes = [1u8, 2, 3];
        declassify_bytes_in_place(&mut bytes);
        assert_eq!(bytes, [1, 2, 3]);
    }
}
