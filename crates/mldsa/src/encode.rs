//! Conversions between polynomials and byte strings (FIPS 204, Sections 7.1
//! and 7.2).
//!
//! The bit-level helpers [`pack`] and [`unpack`] implement the compositions
//! that the standard writes as `BitsToBytes(IntegerToBits(·))` and
//! `BitsToInteger(BytesToBits(·))` (Algorithms 9, 10, 12 and 13): values are
//! laid out least-significant bit first, each in a fixed number of bits.
//! Their loops depend only on the (public) bit width, never on the values,
//! so they are safe on secret coefficients. The hint encoding
//! (Algorithms 20 and 21) is the only variable-time code in this module; it
//! runs on hints that are public (see each function).

use crate::ct_util::at_least_bit;
use crate::field::{Elem, low_u32};
use crate::params::{N, Params, T1_BITS};
use crate::poly::{Hint, Poly, PolyVec};

/// Writes 256 values of `bits` bits each into `out` (`32·bits` bytes).
///
/// Range: `bits ≤ 24` and every `value(i) < 2^bits` (checked in debug
/// builds). The accumulator never holds more than `7 + bits ≤ 31` bits.
pub(crate) fn pack(out: &mut [u8], bits: usize, mut value: impl FnMut(usize) -> u32) {
    debug_assert!(bits <= 24 && out.len() == 32 * bits);
    let mut acc = 0u64;
    let mut filled = 0;
    let mut bytes = out.iter_mut();
    for i in 0..N {
        let v = value(i);
        debug_assert!(u64::from(v) < 1 << bits);
        acc |= u64::from(v) << filled;
        filled += bits;
        while filled >= 8 {
            if let Some(byte) = bytes.next() {
                *byte = acc.to_le_bytes()[0];
            }
            acc >>= 8;
            filled -= 8;
        }
    }
}

/// Reads 256 values of `bits` bits each from `input` (`32·bits` bytes) and
/// passes each, with its index, to `sink`.
///
/// Range: `bits ≤ 24`; every value passed to `sink` is below `2^bits`.
pub(crate) fn unpack(input: &[u8], bits: usize, mut sink: impl FnMut(usize, u32)) {
    debug_assert!(bits <= 24 && input.len() == 32 * bits);
    let mask = (1u64 << bits) - 1;
    let mut acc = 0u64;
    let mut filled = 0;
    let mut bytes = input.iter();
    for i in 0..N {
        while filled < bits {
            if let Some(byte) = bytes.next() {
                acc |= u64::from(*byte) << filled;
            }
            filled += 8;
        }
        sink(i, low_u32(acc & mask));
        acc >>= bits;
        filled -= bits;
    }
}

/// FIPS 204, Algorithm 16 (SimpleBitPack) with `bits = bitlen b`.
///
/// Range: every coefficient of `w` is in `[0, 2^bits)`.
pub(crate) fn simple_bit_pack(w: &Poly, bits: usize, out: &mut [u8]) {
    pack(out, bits, |i| w.0[i].value());
}

/// FIPS 204, Algorithm 18 (SimpleBitUnpack) with `bits = bitlen b`.
///
/// Output range: `[0, 2^bits)`.
pub(crate) fn simple_bit_unpack(v: &[u8], bits: usize, w: &mut Poly) {
    unpack(v, bits, |i, x| w.0[i] = Elem::from_u32(x));
}

/// FIPS 204, Algorithm 17 (BitPack): writes `b − w_i` in `bits =
/// bitlen(a + b)` bits.
///
/// Range: every coefficient of `w` is congruent to an integer in `[−a, b]`.
/// The difference `b − w_i` is computed in ℤ_q, which yields the integer
/// `b − w_i ∈ [0, a + b]` without inspecting the sign of `w_i`.
pub(crate) fn bit_pack(w: &Poly, b: u32, bits: usize, out: &mut [u8]) {
    let b = Elem::new(b);
    pack(out, bits, |i| (b - w.0[i]).value());
}

/// FIPS 204, Algorithm 19 (BitUnpack): `w_i = b − x_i` for the `bits`-bit
/// values `x_i` of `v`.
///
/// Returns `1` if some `x_i` exceeds `max_raw` and `0` otherwise, computed
/// without branching on the values; callers that decode secret keys use it
/// to reject coefficients outside `[−η, η]` (FIPS 204, Section 7.2: "there
/// exist malformed inputs that can cause skDecode to return values that are
/// not in the correct range"). Range: `b < q`, `max_raw < 2^31`.
pub(crate) fn bit_unpack(v: &[u8], b: u32, bits: usize, max_raw: u32, w: &mut Poly) -> u32 {
    let b = Elem::new(b);
    let mut out_of_range = 0u32;
    unpack(v, bits, |i, x| {
        out_of_range |= at_least_bit(x, max_raw + 1);
        w.0[i] = b - Elem::from_u32(x);
    });
    out_of_range
}

/// FIPS 204, Algorithm 22 (pkEncode).
///
/// Range: every coefficient of `t1` is in `[0, 2^10)`.
pub(crate) fn pk_encode<const K: usize>(rho: &[u8; 32], t1: &PolyVec<K>, pk: &mut [u8]) {
    let (rho_out, rest) = pk.split_at_mut(32);
    rho_out.copy_from_slice(rho);
    for (chunk, t) in rest.chunks_exact_mut(32 * T1_BITS).zip(t1.iter()) {
        simple_bit_pack(t, T1_BITS, chunk);
    }
}

/// FIPS 204, Algorithm 23 (pkDecode). Every output coefficient is in
/// `[0, 2^10)`, as the standard notes ("this is always in the correct
/// range").
pub(crate) fn pk_decode<const K: usize>(pk: &[u8], rho: &mut [u8; 32], t1: &mut PolyVec<K>) {
    let (rho_in, rest) = pk.split_at(32);
    rho.copy_from_slice(rho_in);
    for (chunk, t) in rest.chunks_exact(32 * T1_BITS).zip(t1.iter_mut()) {
        simple_bit_unpack(chunk, T1_BITS, t);
    }
}

/// FIPS 204, Algorithm 26 (sigEncode), with `z` given by its canonical
/// representatives: BitPack of `z mod± q` and of `z` coincide because
/// [`bit_pack`] works modulo q.
///
/// Range: `z` coefficients congruent to integers in `[−γ1 + 1, γ1]`; at
/// most ω ones in `h`.
pub(crate) fn sig_encode<P: Params, const K: usize, const L: usize>(
    c_tilde: &[u8],
    z: &PolyVec<L>,
    h: &Hint<K>,
    sigma: &mut [u8],
) {
    let (c_out, rest) = sigma.split_at_mut(P::CTILDE_LEN);
    c_out.copy_from_slice(c_tilde);
    let (z_out, h_out) = rest.split_at_mut(L * P::Z_POLY_BYTES);
    for (chunk, zi) in z_out.chunks_exact_mut(P::Z_POLY_BYTES).zip(z.iter()) {
        bit_pack(zi, P::GAMMA1, P::GAMMA1_BITS, chunk);
    }
    hint_bit_pack::<K>(h, P::OMEGA, h_out);
}

/// FIPS 204, Algorithm 27 (sigDecode). Returns `None` when the hint is
/// malformed (the ⊥ of Algorithm 21). `sigma` has the exact signature
/// length (checked by every caller).
///
/// The z coefficients are always in `[−γ1 + 1, γ1]` (γ1 is a power of two);
/// their norm bound is checked by Algorithm 8.
pub(crate) fn sig_decode<'a, P: Params, const K: usize, const L: usize>(
    sigma: &'a [u8],
    z: &mut PolyVec<L>,
) -> Option<(&'a [u8], Hint<K>)> {
    debug_assert_eq!(sigma.len(), P::SIG_LEN);
    let (c_tilde, rest) = sigma.split_at(P::CTILDE_LEN);
    let (z_in, h_in) = rest.split_at(L * P::Z_POLY_BYTES);
    for (chunk, zi) in z_in.chunks_exact(P::Z_POLY_BYTES).zip(z.iter_mut()) {
        let max_raw = (1 << P::GAMMA1_BITS) - 1;
        bit_unpack(chunk, P::GAMMA1, P::GAMMA1_BITS, max_raw, zi);
    }
    let h = hint_bit_unpack::<K>(h_in, P::OMEGA)?;
    Some((c_tilde, h))
}

/// FIPS 204, Algorithm 28 (w1Encode), one polynomial at a time: callers
/// absorb the `32·bitlen(m − 1)`-byte pieces into H in order, which equals
/// hashing the concatenation (FIPS 204, Section 3.7).
pub(crate) fn w1_encode_poly<P: Params>(w1: &Poly, out: &mut [u8]) {
    simple_bit_pack(w1, P::W1_BITS, out);
}

/// FIPS 204, Algorithm 20 (HintBitPack).
///
/// VARIABLE-TIME: the loop writes the positions of the ones of `h`. It runs
/// only on the hint of an accepted signing attempt, which is part of the
/// signature being returned and therefore public (FIPS 204, Algorithm 7,
/// line 33). Range: at most ω ones in `h`; `y` has length `ω + K`.
pub(crate) fn hint_bit_pack<const K: usize>(h: &Hint<K>, omega: usize, y: &mut [u8]) {
    debug_assert_eq!(y.len(), omega + K);
    y.fill(0);
    let mut index = 0usize;
    for (i, hi) in h.iter().enumerate() {
        for (j, &bit) in hi.iter().enumerate() {
            if bit != 0 && index < omega {
                y[index] = j.to_le_bytes()[0];
                index += 1;
            }
        }
        y[omega + i] = index.to_le_bytes()[0];
    }
}

/// FIPS 204, Algorithm 21 (HintBitUnpack), with all three malformed-input
/// checks (requirement DSA-R24):
///
/// * line 4: a cumulative count smaller than the previous one, or above ω;
/// * line 9: indices within one polynomial that are not strictly increasing;
/// * line 17: a non-zero byte in the unused part of the index area.
///
/// Omitting any of these loses strong unforgeability (FIPS 204,
/// Appendix D.2–D.3; CVE-2026-24850 was the `<`/`≤` regression of line 9).
///
/// VARIABLE-TIME: verification input only (public).
pub(crate) fn hint_bit_unpack<const K: usize>(y: &[u8], omega: usize) -> Option<Hint<K>> {
    debug_assert_eq!(y.len(), omega + K);
    let mut h = [[0u8; N]; K];
    let mut index = 0usize;
    for (i, hi) in h.iter_mut().enumerate() {
        let limit = usize::from(y[omega + i]);
        // Line 4.
        if limit < index || limit > omega {
            return None;
        }
        let first = index;
        // Line 7.
        while index < limit {
            // Line 8–9.
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            // Line 12.
            hi[usize::from(y[index])] = 1;
            index += 1;
        }
    }
    // Lines 16–19.
    if y[index..omega].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::Q;
    use crate::field::tests::TestRng;
    use crate::params::{Params44, Params65, Params87};

    #[test]
    fn pack_unpack_round_trip_for_every_width() {
        let mut rng = TestRng(9);
        for bits in [3, 4, 6, 10, 13, 18, 20] {
            let values: [u32; N] =
                core::array::from_fn(|_| u32::try_from(rng.next_u64() % (1 << bits)).unwrap());
            let mut bytes = std::vec![0u8; 32 * bits];
            pack(&mut bytes, bits, |i| values[i]);
            // Bit i of the stream is bit (i mod bits) of value ⌊i / bits⌋.
            for bit in 0..256 * bits {
                let from_bytes = (bytes[bit / 8] >> (bit % 8)) & 1;
                let from_values = (values[bit / bits] >> (bit % bits)) & 1;
                assert_eq!(u32::from(from_bytes), from_values);
            }
            let mut back = [0u32; N];
            unpack(&bytes, bits, |i, v| back[i] = v);
            assert_eq!(back, values);
        }
    }

    #[test]
    fn bit_pack_handles_negative_coefficients_and_flags_out_of_range() {
        // η = 2: coefficients −2..=2 map to raw 4..=0; raw 5..7 are invalid.
        let mut w = Poly::default();
        for (i, c) in w.0.iter_mut().enumerate() {
            *c = Elem::from_i32(i32::try_from(i % 5).unwrap() - 2);
        }
        let mut bytes = [0u8; 96];
        bit_pack(&w, 2, 3, &mut bytes);
        let mut back = Poly::default();
        assert_eq!(bit_unpack(&bytes, 2, 3, 4, &mut back), 0);
        for (a, b) in back.0.iter().zip(w.0.iter()) {
            assert_eq!(a.value(), b.value());
        }
        let mut raw = [0u8; 96];
        pack(&mut raw, 3, |i| if i == 200 { 5 } else { 0 });
        assert_eq!(bit_unpack(&raw, 2, 3, 4, &mut back), 1);
        assert_eq!(back.0[200].value(), Q - 3);
    }

    fn hint_with(ones: &[(usize, usize)]) -> Hint<4> {
        let mut h = [[0u8; N]; 4];
        for &(i, j) in ones {
            h[i][j] = 1;
        }
        h
    }

    #[test]
    fn hint_round_trip() {
        let h = hint_with(&[(0, 0), (0, 255), (2, 7), (3, 1), (3, 2)]);
        let mut y = [0u8; 84];
        hint_bit_pack::<4>(&h, 80, &mut y);
        assert_eq!(&y[..5], &[0, 255, 7, 1, 2]);
        assert_eq!(&y[80..], &[2, 2, 3, 5]);
        assert_eq!(hint_bit_unpack::<4>(&y, 80), Some(h));
        // An all-zero hint is valid.
        assert_eq!(hint_bit_unpack::<4>(&[0u8; 84], 80), Some([[0u8; N]; 4]));
    }

    #[test]
    fn malformed_hints_are_rejected() {
        let h = hint_with(&[(0, 3), (0, 9), (1, 4)]);
        let mut valid = [0u8; 84];
        hint_bit_pack::<4>(&h, 80, &mut valid);
        assert!(hint_bit_unpack::<4>(&valid, 80).is_some());

        // Repeated index within a polynomial (line 9, the CVE-2026-24850 case).
        let mut y = valid;
        y[1] = 3;
        assert!(hint_bit_unpack::<4>(&y, 80).is_none());
        // Decreasing index within a polynomial.
        let mut y = valid;
        y[0] = 10;
        assert!(hint_bit_unpack::<4>(&y, 80).is_none());
        // Cumulative count decreasing (line 4, first clause).
        let mut y = valid;
        y[81] = 1;
        assert!(hint_bit_unpack::<4>(&y, 80).is_none());
        // Count above ω (line 4, second clause).
        let mut y = valid;
        y[83] = 81;
        assert!(hint_bit_unpack::<4>(&y, 80).is_none());
        // Non-zero padding after the last index (line 17).
        let mut y = valid;
        y[79] = 1;
        assert!(hint_bit_unpack::<4>(&y, 80).is_none());
        let mut y = valid;
        y[3] = 200;
        assert!(hint_bit_unpack::<4>(&y, 80).is_none());
        // The same index in two different polynomials is fine.
        let h2 = hint_with(&[(0, 5), (1, 5)]);
        let mut y = [0u8; 84];
        hint_bit_pack::<4>(&h2, 80, &mut y);
        assert_eq!(hint_bit_unpack::<4>(&y, 80), Some(h2));
    }

    #[test]
    fn layout_constants_are_consistent() {
        fn check<P: Params>() {
            assert_eq!(P::Z_POLY_BYTES, 32 * P::GAMMA1_BITS);
            assert_eq!(
                P::SIG_LEN,
                P::CTILDE_LEN + P::L * P::Z_POLY_BYTES + P::OMEGA + P::K
            );
        }
        check::<Params44>();
        check::<Params65>();
        check::<Params87>();
    }
}
