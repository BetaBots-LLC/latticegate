//! Byte encoding and decoding of polynomials (FIPS 203, Algorithms 3 to 6),
//! and their compositions with `Compress_d` and `Decompress_d` as used by
//! K-PKE (Algorithms 14 and 15).
//!
//! Algorithms 3 and 4 (BitsToBytes, BytesToBits) fix the bit order: bit `j`
//! of byte `i` is bit `8i + j` of the stream (little-endian). Algorithms 5 and
//! 6 cut that stream into consecutive `d`-bit integers, least significant bit
//! first. [`pack`] and [`unpack`] implement exactly that composition with a
//! bit accumulator instead of an explicit bit array (an equivalent set of
//! steps, FIPS 203 Section 3.3).
//!
//! Encoded values are often secret (the decapsulation key, the message, the
//! re-encryption in decapsulation). Only shifts by public amounts, masks and
//! loops with public bounds are used; no table is indexed by a value.

use latticegate_ct::{Choice, lt_u32};

use crate::field::{Fe, Q, compress, decompress};
use crate::poly::{N, Poly};

/// Packs 256 `D`-bit values into `32·D` bytes: `BitsToBytes` of the
/// concatenated little-endian bit strings (Algorithms 3 and 5).
///
/// `value(i)` must be below `2^D`. Lengths are public; a wrong `out` length is
/// a programming error and panics.
#[inline]
fn pack<const D: usize>(out: &mut [u8], value: impl Fn(usize) -> u32) {
    assert_eq!(out.len(), 32 * D, "ByteEncode output length");
    let mut accumulator: u32 = 0;
    let mut bits = 0;
    let mut position = 0;
    for i in 0..N {
        accumulator |= value(i) << bits;
        bits += D;
        while bits >= 8 {
            out[position] = accumulator.to_le_bytes()[0];
            accumulator >>= 8;
            bits -= 8;
            position += 1;
        }
    }
    // 256·D is a multiple of 8, so the accumulator is empty here: no secret
    // bits are left behind in it.
}

/// Unpacks `32·D` bytes into 256 `D`-bit values: `BytesToBits` followed by
/// the summation of Algorithm 6, line 3, before any reduction.
///
/// `sink(i, value)` receives each value, in order, with `value < 2^D`.
#[inline]
fn unpack<const D: usize>(bytes: &[u8], mut sink: impl FnMut(usize, u32)) {
    assert_eq!(bytes.len(), 32 * D, "ByteDecode input length");
    let mask = (1u32 << D) - 1;
    let mut accumulator: u32 = 0;
    let mut bits = 0;
    let mut position = 0;
    for i in 0..N {
        while bits < D {
            accumulator |= u32::from(bytes[position]) << bits;
            bits += 8;
            position += 1;
        }
        sink(i, accumulator & mask);
        accumulator >>= D;
        bits -= D;
    }
}

/// FIPS 203, Algorithm 5 (ByteEncode_12): encodes the 256 coefficients of
/// `f` (each in `[0, q)`) into 384 bytes.
pub(crate) fn byte_encode_12(f: &Poly, out: &mut [u8]) {
    pack::<12>(out, |i| f.0[i].value());
}

/// FIPS 203, Algorithm 6 (ByteDecode_12): decodes 384 bytes into `f`,
/// reducing each 12-bit integer modulo `q` as line 3 of the algorithm does
/// for `d = 12`.
///
/// Returns a [`Choice`] that is true exactly when every 12-bit integer was
/// already below `q`, i.e. when `ByteEncode_12(ByteDecode_12(bytes)) = bytes`
/// (the modulus check of FIPS 203 Section 7.2). The result is accumulated
/// over all 256 coefficients without branching, so that decoding a secret
/// `s_hat` reveals nothing about which coefficient was out of range.
pub(crate) fn byte_decode_12(bytes: &[u8], f: &mut Poly) -> Choice {
    let mut all_reduced = Choice::TRUE;
    unpack::<12>(bytes, |i, value| {
        all_reduced = all_reduced & lt_u32(value, Q);
        // value < 2^12 < 2q, so one conditional subtraction is value mod q.
        f.0[i] = Fe::reduce_once(value);
    });
    all_reduced
}

/// `ByteEncode_D(Compress_D(f))` (FIPS 203, Algorithm 14 lines 22–23, and
/// Algorithm 15 line 7 with `D = 1`).
///
/// Compression is applied coefficient by coefficient while packing, so no
/// array of compressed secret values is ever stored.
pub(crate) fn compress_and_encode<const D: usize>(f: &Poly, out: &mut [u8]) {
    pack::<D>(out, |i| compress::<D>(f.0[i]));
}

/// `Decompress_D(ByteDecode_D(bytes))` (FIPS 203, Algorithm 15 lines 3–4),
/// for `D` in `{4, 5, 10, 11}`. Used only on the public ciphertext.
pub(crate) fn decode_and_decompress<const D: usize>(bytes: &[u8], f: &mut Poly) {
    unpack::<D>(bytes, |i, y| f.0[i] = decompress::<D>(y));
}

/// `μ ← Decompress_1(ByteDecode_1(m))` (FIPS 203, Algorithm 14 line 20).
///
/// `m` is secret (during decapsulation it is the decrypted `m'`). Each bit
/// becomes `0` or `Decompress_1(1) = ⌈q/2⌋ = 1665` through a
/// [`Choice`]-masked select rather than a multiplication by the bit: Clang
/// has been observed to turn the multiplication form into a secret-dependent
/// branch ("clangover", CVE-2024-37880).
pub(crate) fn decode_message(m: &[u8; 32], mu: &mut Poly) {
    let half_q = decompress::<1>(1).value();
    for (i, coefficient) in mu.0.iter_mut().enumerate() {
        let bit = Choice::from_lsb(m[i >> 3] >> (i & 7));
        *coefficient = Fe::reduce_once(bit.select_u32(half_q, 0));
    }
}

/// `m ← ByteEncode_1(Compress_1(w))` (FIPS 203, Algorithm 15 line 7).
///
/// `Compress_1` is the multiply-and-shift of [`compress`]; there is no
/// division of the secret `w` (KyberSlash1).
pub(crate) fn encode_message(w: &Poly, m: &mut [u8; 32]) {
    compress_and_encode::<1>(w, m);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestRng;

    /// Algorithms 3–6 written out literally with an explicit bit array, as a
    /// reference for the accumulator implementation.
    fn byte_encode_reference(d: usize, values: &[u32; N]) -> std::vec::Vec<u8> {
        let mut bits = std::vec![0u8; N * d];
        for i in 0..N {
            let mut a = values[i];
            for j in 0..d {
                bits[i * d + j] = u8::try_from(a % 2).expect("bit");
                a = (a - u32::from(bits[i * d + j])) / 2;
            }
        }
        let mut bytes = std::vec![0u8; 32 * d];
        for (i, bit) in bits.iter().enumerate() {
            bytes[i / 8] += bit << (i % 8);
        }
        bytes
    }

    fn random_values(rng: &mut TestRng, d: usize) -> [u32; N] {
        let modulus = if d == 12 { u64::from(Q) } else { 1 << d };
        core::array::from_fn(|_| u32::try_from(rng.next_u64() % modulus).expect("small"))
    }

    fn check_pack_unpack<const D: usize>(rng: &mut TestRng) {
        for _ in 0..100 {
            let values = random_values(rng, D);
            let mut packed = std::vec![0u8; 32 * D];
            pack::<D>(&mut packed, |i| values[i]);
            assert_eq!(packed, byte_encode_reference(D, &values), "ByteEncode_{D}");
            let mut unpacked = [0u32; N];
            unpack::<D>(&packed, |i, v| unpacked[i] = v);
            assert_eq!(unpacked, values, "ByteDecode_{D}");
        }
    }

    #[test]
    fn byte_encode_and_decode_match_the_bit_level_definition() {
        let mut rng = TestRng(10);
        check_pack_unpack::<1>(&mut rng);
        check_pack_unpack::<4>(&mut rng);
        check_pack_unpack::<5>(&mut rng);
        check_pack_unpack::<10>(&mut rng);
        check_pack_unpack::<11>(&mut rng);
        check_pack_unpack::<12>(&mut rng);
    }

    /// Algorithm 3's worked example: the bit string 11010001 is byte 139.
    #[test]
    fn bits_to_bytes_example() {
        let bits = [1u32, 1, 0, 1, 0, 0, 0, 1];
        let mut values = [0u32; N];
        values[..8].copy_from_slice(&bits);
        let mut out = [0u8; 32];
        pack::<1>(&mut out, |i| values[i]);
        assert_eq!(out[0], 139);
    }

    #[test]
    fn byte_decode_12_reduces_modulo_q_and_reports_unreduced_input() {
        // Every 12-bit value at coefficient 0 (and its neighbour at 1).
        for value in 0..4096u32 {
            let mut values = [0u32; N];
            values[0] = value;
            values[1] = 4095 - value;
            let mut bytes = [0u8; 384];
            pack::<12>(&mut bytes, |i| values[i]);
            let mut f = Poly::ZERO;
            let reduced = byte_decode_12(&bytes, &mut f);
            assert_eq!(f.0[0].value(), value % Q);
            assert_eq!(f.0[1].value(), (4095 - value) % Q);
            assert_eq!(reduced.declassify(), value < Q && 4095 - value < Q);
            // The modulus check of Section 7.2, literally.
            let mut re_encoded = [0u8; 384];
            byte_encode_12(&f, &mut re_encoded);
            assert_eq!(re_encoded == bytes, value < Q && 4095 - value < Q);
        }
    }

    #[test]
    fn message_encoding_round_trip() {
        let mut rng = TestRng(11);
        for _ in 0..1000 {
            let mut m = [0u8; 32];
            for byte in &mut m {
                *byte = rng.next_u64().to_le_bytes()[0];
            }
            let mut mu = Poly::ZERO;
            decode_message(&m, &mut mu);
            for (i, c) in mu.0.iter().enumerate() {
                let bit = (m[i / 8] >> (i % 8)) & 1;
                assert_eq!(c.value(), if bit == 1 { 1665 } else { 0 });
            }
            let mut decoded = [0u8; 32];
            encode_message(&mu, &mut decoded);
            assert_eq!(decoded, m);
        }
    }

    #[test]
    fn compress_then_decode_round_trip() {
        let mut rng = TestRng(12);
        for _ in 0..100 {
            let f = rng.poly();
            let mut bytes = [0u8; 32 * 11];
            compress_and_encode::<11>(&f, &mut bytes);
            let mut g = Poly::ZERO;
            decode_and_decompress::<11>(&bytes, &mut g);
            // Compression followed by decompression moves a coefficient by at
            // most ⌈q / 2^(d+1)⌋ (here 2) in the cyclic distance.
            for (a, b) in f.0.iter().zip(g.0.iter()) {
                let diff = (a.value() + Q - b.value()) % Q;
                assert!(diff.min(Q - diff) <= 2);
            }
        }
    }
}
