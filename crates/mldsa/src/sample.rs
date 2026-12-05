//! Pseudorandom sampling (FIPS 204, Section 7.3, Algorithms 14, 15 and
//! 29–34).
//!
//! Timing of each sampler, and why it is acceptable:
//!
//! * [`expand_a`] / [`rej_ntt_poly`]: rejection sampling on the public seed
//!   ρ. Variable-time by design; Â "is data that is easily computed from the
//!   public key and does not require any special protections" (FIPS 204,
//!   Section 3.6.3).
//! * [`expand_s`] / [`rej_bounded_poly`]: rejection sampling on the secret
//!   seed ρ′. The value of every accepted coefficient is computed without
//!   branches or division; only the accept/reject decision for each nibble
//!   is disclosed (see the DECLASSIFY comment in [`coeff_from_half_byte`]).
//! * [`expand_mask`]: fixed amount of XOF output, no rejection: constant
//!   time.
//! * [`sample_in_ball`]: rejection sampling and table writes indexed by the
//!   bytes of H(c̃). Constant time with respect to everything except c̃,
//!   which the signer discloses (see the DECLASSIFY comment in
//!   `scheme::sign`).
//!
//! No sampler bounds its loop (FIPS 204, Appendix C: implementations
//! "should not bound the number of iterations").

use latticegate_ct as ct;
use latticegate_keccak::{Shake128, Shake256};
use zeroize::Zeroizing;

use crate::field::{Elem, Q, u32_to_i32};
use crate::params::{N, Params};
use crate::poly::{Matrix, Poly, PolyVec};

/// FIPS 204, Algorithm 14 (CoeffFromThreeBytes).
///
/// VARIABLE-TIME: called only on the XOF output of the public seed ρ.
#[inline]
fn coeff_from_three_bytes(b0: u8, b1: u8, b2: u8) -> Option<Elem> {
    // Lines 1–4: clear the top bit of b2.
    let b2 = b2 & 0x7f;
    // Line 5: z ∈ [0, 2^23 − 1].
    let z = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    // Lines 6–7.
    if z < Q { Some(Elem::new(z)) } else { None }
}

/// FIPS 204, Algorithm 15 (CoeffFromHalfByte), split into a disclosed
/// accept bit and a value computed in constant time.
///
/// Input: a nibble `b ∈ [0, 15]`. Returns `(accepted, value)`; `value` is
/// meaningful only when `accepted`.
///
/// * η = 2: accept iff `b < 15`; value `2 − (b mod 5)`, where
///   `b mod 5 = b − 5·⌊13·b / 64⌋` (the multiply-and-shift quotient is exact
///   for `b < 16`, `tests::half_byte_values_match_definition`).
/// * η = 4: accept iff `b < 9`; value `4 − b`.
#[inline]
fn coeff_from_half_byte<P: Params>(b: u8) -> (bool, Elem) {
    let b = u32::from(b);
    let (limit, residue) = if P::ETA == 2 {
        (15, b - 5 * ((13 * b) >> 6))
    } else {
        (9, b)
    };
    let value = Elem::from_i32(u32_to_i32(P::ETA) - u32_to_i32(residue));
    // DECLASSIFY: whether this nibble is rejected. The nibbles of the XOF
    // stream are independent and uniform, so the positions of rejected
    // nibbles carry no information about the values of the accepted ones,
    // which alone form s1 and s2 (the argument used by mldsa-native for its
    // rej_uniform_eta, and implicit in the rejection-sampling design of
    // FIPS 204, Algorithm 31). Only the timing of key expansion depends on it.
    let accepted = ct::lt_u32(b, limit).declassify();
    (accepted, value)
}

/// FIPS 204, Algorithm 30 (RejNTTPoly): a uniformly random element of T_q
/// from the 34-byte seed `ρ ‖ s ‖ r`.
///
/// VARIABLE-TIME on purpose: the seed is public. XOF output is read in whole
/// 168-byte blocks, which yields the same byte stream as the 3-byte squeezes
/// of the pseudocode (FIPS 204, Section 3.7).
pub(crate) fn rej_ntt_poly(seed: &[u8; 34], a_hat: &mut Poly) {
    let mut xof = Shake128::new();
    xof.absorb(seed);
    let mut reader = xof.finalize();
    let mut block = [0u8; Shake128::RATE];
    let mut j = 0;
    while j < N {
        reader.squeeze(&mut block);
        for triple in block.chunks_exact(3) {
            if j == N {
                break;
            }
            if let Some(c) = coeff_from_three_bytes(triple[0], triple[1], triple[2]) {
                a_hat.0[j] = c;
                j += 1;
            }
        }
    }
}

/// FIPS 204, Algorithm 31 (RejBoundedPoly): a polynomial with coefficients
/// in `[−η, η]` from the 66-byte seed `ρ′ ‖ IntegerToBytes(r, 2)`.
///
/// The XOF is read in 136-byte blocks (the same stream as the 1-byte
/// squeezes of the pseudocode). Lines 8–15: the low nibble is considered
/// first, and the high nibble only while fewer than 256 coefficients exist.
///
/// Never inlined: the seed is secret, and [`expand_s`] overwrites the dead
/// stack of these calls (see [`crate::scrub`]).
#[inline(never)]
pub(crate) fn rej_bounded_poly<P: Params>(seed: &[u8; 66], a: &mut Poly) {
    let mut xof = Shake256::new();
    xof.absorb(seed);
    let mut reader = xof.finalize();
    let mut block = Zeroizing::new([0u8; Shake256::RATE]);
    let mut j = 0;
    while j < N {
        reader.squeeze(&mut block[..]);
        for &z in block.iter() {
            if j == N {
                break;
            }
            let (accept0, z0) = coeff_from_half_byte::<P>(z & 0x0f);
            let (accept1, z1) = coeff_from_half_byte::<P>(z >> 4);
            if accept0 {
                a.0[j] = z0;
                j += 1;
            }
            if accept1 && j < N {
                a.0[j] = z1;
                j += 1;
            }
        }
    }
}

/// FIPS 204, Algorithm 32 (ExpandA): Â[r][s] = RejNTTPoly(ρ ‖ s ‖ r).
///
/// VARIABLE-TIME on purpose (public seed).
pub(crate) fn expand_a<const K: usize, const L: usize>(rho: &[u8; 32], a_hat: &mut Matrix<K, L>) {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    for (r, row) in a_hat.iter_mut().enumerate() {
        for (s, entry) in row.iter_mut().enumerate() {
            // Line 3: ρ′ ← ρ ‖ IntegerToBytes(s, 1) ‖ IntegerToBytes(r, 1).
            seed[32] = s.to_le_bytes()[0];
            seed[33] = r.to_le_bytes()[0];
            rej_ntt_poly(&seed, entry);
        }
    }
}

/// FIPS 204, Algorithm 33 (ExpandS).
///
/// Every SHAKE256 call absorbs the secret ρ′ (66 bytes, less than the
/// rate); the dead stack of those calls is overwritten before returning
/// (see [`crate::scrub`]).
pub(crate) fn expand_s<P: Params, const K: usize, const L: usize>(
    rho_prime: &[u8],
    s1: &mut PolyVec<L>,
    s2: &mut PolyVec<K>,
) {
    debug_assert_eq!(rho_prime.len(), 64);
    let mut seed = Zeroizing::new([0u8; 66]);
    seed[..64].copy_from_slice(rho_prime);
    // Lines 1–3: s1[r] from ρ ‖ IntegerToBytes(r, 2).
    for (r, poly) in s1.iter_mut().enumerate() {
        seed[64..].copy_from_slice(&r.to_le_bytes()[..2]);
        rej_bounded_poly::<P>(&seed, poly);
    }
    // Lines 4–6: s2[r] from ρ ‖ IntegerToBytes(r + ℓ, 2).
    for (r, poly) in s2.iter_mut().enumerate() {
        seed[64..].copy_from_slice(&(r + L).to_le_bytes()[..2]);
        rej_bounded_poly::<P>(&seed, poly);
    }
    crate::scrub::below::<{ crate::scrub::HASH_WORDS }>();
}

/// FIPS 204, Algorithm 34 (ExpandMask): `y[r] = BitUnpack(H(ρ″ ‖
/// IntegerToBytes(κ + r, 2), 32c), γ1 − 1, γ1)` with `c = 1 + bitlen(γ1 −
/// 1)`.
///
/// `kappa` is κ modulo 2^16: IntegerToBytes(·, 2) keeps only the value
/// modulo 2^16 (Algorithm 11), so the wrapping sum `κ + r` produces exactly
/// the bytes of the standard for every κ. Constant time: the XOF output
/// length depends only on the parameter set.
///
/// Every SHAKE256 call absorbs the secret ρ″ (66 bytes, less than the
/// rate); the dead stack of those calls is overwritten before returning
/// (see [`crate::scrub`]).
pub(crate) fn expand_mask<P: Params, const L: usize>(
    rho_double_prime: &[u8; 64],
    kappa: u16,
    y: &mut PolyVec<L>,
) {
    expand_mask_in_own_frame::<P, L>(rho_double_prime, kappa, y);
    crate::scrub::below::<{ crate::scrub::HASH_WORDS }>();
}

/// The work of [`expand_mask`], never inlined.
#[inline(never)]
fn expand_mask_in_own_frame<P: Params, const L: usize>(
    rho_double_prime: &[u8; 64],
    kappa: u16,
    y: &mut PolyVec<L>,
) {
    let mut seed = Zeroizing::new([0u8; 66]);
    seed[..64].copy_from_slice(rho_double_prime);
    let mut v = Zeroizing::new([0u8; 32 * 20]);
    let v = &mut v[..P::Z_POLY_BYTES];
    for (r, poly) in y.iter_mut().enumerate() {
        let counter = kappa.wrapping_add(u16::from_le_bytes([r.to_le_bytes()[0], 0]));
        seed[64..].copy_from_slice(&counter.to_le_bytes());
        let mut xof = Shake256::new();
        xof.absorb(&seed[..]);
        xof.finalize().squeeze(v);
        let max_raw = (1 << P::GAMMA1_BITS) - 1;
        crate::encode::bit_unpack(v, P::GAMMA1, P::GAMMA1_BITS, max_raw, poly);
    }
    v.fill(0);
}

/// FIPS 204, Algorithm 29 (SampleInBall): a polynomial with exactly τ
/// coefficients in {−1, 1} and all others zero, from the seed `rho` (c̃).
///
/// VARIABLE-TIME in `rho` only: the rejection loop of lines 8–10 and the
/// writes of lines 11–12 depend on H(rho). Verification calls it on a
/// public c̃; signing discloses c̃ explicitly before calling it.
pub(crate) fn sample_in_ball<P: Params>(rho: &[u8], c: &mut Poly) {
    // Line 1.
    *c = Poly::default();
    // Lines 2–5: the first 8 bytes of H(ρ) give the sign bits h.
    let mut xof = Shake256::new();
    xof.absorb(rho);
    let mut reader = xof.finalize();
    let mut s = [0u8; 8];
    reader.squeeze(&mut s);
    // BytesToBits (Algorithm 13) is little-endian: bit k of h is bit k of
    // this integer.
    let h = u64::from_le_bytes(s);
    // Lines 6–13.
    for i in (N - P::TAU)..N {
        let mut j = [0u8; 1];
        reader.squeeze(&mut j);
        while usize::from(j[0]) > i {
            reader.squeeze(&mut j);
        }
        let j = usize::from(j[0]);
        c.0[i] = c.0[j];
        // (−1)^h[i+τ−256] = 1 − 2·h[i+τ−256].
        let bit = (h >> (i + P::TAU - N)) & 1;
        let sign = 1 - 2 * i32::from(bit.to_le_bytes()[0]);
        c.0[j] = Elem::from_i32(sign);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{Params44, Params65, Params87};

    #[test]
    fn half_byte_values_match_definition() {
        for b in 0..16u8 {
            let (accepted, value) = coeff_from_half_byte::<Params44>(b);
            assert_eq!(accepted, b < 15);
            if accepted {
                let expected = 2 - i32::from(b % 5);
                assert_eq!(value.centered(), expected, "η = 2, b = {b}");
            }
            let (accepted, value) = coeff_from_half_byte::<Params65>(b);
            assert_eq!(accepted, b < 9);
            if accepted {
                assert_eq!(value.centered(), 4 - i32::from(b), "η = 4, b = {b}");
            }
            // The multiply-and-shift quotient is exact for every nibble.
            assert_eq!((13 * u32::from(b)) >> 6, u32::from(b) / 5);
        }
    }

    #[test]
    fn three_byte_coefficients_match_definition() {
        assert_eq!(coeff_from_three_bytes(0, 0, 0).map(Elem::value), Some(0));
        assert_eq!(
            coeff_from_three_bytes(0x00, 0xe0, 0x7f).map(Elem::value),
            Some(Q - 1)
        );
        assert!(coeff_from_three_bytes(0x01, 0xe0, 0x7f).is_none());
        // The top bit of b2 is ignored.
        assert_eq!(coeff_from_three_bytes(5, 0, 0x80).map(Elem::value), Some(5));
    }

    #[test]
    fn sample_in_ball_has_weight_tau() {
        fn check<P: Params>() {
            for seed in 0u8..50 {
                let mut c = Poly::default();
                sample_in_ball::<P>(&[seed; 64][..P::CTILDE_LEN], &mut c);
                let mut weight = 0;
                for x in &c.0 {
                    match x.centered() {
                        0 => {}
                        1 | -1 => weight += 1,
                        other => panic!("coefficient {other}"),
                    }
                }
                assert_eq!(weight, P::TAU);
            }
        }
        check::<Params44>();
        check::<Params65>();
        check::<Params87>();
    }

    #[test]
    fn bounded_and_mask_samplers_stay_in_range() {
        fn check<P: Params>() {
            let mut s1 = crate::poly::zero_vec::<5>();
            let mut s2 = crate::poly::zero_vec::<6>();
            expand_s::<P, 6, 5>(&[7u8; 64], &mut s1, &mut s2);
            for p in s1.iter().chain(s2.iter()) {
                for c in &p.0 {
                    assert!(c.infinity_norm() <= P::ETA);
                }
            }
            let mut y = crate::poly::zero_vec::<5>();
            expand_mask::<P, 5>(&[3u8; 64], 65_530, &mut y);
            let gamma1 = i32::try_from(P::GAMMA1).unwrap();
            for p in &y {
                for c in &p.0 {
                    assert!((-gamma1 + 1..=gamma1).contains(&c.centered()));
                }
            }
        }
        check::<Params44>();
        check::<Params65>();
    }
}
