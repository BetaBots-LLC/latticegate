//! The number-theoretic transform (FIPS 204, Section 7.5, Algorithms 41–43).
//!
//! Both transforms work in place on canonical coefficients. The control
//! flow and every memory address depend only on loop counters, never on the
//! coefficients, and every butterfly is built from the comparison-free field
//! operations of [`crate::field`].

use crate::field::Elem;
use crate::params::N;
use crate::poly::Poly;

/// ζ = 1753, a primitive 512th root of unity modulo q (FIPS 204, Table 1).
const ZETA: u32 = 1753;

/// f = 256⁻¹ mod q = 8347681 (FIPS 204, Algorithm 42, line 21).
const N_INVERSE: u32 = 8_347_681;

/// FIPS 204, Algorithm 43 (BitRev8): reverses the eight bits of `m < 256`.
const fn bit_rev8(m: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 8 {
        r |= ((m >> i) & 1) << (7 - i);
        i += 1;
    }
    r
}

/// The array zetas[k] = ζ^BitRev8(k) mod q of FIPS 204, Appendix B,
/// computed at compile time with the same field multiplication the
/// transforms use (`tests::zetas_match_appendix_b` compares it with the
/// printed table). Index 0 is never read (Algorithm 41 starts at m = 1 and
/// Algorithm 42 stops at m = 1); it holds ζ^0 = 1 where Appendix B prints 0.
pub(crate) const ZETAS: [Elem; N] = {
    let zeta = Elem::new(ZETA);
    let mut table = [Elem::ZERO; N];
    let mut k = 0;
    while k < N {
        let exponent = bit_rev8(k);
        let mut power = Elem::new(1);
        let mut i = 0;
        while i < exponent {
            power = power.const_mul(zeta);
            i += 1;
        }
        table[k] = power;
        k += 1;
    }
    table
};

/// FIPS 204, Algorithm 41 (NTT), in place.
///
/// The inner loop over `j ∈ [start, start + len)` of the standard is the
/// iteration over the zipped halves of each block of `2·len` coefficients.
pub(crate) fn ntt(w: &mut Poly) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        for block in w.0.chunks_exact_mut(2 * len) {
            m += 1;
            let z = ZETAS[m];
            let (low, high) = block.split_at_mut(len);
            for (a, b) in low.iter_mut().zip(high.iter_mut()) {
                let t = z * *b;
                *b = *a - t;
                *a = *a + t;
            }
        }
        len >>= 1;
    }
}

/// FIPS 204, Algorithm 42 (NTT⁻¹), in place.
pub(crate) fn ntt_inverse(w: &mut Poly) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        for block in w.0.chunks_exact_mut(2 * len) {
            m -= 1;
            let z = -ZETAS[m];
            let (low, high) = block.split_at_mut(len);
            for (a, b) in low.iter_mut().zip(high.iter_mut()) {
                let t = *a;
                *a = t + *b;
                *b = t - *b;
                *b = z * *b;
            }
        }
        len <<= 1;
    }
    let f = Elem::new(N_INVERSE);
    for c in &mut w.0 {
        *c = f * *c;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::Q;
    use crate::field::tests::TestRng;

    /// FIPS 204, Appendix B, transcribed from the standard.
    const APPENDIX_B: [u32; N] = [
        0, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987, 7778734, 3542485,
        2682288, 2129892, 3764867, 7375178, 557458, 7159240, 5010068, 4317364, 2663378, 6705802,
        4855975, 7946292, 676590, 7044481, 5152541, 1714295, 2453983, 1460718, 7737789, 4795319,
        2815639, 2283733, 3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
        394148, 928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050, 3415069, 1759347,
        7562881, 4805951, 3756790, 6444618, 6663429, 4430364, 5483103, 3192354, 556856, 3870317,
        2917338, 1853806, 3345963, 1858416, 3073009, 1277625, 5744944, 3852015, 4183372, 5157610,
        5258977, 8106357, 2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
        1528066, 482649, 1148858, 5418153, 7814814, 169688, 2462444, 5046034, 4213992, 4892034,
        1987814, 5183169, 1736313, 235407, 5130263, 3258457, 5801164, 1787943, 5989328, 6125690,
        3482206, 4197502, 7080401, 6018354, 7062739, 2461387, 3035980, 621164, 3901472, 7153756,
        2925816, 3374250, 1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
        348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507, 1753, 6444997,
        5720892, 6924527, 2660408, 6600190, 8321269, 2772600, 1182243, 87208, 636927, 4415111,
        4423672, 6084020, 5095502, 4663471, 8352605, 822541, 1009365, 5926272, 6400920, 1596822,
        4423473, 4620952, 6695264, 4969849, 2678278, 4611469, 4829411, 635956, 8129971, 5925040,
        4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961, 3747250, 2296099,
        1239911, 4541938, 3195676, 2642980, 1254190, 8368000, 2998219, 141835, 8291116, 2513018,
        7025525, 613238, 7070156, 6161950, 7921677, 6458423, 4040196, 4908348, 2039144, 6500539,
        7561656, 6201452, 6757063, 2105286, 6006015, 6346610, 586241, 7200804, 527981, 5637006,
        6903432, 1994046, 2491325, 6987258, 507927, 7192532, 7655613, 6545891, 5346675, 8041997,
        2647994, 3009748, 5767564, 4148469, 749577, 4357667, 3980599, 2569011, 6764887, 1723229,
        1665318, 2028038, 1163598, 5011144, 3994671, 8368538, 7009900, 3020393, 3363542, 214880,
        545376, 7609976, 3105558, 7277073, 508145, 7826699, 860144, 3430436, 140244, 6866265,
        6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710, 8077412, 3531229,
        4405932, 4606686, 1900052, 7598542, 1054478, 7648983,
    ];

    #[test]
    fn zetas_match_appendix_b() {
        for k in 1..N {
            assert_eq!(ZETAS[k].value(), APPENDIX_B[k], "zetas[{k}]");
        }
        assert_eq!(ZETAS[0].value(), 1);
        assert_eq!(APPENDIX_B[0], 0);
        // ζ is a primitive 512th root of unity: ζ^256 = −1.
        let mut power = Elem::new(1);
        for _ in 0..256 {
            power = power * Elem::new(ZETA);
        }
        assert_eq!(power.value(), Q - 1);
        assert_eq!((Elem::new(N_INVERSE) * Elem::new(256)).value(), 1);
    }

    fn random_poly(rng: &mut TestRng) -> Poly {
        let mut p = Poly::default();
        for c in &mut p.0 {
            *c = Elem::new(rng.below_q());
        }
        p
    }

    fn pow(base: u64, mut exponent: u64) -> u64 {
        let q = u64::from(Q);
        let (mut result, mut b) = (1, base % q);
        while exponent > 0 {
            if exponent & 1 == 1 {
                result = result * b % q;
            }
            b = b * b % q;
            exponent >>= 1;
        }
        result
    }

    /// NTT(w)[i] = w(ζ^(2·BitRev8(i)+1)), equation (7.1) of FIPS 204 as
    /// corrected by the errata of 2024-09-20.
    #[test]
    fn ntt_matches_definition() {
        let mut rng = TestRng(3);
        let q = u64::from(Q);
        for _ in 0..4 {
            let w = random_poly(&mut rng);
            let mut w_hat = w.clone();
            ntt(&mut w_hat);
            for i in 0..N {
                let point = pow(u64::from(ZETA), 2 * u64::try_from(bit_rev8(i)).unwrap() + 1);
                let mut value = 0u64;
                for c in w.0.iter().rev() {
                    value = (value * point + u64::from(c.value())) % q;
                }
                assert_eq!(u64::from(w_hat.0[i].value()), value, "index {i}");
            }
        }
    }

    #[test]
    fn inverse_undoes_forward_and_products_are_negacyclic() {
        let mut rng = TestRng(4);
        let q = u64::from(Q);
        for _ in 0..20 {
            let a = random_poly(&mut rng);
            let b = random_poly(&mut rng);
            let mut a_hat = a.clone();
            ntt(&mut a_hat);
            let mut round_trip = a_hat.clone();
            ntt_inverse(&mut round_trip);
            for (x, y) in round_trip.0.iter().zip(a.0.iter()) {
                assert_eq!(x.value(), y.value());
            }
            let mut b_hat = b.clone();
            ntt(&mut b_hat);
            let mut product = Poly::default();
            Poly::multiply_ntt(&a_hat, &b_hat, &mut product);
            ntt_inverse(&mut product);
            // Schoolbook multiplication modulo X^256 + 1.
            let mut expected = [0u64; N];
            for i in 0..N {
                for j in 0..N {
                    let term = u64::from(a.0[i].value()) * u64::from(b.0[j].value()) % q;
                    let k = (i + j) % N;
                    if i + j < N {
                        expected[k] = (expected[k] + term) % q;
                    } else {
                        expected[k] = (expected[k] + q - term) % q;
                    }
                }
            }
            for (x, y) in product.0.iter().zip(expected.iter()) {
                assert_eq!(u64::from(x.value()), *y);
            }
        }
    }
}
