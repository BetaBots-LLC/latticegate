//! Polynomials in `R_q = Z_q[X]/(X^256 + 1)` and their NTT representations in
//! `T_q`, and the number-theoretic transform (FIPS 203, Section 4.3).
//!
//! Following FIPS 203 Section 2.4.4, an element of `R_q` and an element of
//! `T_q` are both an array of 256 elements of `Z_q`; [`Poly`] is that array.
//! Which ring a value lives in is carried by its name, as in the standard
//! (`s` versus `s_hat`). The transforms work in place so that a secret
//! polynomial occupies a single buffer that is zeroized once.
//!
//! Every loop here runs a fixed number of iterations and every table index is
//! a loop counter: nothing depends on coefficient values.

use zeroize::Zeroize;

use crate::field::{BARRETT_MULTIPLIER, BARRETT_SHIFT, Fe, Q, low_u32};

/// The number of coefficients, `n = 256`.
pub(crate) const N: usize = 256;

/// An array of 256 field elements: a polynomial `f ∈ R_q` (coefficient `i`
/// at index `i`, FIPS 203 equation (2.5)) or an NTT representation
/// `f_hat ∈ T_q` (FIPS 203 equation (2.7)).
///
/// Not `Copy`, so that secret polynomials are not duplicated implicitly.
#[derive(Clone)]
pub(crate) struct Poly(pub(crate) [Fe; N]);

impl Poly {
    /// The zero polynomial.
    pub(crate) const ZERO: Self = Self([Fe::ZERO; N]);

    /// Coefficient-wise addition in place: `self ← self + other`
    /// (FIPS 203, Section 2.4.5).
    pub(crate) fn add_assign(&mut self, other: &Self) {
        for (a, &b) in self.0.iter_mut().zip(other.0.iter()) {
            *a = *a + b;
        }
    }

    /// Coefficient-wise subtraction: `self ← other - self`. The operand order
    /// matches line 6 of Algorithm 15, `w ← v' - NTT^{-1}(...)`, where the
    /// buffer already holds the second operand.
    pub(crate) fn reverse_sub_assign(&mut self, other: &Self) {
        for (a, &b) in self.0.iter_mut().zip(other.0.iter()) {
            *a = b - *a;
        }
    }

    /// Declares every coefficient public from here on (a store and a load
    /// per coefficient in ordinary builds; a Valgrind request under the
    /// test-only `valgrind` feature, see [`crate::ct_util`]). Callers carry a
    /// `DECLASSIFY:` comment.
    pub(crate) fn declassify(&mut self) {
        for coefficient in &mut self.0 {
            *coefficient = coefficient.declassify();
        }
    }
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// `BitRev_7(i)`: the 7-bit reversal of `i` (FIPS 203, Section 4.3).
const fn bit_rev7(i: usize) -> usize {
    let mut reversed = 0;
    let mut bit = 0;
    while bit < 7 {
        reversed |= ((i >> bit) & 1) << (6 - bit);
        bit += 1;
    }
    reversed
}

/// `a · b mod q` for compile-time table generation. Uses the same exhaustively
/// tested Barrett reduction as run-time code, so even the tables are derived
/// without a division.
const fn const_mul(a: u32, b: u32) -> u32 {
    let product = a * b;
    let quotient = low_u32(((product as u64) * BARRETT_MULTIPLIER) >> BARRETT_SHIFT);
    let remainder = product - quotient * Q;
    if remainder >= Q {
        remainder - Q
    } else {
        remainder
    }
}

/// `base^exponent mod q` by repeated multiplication, at compile time.
const fn const_pow(base: u32, exponent: usize) -> u32 {
    let mut result = 1;
    let mut i = 0;
    while i < exponent {
        result = const_mul(result, base);
        i += 1;
    }
    result
}

/// `ζ = 17`, a primitive 256-th root of unity modulo `q` (FIPS 203,
/// Section 4.3).
const ZETA: u32 = 17;

/// `ζ^{BitRev_7(i)} mod q` for `i = 0..127`: the table of FIPS 203,
/// Appendix A, derived here from its definition at compile time and checked
/// against the printed table by `tests::zeta_tables_match_appendix_a`.
pub(crate) const ZETAS: [Fe; 128] = {
    let mut table = [Fe::ZERO; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = Fe::from_const(const_pow(ZETA, bit_rev7(i)));
        i += 1;
    }
    table
};

/// `ζ^{2·BitRev_7(i)+1} mod q` for `i = 0..127`: the moduli `γ` of the 128
/// quadratic factors of `X^256 + 1` (FIPS 203, equation (4.10) and the
/// second table of Appendix A).
pub(crate) const GAMMAS: [Fe; 128] = {
    let mut table = [Fe::ZERO; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = Fe::from_const(const_pow(ZETA, 2 * bit_rev7(i) + 1));
        i += 1;
    }
    table
};

/// `128^{-1} mod q = 3303`, applied at the end of Algorithm 10.
const INVERSE_128: Fe = Fe::from_const(3303);

/// FIPS 203, Algorithm 9 (NTT), in place: on entry `f` holds `f ∈ R_q`, on
/// return it holds `f_hat = NTT(f) ∈ T_q`.
pub(crate) fn ntt(f: &mut Poly) {
    let f = &mut f.0;
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = zeta * f[j + len];
                f[j + len] = f[j] - t;
                f[j] = f[j] + t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 203, Algorithm 10 (NTT^{-1}), in place: on entry `f` holds
/// `f_hat ∈ T_q`, on return it holds `NTT^{-1}(f_hat) ∈ R_q`.
pub(crate) fn inverse_ntt(f: &mut Poly) {
    let f = &mut f.0;
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = t + f[j + len];
                f[j + len] = zeta * (f[j + len] - t);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coefficient in f.iter_mut() {
        *coefficient = *coefficient * INVERSE_128;
    }
}

/// FIPS 203, Algorithm 12 (BaseCaseMultiply): the product of `a0 + a1·X`
/// and `b0 + b1·X` modulo `X^2 - γ`.
#[inline]
fn base_case_multiply(a0: Fe, a1: Fe, b0: Fe, b1: Fe, gamma: Fe) -> (Fe, Fe) {
    let c0 = a0 * b0 + a1 * b1 * gamma;
    let c1 = a0 * b1 + a1 * b0;
    (c0, c1)
}

/// FIPS 203, Algorithm 11 (MultiplyNTTs), fused with an addition:
/// `h_hat ← h_hat + f_hat ×_{T_q} g_hat`.
///
/// The accumulation computes the sums of products in equations (2.12) to
/// (2.14) (matrix and vector products in `T_q`) without a temporary.
pub(crate) fn multiply_ntts_accumulate(h_hat: &mut Poly, f_hat: &Poly, g_hat: &Poly) {
    // Iteration i handles the coefficient pairs at 2i and 2i + 1 with
    // γ = GAMMAS[i] (Algorithm 11, line 2).
    let pairs = h_hat
        .0
        .chunks_exact_mut(2)
        .zip(f_hat.0.chunks_exact(2))
        .zip(g_hat.0.chunks_exact(2))
        .zip(GAMMAS.iter());
    for (((h, f), g), &gamma) in pairs {
        let (c0, c1) = base_case_multiply(f[0], f[1], g[0], g[1], gamma);
        h[0] = h[0] + c0;
        h[1] = h[1] + c1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestRng;

    /// FIPS 203, Appendix A, first table: `ζ^{BitRev_7(i)} mod q`, copied
    /// from the published PDF.
    const APPENDIX_A_ZETAS: [u32; 128] = [
        1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
        296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
        289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
        2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
        17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
        1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
        1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
        2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885,
        2154,
    ];

    /// FIPS 203, Appendix A, second table: `ζ^{2·BitRev_7(i)+1} mod q`, as
    /// printed (with negative entries), copied from the published PDF.
    const APPENDIX_A_GAMMAS: [i32; 128] = [
        17, -17, 2761, -2761, 583, -583, 2649, -2649, 1637, -1637, 723, -723, 2288, -2288, 1100,
        -1100, 1409, -1409, 2662, -2662, 3281, -3281, 233, -233, 756, -756, 2156, -2156, 3015,
        -3015, 3050, -3050, 1703, -1703, 1651, -1651, 2789, -2789, 1789, -1789, 1847, -1847, 952,
        -952, 1461, -1461, 2687, -2687, 939, -939, 2308, -2308, 2437, -2437, 2388, -2388, 733,
        -733, 2337, -2337, 268, -268, 641, -641, 1584, -1584, 2298, -2298, 2037, -2037, 3220,
        -3220, 375, -375, 2549, -2549, 2090, -2090, 1645, -1645, 1063, -1063, 319, -319, 2773,
        -2773, 757, -757, 2099, -2099, 561, -561, 2466, -2466, 2594, -2594, 2804, -2804, 1092,
        -1092, 403, -403, 1026, -1026, 1143, -1143, 2150, -2150, 2775, -2775, 886, -886, 1722,
        -1722, 1212, -1212, 1874, -1874, 1029, -1029, 2110, -2110, 2935, -2935, 885, -885, 2154,
        -2154,
    ];

    fn pow_mod(base: u64, exponent: u64) -> u64 {
        let mut result = 1;
        for _ in 0..exponent {
            result = result * base % u64::from(Q);
        }
        result
    }

    #[test]
    fn zeta_is_a_primitive_256th_root_of_unity() {
        assert_eq!(pow_mod(17, 128), u64::from(Q) - 1); // ζ^128 = -1
        assert_eq!(pow_mod(17, 256), 1);
        assert_eq!(128 * 3303 % Q, 1);
        assert_eq!(INVERSE_128.value(), 3303);
    }

    #[test]
    fn zeta_tables_match_appendix_a() {
        for i in 0..128 {
            let reversed = u64::try_from(bit_rev7(i)).expect("small");
            // Against the definition, using ordinary modular arithmetic.
            assert_eq!(
                u64::from(ZETAS[i].value()),
                pow_mod(17, reversed),
                "zeta {i}"
            );
            assert_eq!(
                u64::from(GAMMAS[i].value()),
                pow_mod(17, 2 * reversed + 1),
                "gamma {i}"
            );
            // Against the tables printed in the standard.
            assert_eq!(ZETAS[i].value(), APPENDIX_A_ZETAS[i], "Appendix A zeta {i}");
            let printed = APPENDIX_A_GAMMAS[i].rem_euclid(3329);
            assert_eq!(
                i32::try_from(GAMMAS[i].value()).expect("small"),
                printed,
                "Appendix A gamma {i}"
            );
        }
    }

    #[test]
    fn bit_reversal() {
        assert_eq!(bit_rev7(0), 0);
        assert_eq!(bit_rev7(1), 64);
        assert_eq!(bit_rev7(127), 127);
        for i in 0..128 {
            assert_eq!(bit_rev7(bit_rev7(i)), i);
        }
    }

    fn values(p: &Poly) -> std::vec::Vec<u32> {
        p.0.iter().map(|c| c.value()).collect()
    }

    /// Multiplication in `R_q` by the schoolbook method with the negacyclic
    /// wrap `X^256 = -1`, using plain integer arithmetic.
    fn schoolbook(f: &Poly, g: &Poly) -> std::vec::Vec<u32> {
        let q = i64::from(Q);
        let mut h = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let product = i64::from(f.0[i].value()) * i64::from(g.0[j].value());
                if i + j < N {
                    h[i + j] += product;
                } else {
                    h[i + j - N] -= product;
                }
            }
        }
        h.iter()
            .map(|&c| u32::try_from(c.rem_euclid(q)).expect("reduced"))
            .collect()
    }

    #[test]
    fn ntt_round_trip() {
        let mut rng = TestRng(1);
        for _ in 0..200 {
            let f = rng.poly();
            let mut g = f.clone();
            ntt(&mut g);
            inverse_ntt(&mut g);
            assert_eq!(values(&g), values(&f));
        }
    }

    /// FIPS 203 equation (4.9): f ×_{R_q} g = NTT^{-1}(f_hat ×_{T_q} g_hat).
    #[test]
    fn ntt_multiplication_matches_schoolbook() {
        let mut rng = TestRng(2);
        for _ in 0..50 {
            let f = rng.poly();
            let g = rng.poly();
            let mut f_hat = f.clone();
            let mut g_hat = g.clone();
            ntt(&mut f_hat);
            ntt(&mut g_hat);
            let mut h = Poly::ZERO;
            multiply_ntts_accumulate(&mut h, &f_hat, &g_hat);
            inverse_ntt(&mut h);
            assert_eq!(values(&h), schoolbook(&f, &g));
        }
    }

    /// NTT of the monomial X: f_hat[2i] = 0, f_hat[2i+1] = 1, since
    /// X mod (X^2 - γ) = X for every factor (FIPS 203 equation (4.12)).
    #[test]
    fn ntt_of_x() {
        let mut f = Poly::ZERO;
        f.0[1] = Fe::from_const(1);
        ntt(&mut f);
        for i in 0..128 {
            assert_eq!(f.0[2 * i].value(), 0);
            assert_eq!(f.0[2 * i + 1].value(), 1);
        }
    }
}
