//! Polynomials of R_q and T_q, vectors and matrices of them, and the
//! arithmetic of FIPS 204, Section 7.6 (Algorithms 44–48).
//!
//! The same array type represents an element of R_q (coefficients) and of
//! T_q (NTT evaluations), as FIPS 204, Section 7.5 suggests; the names of
//! variables carry the distinction (`_hat` marks the NTT domain).

use core::ops::{AddAssign, SubAssign};

use latticegate_ct::Choice;
use zeroize::Zeroize;

use crate::ct_util::choice_from_bit;
use crate::field::Elem;
use crate::ntt::{ntt, ntt_inverse};
use crate::params::N;

/// A polynomial with 256 coefficients in ℤ_q (an element of R_q or T_q).
///
/// Not `Copy`, so that copies of secret polynomials are explicit.
#[derive(Clone)]
pub(crate) struct Poly(pub(crate) [Elem; N]);

impl Poly {
    /// The zero polynomial.
    ///
    /// A constant on purpose: zeroed vectors, matrices and key objects are
    /// built from it by the compiler and written to their destination in one
    /// step. A constructor function returns its value through a temporary of
    /// the same size in unoptimised builds, and `core::array::from_fn`
    /// through several, which made zero-initialising a key the deepest point
    /// of the stack in such builds (issue 54).
    pub(crate) const ZERO: Self = Self([Elem::ZERO; N]);
}

impl Default for Poly {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// FIPS 204, Algorithm 44 (AddNTT); also addition in R_q.
impl AddAssign<&Poly> for Poly {
    fn add_assign(&mut self, rhs: &Poly) {
        for (a, b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a = *a + *b;
        }
    }
}

/// Subtraction in R_q or T_q.
impl SubAssign<&Poly> for Poly {
    fn sub_assign(&mut self, rhs: &Poly) {
        for (a, b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a = *a - *b;
        }
    }
}

impl Poly {
    /// FIPS 204, Algorithm 45 (MultiplyNTT): `out = a ∘ b`.
    pub(crate) fn multiply_ntt(a: &Poly, b: &Poly, out: &mut Poly) {
        for ((o, x), y) in out.0.iter_mut().zip(a.0.iter()).zip(b.0.iter()) {
            *o = *x * *y;
        }
    }
}

/// A vector of `M` polynomials.
pub(crate) type PolyVec<const M: usize> = [Poly; M];

/// A `K × L` matrix of polynomials (the matrix Â).
pub(crate) type Matrix<const K: usize, const L: usize> = [[Poly; L]; K];

/// A hint vector h ∈ R_2^k, one byte (0 or 1) per coefficient.
pub(crate) type Hint<const K: usize> = [[u8; N]; K];

/// A vector of zero polynomials (see [`Poly::ZERO`]).
pub(crate) const fn zero_vec<const M: usize>() -> PolyVec<M> {
    [Poly::ZERO; M]
}

/// A matrix of zero polynomials (see [`Poly::ZERO`]).
pub(crate) const fn zero_matrix<const K: usize, const L: usize>() -> Matrix<K, L> {
    [const { [Poly::ZERO; L] }; K]
}

/// Applies the NTT (FIPS 204, Algorithm 41) to every polynomial of `v`.
pub(crate) fn ntt_vec(v: &mut [Poly]) {
    for p in v {
        ntt(p);
    }
}

/// Applies NTT⁻¹ (FIPS 204, Algorithm 42) to every polynomial of `v`.
pub(crate) fn ntt_inverse_vec(v: &mut [Poly]) {
    for p in v {
        ntt_inverse(p);
    }
}

/// FIPS 204, Algorithm 48 (MatrixVectorNTT): `out = M̂ ∘ v̂`.
///
/// Each output coefficient is the sum of `L ≤ 7` products accumulated
/// without intermediate reduction (`< 7·2^46 < 2^49`, within the range of
/// [`Elem::reduce_wide`]). The accumulator may hold secret data (A·y while
/// signing) and is zeroized before returning.
pub(crate) fn matrix_vector_ntt<const K: usize, const L: usize>(
    m_hat: &Matrix<K, L>,
    v_hat: &PolyVec<L>,
    out: &mut PolyVec<K>,
) {
    let mut acc = [0u64; N];
    for (row, o) in m_hat.iter().zip(out.iter_mut()) {
        acc.fill(0);
        for (a, v) in row.iter().zip(v_hat.iter()) {
            for ((s, x), y) in acc.iter_mut().zip(a.0.iter()).zip(v.0.iter()) {
                *s += x.mul_wide(*y);
            }
        }
        for (c, s) in o.0.iter_mut().zip(acc.iter()) {
            *c = Elem::reduce_wide(*s);
        }
    }
    acc.zeroize();
}

/// True if some coefficient of some polynomial of `v` has infinity norm at
/// least `bound` (that is, `‖v‖∞ ≥ bound`, FIPS 204, Section 2.3).
///
/// Every coefficient is examined; neither the position nor the sign of an
/// offending coefficient influences control flow or memory access. The
/// per-coefficient test is [`Elem::norm_at_least_bit`], which never forms
/// the sign or the absolute value of a coefficient (see its documentation
/// for the RISC-V branch this avoids).
///
/// Range: `1 ≤ bound ≤ (q − 1)/2 + 1`.
pub(crate) fn norm_at_least(v: &[Poly], bound: u32) -> Choice {
    let mut any = 0u32;
    for p in v {
        for c in &p.0 {
            any |= c.norm_at_least_bit(bound);
        }
    }
    choice_from_bit(any)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::Q;
    use crate::field::tests::TestRng;

    fn random_poly(rng: &mut TestRng) -> Poly {
        let mut p = Poly::default();
        for c in &mut p.0 {
            *c = Elem::new(rng.below_q());
        }
        p
    }

    #[test]
    fn matrix_vector_product_matches_unreduced_reference() {
        let mut rng = TestRng(5);
        let m: Matrix<3, 7> =
            core::array::from_fn(|_| core::array::from_fn(|_| random_poly(&mut rng)));
        let mut v: PolyVec<7> = core::array::from_fn(|_| random_poly(&mut rng));
        // Include the extreme value in every slot of one coefficient.
        for p in &mut v {
            p.0[0] = Elem::new(Q - 1);
        }
        let mut out = zero_vec::<3>();
        matrix_vector_ntt(&m, &v, &mut out);
        for i in 0..3 {
            for n in 0..N {
                let mut expected = 0u128;
                for j in 0..7 {
                    expected += u128::from(m[i][j].0[n].value()) * u128::from(v[j].0[n].value());
                }
                assert_eq!(u128::from(out[i].0[n].value()), expected % u128::from(Q));
            }
        }
    }

    #[test]
    fn norm_check_sees_every_position_and_sign() {
        let bound = 1000;
        for position in [0, 1, 128, 255] {
            for value in [bound, Q - bound, bound - 1, Q - (bound - 1)] {
                let mut v = zero_vec::<3>();
                v[2].0[position] = Elem::new(value);
                let expected = value == bound || value == Q - bound;
                assert_eq!(norm_at_least(&v, bound).declassify(), expected);
            }
        }
        assert!(!norm_at_least(&zero_vec::<2>(), 1).declassify());
    }
}
