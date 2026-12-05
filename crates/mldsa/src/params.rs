//! The ML-DSA parameter sets (FIPS 204, Table 1) and the sizes they imply
//! (FIPS 204, Table 2).
//!
//! Values that the standard defines by a division, such as γ2 = (q − 1)/88,
//! are written out as literals so that the library contains no division at
//! all, not even a constant-folded one; `tests::derived_values_match_table_1`
//! recomputes each of them from its definition.

/// Ring dimension n: polynomials have 256 coefficients (FIPS 204, Section 2.3).
pub(crate) const N: usize = 256;

/// d, the number of bits dropped from t (FIPS 204, Table 1).
pub(crate) const D: u32 = 13;

/// Bits per coefficient of t1 in the public key: bitlen(q − 1) − d = 10
/// (FIPS 204, Algorithm 22).
pub(crate) const T1_BITS: usize = 10;

/// Bits per coefficient of t0 in the private key: d = 13
/// (FIPS 204, Algorithm 24).
pub(crate) const T0_BITS: usize = 13;

/// Length of the seeds ρ and K, and of the signing randomness `rnd`.
pub(crate) const SEED_BYTES: usize = 32;

/// Length of tr = H(pk, 64) and of the message representative μ.
pub(crate) const TR_BYTES: usize = 64;

/// One ML-DSA parameter set. Names follow FIPS 204, Table 1.
pub(crate) trait Params {
    /// The name used by FIPS 204 and by the vector files, e.g. "ML-DSA-44".
    const NAME: &'static str;
    /// k: rows of A.
    const K: usize;
    /// ℓ: columns of A.
    const L: usize;
    /// η: the private-key coefficient range [−η, η].
    const ETA: u32;
    /// bitlen(2η): bits per s1/s2 coefficient in the private key.
    const ETA_BITS: usize;
    /// τ: number of ±1 coefficients of the challenge c.
    const TAU: usize;
    /// β = τ·η.
    const BETA: u32;
    /// γ1: coefficient range of the mask y.
    const GAMMA1: u32;
    /// 1 + bitlen(γ1 − 1): bits per z coefficient in a signature.
    const GAMMA1_BITS: usize;
    /// γ2: low-order rounding range.
    const GAMMA2: u32;
    /// m = (q − 1)/(2γ2): the number of distinct high-bit values.
    const W1_MAX: u32;
    /// bitlen(m − 1): bits per w1 coefficient in w1Encode.
    const W1_BITS: usize;
    /// ω: maximum number of ones in the hint h.
    const OMEGA: usize;
    /// λ/4: length in bytes of the commitment hash c̃.
    const CTILDE_LEN: usize;
    /// λ: collision strength of c̃ in bits.
    const LAMBDA: u16;
    /// Multiplier for ⌊x / 2γ2⌋ in Decompose (FIPS 204, Algorithm 36).
    const DECOMPOSE_MULTIPLIER: u64;
    /// Shift paired with [`Params::DECOMPOSE_MULTIPLIER`].
    const DECOMPOSE_SHIFT: u32;

    /// Bytes per packed s1/s2 polynomial.
    const ETA_POLY_BYTES: usize = 32 * Self::ETA_BITS;
    /// Bytes per packed z polynomial.
    const Z_POLY_BYTES: usize = 32 * Self::GAMMA1_BITS;
    /// Bytes per packed w1 polynomial.
    const W1_POLY_BYTES: usize = 32 * Self::W1_BITS;
    /// Public-key length: 32 + 32·k·(bitlen(q − 1) − d) (FIPS 204, Table 2).
    const PK_LEN: usize = SEED_BYTES + Self::K * 32 * T1_BITS;
    /// Private-key length: 32 + 32 + 64 + 32·((ℓ + k)·bitlen(2η) + d·k).
    const SK_LEN: usize = 2 * SEED_BYTES
        + TR_BYTES
        + (Self::L + Self::K) * Self::ETA_POLY_BYTES
        + Self::K * 32 * T0_BITS;
    /// Signature length: λ/4 + ℓ·32·(1 + bitlen(γ1 − 1)) + ω + k.
    const SIG_LEN: usize = Self::CTILDE_LEN + Self::L * Self::Z_POLY_BYTES + Self::OMEGA + Self::K;
}

/// ML-DSA-44 (security category 2).
pub(crate) struct Params44;

impl Params for Params44 {
    const NAME: &'static str = "ML-DSA-44";
    const K: usize = 4;
    const L: usize = 4;
    const ETA: u32 = 2;
    const ETA_BITS: usize = 3;
    const TAU: usize = 39;
    const BETA: u32 = 78;
    const GAMMA1: u32 = 1 << 17;
    const GAMMA1_BITS: usize = 18;
    const GAMMA2: u32 = 95_232;
    const W1_MAX: u32 = 44;
    const W1_BITS: usize = 6;
    const OMEGA: usize = 80;
    const CTILDE_LEN: usize = 32;
    const LAMBDA: u16 = 128;
    const DECOMPOSE_MULTIPLIER: u64 = 2_886_403;
    const DECOMPOSE_SHIFT: u32 = 39;
}

/// ML-DSA-65 (security category 3).
pub(crate) struct Params65;

impl Params for Params65 {
    const NAME: &'static str = "ML-DSA-65";
    const K: usize = 6;
    const L: usize = 5;
    const ETA: u32 = 4;
    const ETA_BITS: usize = 4;
    const TAU: usize = 49;
    const BETA: u32 = 196;
    const GAMMA1: u32 = 1 << 19;
    const GAMMA1_BITS: usize = 20;
    const GAMMA2: u32 = 261_888;
    const W1_MAX: u32 = 16;
    const W1_BITS: usize = 4;
    const OMEGA: usize = 55;
    const CTILDE_LEN: usize = 48;
    const LAMBDA: u16 = 192;
    const DECOMPOSE_MULTIPLIER: u64 = 16_793_617;
    const DECOMPOSE_SHIFT: u32 = 43;
}

/// ML-DSA-87 (security category 5).
pub(crate) struct Params87;

impl Params for Params87 {
    const NAME: &'static str = "ML-DSA-87";
    const K: usize = 8;
    const L: usize = 7;
    const ETA: u32 = 2;
    const ETA_BITS: usize = 3;
    const TAU: usize = 60;
    const BETA: u32 = 120;
    const GAMMA1: u32 = 1 << 19;
    const GAMMA1_BITS: usize = 20;
    const GAMMA2: u32 = 261_888;
    const W1_MAX: u32 = 16;
    const W1_BITS: usize = 4;
    const OMEGA: usize = 75;
    const CTILDE_LEN: usize = 64;
    const LAMBDA: u16 = 256;
    const DECOMPOSE_MULTIPLIER: u64 = 16_793_617;
    const DECOMPOSE_SHIFT: u32 = 43;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::Q;

    fn bitlen(x: u32) -> usize {
        usize::try_from(u32::BITS - x.leading_zeros()).unwrap()
    }

    fn check<P: Params>(
        divisor: u32,
        lambda: usize,
        tau_eta: (usize, u32),
        sizes: (usize, usize, usize),
    ) {
        assert_eq!(P::GAMMA2, (Q - 1) / divisor, "{}", P::NAME);
        assert_eq!(P::W1_MAX, (Q - 1) / (2 * P::GAMMA2), "{}", P::NAME);
        assert_eq!(P::W1_BITS, bitlen(P::W1_MAX - 1), "{}", P::NAME);
        assert_eq!(P::ETA_BITS, bitlen(2 * P::ETA), "{}", P::NAME);
        assert_eq!(P::GAMMA1_BITS, 1 + bitlen(P::GAMMA1 - 1), "{}", P::NAME);
        assert_eq!(P::CTILDE_LEN, lambda / 4, "{}", P::NAME);
        assert_eq!(usize::from(P::LAMBDA), lambda, "{}", P::NAME);
        assert_eq!((P::TAU, P::ETA), tau_eta, "{}", P::NAME);
        assert_eq!(
            P::BETA,
            u32::try_from(P::TAU).unwrap() * P::ETA,
            "{}",
            P::NAME
        );
        assert_eq!(bitlen(Q - 1) - usize::try_from(D).unwrap(), T1_BITS);
        // FIPS 204, Table 2.
        assert_eq!((P::SK_LEN, P::PK_LEN, P::SIG_LEN), sizes, "{}", P::NAME);
        // Decompose's multiplier is ⌈2^S / 2γ2⌉ (exactness is checked
        // exhaustively in `rounding::tests`).
        let alpha = u64::from(2 * P::GAMMA2);
        assert_eq!(
            P::DECOMPOSE_MULTIPLIER,
            (1u64 << P::DECOMPOSE_SHIFT).div_ceil(alpha)
        );
    }

    /// FIPS 204, Tables 1 and 2.
    #[test]
    fn derived_values_match_table_1() {
        check::<Params44>(88, 128, (39, 2), (2560, 1312, 2420));
        check::<Params65>(32, 192, (49, 4), (4032, 1952, 3309));
        check::<Params87>(32, 256, (60, 2), (4896, 2592, 4627));
        assert_eq!(
            (Params44::K, Params44::L, Params44::OMEGA, Params44::GAMMA1),
            (4, 4, 80, 1 << 17)
        );
        assert_eq!(
            (Params65::K, Params65::L, Params65::OMEGA, Params65::GAMMA1),
            (6, 5, 55, 1 << 19)
        );
        assert_eq!(
            (Params87::K, Params87::L, Params87::OMEGA, Params87::GAMMA1),
            (8, 7, 75, 1 << 19)
        );
    }
}
