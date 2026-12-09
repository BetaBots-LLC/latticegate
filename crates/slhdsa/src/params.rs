//! The SLH-DSA parameter sets of FIPS 205, Table 2, for the SHAKE family
//! (Section 11.1), and the sizes they imply.
//!
//! Only n, h, d, h′, a, k and m are written out; every other value is
//! derived from them with additions, multiplications and shifts, so that the
//! library contains no division, not even a constant-folded one.
//! `tests::derived_values_match_table_2` recomputes each derived value from
//! its definition in FIPS 205 and compares the sizes with Table 2.

/// lg_w: bits encoded by each WOTS+ hash chain. 4 for every parameter set
/// (FIPS 205, Table 2).
pub(crate) const LG_W: usize = 4;

/// w = 2^lg_w (FIPS 205, Equation 5.1).
pub(crate) const W: u32 = 1 << LG_W;

/// len2 = ⌊log2(len1 · (w − 1)) / lg_w⌋ + 1 (FIPS 205, Equation 5.3). "For
/// all parameter sets in this standard, len2 is 3" (Section 3.1, after
/// Algorithm 1); `tests::len2_matches_algorithm_1` runs Algorithm 1.
pub(crate) const LEN2: usize = 3;

/// The largest n of any parameter set, in bytes: the size of the node
/// buffers that do not depend on the parameter set.
pub(crate) const MAX_N: usize = 32;

/// One SLH-DSA parameter set (FIPS 205, Table 2). Names of the constants
/// follow the standard: `HP` is h′.
pub(crate) trait Params {
    /// The name used by FIPS 205 and by the vector files, e.g.
    /// "SLH-DSA-SHAKE-128s".
    const NAME: &'static str;
    /// n: the security parameter, in bytes.
    const N: usize;
    /// h: the total height of the hypertree.
    const H: usize;
    /// d: the number of layers of the hypertree.
    const D: usize;
    /// h′ = h/d: the height of each XMSS tree.
    const HP: usize;
    /// a: the height of each FORS tree; t = 2^a leaves.
    const A: usize;
    /// k: the number of FORS trees.
    const K: usize;
    /// m: the length in bytes of the message digest H_msg (Section 9).
    const M: usize;
    /// The security category the parameter set is claimed to be in
    /// (Table 2; Section 11).
    const CATEGORY: u8;

    /// len1 = ⌈8n / lg_w⌉ = 2n for lg_w = 4 (Equation 5.2).
    const LEN1: usize = (8 * Self::N) >> 2;
    /// len = len1 + len2 (Equation 5.4): the number of WOTS+ chains.
    const LEN: usize = Self::LEN1 + LEN2;
    /// Public key PK.seed ‖ PK.root: 2n bytes (Figure 16).
    const PK_LEN: usize = 2 * Self::N;
    /// Private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root: 4n bytes
    /// (Figure 15).
    const SK_LEN: usize = 4 * Self::N;
    /// The inputs of slh_keygen_internal, SK.seed ‖ SK.prf ‖ PK.seed: 3n
    /// bytes (Algorithm 18).
    const SEED_LEN: usize = 3 * Self::N;
    /// A WOTS+ signature: len · n bytes (Figure 10).
    const WOTS_SIG_LEN: usize = Self::LEN * Self::N;
    /// An XMSS signature: (len + h′) · n bytes (Figure 11).
    const XMSS_SIG_LEN: usize = (Self::LEN + Self::HP) * Self::N;
    /// A FORS signature: k · (1 + a) · n bytes (Figure 14).
    const FORS_SIG_LEN: usize = Self::K * (1 + Self::A) * Self::N;
    /// A hypertree signature: (h + d · len) · n bytes (Figure 13).
    const HT_SIG_LEN: usize = (Self::H + Self::D * Self::LEN) * Self::N;
    /// An SLH-DSA signature: (1 + k(1 + a) + h + d · len) · n bytes
    /// (Figure 17; Algorithm 20, line 1).
    const SIG_LEN: usize = Self::N + Self::FORS_SIG_LEN + Self::HT_SIG_LEN;
    /// ⌈k · a / 8⌉: the bytes of the digest that FORS signs (Algorithm 19,
    /// line 6).
    const MD_LEN: usize = (Self::K * Self::A + 7) >> 3;
    /// ⌈(h − h/d) / 8⌉: the bytes of the digest that select the XMSS tree
    /// (Algorithm 19, line 7).
    const TREE_IDX_LEN: usize = (Self::H - Self::HP + 7) >> 3;
    /// ⌈h / 8d⌉ = ⌈h′ / 8⌉: the bytes of the digest that select the leaf
    /// (Algorithm 19, line 8).
    const LEAF_IDX_LEN: usize = (Self::HP + 7) >> 3;
    /// h − h/d: the bits of idx_tree (Algorithm 19, line 9).
    const TREE_BITS: usize = Self::H - Self::HP;
}

macro_rules! parameter_set {
    (
        $(#[$doc:meta])*
        $ty:ident, $name:literal, n: $n:literal, h: $h:literal, d: $d:literal,
        hp: $hp:literal, a: $a:literal, k: $k:literal, m: $m:literal, category: $c:literal
    ) => {
        $(#[$doc])*
        pub(crate) struct $ty;

        impl Params for $ty {
            const NAME: &'static str = $name;
            const N: usize = $n;
            const H: usize = $h;
            const D: usize = $d;
            const HP: usize = $hp;
            const A: usize = $a;
            const K: usize = $k;
            const M: usize = $m;
            const CATEGORY: u8 = $c;
        }
    };
}

parameter_set!(
    /// SLH-DSA-SHAKE-128s (FIPS 205, Table 2).
    Shake128s, "SLH-DSA-SHAKE-128s", n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30, category: 1
);
parameter_set!(
    /// SLH-DSA-SHAKE-128f (FIPS 205, Table 2).
    Shake128f, "SLH-DSA-SHAKE-128f", n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34, category: 1
);
parameter_set!(
    /// SLH-DSA-SHAKE-192s (FIPS 205, Table 2).
    Shake192s, "SLH-DSA-SHAKE-192s", n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, m: 39, category: 3
);
parameter_set!(
    /// SLH-DSA-SHAKE-192f (FIPS 205, Table 2).
    Shake192f, "SLH-DSA-SHAKE-192f", n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, m: 42, category: 3
);
parameter_set!(
    /// SLH-DSA-SHAKE-256s (FIPS 205, Table 2).
    Shake256s, "SLH-DSA-SHAKE-256s", n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47, category: 5
);
parameter_set!(
    /// SLH-DSA-SHAKE-256f (FIPS 205, Table 2).
    Shake256f, "SLH-DSA-SHAKE-256f", n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49, category: 5
);

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 205, Algorithm 1 (gen_len2), as written.
    fn gen_len2(n: usize, lg_w: usize) -> usize {
        let w = 1usize << lg_w;
        // Line 2: ⌊(8n + lg_w − 1) / lg_w⌋.
        let len1 = (8 * n).div_ceil(lg_w);
        let max_checksum = len1 * (w - 1);
        let mut len2 = 1;
        let mut capacity = w;
        while capacity <= max_checksum {
            len2 += 1;
            capacity *= w;
        }
        len2
    }

    #[test]
    fn len2_matches_algorithm_1() {
        for n in [16, 24, 32] {
            assert_eq!(gen_len2(n, LG_W), LEN2, "n = {n}");
        }
    }

    fn check<P: Params>(pk_bytes: usize, sig_bytes: usize) {
        // h′ = h/d (Section 7), exactly.
        assert_eq!(P::HP * P::D, P::H, "{}", P::NAME);
        // Equation 5.2: len1 = ⌈8n / lg_w⌉.
        assert_eq!(P::LEN1, (8 * P::N).div_ceil(LG_W), "{}", P::NAME);
        // Section 9: m = ⌈(h − h′)/8⌉ + ⌈h′/8⌉ + ⌈k·a/8⌉.
        assert_eq!(
            P::M,
            (P::H - P::HP).div_ceil(8) + P::HP.div_ceil(8) + (P::K * P::A).div_ceil(8),
            "{}",
            P::NAME
        );
        assert_eq!(P::MD_LEN, (P::K * P::A).div_ceil(8));
        assert_eq!(P::TREE_IDX_LEN, (P::H - P::H / P::D).div_ceil(8));
        assert_eq!(P::LEAF_IDX_LEN, P::H.div_ceil(8 * P::D));
        assert_eq!(P::MD_LEN + P::TREE_IDX_LEN + P::LEAF_IDX_LEN, P::M);
        // Table 2 sizes.
        assert_eq!(P::PK_LEN, pk_bytes, "{}", P::NAME);
        assert_eq!(P::SIG_LEN, sig_bytes, "{}", P::NAME);
        assert_eq!(
            P::SIG_LEN,
            (1 + P::K * (1 + P::A) + P::H + P::D * P::LEN) * P::N
        );
        assert!(P::N <= MAX_N);
        // idx_tree fits in 64 bits, idx_leaf in 32 (used as u64 and u32).
        assert!(P::TREE_BITS <= 64 && P::TREE_BITS >= 1);
        assert!(P::HP <= 32);
        // FORS tree indices i·2^a + idx fit in the 32-bit ADRS word.
        assert!(P::K << P::A < 1 << 32);
        // Section 11: n = 16, 24, 32 are categories 1, 3, 5.
        assert_eq!(
            P::CATEGORY,
            match P::N {
                16 => 1,
                24 => 3,
                _ => 5,
            }
        );
    }

    #[test]
    fn derived_values_match_table_2() {
        check::<Shake128s>(32, 7_856);
        check::<Shake128f>(32, 17_088);
        check::<Shake192s>(48, 16_224);
        check::<Shake192f>(48, 35_664);
        check::<Shake256s>(64, 29_792);
        check::<Shake256f>(64, 49_856);
    }
}
