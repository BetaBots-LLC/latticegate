//! The K-PKE component scheme (FIPS 203, Section 5).
//!
//! K-PKE is not IND-CCA2 secure and "shall not be used as a stand-alone
//! scheme" (FIPS 203 Section 3.3, requirement KEM-R05). Everything here is
//! `pub(crate)` and reached only through the ML-KEM algorithms in
//! [`crate::kem`].
//!
//! Secret intermediates (`σ`-derived and `r`-derived noise, `y`, `u`, `v`,
//! `w`, PRF outputs) live in `zeroize::Zeroizing` buffers and are destroyed
//! before each function returns (FIPS 203 Section 3.3, "Destruction of
//! intermediate values", requirement KEM-R11).
//!
//! The functions are generic over the parameters of FIPS 203 Table 2: the
//! module rank `K`, the noise parameters `ETA1` (and `η2 = 2`, the same for
//! every parameter set), and the compression widths `DU` and `DV`. Byte
//! lengths derived from them are public and checked with assertions.

use latticegate_ct::{Choice, le_u32};
use zeroize::Zeroizing;

use crate::ct_util::declassify_bytes_in_place;
use crate::encode::{compress_and_encode, decode_and_decompress, decode_message, encode_message};
use crate::field::Fe;
use crate::hash::{hash_g, prf};
use crate::kem::EncapsulationKeyInner;
use crate::poly::{Poly, inverse_ntt, multiply_ntts_accumulate, ntt};
use crate::sample::sample_poly_cbd;

/// `η2`, which is 2 for every parameter set (FIPS 203, Table 2).
pub(crate) const ETA2: usize = 2;

/// The largest PRF output, `64·η` bytes for `η = 3`.
const MAX_PRF_LEN: usize = 64 * 3;

/// The module rank `k` as the single byte appended to `d` in Algorithm 13,
/// line 1, and the matrix indices `i`, `j` of `SampleNTT(ρ‖j‖i)`. All are at
/// most 4.
pub(crate) const fn index_byte(i: usize) -> u8 {
    i.to_le_bytes()[0]
}

/// Lines 3–7 of Algorithm 13 (and 4–8 of Algorithm 14): the matrix
/// `Â[i, j] ← SampleNTT(ρ‖j‖i)`, written into `a_hat` (in place: the matrix
/// is up to 8 KiB, and it is built directly inside the key object that
/// caches it).
///
/// Public data, variable time (see [`crate::sample::sample_ntt`]).
pub(crate) fn expand_a<const K: usize>(rho: &[u8; 32], a_hat: &mut [[Poly; K]; K]) {
    let mut b = [0u8; 34];
    b[..32].copy_from_slice(rho);
    for (i, row) in a_hat.iter_mut().enumerate() {
        for (j, entry) in row.iter_mut().enumerate() {
            // "j and i are bytes 33 and 34 of the input"
            b[32] = index_byte(j);
            b[33] = index_byte(i);
            crate::sample::sample_ntt(&b, entry);
        }
    }
}

/// Samples a vector of `K` polynomials with `SamplePolyCBD_η(PRF_η(seed, N))`
/// for consecutive values of the counter `N`, starting at `*n` and advancing
/// it (lines 8–15 of Algorithm 13, lines 9–16 of Algorithm 14).
pub(crate) fn sample_vector<const K: usize, const ETA: usize>(
    seed: &[u8; 32],
    n: &mut u8,
    out: &mut [Poly; K],
) {
    let mut prf_output = Zeroizing::new([0u8; MAX_PRF_LEN]);
    for polynomial in out.iter_mut() {
        prf(seed, *n, &mut prf_output[..64 * ETA]);
        sample_poly_cbd::<ETA>(&prf_output[..64 * ETA], polynomial);
        *n += 1;
    }
}

/// FIPS 203, Algorithm 13 (K-PKE.KeyGen), lines 2–21, from the two seeds
/// `(ρ, σ)` that line 1 derives as `G(d‖k)`.
///
/// Writes `ŝ` into `s_hat` and the expanded encryption key (`t̂`, `ρ`, the
/// cached `Â` and `H(ek)`) into `ek`, both in place: the secret vector and
/// the large matrix are built directly inside the caller's key object, so no
/// copy of either is left in a stack frame of this crate (requirement
/// KEM-R11) and peak stack use stays small.
///
/// Split from [`kpke_keygen`] so that the tests can feed the `(ρ, σ)` of
/// the C2SP CCTV intermediate-value files, which were produced with the
/// draft's `G(d)` (see `crate::tests_cctv`).
pub(crate) fn kpke_keygen_from_seeds<const K: usize, const ETA1: usize>(
    rho: &[u8; 32],
    sigma: &[u8; 32],
    s_hat: &mut [Poly; K],
    ek: &mut EncapsulationKeyInner<K>,
) {
    // Lines 3–7: the public matrix Â.
    expand_a::<K>(rho, &mut ek.a_hat);

    // Lines 8–15: s and e from the secret seed σ.
    let mut n = 0;
    sample_vector::<K, ETA1>(sigma, &mut n, s_hat);
    let mut e_hat = Zeroizing::new([const { Poly::ZERO }; K]);
    sample_vector::<K, ETA1>(sigma, &mut n, &mut e_hat);

    // Lines 16–17: ŝ ← NTT(s), ê ← NTT(e), in place.
    for polynomial in s_hat.iter_mut().chain(e_hat.iter_mut()) {
        ntt(polynomial);
    }

    // Line 18: t̂ ← Â ∘ ŝ + ê.
    for (i, t_i) in ek.t_hat.iter_mut().enumerate() {
        *t_i = Poly::ZERO;
        for (j, s_j) in s_hat.iter().enumerate() {
            multiply_ntts_accumulate(t_i, &ek.a_hat[i][j], s_j);
        }
        t_i.add_assign(&e_hat[i]);
        // DECLASSIFY: t̂ is the encryption key, published as the first 384k
        // bytes of ek (FIPS 203 Algorithm 13 line 19, Algorithm 16 line 2:
        // "the encapsulation key can be made public").
        t_i.declassify();
    }

    // Lines 19–20 (ek_PKE, dk_PKE) are byte encodings of t̂‖ρ and ŝ; the key
    // objects keep the decoded forms and encode on demand.
    ek.rho = *rho;
    ek.update_hash();
}

/// FIPS 203, Algorithm 13 (K-PKE.KeyGen), writing `ŝ` and the encryption
/// key in place as [`kpke_keygen_from_seeds`] does.
///
/// Line 1 derives `(ρ, σ) ← G(d‖k)` with the domain-separation byte `k`
/// (footnote 1 of Section 5.1; this is the change of the final standard from
/// the initial public draft, Appendix C.2).
pub(crate) fn kpke_keygen<const K: usize, const ETA1: usize>(
    d: &[u8; 32],
    s_hat: &mut [Poly; K],
    ek: &mut EncapsulationKeyInner<K>,
) {
    let mut rho = Zeroizing::new([0u8; 32]);
    let mut sigma = Zeroizing::new([0u8; 32]);
    hash_g(d, &[index_byte(K)], &mut rho, &mut sigma);
    // DECLASSIFY: ρ is the last 32 bytes of the encapsulation key (Algorithm
    // 13 line 19) and Â derived from it "does not require any special
    // protections" (FIPS 203, Section 3.3); SampleNTT may branch on it.
    declassify_bytes_in_place(&mut *rho);
    kpke_keygen_from_seeds::<K, ETA1>(&rho, &sigma, s_hat, ek);
}

/// The relation that K-PKE.KeyGen establishes between a decryption key and
/// its encryption key, checked from the keys alone: whether
///
/// * `s = NTT^{-1}(ŝ)` and
/// * `e = NTT^{-1}(t̂ − Â ∘ ŝ)`
///
/// both have every coefficient in `[−η1, η1]`. Returns the two answers,
/// `(s within, e within)`.
///
/// Every key that Algorithm 13 produces satisfies both, exactly: lines 9
/// and 13 sample `s` and `e` with SamplePolyCBD_η1, whose every output
/// coefficient satisfies "0 ≤ f[i] ≤ η or q − η ≤ f[i] ≤ q − 1" (Algorithm
/// 8, line 5); line 18 sets `t̂ ← Â ∘ ŝ + ê`, so `t̂ − Â ∘ ŝ = ê` in `T_q`;
/// the NTT is a bijection of `Z_q^256` that Algorithm 10 inverts exactly;
/// and ByteEncode_12 and ByteDecode_12 carry values in `[0, q)` unchanged.
/// So this never refuses a generated key, and a key it refuses cannot have
/// come from Algorithm 13. What an accepted key does and does not prove is
/// in the README ("Expanded-key import").
///
/// `ŝ` and everything computed from it here (`s`, `Â ∘ ŝ`, `e`) are secret.
/// Constant time: the transforms and products are those of decryption, and
/// the range test of every one of the `2·256·k` coefficients is folded into
/// the two returned [`Choice`]s without a branch, an index or an early exit
/// that depends on a coefficient; the caller discloses only their
/// combination. The working polynomial is wiped before returning.
pub(crate) fn key_relation<const K: usize, const ETA1: usize>(
    s_hat: &[Poly; K],
    ek: &EncapsulationKeyInner<K>,
) -> (Choice, Choice) {
    let mut work = Zeroizing::new(Poly::ZERO);

    // s = NTT^{-1}(ŝ), one polynomial at a time.
    let mut s_within = Choice::TRUE;
    for s_i in s_hat {
        for (w, &c) in work.0.iter_mut().zip(s_i.0.iter()) {
            *w = c;
        }
        inverse_ntt(&mut work);
        s_within = s_within & coefficients_within::<ETA1>(&work);
    }

    // e = NTT^{-1}(t̂ − Â ∘ ŝ): row i of Algorithm 13 line 18 solved for ê.
    let mut e_within = Choice::TRUE;
    for (t_i, a_row) in ek.t_hat.iter().zip(ek.a_hat.iter()) {
        *work = Poly::ZERO;
        for (a_ij, s_j) in a_row.iter().zip(s_hat.iter()) {
            multiply_ntts_accumulate(&mut work, a_ij, s_j);
        }
        work.reverse_sub_assign(t_i);
        inverse_ntt(&mut work);
        e_within = e_within & coefficients_within::<ETA1>(&work);
    }
    (s_within, e_within)
}

/// Whether every coefficient of `f` lies in `[−η, η]`, that is, is at most
/// `η` or at least `q − η` (the range of SamplePolyCBD_η, FIPS 203,
/// Algorithm 8, line 5).
///
/// Tested as `(f[i] + η) mod q ≤ 2η`, which maps `q − η, …, q − 1, 0, …, η`
/// onto `0, …, 2η` and every other value of `[0, q)` above `2η`. Constant
/// time: a field addition ([`Fe::reduce_once`] is a masked select) and
/// [`latticegate_ct::le_u32`] per coefficient, accumulated with `&`.
fn coefficients_within<const ETA: usize>(f: &Poly) -> Choice {
    let eta = u32::try_from(ETA).expect("η is 2 or 3 (FIPS 203, Table 2)");
    let shift = Fe::reduce_once(eta);
    let mut within = Choice::TRUE;
    for &c in &f.0 {
        within = within & le_u32((c + shift).value(), 2 * eta);
    }
    within
}

/// FIPS 203, Algorithm 14 (K-PKE.Encrypt): encrypts the 32-byte message `m`
/// under `ek` with randomness `r`, writing the ciphertext `c = c1‖c2` of
/// `32·(DU·K + DV)` bytes.
///
/// Lines 2–8 (decoding `t̂` and re-generating `Â`) were done once when `ek`
/// was imported, and their results are cached in `ek` (permitted by FIPS 203,
/// Section 3.3, exception 2).
///
/// Constant time with respect to `m`, `r` and every intermediate: during
/// decapsulation this is the re-encryption of the secret `m'`, whose output
/// `c'` is itself secret until it has been compared with `c`.
pub(crate) fn kpke_encrypt<const K: usize, const ETA1: usize, const DU: usize, const DV: usize>(
    ek: &EncapsulationKeyInner<K>,
    m: &[u8; 32],
    r: &[u8; 32],
    c: &mut [u8],
) {
    assert_eq!(c.len(), 32 * (DU * K + DV), "ciphertext length");

    // Line 1 and lines 9–17: y, e1 and e2 from the secret seed r.
    let mut n = 0;
    let mut y_hat = Zeroizing::new([const { Poly::ZERO }; K]);
    sample_vector::<K, ETA1>(r, &mut n, &mut y_hat);
    let mut u = Zeroizing::new([const { Poly::ZERO }; K]);
    // e1 is sampled straight into u, to which line 19 adds it anyway.
    sample_vector::<K, ETA2>(r, &mut n, &mut u);
    let mut v = Zeroizing::new([Poly::ZERO]);
    sample_vector::<1, ETA2>(r, &mut n, &mut v); // e2
    let [v] = &mut *v;

    // Line 18: ŷ ← NTT(y), in place.
    for polynomial in y_hat.iter_mut() {
        ntt(polynomial);
    }

    // Line 19: u ← NTT^{-1}(Â^T ∘ ŷ) + e1.
    let mut product = Zeroizing::new(Poly::ZERO);
    for (i, u_i) in u.iter_mut().enumerate() {
        *product = Poly::ZERO;
        for (j, y_j) in y_hat.iter().enumerate() {
            // Â^T[i, j] = Â[j, i] (equation (2.13)).
            multiply_ntts_accumulate(&mut product, &ek.a_hat[j][i], y_j);
        }
        inverse_ntt(&mut product);
        u_i.add_assign(&product);
    }

    // Line 21: v ← NTT^{-1}(t̂^T ∘ ŷ) + e2 + μ, with
    // line 20: μ ← Decompress_1(ByteDecode_1(m)).
    *product = Poly::ZERO;
    for (t_j, y_j) in ek.t_hat.iter().zip(y_hat.iter()) {
        multiply_ntts_accumulate(&mut product, t_j, y_j);
    }
    inverse_ntt(&mut product);
    v.add_assign(&product);
    decode_message(m, &mut product); // product now holds μ
    v.add_assign(&product);

    // Lines 22–24: c1 ← ByteEncode_du(Compress_du(u)),
    // c2 ← ByteEncode_dv(Compress_dv(v)), c ← c1‖c2.
    let (c1, c2) = c.split_at_mut(32 * DU * K);
    for (u_i, chunk) in u.iter().zip(c1.chunks_exact_mut(32 * DU)) {
        compress_and_encode::<DU>(u_i, chunk);
    }
    compress_and_encode::<DV>(v, c2);
}

/// FIPS 203, Algorithm 15 (K-PKE.Decrypt): decrypts `c` with `ŝ`, writing
/// the 32-byte message to `m`.
///
/// Line 5 (`ŝ ← ByteDecode_12(dk_PKE)`) was done when the key was created or
/// imported; `s_hat` is that decoded vector.
///
/// `u'`, `v'` and `NTT(u')` are computed from the public ciphertext only;
/// `w` and `m` are secret, and so is everything computed from `ŝ`.
pub(crate) fn kpke_decrypt<const K: usize, const DU: usize, const DV: usize>(
    s_hat: &[Poly; K],
    c: &[u8],
    m: &mut [u8; 32],
) {
    assert_eq!(c.len(), 32 * (DU * K + DV), "ciphertext length");
    // Lines 1–2.
    let (c1, c2) = c.split_at(32 * DU * K);

    // Line 6: w ← v' - NTT^{-1}(ŝ^T ∘ NTT(u')), with
    // line 3: u' ← Decompress_du(ByteDecode_du(c1)).
    let mut u_prime_hat = Poly::ZERO;
    let mut w = Zeroizing::new(Poly::ZERO);
    for (s_j, chunk) in s_hat.iter().zip(c1.chunks_exact(32 * DU)) {
        decode_and_decompress::<DU>(chunk, &mut u_prime_hat);
        ntt(&mut u_prime_hat);
        multiply_ntts_accumulate(&mut w, s_j, &u_prime_hat);
    }
    inverse_ntt(&mut w);
    // Line 4: v' ← Decompress_dv(ByteDecode_dv(c2)).
    let mut v_prime = Poly::ZERO;
    decode_and_decompress::<DV>(c2, &mut v_prime);
    w.reverse_sub_assign(&v_prime);

    // Line 7: m ← ByteEncode_1(Compress_1(w)).
    encode_message(&w, m);
}
