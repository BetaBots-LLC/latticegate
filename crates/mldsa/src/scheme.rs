//! The internal algorithms of ML-DSA (FIPS 204, Section 6, Algorithms 6–8),
//! generic over the parameter set.
//!
//! Key material is held in expanded, NTT-domain form so that signing and
//! verification do not repeat the expansion: FIPS 204, Section 3.6.3 allows
//! storing Â, and footnote 7 of Section 6 allows changing the format of the
//! private key held by the internal interfaces. The byte encodings of
//! Algorithms 22–28 are produced and accepted at the API boundary.

use latticegate_ct::{self as ct, Choice};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::ct_util::choice_from_bit;
use crate::encode::{
    bit_pack, bit_unpack, pk_decode, pk_encode, sig_decode, sig_encode, w1_encode_poly,
};
use crate::field::Elem;
use crate::hash::{commitment_hash, h, h_secret, rho_double_prime};
use crate::ntt::{ntt, ntt_inverse};
use crate::params::{D, N, Params, SEED_BYTES, T0_BITS, TR_BYTES};
use crate::poly::{
    Hint, Matrix, Poly, PolyVec, matrix_vector_ntt, norm_at_least, ntt_inverse_vec, ntt_vec,
    zero_matrix, zero_vec,
};
use crate::rounding::{high_bits, low_bits_at_least_bit, make_hint, power2round, use_hint};
use crate::sample::{expand_a, expand_mask, expand_s, sample_in_ball};

/// 2^(d−1): the `b` of BitPack for t0 (FIPS 204, Algorithm 24, line 9).
const T0_B: u32 = 1 << (D - 1);

/// The public part of a key pair, expanded for verification.
///
/// Key objects are large (Â alone is up to 56 KiB), so every function that
/// produces one fills a `&mut` that points into the final key object
/// instead of returning it by value: a returned value is built in a
/// temporary and copied, which doubles the stack use and, for the secret
/// half, leaves an unwiped copy in a dead stack frame (review findings
/// SC-2 and ROB-1).
pub(crate) struct PublicKeyState<const K: usize, const L: usize> {
    /// The public seed ρ.
    pub(crate) rho: [u8; SEED_BYTES],
    /// NTT(t1·2^d), used by verification (FIPS 204, Algorithm 8, line 9).
    pub(crate) t1_hat: PolyVec<K>,
    /// Â = ExpandA(ρ), cached as FIPS 204, Section 3.6.3 permits.
    pub(crate) a_hat: Matrix<K, L>,
    /// tr = H(pk, 64).
    pub(crate) tr: [u8; TR_BYTES],
}

impl<const K: usize, const L: usize> PublicKeyState<K, L> {
    /// An all-zero state, to be filled in place. A constant, for the reason
    /// given at [`Poly::ZERO`].
    pub(crate) const ZERO: Self = Self {
        rho: [0; SEED_BYTES],
        t1_hat: zero_vec(),
        a_hat: zero_matrix(),
        tr: [0; TR_BYTES],
    };

    /// Copies `source` into `self` field by field, polynomial by polynomial,
    /// without building a second state on the stack first.
    pub(crate) fn copy_from(&mut self, source: &Self) {
        self.rho = source.rho;
        for (to, from) in self.t1_hat.iter_mut().zip(&source.t1_hat) {
            to.0 = from.0;
        }
        for (to_row, from_row) in self.a_hat.iter_mut().zip(&source.a_hat) {
            for (to, from) in to_row.iter_mut().zip(from_row) {
                to.0 = from.0;
            }
        }
        self.tr = source.tr;
    }
}

/// The secret part of a key pair, in the form signing uses it. Zeroized on
/// drop; never cloned.
pub(crate) struct SecretKeyState<const K: usize, const L: usize> {
    /// The private seed K.
    key: [u8; SEED_BYTES],
    /// NTT(s1).
    s1_hat: PolyVec<L>,
    /// NTT(s2).
    s2_hat: PolyVec<K>,
    /// NTT(t0).
    t0_hat: PolyVec<K>,
}

impl<const K: usize, const L: usize> Zeroize for SecretKeyState<K, L> {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.s1_hat.zeroize();
        self.s2_hat.zeroize();
        self.t0_hat.zeroize();
    }
}

impl<const K: usize, const L: usize> Drop for SecretKeyState<K, L> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const K: usize, const L: usize> SecretKeyState<K, L> {
    /// An all-zero state, to be filled in place (see [`PublicKeyState`]). A
    /// constant, for the reason given at [`Poly::ZERO`].
    pub(crate) const ZERO: Self = Self {
        key: [0; SEED_BYTES],
        s1_hat: zero_vec(),
        s2_hat: zero_vec(),
        t0_hat: zero_vec(),
    };
}

/// Rejects, at compile time, a parameter set whose `K`, `L` disagree with
/// the const generics of the instantiation.
const fn check_dimensions<P: Params, const K: usize, const L: usize>() {
    assert!(P::K == K && P::L == L);
}

/// Computes t = NTT⁻¹(Â ∘ NTT(s1)) + s2 and splits it with Power2Round
/// (FIPS 204, Algorithm 6, lines 5–6). `s1_hat` is NTT(s1).
fn compute_t<const K: usize, const L: usize>(
    a_hat: &Matrix<K, L>,
    s1_hat: &PolyVec<L>,
    s2: &PolyVec<K>,
    t1: &mut PolyVec<K>,
    t0: &mut PolyVec<K>,
) {
    let mut t = Zeroizing::new(zero_vec::<K>());
    matrix_vector_ntt(a_hat, s1_hat, &mut t);
    ntt_inverse_vec(&mut t[..]);
    for (((ti, s2i), t1i), t0i) in t.iter_mut().zip(s2).zip(t1.iter_mut()).zip(t0.iter_mut()) {
        *ti += s2i;
        for ((c, high), low) in ti.0.iter().zip(t1i.0.iter_mut()).zip(t0i.0.iter_mut()) {
            let (r1, r0) = power2round(*c);
            *high = Elem::new(r1);
            *low = Elem::from_i32(r0);
        }
    }
}

/// NTT(t1·2^d) for every polynomial of t1 (FIPS 204, Algorithm 8, line 9),
/// written to `out`.
fn shifted_t1_hat<const K: usize>(t1: &PolyVec<K>, out: &mut PolyVec<K>) {
    for (o, t) in out.iter_mut().zip(t1) {
        for (oc, tc) in o.0.iter_mut().zip(t.0.iter()) {
            // t1 < 2^10, so t1·2^13 < 2^23 but may exceed q − 1.
            *oc = Elem::from_u32(tc.value() << D);
        }
        ntt(o);
    }
}

/// FIPS 204, Algorithm 6 (ML-DSA.KeyGen_internal).
///
/// Fills `public` and `secret` in place (they are fields of the key object
/// being built, see [`PublicKeyState`]) and writes pk (`P::PK_LEN` bytes)
/// and sk (`P::SK_LEN` bytes). Every secret intermediate (the 128-byte
/// expansion of ξ, ρ′, s1, s2, t, t0) is zeroized before returning (FIPS
/// 204, Section 3.6.3; DSA-R10).
pub(crate) fn keygen_internal<P: Params, const K: usize, const L: usize>(
    xi: &[u8; SEED_BYTES],
    public: &mut PublicKeyState<K, L>,
    secret: &mut SecretKeyState<K, L>,
    pk: &mut [u8],
    sk: &mut [u8],
) {
    const { check_dimensions::<P, K, L>() };
    debug_assert!(pk.len() == P::PK_LEN && sk.len() == P::SK_LEN);

    // Line 1: (ρ, ρ′, K) ← H(ξ ‖ IntegerToBytes(k, 1) ‖ IntegerToBytes(ℓ, 1), 128).
    // The parameter bytes give domain separation between parameter sets
    // (FIPS 204, footnote 8; DSA-R21).
    let mut expanded = Zeroizing::new([0u8; 128]);
    h_secret(
        &[xi, &[K.to_le_bytes()[0], L.to_le_bytes()[0]]],
        &mut expanded[..],
    );
    let (rho_bytes, rest) = expanded.split_at(SEED_BYTES);
    let (rho_prime, key) = rest.split_at(64);
    public.rho.copy_from_slice(rho_bytes);
    // DECLASSIFY: ρ is the public seed, the first 32 bytes of pk (FIPS 204,
    // Algorithm 22); ExpandA's rejection sampling may branch on it.
    ct::declassify_bytes(&public.rho);
    secret.key.copy_from_slice(key);

    // Line 3: Â ← ExpandA(ρ).
    expand_a(&public.rho, &mut public.a_hat);
    // Line 4: (s1, s2) ← ExpandS(ρ′).
    let mut s1 = Zeroizing::new(zero_vec::<L>());
    let mut s2 = Zeroizing::new(zero_vec::<K>());
    expand_s::<P, K, L>(rho_prime, &mut s1, &mut s2);

    // Lines 5–6: t ← NTT⁻¹(Â ∘ NTT(s1)) + s2; (t1, t0) ← Power2Round(t).
    secret.s1_hat.clone_from(&s1);
    ntt_vec(&mut secret.s1_hat);
    let mut t1 = zero_vec::<K>();
    let mut t0 = Zeroizing::new(zero_vec::<K>());
    compute_t(&public.a_hat, &secret.s1_hat, &s2, &mut t1, &mut t0);

    // Line 8: pk ← pkEncode(ρ, t1).
    pk_encode(&public.rho, &t1, pk);
    // DECLASSIFY: pk is the public output of key generation (Algorithm 6,
    // line 11).
    ct::declassify_bytes(pk);
    // Line 9: tr ← H(pk, 64).
    h(&[pk], &mut public.tr);
    // Line 10: sk ← skEncode(ρ, K, tr, s1, s2, t0).
    sk_encode::<P, K, L>(&public.rho, &secret.key, &public.tr, &s1, &s2, &t0, sk);

    // Expanded forms for signing and verification.
    secret.s2_hat.clone_from(&s2);
    ntt_vec(&mut secret.s2_hat);
    secret.t0_hat.clone_from(&t0);
    ntt_vec(&mut secret.t0_hat);
    shifted_t1_hat(&t1, &mut public.t1_hat);
}

/// FIPS 204, Algorithm 24 (skEncode).
///
/// Range: s1, s2 coefficients congruent to integers in `[−η, η]`; t0
/// coefficients congruent to integers in `[−2^(d−1) + 1, 2^(d−1)]`.
fn sk_encode<P: Params, const K: usize, const L: usize>(
    rho: &[u8; SEED_BYTES],
    key: &[u8; SEED_BYTES],
    tr: &[u8; TR_BYTES],
    s1: &PolyVec<L>,
    s2: &PolyVec<K>,
    t0: &PolyVec<K>,
    sk: &mut [u8],
) {
    // Line 1: sk ← ρ ‖ K ‖ tr.
    let (head, rest) = sk.split_at_mut(2 * SEED_BYTES + TR_BYTES);
    head[..SEED_BYTES].copy_from_slice(rho);
    head[SEED_BYTES..2 * SEED_BYTES].copy_from_slice(key);
    head[2 * SEED_BYTES..].copy_from_slice(tr);
    let (s_part, t0_part) = rest.split_at_mut((L + K) * P::ETA_POLY_BYTES);
    // Lines 2–7: BitPack(s1[i], η, η), BitPack(s2[i], η, η).
    for (chunk, s) in s_part
        .chunks_exact_mut(P::ETA_POLY_BYTES)
        .zip(s1.iter().chain(s2.iter()))
    {
        bit_pack(s, P::ETA, P::ETA_BITS, chunk);
    }
    // Lines 8–10: BitPack(t0[i], 2^(d−1) − 1, 2^(d−1)).
    for (chunk, t) in t0_part.chunks_exact_mut(32 * T0_BITS).zip(t0.iter()) {
        bit_pack(t, T0_B, T0_BITS, chunk);
    }
}

/// Decodes and validates an expanded private key: FIPS 204, Algorithm 25
/// (skDecode), followed by checks that FIPS 204 leaves to the implementer
/// (Section 7.2: "skDecode should only be run on inputs that come from
/// trusted sources"; requirement DSA-R26).
///
/// The key is accepted only if a correct KeyGen could have produced it from
/// its own ρ, s1 and s2:
///
/// 1. every coefficient of s1 and s2 lies in `[−η, η]` (the raw BitUnpack
///    value is at most 2η);
/// 2. t0 equals the low part of Power2Round(NTT⁻¹(Â ∘ NTT(s1)) + s2) (the
///    t0 encoding itself is always in range: 13 bits cover exactly
///    `[−2^12 + 1, 2^12]`);
/// 3. tr equals H(pkEncode(ρ, t1)) for the t1 of the same computation.
///
/// All checks run to completion and are combined into one bit before
/// anything is disclosed. Fills `public` and `secret` in place (see
/// [`PublicKeyState`]); on success, writes pk (`P::PK_LEN` bytes). On
/// failure `pk` is zero-filled and the caller discards `public` and
/// `secret` (dropping `SecretKeyState` zeroizes it).
pub(crate) fn expanded_key_pair<P: Params, const K: usize, const L: usize>(
    sk: &[u8],
    public: &mut PublicKeyState<K, L>,
    secret: &mut SecretKeyState<K, L>,
    pk: &mut [u8],
) -> Result<(), Error> {
    const { check_dimensions::<P, K, L>() };
    debug_assert!(sk.len() == P::SK_LEN && pk.len() == P::PK_LEN);

    // Line 1: split sk.
    let (rho_bytes, rest) = sk.split_at(SEED_BYTES);
    let (key, rest) = rest.split_at(SEED_BYTES);
    let (tr, rest) = rest.split_at(TR_BYTES);
    let (s1_bytes, rest) = rest.split_at(L * P::ETA_POLY_BYTES);
    let (s2_bytes, t0_bytes) = rest.split_at(K * P::ETA_POLY_BYTES);

    public.rho.copy_from_slice(rho_bytes);
    // DECLASSIFY: ρ is the public seed, part of the public key that this
    // private key belongs to (FIPS 204, Algorithms 22 and 24); ExpandA may
    // branch on it.
    ct::declassify_bytes(&public.rho);
    public.tr.copy_from_slice(tr);
    secret.key.copy_from_slice(key);

    // Lines 2–7, with the range check of item 1.
    let max_raw = 2 * P::ETA;
    let mut s1 = Zeroizing::new(zero_vec::<L>());
    let mut s2 = Zeroizing::new(zero_vec::<K>());
    let mut out_of_range = 0u32;
    for (chunk, s) in s1_bytes.chunks_exact(P::ETA_POLY_BYTES).zip(s1.iter_mut()) {
        out_of_range |= bit_unpack(chunk, P::ETA, P::ETA_BITS, max_raw, s);
    }
    for (chunk, s) in s2_bytes.chunks_exact(P::ETA_POLY_BYTES).zip(s2.iter_mut()) {
        out_of_range |= bit_unpack(chunk, P::ETA, P::ETA_BITS, max_raw, s);
    }
    // Lines 8–10.
    let mut t0 = Zeroizing::new(zero_vec::<K>());
    for (chunk, t) in t0_bytes.chunks_exact(32 * T0_BITS).zip(t0.iter_mut()) {
        out_of_range |= bit_unpack(chunk, T0_B, T0_BITS, (1 << T0_BITS) - 1, t);
    }

    // Items 2 and 3: recompute t1 and t0.
    expand_a(&public.rho, &mut public.a_hat);
    secret.s1_hat.clone_from(&s1);
    ntt_vec(&mut secret.s1_hat);
    let mut t1 = zero_vec::<K>();
    let mut t0_expected = Zeroizing::new(zero_vec::<K>());
    compute_t(
        &public.a_hat,
        &secret.s1_hat,
        &s2,
        &mut t1,
        &mut t0_expected,
    );
    let mut t0_difference = 0u32;
    for (a, b) in t0.iter().zip(t0_expected.iter()) {
        for (x, y) in a.0.iter().zip(b.0.iter()) {
            t0_difference |= x.value() ^ y.value();
        }
    }
    pk_encode(&public.rho, &t1, pk);
    let mut tr_expected = [0u8; TR_BYTES];
    h(&[pk], &mut tr_expected);

    let valid = !choice_from_bit(out_of_range)
        & ct::is_zero_u32(t0_difference)
        & ct::eq_bytes(&tr_expected, &public.tr);
    // DECLASSIFY: whether the imported key is well formed. The caller learns
    // it anyway from the returned error, and a key that fails is not used.
    // The individual checks and the position of a failure are not revealed.
    if !valid.declassify() {
        pk.fill(0);
        return Err(Error::InvalidKey);
    }
    // DECLASSIFY: pk is the public key of the accepted private key.
    ct::declassify_bytes(pk);

    secret.s2_hat.clone_from(&s2);
    ntt_vec(&mut secret.s2_hat);
    secret.t0_hat.clone_from(&t0);
    ntt_vec(&mut secret.t0_hat);
    shifted_t1_hat(&t1, &mut public.t1_hat);
    Ok(())
}

/// FIPS 204, Algorithm 23 (pkDecode) plus the derived values verification
/// needs: tr = H(pk, 64) (Algorithm 8, line 6), Â = ExpandA(ρ) (line 5) and
/// NTT(t1·2^d) (line 9), written to `public` in place (see
/// [`PublicKeyState`]). VARIABLE-TIME on purpose: pk is public.
pub(crate) fn public_key_from_bytes<P: Params, const K: usize, const L: usize>(
    pk: &[u8],
    public: &mut PublicKeyState<K, L>,
) {
    const { check_dimensions::<P, K, L>() };
    debug_assert_eq!(pk.len(), P::PK_LEN);
    let mut t1 = zero_vec::<K>();
    pk_decode(pk, &mut public.rho, &mut t1);
    h(&[pk], &mut public.tr);
    expand_a(&public.rho, &mut public.a_hat);
    shifted_t1_hat(&t1, &mut public.t1_hat);
}

/// Working memory of one signing operation. Every candidate value of the
/// rejection loop lives here, is overwritten by the next attempt, and is
/// zeroized when signing returns (FIPS 204, Section 3.6.3 and Algorithm 7,
/// footnote 10: the results of unsuccessful attempts are destroyed).
struct SignScratch<const K: usize, const L: usize> {
    rho_double_prime: [u8; 64],
    y: PolyVec<L>,
    y_hat: PolyVec<L>,
    w: PolyVec<K>,
    w1: PolyVec<K>,
    z: PolyVec<L>,
    ct0: PolyVec<K>,
    c_hat: Poly,
    product: Poly,
    hint: Hint<K>,
    c_tilde: [u8; 64],
    w1_bytes: [u8; 32 * 6],
}

impl<const K: usize, const L: usize> SignScratch<K, L> {
    /// All-zero working memory. A constant, for the reason given at
    /// [`Poly::ZERO`].
    const ZERO: Self = Self {
        rho_double_prime: [0; 64],
        y: zero_vec(),
        y_hat: zero_vec(),
        w: zero_vec(),
        w1: zero_vec(),
        z: zero_vec(),
        ct0: zero_vec(),
        c_hat: Poly::ZERO,
        product: Poly::ZERO,
        hint: [[0; N]; K],
        c_tilde: [0; 64],
        w1_bytes: [0; 32 * 6],
    };
}

impl<const K: usize, const L: usize> Drop for SignScratch<K, L> {
    fn drop(&mut self) {
        self.rho_double_prime.zeroize();
        self.y.zeroize();
        self.y_hat.zeroize();
        self.w.zeroize();
        self.w1.zeroize();
        self.z.zeroize();
        self.ct0.zeroize();
        self.c_hat.zeroize();
        self.product.zeroize();
        self.hint.zeroize();
        self.c_tilde.zeroize();
        self.w1_bytes.zeroize();
    }
}

/// FIPS 204, Algorithm 7 (ML-DSA.Sign_internal), from line 7 on: the
/// message representative μ is an input (line 6 "may optionally be computed
/// in a different cryptographic module"; external μ per the NIST FAQ of
/// 2025-03-19). Writes the signature (`P::SIG_LEN` bytes) to `sigma`.
///
/// The rejection loop is not bounded (FIPS 204, Appendix C: implementations
/// "should not bound" it; requirement DSA-R27), so the bounded-loop error of
/// DSA-R23 (minimum 821 iterations per the errata of 2026-07-31) does not
/// arise. Each attempt computes every
/// norm check over all coefficients; only the combined outcome of line 23
/// and the combined outcome of line 28 are disclosed (see the DECLASSIFY
/// comments). A rejected candidate never leaves this function: it is
/// overwritten by the next attempt and zeroized on return.
pub(crate) fn sign<P: Params, const K: usize, const L: usize>(
    public: &PublicKeyState<K, L>,
    secret: &SecretKeyState<K, L>,
    mu: &[u8; TR_BYTES],
    rnd: &[u8; SEED_BYTES],
    sigma: &mut [u8],
) {
    const { check_dimensions::<P, K, L>() };
    debug_assert_eq!(sigma.len(), P::SIG_LEN);

    let mut s = SignScratch::<K, L>::ZERO;
    // Line 7: ρ″ ← H(K ‖ rnd ‖ μ, 64).
    rho_double_prime(&secret.key, rnd, mu, &mut s.rho_double_prime);
    // Line 8: κ ← 0 (kept modulo 2^16, see `expand_mask`).
    let mut kappa: u16 = 0;
    let l_step = u16::from_le_bytes([L.to_le_bytes()[0], 0]);
    let ctilde_len = P::CTILDE_LEN;

    // Lines 10–32.
    loop {
        // Line 11: y ← ExpandMask(ρ″, κ).
        expand_mask::<P, L>(&s.rho_double_prime, kappa, &mut s.y);
        // Line 12: w ← NTT⁻¹(Â ∘ NTT(y)).
        s.y_hat.clone_from(&s.y);
        ntt_vec(&mut s.y_hat);
        matrix_vector_ntt(&public.a_hat, &s.y_hat, &mut s.w);
        ntt_inverse_vec(&mut s.w);
        // Line 13: w1 ← HighBits(w).
        for (w1i, wi) in s.w1.iter_mut().zip(s.w.iter()) {
            for (a, b) in w1i.0.iter_mut().zip(wi.0.iter()) {
                *a = Elem::new(high_bits::<P>(*b));
            }
        }
        // Line 15: c̃ ← H(μ ‖ w1Encode(w1), λ/4).
        let w1_bytes = &mut s.w1_bytes[..P::W1_POLY_BYTES];
        let w1 = &s.w1;
        commitment_hash::<P>(
            mu,
            |xof| {
                for poly in w1 {
                    w1_encode_poly::<P>(poly, w1_bytes);
                    xof.absorb(w1_bytes);
                }
            },
            &mut s.c_tilde[..ctilde_len],
        );
        // Lines 16–17: c ← SampleInBall(c̃); ĉ ← NTT(c).
        //
        // DECLASSIFY: c̃, including the c̃ of attempts that are later
        // rejected. SampleInBall's running time and write addresses depend on
        // it. c̃ is an output of H, modelled as a random oracle, so it reveals
        // nothing about the key; the designers make this argument for rejected
        // challenges too (CRYSTALS-Dilithium Round 3 specification, Section
        // 5.5, and the declassification of challenge bytes in mldsa-native's
        // sign.c). The c̃ of the accepted attempt is part of the signature.
        ct::declassify_bytes(&s.c_tilde[..ctilde_len]);
        sample_in_ball::<P>(&s.c_tilde[..ctilde_len], &mut s.c_hat);
        ntt(&mut s.c_hat);
        // Lines 18 and 20: z ← y + NTT⁻¹(ĉ ∘ ŝ1).
        for ((zi, yi), s1i) in s.z.iter_mut().zip(s.y.iter()).zip(secret.s1_hat.iter()) {
            Poly::multiply_ntt(&s.c_hat, s1i, zi);
            ntt_inverse(zi);
            *zi += yi;
        }
        // Lines 19 and 21: w ← w − NTT⁻¹(ĉ ∘ ŝ2), so that r0 = LowBits(w).
        for (wi, s2i) in s.w.iter_mut().zip(secret.s2_hat.iter()) {
            Poly::multiply_ntt(&s.c_hat, s2i, &mut s.product);
            ntt_inverse(&mut s.product);
            *wi -= &s.product;
        }
        // Line 23: ‖z‖∞ ≥ γ1 − β or ‖r0‖∞ ≥ γ2 − β. Both checks visit every
        // coefficient; r0 = LowBits(w − cs2) is formed one coefficient at a
        // time and folded into the check.
        let z_rejected = norm_at_least(&s.z, P::GAMMA1 - P::BETA);
        let r0_rejected = low_bits_norm_at_least::<P, K>(&s.w, P::GAMMA2 - P::BETA);
        #[cfg(test)]
        coverage::record_line_23(z_rejected, r0_rejected);
        let rejected = z_rejected | r0_rejected;
        // DECLASSIFY: the outcome of the validity check of line 23, as one
        // bit; which norm failed, and at which coefficient, stays secret. The
        // designers allow revealing that a candidate was rejected, and even
        // which coefficient of a rejected z caused it, because the rejected
        // candidate is discarded (CRYSTALS-Dilithium Round 3 specification,
        // Section 5.5; mldsa-native declassifies its z check likewise). The
        // r0 result is revealed only through this OR, so it is never learnt
        // for an attempt whose z is rejected (mldsa-native reveals r0 and
        // hint results only after z is accepted, citing Kiltz-Lyubashevsky-
        // Schaffner 2018, Lemma 4.3). FIPS 204 itself discloses the number of
        // iterations through running time in every unmasked implementation.
        if !rejected.declassify() {
            // Line 25: ⟨⟨ct0⟩⟩ ← NTT⁻¹(ĉ ∘ t̂0).
            for (ct0i, t0i) in s.ct0.iter_mut().zip(secret.t0_hat.iter()) {
                Poly::multiply_ntt(&s.c_hat, t0i, ct0i);
                ntt_inverse(ct0i);
            }
            // Line 26: h ← MakeHint(−ct0, w − cs2 + ct0).
            let mut ones = 0u32;
            for ((hi, wi), ct0i) in s.hint.iter_mut().zip(s.w.iter()).zip(s.ct0.iter()) {
                for ((bit, w_minus_cs2), ct0c) in hi.iter_mut().zip(wi.0.iter()).zip(ct0i.0.iter())
                {
                    let hint = make_hint::<P>(-*ct0c, *w_minus_cs2 + *ct0c);
                    ones += hint;
                    *bit = hint.to_le_bytes()[0];
                }
            }
            // Line 28: ‖ct0‖∞ ≥ γ2 or more than ω ones in h.
            let ct0_rejected = norm_at_least(&s.ct0, P::GAMMA2);
            // ω ≤ 80 < 256.
            let omega = u32::from(P::OMEGA.to_le_bytes()[0]);
            let hint_rejected = ct::gt_u32(ones, omega);
            #[cfg(test)]
            coverage::record_line_28(ct0_rejected, hint_rejected);
            let rejected = ct0_rejected | hint_rejected;
            // DECLASSIFY: the outcome of the check of line 28, as one bit,
            // disclosed only for attempts that passed line 23 (same sources as
            // above: mldsa-native reveals these results only after z is
            // accepted). Which of the two checks failed stays secret.
            if !rejected.declassify() {
                // DECLASSIFY: the hint of the accepted attempt is part of the
                // signature (Algorithm 7, line 33); HintBitPack branches on
                // its bits.
                for hi in &s.hint {
                    ct::declassify_bytes(hi);
                }
                // Line 33: σ ← sigEncode(c̃, z mod± q, h).
                sig_encode::<P, K, L>(&s.c_tilde[..ctilde_len], &s.z, &s.hint, sigma);
                // DECLASSIFY: σ is the output of Algorithm 7.
                ct::declassify_bytes(sigma);
                return;
            }
        }
        // Line 31: κ ← κ + ℓ.
        kappa = kappa.wrapping_add(l_step);
    }
}

/// `‖LowBits(w)‖∞ ≥ bound`, visiting every coefficient (FIPS 204,
/// Algorithm 7, lines 21 and 23). Range: `1 ≤ bound ≤ γ2`.
fn low_bits_norm_at_least<P: Params, const K: usize>(w: &PolyVec<K>, bound: u32) -> Choice {
    let mut any = 0u32;
    for p in w {
        for c in &p.0 {
            any |= low_bits_at_least_bit::<P>(*c, bound);
        }
    }
    choice_from_bit(any)
}

/// Working memory of one verification, zeroized on drop: FIPS 204, Section
/// 3.6.3 notes that verification intermediates can be sensitive when
/// signatures are bearer tokens or messages are confidential.
struct VerifyScratch<const K: usize, const L: usize> {
    z: PolyVec<L>,
    w: PolyVec<K>,
    w1: PolyVec<K>,
    c_hat: Poly,
    product: Poly,
    c_tilde: [u8; 64],
    w1_bytes: [u8; 32 * 6],
}

impl<const K: usize, const L: usize> VerifyScratch<K, L> {
    /// All-zero working memory. A constant, for the reason given at
    /// [`Poly::ZERO`].
    const ZERO: Self = Self {
        z: zero_vec(),
        w: zero_vec(),
        w1: zero_vec(),
        c_hat: Poly::ZERO,
        product: Poly::ZERO,
        c_tilde: [0; 64],
        w1_bytes: [0; 32 * 6],
    };
}

impl<const K: usize, const L: usize> Drop for VerifyScratch<K, L> {
    fn drop(&mut self) {
        self.z.zeroize();
        self.w.zeroize();
        self.w1.zeroize();
        self.c_hat.zeroize();
        self.product.zeroize();
        self.c_tilde.zeroize();
        self.w1_bytes.zeroize();
    }
}

/// FIPS 204, Algorithm 8 (ML-DSA.Verify_internal), from line 8 on, with
/// the message representative μ as input. `sigma` must have the exact
/// signature length (the callers check it: DSA-R09).
///
/// VARIABLE-TIME: verification handles only public data (pk, μ, σ). The
/// final comparison of c̃ nevertheless reads all λ/4 bytes. Accepts only
/// if `‖z‖∞ < γ1 − β` and `c̃ = c̃′`, and rejects a malformed hint (DSA-R24,
/// DSA-R25).
pub(crate) fn verify<P: Params, const K: usize, const L: usize>(
    public: &PublicKeyState<K, L>,
    mu: &[u8; TR_BYTES],
    sigma: &[u8],
) -> bool {
    const { check_dimensions::<P, K, L>() };
    if sigma.len() != P::SIG_LEN {
        return false;
    }
    let mut s = VerifyScratch::<K, L>::ZERO;
    // Lines 2–4: (c̃, z, h) ← sigDecode(σ); return false if h = ⊥.
    let Some((c_tilde, hint)) = sig_decode::<P, K, L>(sigma, &mut s.z) else {
        return false;
    };
    // Line 13, first condition: ‖z‖∞ < γ1 − β.
    let z_valid = !norm_at_least(&s.z, P::GAMMA1 - P::BETA);
    // Line 8: c ← SampleInBall(c̃).
    sample_in_ball::<P>(c_tilde, &mut s.c_hat);
    ntt(&mut s.c_hat);
    // Line 9: w′Approx ← NTT⁻¹(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1·2^d)).
    ntt_vec(&mut s.z);
    matrix_vector_ntt(&public.a_hat, &s.z, &mut s.w);
    for (wi, t1i) in s.w.iter_mut().zip(public.t1_hat.iter()) {
        Poly::multiply_ntt(&s.c_hat, t1i, &mut s.product);
        *wi -= &s.product;
    }
    ntt_inverse_vec(&mut s.w);
    // Line 10: w′1 ← UseHint(h, w′Approx).
    for ((w1i, wi), hi) in s.w1.iter_mut().zip(s.w.iter()).zip(hint.iter()) {
        for ((a, b), bit) in w1i.0.iter_mut().zip(wi.0.iter()).zip(hi.iter()) {
            *a = Elem::new(use_hint::<P>(u32::from(*bit), *b));
        }
    }
    // Line 12: c̃′ ← H(μ ‖ w1Encode(w′1), λ/4).
    let ctilde_len = P::CTILDE_LEN;
    let w1_bytes = &mut s.w1_bytes[..P::W1_POLY_BYTES];
    let w1 = &s.w1;
    commitment_hash::<P>(
        mu,
        |xof| {
            for poly in w1 {
                w1_encode_poly::<P>(poly, w1_bytes);
                xof.absorb(w1_bytes);
            }
        },
        &mut s.c_tilde[..ctilde_len],
    );
    // Line 13: ‖z‖∞ < γ1 − β and c̃ = c̃′, comparing every byte of c̃.
    let valid = z_valid & ct::eq_bytes(c_tilde, &s.c_tilde[..ctilde_len]);
    // DECLASSIFY: the verification result is the output of Algorithm 8.
    valid.declassify()
}

/// Rejection-path counters for the signing loop, compiled into unit-test
/// builds only (they are not part of the library).
#[cfg(test)]
pub(crate) mod coverage {
    use std::cell::Cell;

    use latticegate_ct::Choice;

    /// Counts of attempts rejected by each condition of Algorithm 7:
    /// `[z norm, r0 norm, ct0 norm, hint weight]`. One attempt can count
    /// under two conditions of the same line.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Counts {
        pub(crate) z: u64,
        pub(crate) r0: u64,
        pub(crate) ct0: u64,
        pub(crate) hint: u64,
    }

    std::thread_local! {
        static COUNTS: Cell<Counts> = const { Cell::new(Counts { z: 0, r0: 0, ct0: 0, hint: 0 }) };
    }

    pub(crate) fn record_line_23(z: Choice, r0: Choice) {
        // DECLASSIFY (unit-test builds only): test instrumentation that
        // counts which condition rejected; it is not compiled into the
        // library.
        let (z, r0) = (z.declassify(), r0.declassify());
        COUNTS.with(|c| {
            let mut v = c.get();
            v.z += u64::from(z);
            v.r0 += u64::from(r0);
            c.set(v);
        });
    }

    pub(crate) fn record_line_28(ct0: Choice, hint: Choice) {
        // DECLASSIFY (unit-test builds only): see `record_line_23`.
        let (ct0, hint) = (ct0.declassify(), hint.declassify());
        COUNTS.with(|c| {
            let mut v = c.get();
            v.ct0 += u64::from(ct0);
            v.hint += u64::from(hint);
            c.set(v);
        });
    }

    /// Returns the counts of this thread and resets them.
    pub(crate) fn take() -> Counts {
        COUNTS.with(|c| c.replace(Counts::default()))
    }
}
