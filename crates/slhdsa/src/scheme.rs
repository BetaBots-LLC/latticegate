//! The internal functions of SLH-DSA (FIPS 205, Section 9): key generation
//! from given seeds, signing with given randomness, and verification
//! (Algorithms 18–20), plus the private-key check of Section 3.1.
//!
//! What is secret: SK.seed, SK.prf, opt_rand, and everything derived from
//! them before it is published. What is public, and why, is stated at each
//! `DECLASSIFY:` site: PK.seed and PK.root (the public key), the randomizer
//! R (the first n bytes of the signature), and the FORS public key and the
//! XMSS roots (recomputed by every verifier from the signature). The message
//! digest, and the tree, leaf and FORS indices taken from it, are functions
//! of R, the public key and the message only, so they are public as well.

use zeroize::Zeroize;

use crate::address::{Address, AddressType};
use crate::params::{MAX_N, Params};
use crate::{fors, hash, xmss};

/// The largest m of any parameter set (SLH-DSA-SHAKE-256f).
const MAX_M: usize = 49;

/// An SLH-DSA private key SK = (SK.seed, SK.prf, PK.seed, PK.root)
/// (FIPS 205, Figure 15). Zeroized on drop.
pub(crate) struct KeyPair<const N: usize> {
    /// SK.seed: the seed of every WOTS+ and FORS secret value.
    pub(crate) sk_seed: [u8; N],
    /// SK.prf: the key of PRF_msg.
    pub(crate) sk_prf: [u8; N],
    /// PK.seed: the public seed.
    pub(crate) pk_seed: [u8; N],
    /// PK.root: the root of the top XMSS tree.
    pub(crate) pk_root: [u8; N],
}

impl<const N: usize> KeyPair<N> {
    /// A key with every byte zero, to be filled in place.
    pub(crate) const ZERO: Self = Self {
        sk_seed: [0; N],
        sk_prf: [0; N],
        pk_seed: [0; N],
        pk_root: [0; N],
    };
}

impl<const N: usize> Drop for KeyPair<N> {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
        self.pk_seed.zeroize();
        self.pk_root.zeroize();
    }
}

/// Algorithm 18, lines 1–3: PK.root ← xmss_node(SK.seed, 0, h′, PK.seed,
/// ADRS) for the top layer d − 1, written to `pk_root`.
fn compute_root<P: Params, const N: usize>(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    pk_root: &mut [u8; N],
) {
    const { assert!(N == P::N && N <= MAX_N) };
    // Lines 1–2.
    let mut adrs = Address::new();
    adrs.set_layer_address(u32::try_from(P::D - 1).unwrap_or(u32::MAX));
    // Line 3.
    let height = u32::try_from(P::HP).unwrap_or(u32::MAX);
    xmss::node::<P, N>(sk_seed, 0, height, pk_seed, &mut adrs, pk_root);
}

/// Algorithm 18, slh_keygen_internal(SK.seed, SK.prf, PK.seed): fills `key`
/// from the three n-byte values of `seed` (SK.seed ‖ SK.prf ‖ PK.seed, in
/// the order of the algorithm's arguments and of Figure 15).
pub(crate) fn keygen_internal<P: Params, const N: usize>(seed: &[u8], key: &mut KeyPair<N>) {
    debug_assert_eq!(seed.len(), P::SEED_LEN);
    key.sk_seed.copy_from_slice(&seed[..N]);
    key.sk_prf.copy_from_slice(&seed[N..2 * N]);
    key.pk_seed.copy_from_slice(&seed[2 * N..3 * N]);
    // DECLASSIFY: PK.seed is the first half of the public key (Figure 16).
    latticegate_ct::declassify_bytes(&key.pk_seed);
    compute_root::<P, N>(&key.sk_seed, &key.pk_seed, &mut key.pk_root);
    // DECLASSIFY: PK.root is the second half of the public key, the output
    // of key generation (Algorithm 18, line 4).
    latticegate_ct::declassify_bytes(&key.pk_root);
}

/// The private-key check of FIPS 205, Section 3.1 ("Key checks"): fills
/// `key` from a 4n-byte private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root
/// and returns whether PK.root recomputed from SK.seed and PK.seed equals
/// the PK.root it holds. On `false` the caller discards `key`.
pub(crate) fn import_private_key<P: Params, const N: usize>(
    bytes: &[u8],
    key: &mut KeyPair<N>,
) -> bool {
    debug_assert_eq!(bytes.len(), P::SK_LEN);
    key.sk_seed.copy_from_slice(&bytes[..N]);
    key.sk_prf.copy_from_slice(&bytes[N..2 * N]);
    key.pk_seed.copy_from_slice(&bytes[2 * N..3 * N]);
    key.pk_root.copy_from_slice(&bytes[3 * N..4 * N]);
    // DECLASSIFY: PK.seed is part of the public key that this private key
    // claims (Figure 15). If the check below fails, the key is discarded.
    latticegate_ct::declassify_bytes(&key.pk_seed);
    let mut recomputed = [0u8; N];
    compute_root::<P, N>(&key.sk_seed, &key.pk_seed, &mut recomputed);
    let equal = latticegate_ct::eq_bytes(&recomputed, &key.pk_root);
    recomputed.zeroize();
    // DECLASSIFY: whether the imported key is consistent. The caller learns
    // it anyway from the returned error, and a key that fails is not used.
    // Which byte differs is not revealed.
    let consistent = equal.declassify();
    if consistent {
        // DECLASSIFY: PK.root of an accepted key is its public key.
        latticegate_ct::declassify_bytes(&key.pk_root);
    }
    consistent
}

/// Splits the digest (Algorithm 19, lines 6–10; Algorithm 20, lines 9–13)
/// into md, idx_tree and idx_leaf.
fn split_digest<P: Params>(digest: &[u8]) -> (&[u8], u64, u32) {
    // Line 6 (Algorithm 20, line 9): md, the first ⌈k · a / 8⌉ bytes.
    let (md, rest) = digest.split_at(P::MD_LEN);
    // Lines 7 and 9: idx_tree ← toInt(next ⌈(h − h/d)/8⌉ bytes) mod 2^(h − h/d).
    let (tree_bytes, rest) = rest.split_at(P::TREE_IDX_LEN);
    let mut tree = 0u64;
    for &byte in tree_bytes {
        tree = (tree << 8) | u64::from(byte);
    }
    let idx_tree = tree & (u64::MAX >> (64 - P::TREE_BITS));
    // Lines 8 and 10: idx_leaf ← toInt(next ⌈h/8d⌉ bytes) mod 2^(h/d).
    let mut leaf = 0u32;
    for &byte in &rest[..P::LEAF_IDX_LEN] {
        leaf = (leaf << 8) | u32::from(byte);
    }
    let idx_leaf = leaf & ((1u32 << P::HP) - 1);
    (md, idx_tree, idx_leaf)
}

/// Algorithm 19, slh_sign_internal(M, SK, addrnd), with M given as the
/// parts of M′ and opt_rand already chosen (line 2: addrnd for the hedged
/// variant, PK.seed for the deterministic one). Writes the signature to
/// `signature` (SIG_LEN bytes).
pub(crate) fn sign_internal<P: Params, const N: usize>(
    message: &[&[u8]],
    key: &KeyPair<N>,
    opt_rand: &[u8; N],
    signature: &mut [u8],
) {
    const { assert!(N == P::N && N <= MAX_N) };
    debug_assert_eq!(signature.len(), P::SIG_LEN);
    let (r, rest) = signature.split_at_mut(N);
    let (sig_fors, sig_ht) = rest.split_at_mut(P::FORS_SIG_LEN);
    let r: &mut [u8; N] = r.try_into().expect("n bytes");
    // Lines 3–4: R ← PRF_msg(SK.prf, opt_rand, M); SIG ← R.
    hash::prf_msg(&key.sk_prf, opt_rand, message, r);
    // DECLASSIFY: R is the first n bytes of the signature (Figure 17); it
    // selects, through H_msg, which FORS key signs, and every verifier
    // reads it (Algorithm 20, line 5).
    latticegate_ct::declassify_bytes(r);
    // Line 5.
    let mut digest = [0u8; MAX_M];
    let digest = &mut digest[..P::M];
    hash::h_msg(r, &key.pk_seed, &key.pk_root, message, digest);
    // Lines 6–10.
    let (md, idx_tree, idx_leaf) = split_digest::<P>(digest);
    // Lines 11–13.
    let mut adrs = Address::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(AddressType::ForsTree);
    adrs.set_key_pair_address(idx_leaf);
    // Lines 14–15.
    fors::sign::<P, N>(md, &key.sk_seed, &key.pk_seed, &mut adrs, sig_fors);
    // Line 16.
    let mut pk_fors = [0u8; N];
    fors::pk_from_sig::<P, N>(sig_fors, md, &key.pk_seed, &mut adrs, &mut pk_fors);
    // DECLASSIFY: the FORS public key is what a verifier computes from R,
    // the FORS signature and the message (Algorithm 20, line 17). Its
    // base-w digits are the chain lengths of the layer-0 WOTS+ signature.
    latticegate_ct::declassify_bytes(&pk_fors);
    // Lines 17–18.
    xmss::ht_sign::<P, N>(
        &pk_fors,
        &key.sk_seed,
        &key.pk_seed,
        idx_tree,
        idx_leaf,
        sig_ht,
    );
    // DECLASSIFY: the finished signature is the output of signing.
    latticegate_ct::declassify_bytes(signature);
    digest.zeroize();
    pk_fors.zeroize();
}

/// Algorithm 20, slh_verify_internal(M, SIG, PK), with M given as the
/// parts of M′. Public data only; returns false for a signature of the
/// wrong length (line 1) and never panics.
pub(crate) fn verify_internal<P: Params, const N: usize>(
    message: &[&[u8]],
    signature: &[u8],
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
) -> bool {
    const { assert!(N == P::N && N <= MAX_N) };
    // Lines 1–3.
    if signature.len() != P::SIG_LEN {
        return false;
    }
    // Lines 5–7.
    let (r, rest) = signature.split_at(N);
    let (sig_fors, sig_ht) = rest.split_at(P::FORS_SIG_LEN);
    let Ok(r) = <&[u8; N]>::try_from(r) else {
        return false;
    };
    // Line 8.
    let mut digest = [0u8; MAX_M];
    let digest = &mut digest[..P::M];
    hash::h_msg(r, pk_seed, pk_root, message, digest);
    // Lines 9–13.
    let (md, idx_tree, idx_leaf) = split_digest::<P>(digest);
    // Lines 4, 14–16.
    let mut adrs = Address::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(AddressType::ForsTree);
    adrs.set_key_pair_address(idx_leaf);
    // Line 17.
    let mut pk_fors = [0u8; N];
    fors::pk_from_sig::<P, N>(sig_fors, md, pk_seed, &mut adrs, &mut pk_fors);
    // Line 18.
    let accepted = xmss::ht_verify::<P, N>(&pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root);
    // FIPS 205, Section 3.1: intermediate values of verification may be
    // sensitive (bearer tokens, confidential messages) and are destroyed.
    digest.zeroize();
    pk_fors.zeroize();
    accepted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{Shake128f, Shake256f};

    /// idx_tree and idx_leaf take exactly h − h′ and h′ bits, from the bytes
    /// after md, big-endian (Algorithm 19, lines 7–10).
    #[test]
    fn digest_split() {
        // SLH-DSA-SHAKE-256f: md 40 bytes, idx_tree 8 bytes (64 bits, no
        // reduction), idx_leaf 1 byte mod 2^4.
        let mut digest = [0u8; 49];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::try_from(i).unwrap();
        }
        let (md, tree, leaf) = split_digest::<Shake256f>(&digest);
        assert_eq!(md, &digest[..40]);
        assert_eq!(tree, 0x2829_2a2b_2c2d_2e2f);
        assert_eq!(leaf, 0x30 & 0xf);
        // SLH-DSA-SHAKE-128f: md 25 bytes, idx_tree 8 bytes mod 2^63,
        // idx_leaf 1 byte mod 2^3.
        let digest = [0xffu8; 34];
        let (md, tree, leaf) = split_digest::<Shake128f>(&digest);
        assert_eq!(md.len(), 25);
        assert_eq!(tree, u64::MAX >> 1);
        assert_eq!(leaf, 7);
    }
}
