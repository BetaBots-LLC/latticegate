//! FORS, the few-time signature scheme that signs the message digest (FIPS
//! 205, Section 8).
//!
//! The k indices that select the revealed secret values come from the
//! message digest, which is H_msg of the public randomizer R, the public
//! key and the message: they are public, and a verifier reads them from the
//! same digest. The secret values themselves are PRF outputs of SK.seed.

use zeroize::Zeroize;

use crate::address::{Address, AddressType};
use crate::hash::{self, Compressor};
use crate::params::Params;
use crate::wots::base_2b;

/// The largest k of any parameter set (SLH-DSA-SHAKE-256f).
const MAX_K: usize = 35;

/// Algorithm 14, fors_skGen(SK.seed, PK.seed, ADRS, idx): the FORS secret
/// value with index `idx`, written to `out`. `adrs` has type FORS_TREE.
pub(crate) fn sk_gen<const N: usize>(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Address,
    idx: u32,
    out: &mut [u8; N],
) {
    // Lines 1–3.
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::ForsPrf);
    // Line 4.
    sk_adrs.set_tree_index(idx);
    // Line 5.
    hash::prf(pk_seed, sk_seed, &sk_adrs, out);
}

/// Algorithm 15, fors_node(SK.seed, i, z, PK.seed, ADRS): the node at
/// height `z` and index `i` of the FORS trees of the key pair that `adrs`
/// addresses (type FORS_TREE), written to `out`. Requires z ≤ a and
/// i < k · 2^(a − z).
pub(crate) fn node<P: Params, const N: usize>(
    sk_seed: &[u8; N],
    i: u32,
    z: u32,
    pk_seed: &[u8; N],
    adrs: &mut Address,
    out: &mut [u8; N],
) {
    debug_assert!(z as usize <= P::A && (i as usize) < (P::K << (P::A - z as usize)));
    if z == 0 {
        // Lines 2–5.
        let mut sk = [0u8; N];
        sk_gen(sk_seed, pk_seed, adrs, i, &mut sk);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        *out = sk;
        hash::f(pk_seed, adrs, out);
        sk.zeroize();
    } else {
        // Lines 7–8.
        let mut left = [0u8; N];
        let mut right = [0u8; N];
        node::<P, N>(sk_seed, 2 * i, z - 1, pk_seed, adrs, &mut left);
        node::<P, N>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs, &mut right);
        // Lines 9–11.
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hash::h(pk_seed, adrs, &left, &right, out);
        left.zeroize();
        right.zeroize();
    }
}

/// The k a-bit indices of `md` (Algorithm 16, line 2; Algorithm 17, line 1).
fn indices<P: Params>(md: &[u8], out: &mut [u32; MAX_K]) {
    base_2b(md, P::A, &mut out[..P::K]);
}

/// i · 2^(a − j) + s, the index of a node at height j of FORS tree i, as a
/// 32-bit ADRS word (Algorithm 16, line 7). Fits: k · 2^a < 2^19.
fn tree_offset(i: usize, shift: usize) -> u32 {
    u32::try_from(i << shift).unwrap_or(u32::MAX)
}

/// Algorithm 16, fors_sign(md, SK.seed, PK.seed, ADRS): the FORS signature
/// of the ⌈k · a / 8⌉-byte digest `md`, written to `signature`
/// (k · (1 + a) · n bytes).
pub(crate) fn sign<P: Params, const N: usize>(
    md: &[u8],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &mut Address,
    signature: &mut [u8],
) {
    debug_assert_eq!(signature.len(), P::FORS_SIG_LEN);
    // Line 2.
    let mut index = [0u32; MAX_K];
    indices::<P>(md, &mut index);
    // Line 3.
    for (i, (tree, &leaf)) in signature
        .chunks_exact_mut((1 + P::A) * N)
        .zip(&index)
        .enumerate()
    {
        let (secret, auth) = tree.split_at_mut(N);
        let secret: &mut [u8; N] = secret.try_into().expect("n bytes");
        // Line 4: the revealed secret value of tree i.
        sk_gen(sk_seed, pk_seed, adrs, tree_offset(i, P::A) + leaf, secret);
        // Lines 5–8: its authentication path.
        for (j, auth_node) in (0u32..).zip(auth.chunks_exact_mut(N)) {
            let auth_node: &mut [u8; N] = auth_node.try_into().expect("chunks of n bytes");
            let s = (leaf >> j) ^ 1;
            let offset = tree_offset(i, P::A - j as usize);
            node::<P, N>(sk_seed, offset + s, j, pk_seed, adrs, auth_node);
        }
    }
}

/// Algorithm 17, fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS): the FORS
/// public key that `signature` (k · (1 + a) · n bytes) on the digest `md`
/// implies, written to `out`.
pub(crate) fn pk_from_sig<P: Params, const N: usize>(
    signature: &[u8],
    md: &[u8],
    pk_seed: &[u8; N],
    adrs: &mut Address,
    out: &mut [u8; N],
) {
    debug_assert_eq!(signature.len(), P::FORS_SIG_LEN);
    // Line 1.
    let mut index = [0u32; MAX_K];
    indices::<P>(md, &mut index);
    // Lines 21–23: forspkADRS depends only on the layer, tree and key pair
    // addresses, which the loop does not change, so it is formed first and
    // T_k absorbs each root as soon as it is computed.
    let pk_adrs = adrs.with_type_keeping_key_pair(AddressType::ForsRoots);
    let mut compressor = Compressor::new(pk_seed, &pk_adrs);
    let mut node = [0u8; N];
    let mut parent = [0u8; N];
    // Line 2.
    for (i, (tree, &leaf)) in signature
        .chunks_exact((1 + P::A) * N)
        .zip(&index)
        .enumerate()
    {
        let (secret, auth) = tree.split_at(N);
        // Lines 3–6: the leaf.
        node.copy_from_slice(secret);
        adrs.set_tree_height(0);
        adrs.set_tree_index(tree_offset(i, P::A) + leaf);
        hash::f(pk_seed, adrs, &mut node);
        // Lines 7–18: the root of tree i.
        for (j, auth_node) in (0u32..).zip(auth.chunks_exact(N)) {
            let auth_node: &[u8; N] = auth_node.try_into().expect("chunks of n bytes");
            adrs.set_tree_height(j + 1);
            if (leaf >> j) & 1 == 0 {
                adrs.set_tree_index(adrs.tree_index() >> 1);
                hash::h(pk_seed, adrs, &node, auth_node, &mut parent);
            } else {
                adrs.set_tree_index((adrs.tree_index() - 1) >> 1);
                hash::h(pk_seed, adrs, auth_node, &node, &mut parent);
            }
            node = parent;
        }
        // Line 19.
        compressor.absorb(&node);
    }
    node.zeroize();
    parent.zeroize();
    // Line 24.
    compressor.finish(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Shake128f;

    /// The FORS public key recomputed from a signature equals T_k of the
    /// tree roots that fors_node computes, for several digests.
    #[test]
    fn signature_reproduces_the_public_key() {
        type P = Shake128f;
        let sk_seed = [1u8; 16];
        let pk_seed = [2u8; 16];
        let mut adrs = Address::new();
        adrs.set_tree_address(12345);
        adrs.set_type_and_clear(AddressType::ForsTree);
        adrs.set_key_pair_address(5);
        // The public key from the definition: T_k over the k roots.
        let pk_adrs = adrs.with_type_keeping_key_pair(AddressType::ForsRoots);
        let mut compressor = Compressor::new(&pk_seed, &pk_adrs);
        for i in 0..P::K {
            let mut root = [0u8; 16];
            let mut copy = adrs;
            let i = u32::try_from(i).unwrap();
            node::<P, 16>(&sk_seed, i, 6, &pk_seed, &mut copy, &mut root);
            compressor.absorb(&root);
        }
        let mut expected = [0u8; 16];
        compressor.finish(&mut expected);
        for fill in [0u8, 0x81, 0xff] {
            let md = [fill; 25];
            let mut signature = [0u8; 33 * 7 * 16];
            let mut copy = adrs;
            sign::<P, 16>(&md, &sk_seed, &pk_seed, &mut copy, &mut signature);
            let mut pk = [0u8; 16];
            let mut copy = adrs;
            pk_from_sig::<P, 16>(&signature, &md, &pk_seed, &mut copy, &mut pk);
            assert_eq!(pk, expected, "md filled with {fill:#x}");
        }
    }
}
