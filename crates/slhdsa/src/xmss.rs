//! XMSS, the Merkle trees of WOTS+ keys (FIPS 205, Section 6), and the
//! hypertree built from them (Section 7).
//!
//! Every loop bound, recursion and address here is a function of public
//! values only: the tree and leaf indices (from the message digest, which
//! the signature reveals) and the parameter set. The secret seed reaches
//! only PRF inputs, and its derived values only hash inputs.

use zeroize::Zeroize;

use crate::address::{Address, AddressType};
use crate::hash;
use crate::params::Params;
use crate::wots;

/// Algorithm 9, xmss_node(SK.seed, i, z, PK.seed, ADRS): the node at height
/// `z` and index `i` of the XMSS tree that `adrs` addresses (layer and tree
/// address), written to `out`. Requires z ≤ h′ and i < 2^(h′ − z).
pub(crate) fn node<P: Params, const N: usize>(
    sk_seed: &[u8; N],
    i: u32,
    z: u32,
    pk_seed: &[u8; N],
    adrs: &mut Address,
    out: &mut [u8; N],
) {
    debug_assert!(z as usize <= P::HP && (i as usize) < (1 << (P::HP - z as usize)));
    if z == 0 {
        // Lines 2–4.
        adrs.set_type_and_clear(AddressType::WotsHash);
        adrs.set_key_pair_address(i);
        wots::pk_gen::<P, N>(sk_seed, pk_seed, adrs, out);
    } else {
        // Lines 6–7.
        let mut left = [0u8; N];
        let mut right = [0u8; N];
        node::<P, N>(sk_seed, 2 * i, z - 1, pk_seed, adrs, &mut left);
        node::<P, N>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs, &mut right);
        // Lines 8–11.
        adrs.set_type_and_clear(AddressType::Tree);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hash::h(pk_seed, adrs, &left, &right, out);
        left.zeroize();
        right.zeroize();
    }
}

/// Algorithm 10, xmss_sign(M, SK.seed, idx, PK.seed, ADRS): the XMSS
/// signature SIG_XMSS = sig ‖ AUTH of the n-byte message `m` with WOTS+ key
/// `idx`, written to `signature` ((len + h′) · n bytes).
pub(crate) fn sign<P: Params, const N: usize>(
    m: &[u8; N],
    sk_seed: &[u8; N],
    idx: u32,
    pk_seed: &[u8; N],
    adrs: &mut Address,
    signature: &mut [u8],
) {
    debug_assert_eq!(signature.len(), P::XMSS_SIG_LEN);
    let (wots_signature, auth) = signature.split_at_mut(P::WOTS_SIG_LEN);
    // Lines 1–4: the authentication path.
    for (j, auth_node) in (0u32..).zip(auth.chunks_exact_mut(N)) {
        let auth_node: &mut [u8; N] = auth_node.try_into().expect("chunks of n bytes");
        let k = (idx >> j) ^ 1;
        node::<P, N>(sk_seed, k, j, pk_seed, adrs, auth_node);
    }
    // Lines 5–7.
    adrs.set_type_and_clear(AddressType::WotsHash);
    adrs.set_key_pair_address(idx);
    wots::sign::<P, N>(m, sk_seed, pk_seed, adrs, wots_signature);
}

/// Algorithm 11, xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS): the root
/// of the XMSS tree that `signature` ((len + h′) · n bytes) on the n-byte
/// message `m` implies, written to `out`.
pub(crate) fn pk_from_sig<P: Params, const N: usize>(
    idx: u32,
    signature: &[u8],
    m: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &mut Address,
    out: &mut [u8; N],
) {
    debug_assert_eq!(signature.len(), P::XMSS_SIG_LEN);
    // Lines 1–5: the WOTS+ public key.
    adrs.set_type_and_clear(AddressType::WotsHash);
    adrs.set_key_pair_address(idx);
    let (wots_signature, auth) = signature.split_at(P::WOTS_SIG_LEN);
    let mut node = [0u8; N];
    wots::pk_from_sig::<P, N>(wots_signature, m, pk_seed, adrs, &mut node);
    // Lines 6–7.
    adrs.set_type_and_clear(AddressType::Tree);
    adrs.set_tree_index(idx);
    let mut parent = [0u8; N];
    // Lines 8–18.
    for (k, auth_node) in (0u32..).zip(auth.chunks_exact(N)) {
        let auth_node: &[u8; N] = auth_node.try_into().expect("chunks of n bytes");
        adrs.set_tree_height(k + 1);
        if (idx >> k) & 1 == 0 {
            adrs.set_tree_index(adrs.tree_index() >> 1);
            hash::h(pk_seed, adrs, &node, auth_node, &mut parent);
        } else {
            adrs.set_tree_index((adrs.tree_index() - 1) >> 1);
            hash::h(pk_seed, adrs, auth_node, &node, &mut parent);
        }
        node = parent;
    }
    // Line 19.
    *out = node;
    node.zeroize();
    parent.zeroize();
}

/// idx_leaf ← idx_tree mod 2^h′: the h′ ≤ 9 low bits of `idx_tree`
/// (Algorithm 12, line 7; Algorithm 13, line 6).
fn low_bits<P: Params>(idx_tree: u64) -> u32 {
    let low = idx_tree & ((1u64 << P::HP) - 1);
    u32::try_from(low).unwrap_or(u32::MAX)
}

/// The layer index j < d ≤ 22 as the 32-bit word of ADRS.
fn layer_index(j: usize) -> u32 {
    u32::try_from(j).unwrap_or(u32::MAX)
}

/// Algorithm 12, ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf): the
/// hypertree signature of the n-byte message `m` (a FORS public key),
/// written to `signature` ((h + d · len) · n bytes).
pub(crate) fn ht_sign<P: Params, const N: usize>(
    m: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    signature: &mut [u8],
) {
    debug_assert_eq!(signature.len(), P::HT_SIG_LEN);
    let mut layers = signature.chunks_exact_mut(P::XMSS_SIG_LEN);
    // Lines 1–2.
    let mut adrs = Address::new();
    adrs.set_tree_address(idx_tree);
    // Lines 3–4: SIG_HT starts with the layer-0 signature.
    let mut root = [0u8; N];
    let first = layers.next().expect("d ≥ 1 layers");
    sign::<P, N>(m, sk_seed, idx_leaf, pk_seed, &mut adrs, first);
    // Line 5.
    pk_from_sig::<P, N>(idx_leaf, first, m, pk_seed, &mut adrs, &mut root);
    // DECLASSIFY: the root of an XMSS tree is public. A verifier recomputes
    // it from this signature (Algorithm 13, line 4 or 11), and it is the
    // message the WOTS+ key of the next layer signs, whose chain lengths
    // (Algorithm 7, line 15) are its base-w digits.
    latticegate_ct::declassify_bytes(&root);
    // Line 6.
    for (j, layer) in (1..P::D).zip(layers) {
        // Lines 7–10.
        idx_leaf = low_bits::<P>(idx_tree);
        idx_tree >>= P::HP;
        adrs.set_layer_address(layer_index(j));
        adrs.set_tree_address(idx_tree);
        // Lines 11–12.
        sign::<P, N>(&root, sk_seed, idx_leaf, pk_seed, &mut adrs, layer);
        // Lines 13–15.
        if j < P::D - 1 {
            let message = root;
            pk_from_sig::<P, N>(idx_leaf, layer, &message, pk_seed, &mut adrs, &mut root);
            // DECLASSIFY: as above, the root of the XMSS tree at layer j.
            latticegate_ct::declassify_bytes(&root);
        }
    }
}

/// Algorithm 13, ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf,
/// PK.root): whether `signature` ((h + d · len) · n bytes) is a hypertree
/// signature on the n-byte message `m` under `pk_root`. Public data only.
pub(crate) fn ht_verify<P: Params, const N: usize>(
    m: &[u8; N],
    signature: &[u8],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8; N],
) -> bool {
    debug_assert_eq!(signature.len(), P::HT_SIG_LEN);
    let mut layers = signature.chunks_exact(P::XMSS_SIG_LEN);
    // Lines 1–2.
    let mut adrs = Address::new();
    adrs.set_tree_address(idx_tree);
    // Lines 3–4.
    let mut node = [0u8; N];
    let first = layers.next().expect("d ≥ 1 layers");
    pk_from_sig::<P, N>(idx_leaf, first, m, pk_seed, &mut adrs, &mut node);
    // Line 5.
    for (j, layer) in (1..P::D).zip(layers) {
        // Lines 6–9.
        idx_leaf = low_bits::<P>(idx_tree);
        idx_tree >>= P::HP;
        adrs.set_layer_address(layer_index(j));
        adrs.set_tree_address(idx_tree);
        // Lines 10–11.
        let message = node;
        pk_from_sig::<P, N>(idx_leaf, layer, &message, pk_seed, &mut adrs, &mut node);
    }
    // Lines 13–17. Every byte of the candidate root is compared.
    // DECLASSIFY: the verification result is the output of verification;
    // the inputs are the public key, the signature and the message.
    let accepted = latticegate_ct::eq_bytes(&node, pk_root).declassify();
    node.zeroize();
    accepted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Shake128f;

    /// An XMSS signature from every leaf of one tree leads back to the root
    /// that xmss_node computes.
    #[test]
    fn every_leaf_signature_reproduces_the_root() {
        type P = Shake128f;
        let sk_seed = [9u8; 16];
        let pk_seed = [8u8; 16];
        let mut adrs = Address::new();
        adrs.set_layer_address(2);
        adrs.set_tree_address(77);
        let mut root = [0u8; 16];
        let height = u32::try_from(P::HP).unwrap();
        let mut copy = adrs;
        node::<P, 16>(&sk_seed, 0, height, &pk_seed, &mut copy, &mut root);
        let message = [0x3c; 16];
        for leaf in 0..(1u32 << P::HP) {
            let mut signature = [0u8; (35 + 3) * 16];
            let mut copy = adrs;
            sign::<P, 16>(
                &message,
                &sk_seed,
                leaf,
                &pk_seed,
                &mut copy,
                &mut signature,
            );
            let mut recomputed = [0u8; 16];
            let mut copy = adrs;
            pk_from_sig::<P, 16>(
                leaf,
                &signature,
                &message,
                &pk_seed,
                &mut copy,
                &mut recomputed,
            );
            assert_eq!(recomputed, root, "leaf {leaf}");
        }
    }
}
