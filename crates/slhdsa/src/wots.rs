//! WOTS+, the one-time signature scheme inside every XMSS tree (FIPS 205,
//! Section 5), and the conversion base_2b it uses (Section 4.4).
//!
//! The secret values of a WOTS+ key are PRF outputs of SK.seed; the chain
//! lengths of a signature are the base-w digits of the n-byte message it
//! signs. In SLH-DSA that message is a FORS public key or an XMSS root,
//! which the verifier recomputes from the signature, so the digits (and the
//! number of hash calls they cause) are public. The callers declassify those
//! messages before they reach this module (see `scheme::sign_internal` and
//! `xmss::ht_sign`).

use zeroize::Zeroize;

use crate::address::{Address, AddressType};
use crate::hash::{self, Compressor};
use crate::params::{LEN2, LG_W, Params, W};

/// The largest len of any parameter set: 2 · 32 + 3.
pub(crate) const MAX_LEN: usize = 67;

/// Algorithm 4, base_2b(X, b, out_len): the first `out.len()` · b bits of
/// `x` as base-2^b integers, most significant bits first.
///
/// `x` must hold at least ⌈out_len · b / 8⌉ bytes and b must be at most 24
/// (the callers use lg_w = 4 and a ≤ 14).
pub(crate) fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    debug_assert!((1..=24).contains(&b));
    debug_assert!(x.len() * 8 >= out.len() * b);
    let mask = (1u32 << b) - 1;
    // Lines 1–3.
    let mut input = 0usize;
    let mut bits = 0usize;
    let mut total = 0u32;
    // Line 4.
    for digit in out.iter_mut() {
        // Lines 5–9. Only the low b + 7 bits of `total` are ever used, so
        // the bits shifted out of the 32-bit word do not matter.
        while bits < b {
            total = (total << 8) | u32::from(x[input]);
            input += 1;
            bits += 8;
        }
        // Lines 10–11.
        bits -= b;
        *digit = (total >> bits) & mask;
    }
}

/// The ⌈len2 · lg_w / 8⌉ bytes that the checksum is encoded in (Algorithm 7,
/// line 7).
const CHECKSUM_BYTES: usize = (LEN2 * LG_W + 7) >> 3;

/// The left shift of the checksum, ((8 − ((len2 · lg_w) mod 8)) mod 8)
/// (Algorithm 7, line 6): 4 for lg_w = 4.
const CHECKSUM_SHIFT: usize = (8 - ((LEN2 * LG_W) & 7)) & 7;

/// Algorithm 7, lines 1–7 (and Algorithm 8, lines 1–7): the len base-w
/// digits of the n-byte message `m` followed by those of its checksum.
fn digits<P: Params>(m: &[u8], out: &mut [u32; MAX_LEN]) {
    let (message, checksum) = out[..P::LEN].split_at_mut(P::LEN1);
    // Line 2.
    base_2b(m, LG_W, message);
    // Lines 1, 3–5.
    let mut csum = 0u32;
    for &digit in message.iter() {
        csum += W - 1 - digit;
    }
    // Line 6.
    csum <<= CHECKSUM_SHIFT;
    // Line 7: toByte(csum, ⌈len2 · lg_w / 8⌉), then base_2b.
    let bytes = csum.to_be_bytes();
    base_2b(&bytes[4 - CHECKSUM_BYTES..], LG_W, checksum);
}

/// Algorithm 5, chain(X, i, s, PK.seed, ADRS): F iterated s times on X,
/// starting at position i of the chain. `x` holds X on entry and the result
/// on return.
pub(crate) fn chain<const N: usize>(
    x: &mut [u8; N],
    start: u32,
    steps: u32,
    pk_seed: &[u8; N],
    adrs: &mut Address,
) {
    // Lines 2–5.
    for j in start..start + steps {
        adrs.set_hash_address(j);
        hash::f(pk_seed, adrs, x);
    }
}

/// Algorithm 6, wots_pkGen(SK.seed, PK.seed, ADRS): the WOTS+ public key
/// of the key pair that `adrs` addresses (type WOTS_HASH), written to `out`.
pub(crate) fn pk_gen<P: Params, const N: usize>(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &mut Address,
    out: &mut [u8; N],
) {
    // Lines 1–3.
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::WotsPrf);
    // Lines 10–12: wotspkADRS depends only on the layer, tree and key pair
    // addresses, which the loop does not change, so it is formed first and
    // T_len absorbs each chain end as soon as it is computed.
    let pk_adrs = adrs.with_type_keeping_key_pair(AddressType::WotsPk);
    let mut compressor = Compressor::new(pk_seed, &pk_adrs);
    let mut node = [0u8; N];
    // Line 4.
    for i in 0..P::LEN {
        let chain_address = chain_index(i);
        // Lines 5–6: the secret value of chain i.
        sk_adrs.set_chain_address(chain_address);
        hash::prf(pk_seed, sk_seed, &sk_adrs, &mut node);
        // Lines 7–8: the public value of chain i.
        adrs.set_chain_address(chain_address);
        chain(&mut node, 0, W - 1, pk_seed, adrs);
        compressor.absorb(&node);
    }
    node.zeroize();
    // Line 13.
    compressor.finish(out);
}

/// Algorithm 7, wots_sign(M, SK.seed, PK.seed, ADRS): the WOTS+ signature
/// of the n-byte message `m`, written to `signature` (len · n bytes).
pub(crate) fn sign<P: Params, const N: usize>(
    m: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &mut Address,
    signature: &mut [u8],
) {
    debug_assert_eq!(signature.len(), P::WOTS_SIG_LEN);
    // Lines 1–7.
    let mut msg = [0u32; MAX_LEN];
    digits::<P>(m, &mut msg);
    // Lines 8–10.
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::WotsPrf);
    // Line 11.
    for (i, (value, &digit)) in signature.chunks_exact_mut(N).zip(&msg).enumerate() {
        let value: &mut [u8; N] = value.try_into().expect("chunks of n bytes");
        let chain_address = chain_index(i);
        // Lines 12–13.
        sk_adrs.set_chain_address(chain_address);
        hash::prf(pk_seed, sk_seed, &sk_adrs, value);
        // Lines 14–15.
        adrs.set_chain_address(chain_address);
        chain(value, 0, digit, pk_seed, adrs);
    }
}

/// Algorithm 8, wots_pkFromSig(sig, M, PK.seed, ADRS): the WOTS+ public key
/// that `signature` (len · n bytes) on the n-byte message `m` implies,
/// written to `out`.
pub(crate) fn pk_from_sig<P: Params, const N: usize>(
    signature: &[u8],
    m: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &mut Address,
    out: &mut [u8; N],
) {
    debug_assert_eq!(signature.len(), P::WOTS_SIG_LEN);
    // Lines 1–7.
    let mut msg = [0u32; MAX_LEN];
    digits::<P>(m, &mut msg);
    // Lines 12–14, formed first as in `pk_gen`.
    let pk_adrs = adrs.with_type_keeping_key_pair(AddressType::WotsPk);
    let mut compressor = Compressor::new(pk_seed, &pk_adrs);
    let mut node = [0u8; N];
    // Line 8.
    for (i, (value, &digit)) in signature.chunks_exact(N).zip(&msg).enumerate() {
        node.copy_from_slice(value);
        // Lines 9–10.
        adrs.set_chain_address(chain_index(i));
        chain(&mut node, digit, W - 1 - digit, pk_seed, adrs);
        compressor.absorb(&node);
    }
    node.zeroize();
    // Line 15.
    compressor.finish(out);
}

/// A chain index i < len ≤ 67 as the 32-bit word of ADRS.
fn chain_index(i: usize) -> u32 {
    debug_assert!(i < MAX_LEN);
    u32::try_from(i).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{Shake128s, Shake256f};

    #[test]
    fn base_2b_matches_algorithm_4() {
        // 0x12 0x34 0x56 in base 16: 1, 2, 3, 4, 5, 6.
        let mut out = [0u32; 6];
        base_2b(&[0x12, 0x34, 0x56], 4, &mut out);
        assert_eq!(out, [1, 2, 3, 4, 5, 6]);
        // In base 2^12: 0x123, 0x456.
        let mut out = [0u32; 2];
        base_2b(&[0x12, 0x34, 0x56], 12, &mut out);
        assert_eq!(out, [0x123, 0x456]);
        // Base 2^14 over 0xff bytes: every digit all ones.
        let mut out = [0u32; 4];
        base_2b(&[0xff; 7], 14, &mut out);
        assert_eq!(out, [0x3fff; 4]);
        // Base 2^9 reads bits across byte boundaries, MSB first.
        let mut out = [0u32; 2];
        base_2b(&[0b1000_0000, 0b1100_0000, 0b0000_0000], 9, &mut out);
        assert_eq!(out, [0b1_0000_0001, 0b1_0000_0000]);
    }

    /// The checksum digits of Algorithm 7, lines 3–7, against the
    /// description in footnote 11: the checksum as two bytes whose low four
    /// bits are zero, and its 12 high bits as three base-16 digits.
    #[test]
    fn checksum_digits() {
        let mut msg = [0u32; MAX_LEN];
        digits::<Shake128s>(&[0u8; 16], &mut msg);
        // All-zero message: 32 digits 0, checksum 32 · 15 = 480 = 0x1e0.
        assert_eq!(&msg[..32], &[0; 32]);
        assert_eq!(&msg[32..35], &[0x1, 0xe, 0x0]);
        digits::<Shake256f>(&[0xff; 32], &mut msg);
        assert_eq!(&msg[..64], &[15; 64]);
        assert_eq!(&msg[64..67], &[0, 0, 0]);
        digits::<Shake256f>(&[0u8; 32], &mut msg);
        // 64 · 15 = 960 = 0x3c0.
        assert_eq!(&msg[64..67], &[0x3, 0xc, 0x0]);
    }

    /// Signing and recomputing the public key from the signature agree with
    /// key generation, for every message digit pattern tried.
    #[test]
    fn signature_reproduces_the_public_key() {
        let sk_seed = [3u8; 16];
        let pk_seed = [4u8; 16];
        let mut adrs = Address::new();
        adrs.set_layer_address(1);
        adrs.set_tree_address(5);
        adrs.set_type_and_clear(AddressType::WotsHash);
        adrs.set_key_pair_address(6);
        let mut pk = [0u8; 16];
        let mut copy = adrs;
        pk_gen::<Shake128s, 16>(&sk_seed, &pk_seed, &mut copy, &mut pk);
        for fill in [0u8, 0x5a, 0xff] {
            let message = [fill; 16];
            let mut signature = [0u8; 35 * 16];
            let mut copy = adrs;
            sign::<Shake128s, 16>(&message, &sk_seed, &pk_seed, &mut copy, &mut signature);
            let mut recomputed = [0u8; 16];
            let mut copy = adrs;
            pk_from_sig::<Shake128s, 16>(
                &signature,
                &message,
                &pk_seed,
                &mut copy,
                &mut recomputed,
            );
            assert_eq!(recomputed, pk);
            // Another message does not give the same key.
            let mut other = message;
            other[0] ^= 0x10;
            let mut copy = adrs;
            pk_from_sig::<Shake128s, 16>(&signature, &other, &pk_seed, &mut copy, &mut recomputed);
            assert_ne!(recomputed, pk);
        }
    }
}
