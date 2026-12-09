//! The 32-byte address ADRS (FIPS 205, Section 4.2) and its member
//! functions (Section 4.3, Table 1).
//!
//! Every word is an unsigned integer in big-endian byte order (Figure 2).
//! Addresses hold public positions only (layer, tree, key pair, chain, hash
//! and node indices); nothing secret is ever written into one.

/// The address types of FIPS 205, Section 4.2 (footnote 5).
#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum AddressType {
    /// WOTS_HASH: hash chains in WOTS+ (Figure 3).
    WotsHash = 0,
    /// WOTS_PK: compression of a WOTS+ public key (Figure 4).
    WotsPk = 1,
    /// TREE: hashes within an XMSS tree (Figure 5).
    Tree = 2,
    /// FORS_TREE: hashes within a FORS tree (Figure 6).
    ForsTree = 3,
    /// FORS_ROOTS: compression of the k FORS roots (Figure 7).
    ForsRoots = 4,
    /// WOTS_PRF: generation of WOTS+ secret values (Figure 8).
    WotsPrf = 5,
    /// FORS_PRF: generation of FORS secret values (Figure 9).
    ForsPrf = 6,
}

/// An address ADRS (FIPS 205, Figure 2): layer address (4 bytes), tree
/// address (12 bytes), type (4 bytes), and three type-specific words.
#[derive(Clone, Copy)]
pub(crate) struct Address([u8; 32]);

impl Address {
    /// ADRS ← toByte(0, 32) (for example FIPS 205, Algorithm 12, line 1).
    pub(crate) const fn new() -> Self {
        Self([0; 32])
    }

    /// The 32 bytes, as hashed by F, H, T_ℓ and PRF (Section 11.1).
    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn set_word(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn word(&self, offset: usize) -> u32 {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&self.0[offset..offset + 4]);
        u32::from_be_bytes(bytes)
    }

    /// ADRS.setLayerAddress(l): ADRS ← toByte(l, 4) ‖ ADRS[4 : 32].
    pub(crate) fn set_layer_address(&mut self, layer: u32) {
        self.set_word(0, layer);
    }

    /// ADRS.setTreeAddress(t): ADRS ← ADRS[0 : 4] ‖ toByte(t, 12) ‖
    /// ADRS[16 : 32]. A tree address has at most h − h′ ≤ 64 bits, so the
    /// first four of its twelve bytes are always zero.
    pub(crate) fn set_tree_address(&mut self, tree: u64) {
        self.0[4..8].copy_from_slice(&[0; 4]);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// ADRS.setTypeAndClear(Y): ADRS ← ADRS[0 : 16] ‖ toByte(Y, 4) ‖
    /// toByte(0, 12).
    pub(crate) fn set_type_and_clear(&mut self, address_type: AddressType) {
        self.set_word(16, address_type as u32);
        self.0[20..32].copy_from_slice(&[0; 12]);
    }

    /// ADRS.setKeyPairAddress(i): ADRS ← ADRS[0 : 20] ‖ toByte(i, 4) ‖
    /// ADRS[24 : 32].
    pub(crate) fn set_key_pair_address(&mut self, key_pair: u32) {
        self.set_word(20, key_pair);
    }

    /// i ← ADRS.getKeyPairAddress(): toInt(ADRS[20 : 24], 4).
    pub(crate) fn key_pair_address(&self) -> u32 {
        self.word(20)
    }

    /// ADRS.setChainAddress(i): ADRS ← ADRS[0 : 24] ‖ toByte(i, 4) ‖
    /// ADRS[28 : 32].
    pub(crate) fn set_chain_address(&mut self, chain: u32) {
        self.set_word(24, chain);
    }

    /// ADRS.setTreeHeight(i): the same word as the chain address (Table 1).
    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.set_word(24, height);
    }

    /// ADRS.setHashAddress(i): ADRS ← ADRS[0 : 28] ‖ toByte(i, 4).
    pub(crate) fn set_hash_address(&mut self, hash: u32) {
        self.set_word(28, hash);
    }

    /// ADRS.setTreeIndex(i): the same word as the hash address (Table 1).
    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.set_word(28, index);
    }

    /// i ← ADRS.getTreeIndex(): toInt(ADRS[28 : 32], 4).
    pub(crate) fn tree_index(&self) -> u32 {
        self.word(28)
    }

    /// A copy with the type changed to `address_type`, the last 12 bytes
    /// cleared, and the key pair address of `self`: the skADRS, wotspkADRS
    /// and forspkADRS of FIPS 205, Algorithms 6–8, 14 and 17 (for example
    /// Algorithm 6, lines 1–3 and 10–12).
    pub(crate) fn with_type_keeping_key_pair(&self, address_type: AddressType) -> Self {
        let mut copy = *self;
        copy.set_type_and_clear(address_type);
        copy.set_key_pair_address(self.key_pair_address());
        copy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Table 1, byte by byte.
    #[test]
    fn member_functions_match_table_1() {
        let mut adrs = Address::new();
        adrs.set_layer_address(0x0102_0304);
        adrs.set_tree_address(0x0506_0708_090a_0b0c);
        adrs.set_type_and_clear(AddressType::ForsTree);
        adrs.set_key_pair_address(0x1112_1314);
        adrs.set_tree_height(0x2122_2324);
        adrs.set_tree_index(0x3132_3334);
        assert_eq!(
            adrs.as_bytes(),
            &[
                1, 2, 3, 4, 0, 0, 0, 0, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0, 3, 0x11, 0x12, 0x13,
                0x14, 0x21, 0x22, 0x23, 0x24, 0x31, 0x32, 0x33, 0x34
            ]
        );
        assert_eq!(adrs.key_pair_address(), 0x1112_1314);
        assert_eq!(adrs.tree_index(), 0x3132_3334);
        // setTypeAndClear keeps bytes 0..16 and clears 20..32.
        let copy = adrs.with_type_keeping_key_pair(AddressType::ForsRoots);
        assert_eq!(&copy.as_bytes()[..16], &adrs.as_bytes()[..16]);
        assert_eq!(&copy.as_bytes()[16..20], &[0, 0, 0, 4]);
        assert_eq!(&copy.as_bytes()[20..24], &[0x11, 0x12, 0x13, 0x14]);
        assert_eq!(&copy.as_bytes()[24..], &[0; 8]);
        adrs.set_type_and_clear(AddressType::WotsHash);
        assert_eq!(&adrs.as_bytes()[16..], &[0; 16]);
        adrs.set_chain_address(7);
        adrs.set_hash_address(9);
        assert_eq!(&adrs.as_bytes()[24..], &[0, 0, 0, 7, 0, 0, 0, 9]);
    }
}
