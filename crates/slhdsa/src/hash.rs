//! The six hash functions and PRFs of SLH-DSA (FIPS 205, Section 4.1),
//! instantiated with SHAKE256 for the SHAKE parameter sets (Section 11.1):
//!
//! ```text
//! H_msg(R, PK.seed, PK.root, M) = SHAKE256(R ‖ PK.seed ‖ PK.root ‖ M, 8m)
//! PRF(PK.seed, SK.seed, ADRS)   = SHAKE256(PK.seed ‖ ADRS ‖ SK.seed, 8n)
//! PRF_msg(SK.prf, opt_rand, M)  = SHAKE256(SK.prf ‖ opt_rand ‖ M, 8n)
//! F(PK.seed, ADRS, M1)          = SHAKE256(PK.seed ‖ ADRS ‖ M1, 8n)
//! H(PK.seed, ADRS, M2)          = SHAKE256(PK.seed ‖ ADRS ‖ M2, 8n)
//! T_ℓ(PK.seed, ADRS, M_ℓ)       = SHAKE256(PK.seed ‖ ADRS ‖ M_ℓ, 8n)
//! ```
//!
//! SHAKE256 comes from `latticegate-keccak` (FIPS 202). Its sponge is
//! zeroized on drop; the copy that its by-value `finalize` leaves in a dead
//! stack frame is overwritten when the public operation returns (see
//! [`crate::scrub`]).
//!
//! The message M′ of the internal functions is passed as a list of byte
//! strings whose concatenation is M′ (for example 0 ‖ |ctx| ‖ ctx ‖ M), so
//! that it is never copied into a buffer.

use latticegate_keccak::Shake256;

use crate::address::Address;

/// F(PK.seed, ADRS, M1), computed in place: `node` holds M1 on entry and
/// the n-byte output on return.
pub(crate) fn f<const N: usize>(pk_seed: &[u8; N], adrs: &Address, node: &mut [u8; N]) {
    let mut xof = Shake256::new();
    xof.absorb(pk_seed);
    xof.absorb(adrs.as_bytes());
    xof.absorb(node);
    xof.finalize().squeeze(node);
}

/// H(PK.seed, ADRS, M2) with M2 = `left` ‖ `right`, written to `out`.
pub(crate) fn h<const N: usize>(
    pk_seed: &[u8; N],
    adrs: &Address,
    left: &[u8; N],
    right: &[u8; N],
    out: &mut [u8; N],
) {
    let mut xof = Shake256::new();
    xof.absorb(pk_seed);
    xof.absorb(adrs.as_bytes());
    xof.absorb(left);
    xof.absorb(right);
    xof.finalize().squeeze(out);
}

/// T_ℓ(PK.seed, ADRS, M_ℓ), absorbing M_ℓ one n-byte value at a time, so
/// that the ℓ values (len WOTS+ chain ends, or k FORS roots) never need a
/// buffer of their own.
pub(crate) struct Compressor<const N: usize> {
    xof: Shake256,
}

impl<const N: usize> Compressor<N> {
    /// Starts T_ℓ: absorbs PK.seed ‖ ADRS.
    pub(crate) fn new(pk_seed: &[u8; N], adrs: &Address) -> Self {
        let mut xof = Shake256::new();
        xof.absorb(pk_seed);
        xof.absorb(adrs.as_bytes());
        Self { xof }
    }

    /// Appends the next n-byte value of M_ℓ.
    pub(crate) fn absorb(&mut self, value: &[u8; N]) {
        self.xof.absorb(value);
    }

    /// Writes the n-byte output to `out`.
    pub(crate) fn finish(self, out: &mut [u8; N]) {
        self.xof.finalize().squeeze(out);
    }
}

/// PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed ‖ ADRS ‖ SK.seed, 8n),
/// written to `out`. The output is a WOTS+ or FORS secret value.
pub(crate) fn prf<const N: usize>(
    pk_seed: &[u8; N],
    sk_seed: &[u8; N],
    adrs: &Address,
    out: &mut [u8; N],
) {
    let mut xof = Shake256::new();
    xof.absorb(pk_seed);
    xof.absorb(adrs.as_bytes());
    xof.absorb(sk_seed);
    xof.finalize().squeeze(out);
}

/// PRF_msg(SK.prf, opt_rand, M) = SHAKE256(SK.prf ‖ opt_rand ‖ M, 8n): the
/// randomizer R (FIPS 205, Algorithm 19, line 3), written to `out`.
pub(crate) fn prf_msg<const N: usize>(
    sk_prf: &[u8; N],
    opt_rand: &[u8; N],
    message: &[&[u8]],
    out: &mut [u8; N],
) {
    let mut xof = Shake256::new();
    xof.absorb(sk_prf);
    xof.absorb(opt_rand);
    for part in message {
        xof.absorb(part);
    }
    xof.finalize().squeeze(out);
}

/// H_msg(R, PK.seed, PK.root, M) = SHAKE256(R ‖ PK.seed ‖ PK.root ‖ M, 8m):
/// the message digest (FIPS 205, Algorithm 19, line 5, and Algorithm 20,
/// line 8), written to `out`, whose length is m.
pub(crate) fn h_msg<const N: usize>(
    r: &[u8; N],
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
    message: &[&[u8]],
    out: &mut [u8],
) {
    let mut xof = Shake256::new();
    xof.absorb(r);
    xof.absorb(pk_seed);
    xof.absorb(pk_root);
    for part in message {
        xof.absorb(part);
    }
    xof.finalize().squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::AddressType;

    fn shake256(input: &[u8], out: &mut [u8]) {
        Shake256::digest(input, out);
    }

    /// Each function hashes exactly the concatenation Section 11.1 gives,
    /// in that order.
    #[test]
    fn functions_match_section_11_1() {
        let pk_seed = [1u8; 16];
        let sk_seed = [2u8; 16];
        let mut adrs = Address::new();
        adrs.set_layer_address(3);
        adrs.set_type_and_clear(AddressType::WotsHash);
        adrs.set_chain_address(4);
        let m1 = [5u8; 16];
        let m2 = [6u8; 16];

        let mut expected = [0u8; 16];
        let mut input = std::vec::Vec::new();
        input.extend_from_slice(&pk_seed);
        input.extend_from_slice(adrs.as_bytes());
        input.extend_from_slice(&m1);
        shake256(&input, &mut expected);
        let mut node = m1;
        f(&pk_seed, &adrs, &mut node);
        assert_eq!(node, expected);

        input.extend_from_slice(&m2);
        shake256(&input, &mut expected);
        let mut out = [0u8; 16];
        h(&pk_seed, &adrs, &m1, &m2, &mut out);
        assert_eq!(out, expected);
        let mut t = Compressor::new(&pk_seed, &adrs);
        t.absorb(&m1);
        t.absorb(&m2);
        t.finish(&mut out);
        assert_eq!(out, expected);

        let mut input = std::vec::Vec::new();
        input.extend_from_slice(&pk_seed);
        input.extend_from_slice(adrs.as_bytes());
        input.extend_from_slice(&sk_seed);
        shake256(&input, &mut expected);
        prf(&pk_seed, &sk_seed, &adrs, &mut out);
        assert_eq!(out, expected);

        let message: [&[u8]; 3] = [&[0, 2], b"ab", b"message"];
        let mut input = std::vec::Vec::new();
        input.extend_from_slice(&sk_seed);
        input.extend_from_slice(&m1);
        input.extend_from_slice(b"\x00\x02abmessage");
        shake256(&input, &mut expected);
        prf_msg(&sk_seed, &m1, &message, &mut out);
        assert_eq!(out, expected);

        let mut input = std::vec::Vec::new();
        input.extend_from_slice(&m1);
        input.extend_from_slice(&pk_seed);
        input.extend_from_slice(&m2);
        input.extend_from_slice(b"\x00\x02abmessage");
        let mut expected = [0u8; 30];
        shake256(&input, &mut expected);
        let mut digest = [0u8; 30];
        h_msg(&m1, &pk_seed, &m2, &message, &mut digest);
        assert_eq!(digest, expected);
    }
}
