//! SHA-3 hash functions and SHAKE extendable-output functions as specified in
//! [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202).
//!
//! This crate is the hashing foundation of the latticegate implementations of
//! ML-KEM (FIPS 203) and ML-DSA (FIPS 204). It is written to be read against
//! the standard and reviewed in one sitting:
//!
//! * safe Rust only (`#![forbid(unsafe_code)]`), `no_std`, no allocation;
//! * one dependency, [`zeroize`], used to clear sponge states on drop;
//! * no branch, table lookup, or memory access that depends on the data being
//!   hashed. Only the *length* of the input and of the requested output
//!   influence control flow, and both are public in every use this project
//!   makes of the functions.
//!
//! # Examples
//!
//! ```
//! use latticegate_keccak::{Sha3_256, Shake128};
//!
//! let digest: [u8; 32] = Sha3_256::digest(b"abc");
//! assert_eq!(digest[..4], [0x3a, 0x98, 0x5d, 0xa7]);
//!
//! let mut xof = Shake128::new();
//! xof.absorb(b"a seed");
//! let mut reader = xof.finalize();
//! let mut block = [0u8; 168];
//! reader.squeeze(&mut block); // call as often as needed
//! ```
//!
//! # Conformance
//!
//! The implementation is tested against the NIST ACVP sample vectors for
//! SHA3-224/256/384/512 and SHAKE-128/256 (functional, Monte Carlo and
//! large-data tests). Only byte-aligned messages are supported: the bit-level
//! interface of FIPS 202 is deliberately not exposed because none of the
//! lattice standards need it.

#![no_std]

mod permutation;

use permutation::keccak_f1600;
use zeroize::Zeroize;

/// Domain-separation suffix of the SHA-3 hash functions: the bits `01`
/// followed by the first `1` bit of pad10*1 (FIPS 202, Section 6.1 and B.2).
const SHA3_DOMAIN: u8 = 0x06;

/// Domain-separation suffix of the SHAKE functions: the bits `1111` followed
/// by the first `1` bit of pad10*1 (FIPS 202, Section 6.2 and B.2).
const SHAKE_DOMAIN: u8 = 0x1f;

/// The Keccak sponge construction (FIPS 202, Section 4) with a rate of `RATE`
/// bytes over the 1600-bit permutation.
///
/// The same structure is used while absorbing and while squeezing; the public
/// wrapper types make it impossible to absorb after squeezing has begun.
#[derive(Clone)]
struct Sponge<const RATE: usize> {
    /// The 1600-bit state as 25 little-endian lanes.
    state: [u64; 25],
    /// Number of bytes of the current block already absorbed (while
    /// absorbing) or already output (while squeezing). Invariant: `<= RATE`,
    /// and `< RATE` between calls while absorbing.
    offset: usize,
}

impl<const RATE: usize> Sponge<RATE> {
    /// Rejects, at compile time, rates the lane-oriented code cannot handle.
    const RATE_IS_VALID: () = assert!(RATE % 8 == 0 && RATE > 0 && RATE < 200);

    const fn new() -> Self {
        let () = Self::RATE_IS_VALID;
        Self {
            state: [0; 25],
            offset: 0,
        }
    }

    /// XORs one byte into the state at the current offset.
    fn absorb_byte(&mut self, byte: u8) {
        self.state[self.offset / 8] ^= u64::from(byte) << (8 * (self.offset % 8));
        self.offset += 1;
        if self.offset == RATE {
            keccak_f1600(&mut self.state);
            self.offset = 0;
        }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        // Byte by byte until the offset sits on a lane boundary.
        while self.offset % 8 != 0 {
            let Some((&byte, rest)) = data.split_first() else {
                return;
            };
            self.absorb_byte(byte);
            data = rest;
        }
        // Whole lanes.
        while let Some((lane, rest)) = data.split_first_chunk::<8>() {
            self.state[self.offset / 8] ^= u64::from_le_bytes(*lane);
            self.offset += 8;
            if self.offset == RATE {
                keccak_f1600(&mut self.state);
                self.offset = 0;
            }
            data = rest;
        }
        // Fewer than eight bytes remain.
        for &byte in data {
            self.absorb_byte(byte);
        }
    }

    /// Appends the domain-separation suffix and the pad10*1 padding
    /// (FIPS 202, Section 5.1), then switches the sponge to squeezing.
    fn finish_absorbing(&mut self, domain: u8) {
        // `offset < RATE` holds here, so both XORs land inside the rate.
        self.state[self.offset / 8] ^= u64::from(domain) << (8 * (self.offset % 8));
        self.state[(RATE - 1) / 8] ^= 0x80_u64 << (8 * ((RATE - 1) % 8));
        keccak_f1600(&mut self.state);
        self.offset = 0;
    }

    /// Reads one output byte at the current offset.
    fn squeeze_byte(&mut self) -> u8 {
        if self.offset == RATE {
            keccak_f1600(&mut self.state);
            self.offset = 0;
        }
        let byte = self.state[self.offset / 8].to_le_bytes()[self.offset % 8];
        self.offset += 1;
        byte
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        // Byte by byte until the offset sits on a lane boundary.
        let unaligned = (8 - self.offset % 8) % 8;
        let (head, rest) = out.split_at_mut(unaligned.min(out.len()));
        for byte in head {
            *byte = self.squeeze_byte();
        }
        // Whole lanes.
        let mut lanes = rest.chunks_exact_mut(8);
        for lane in &mut lanes {
            if self.offset == RATE {
                keccak_f1600(&mut self.state);
                self.offset = 0;
            }
            lane.copy_from_slice(&self.state[self.offset / 8].to_le_bytes());
            self.offset += 8;
        }
        // Fewer than eight bytes remain.
        for byte in lanes.into_remainder() {
            *byte = self.squeeze_byte();
        }
    }
}

impl<const RATE: usize> Zeroize for Sponge<RATE> {
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.offset.zeroize();
    }
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

macro_rules! sha3_hash {
    ($name:ident, $rate:literal, $output:literal, $bits:literal) => {
        #[doc = concat!("The SHA3-", $bits, " hash function (FIPS 202, Section 6.1).")]
        ///
        /// The internal state is cleared when the value is dropped.
        #[derive(Clone)]
        pub struct $name(Sponge<$rate>);

        impl $name {
            /// Length of the digest in bytes.
            pub const OUTPUT_SIZE: usize = $output;

            /// Creates a hasher with an empty message.
            #[must_use]
            pub const fn new() -> Self {
                Self(Sponge::new())
            }

            /// Appends `data` to the message.
            pub fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            /// Completes the hash and returns the digest.
            #[must_use]
            pub fn finalize(self) -> [u8; $output] {
                let mut sponge = self.0;
                sponge.finish_absorbing(SHA3_DOMAIN);
                let mut digest = [0u8; $output];
                sponge.squeeze(&mut digest);
                digest
            }

            /// Hashes `data` in one call.
            #[must_use]
            pub fn digest(data: &[u8]) -> [u8; $output] {
                let mut hasher = Self::new();
                hasher.update(data);
                hasher.finalize()
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    };
}

sha3_hash!(Sha3_224, 144, 28, "224");
sha3_hash!(Sha3_256, 136, 32, "256");
sha3_hash!(Sha3_384, 104, 48, "384");
sha3_hash!(Sha3_512, 72, 64, "512");

macro_rules! shake_xof {
    ($name:ident, $reader:ident, $rate:literal, $bits:literal) => {
        #[doc = concat!("The SHAKE", $bits, " extendable-output function (FIPS 202, Section 6.2), absorbing phase.")]
        ///
        #[doc = concat!("Call [`absorb`](Self::absorb) any number of times, then [`finalize`](Self::finalize) to obtain a [`", stringify!($reader), "`].")]
        /// The internal state is cleared when the value is dropped.
        #[derive(Clone)]
        pub struct $name(Sponge<$rate>);

        impl $name {
            /// Rate of the sponge in bytes: the number of output bytes
            /// produced per call to the permutation.
            pub const RATE: usize = $rate;

            /// Creates an XOF with an empty input.
            #[must_use]
            pub const fn new() -> Self {
                Self(Sponge::new())
            }

            /// Appends `data` to the input.
            pub fn absorb(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            /// Ends the input and returns a reader for the output stream.
            #[must_use]
            pub fn finalize(self) -> $reader {
                let mut sponge = self.0;
                sponge.finish_absorbing(SHAKE_DOMAIN);
                $reader(sponge)
            }

            /// Absorbs `data` and writes the first `out.len()` output bytes
            /// to `out`, in one call.
            pub fn digest(data: &[u8], out: &mut [u8]) {
                let mut xof = Self::new();
                xof.absorb(data);
                xof.finalize().squeeze(out);
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }

        #[doc = concat!("Output stream of [`", stringify!($name), "`].")]
        ///
        /// Successive calls to [`squeeze`](Self::squeeze) return successive
        /// parts of one output stream: reading `a` then `b` bytes yields the
        /// same bytes as reading `a + b` at once.
        /// The internal state is cleared when the value is dropped.
        #[derive(Clone)]
        pub struct $reader(Sponge<$rate>);

        impl $reader {
            /// Fills `out` with the next `out.len()` bytes of output.
            pub fn squeeze(&mut self, out: &mut [u8]) {
                self.0.squeeze(out);
            }
        }

        impl core::fmt::Debug for $reader {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($reader), " { .. }"))
            }
        }
    };
}

shake_xof!(Shake128, Shake128Reader, 168, "128");
shake_xof!(Shake256, Shake256Reader, 136, "256");

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 202 example values for the empty message and "abc"
    /// (NIST CSRC "Cryptographic Standards and Guidelines" example files).
    #[test]
    fn sha3_known_answers() {
        assert_eq!(
            Sha3_256::digest(b""),
            [
                0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61,
                0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b,
                0x80, 0xf8, 0x43, 0x4a,
            ]
        );
        assert_eq!(
            Sha3_256::digest(b"abc"),
            [
                0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3,
                0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45,
                0x11, 0x43, 0x15, 0x32,
            ]
        );
    }

    #[test]
    fn shake128_empty_input_stream_prefix() {
        // First 16 bytes of SHAKE128(""), also quoted by the C2SP CCTV
        // "accumulated" test description as the start of its RNG stream.
        let mut out = [0u8; 16];
        Shake128::digest(b"", &mut out);
        assert_eq!(
            out,
            [
                0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
                0x85, 0x3e,
            ]
        );
    }

    /// Splitting the input or the output at any position must not change the
    /// result. Exercises every lane-alignment path of `absorb` and `squeeze`.
    #[test]
    fn incremental_matches_one_shot() {
        let mut input = [0u8; 600];
        for (i, byte) in input.iter_mut().enumerate() {
            *byte = (i.wrapping_mul(31) ^ (i >> 3)).to_le_bytes()[0];
        }
        let mut expected = [0u8; 700];
        Shake256::digest(&input, &mut expected);
        let expected_hash = Sha3_512::digest(&input);

        for split in 0..=input.len() {
            let (head, tail) = input.split_at(split);

            let mut xof = Shake256::new();
            xof.absorb(head);
            xof.absorb(tail);
            let mut reader = xof.finalize();
            let mut out = [0u8; 700];
            let out_split = (split * 7) % out.len();
            let (out_head, out_tail) = out.split_at_mut(out_split);
            reader.squeeze(out_head);
            reader.squeeze(out_tail);
            assert_eq!(out, expected, "split at {split}");

            let mut hasher = Sha3_512::new();
            hasher.update(head);
            hasher.update(tail);
            assert_eq!(hasher.finalize(), expected_hash, "split at {split}");
        }
    }

    #[test]
    fn byte_at_a_time_matches_one_shot() {
        let input = [0xa3u8; 400];
        let mut expected = [0u8; 400];
        Shake128::digest(&input, &mut expected);

        let mut xof = Shake128::new();
        for byte in input {
            xof.absorb(&[byte]);
        }
        let mut reader = xof.finalize();
        let mut out = [0u8; 400];
        for byte in &mut out {
            reader.squeeze(core::slice::from_mut(byte));
        }
        assert_eq!(out, expected);
    }
}
