//! The pre-hash functions of HashSLH-DSA (FIPS 205, Section 10.2.2).

/// A hash function or XOF for HashSLH-DSA (FIPS 205, Algorithms 23 and 25).
///
/// FIPS 205 lists SHA-256, SHA-512, SHAKE128 and SHAKE256 in its pseudocode
/// and allows "other approved hash functions or XOFs"; these are the twelve
/// that the NIST ACVP test server accepts. Each carries the DER encoding of
/// its object identifier (tag, length and value) from the NIST
/// hash-algorithm arc 2.16.840.1.101.3.4.2, which becomes part of the signed
/// message M′.
///
/// The caller computes the digest; this crate signs and verifies it. FIPS
/// 205, Section 10.2: "the digest that is signed needs to be generated using
/// an approved hash function or XOF (e.g., from FIPS 180-4 or FIPS 202) that
/// provides at least 8n bits of classical security strength against both
/// collision and second preimage attacks" (8n = 128, 192, 256 for the 128,
/// 192 and 256 parameter sets; the `PREHASH_STRENGTH` constant of each
/// parameter-set module). Section 10.2.2 adds that SHA-256 and SHAKE128
/// "are only appropriate for use with SLH-DSA parameter sets that are
/// claimed to be in security category 1". `sign_prehashed` and
/// `verify_prehashed` refuse a weaker function with
/// [`Error::PreHashTooWeak`](crate::Error::PreHashTooWeak);
/// [`PreHash::is_adequate_for`] makes the same check
/// (`prehash.is_adequate_for(shake256s::PREHASH_STRENGTH)`), for
/// configuration layers that want to refuse earlier. The NIST ACVP vectors
/// pair every function with every parameter set; the `hazmat` feature's
/// `sign_prehashed_unchecked` and `verify_prehashed_unchecked` run them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PreHash {
    /// SHA-224 (FIPS 180-4), 28-byte digest, OID 2.16.840.1.101.3.4.2.4.
    Sha2_224,
    /// SHA-256 (FIPS 180-4), 32-byte digest, OID 2.16.840.1.101.3.4.2.1.
    Sha2_256,
    /// SHA-384 (FIPS 180-4), 48-byte digest, OID 2.16.840.1.101.3.4.2.2.
    Sha2_384,
    /// SHA-512 (FIPS 180-4), 64-byte digest, OID 2.16.840.1.101.3.4.2.3.
    Sha2_512,
    /// SHA-512/224 (FIPS 180-4), 28-byte digest, OID 2.16.840.1.101.3.4.2.5.
    Sha2_512_224,
    /// SHA-512/256 (FIPS 180-4), 32-byte digest, OID 2.16.840.1.101.3.4.2.6.
    Sha2_512_256,
    /// SHA3-224 (FIPS 202), 28-byte digest, OID 2.16.840.1.101.3.4.2.7.
    Sha3_224,
    /// SHA3-256 (FIPS 202), 32-byte digest, OID 2.16.840.1.101.3.4.2.8.
    Sha3_256,
    /// SHA3-384 (FIPS 202), 48-byte digest, OID 2.16.840.1.101.3.4.2.9.
    Sha3_384,
    /// SHA3-512 (FIPS 202), 64-byte digest, OID 2.16.840.1.101.3.4.2.10.
    Sha3_512,
    /// SHAKE128 (FIPS 202) with 256 bits of output, as in FIPS 205,
    /// Algorithm 23, line 17; OID 2.16.840.1.101.3.4.2.11.
    Shake128,
    /// SHAKE256 (FIPS 202) with 512 bits of output, as in FIPS 205,
    /// Algorithm 23, line 20; OID 2.16.840.1.101.3.4.2.12.
    Shake256,
}

impl PreHash {
    /// All twelve functions, in the order the variants are declared (which
    /// is not the order of their OIDs: SHA2-224 has the last arc 4).
    pub const ALL: [Self; 12] = [
        Self::Sha2_224,
        Self::Sha2_256,
        Self::Sha2_384,
        Self::Sha2_512,
        Self::Sha2_512_224,
        Self::Sha2_512_256,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
    ];

    /// The last arc of the object identifier 2.16.840.1.101.3.4.2.x.
    const fn oid_last_arc(self) -> u8 {
        match self {
            Self::Sha2_256 => 0x01,
            Self::Sha2_384 => 0x02,
            Self::Sha2_512 => 0x03,
            Self::Sha2_224 => 0x04,
            Self::Sha2_512_224 => 0x05,
            Self::Sha2_512_256 => 0x06,
            Self::Sha3_224 => 0x07,
            Self::Sha3_256 => 0x08,
            Self::Sha3_384 => 0x09,
            Self::Sha3_512 => 0x0a,
            Self::Shake128 => 0x0b,
            Self::Shake256 => 0x0c,
        }
    }

    /// The DER encoding of the function's object identifier, including the
    /// tag (0x06) and length (0x09) bytes, as FIPS 205, Algorithm 23, lines
    /// 10, 13, 16 and 19 show for SHA-256, SHA-512, SHAKE128 and SHAKE256.
    #[must_use]
    pub const fn oid_der(self) -> [u8; 11] {
        [
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x02,
            self.oid_last_arc(),
        ]
    }

    /// The length in bytes of the digest that HashSLH-DSA signs.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha2_224 | Self::Sha2_512_224 | Self::Sha3_224 => 28,
            Self::Sha2_256 | Self::Sha2_512_256 | Self::Sha3_256 | Self::Shake128 => 32,
            Self::Sha2_384 | Self::Sha3_384 => 48,
            Self::Sha2_512 | Self::Sha3_512 | Self::Shake256 => 64,
        }
    }

    /// The smaller of the function's collision and second-preimage
    /// strengths, in bits, at the output length HashSLH-DSA uses: half the
    /// digest length for the SHA-2 and SHA-3 hash functions (SP 800-107r1,
    /// Table 1; FIPS 202, Table 4), and `min(d/2, 128)` and `min(d/2, 256)`
    /// for SHAKE128 and SHAKE256 with `d`-bit output (FIPS 202, Table 4),
    /// which is 128 and 256 here.
    #[must_use]
    pub const fn security_strength(self) -> u16 {
        match self {
            Self::Sha2_224 | Self::Sha2_512_224 | Self::Sha3_224 => 112,
            Self::Sha2_256 | Self::Sha2_512_256 | Self::Sha3_256 | Self::Shake128 => 128,
            Self::Sha2_384 | Self::Sha3_384 => 192,
            Self::Sha2_512 | Self::Sha3_512 | Self::Shake256 => 256,
        }
    }

    /// Whether the function meets FIPS 205, Section 10.2 for a parameter set
    /// with security parameter n: the digest "needs to be generated using an
    /// approved hash function or XOF ... that provides at least 8n bits of
    /// classical security strength against both collision and second
    /// preimage attacks". Pass the `PREHASH_STRENGTH` constant of the
    /// parameter-set module (8n).
    /// [`sign_prehashed`](crate::shake256s::SigningKey::sign_prehashed) and
    /// [`verify_prehashed`](crate::shake256s::VerifyingKey::verify_prehashed)
    /// apply this check and refuse a function for which it is false.
    #[must_use]
    pub const fn is_adequate_for(self, lambda: u16) -> bool {
        self.security_strength() >= lambda
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids_match_fips_205_algorithm_23() {
        assert_eq!(
            PreHash::Sha2_256.oid_der(),
            [
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
            ]
        );
        assert_eq!(
            PreHash::Sha2_512.oid_der(),
            [
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03
            ]
        );
        assert_eq!(
            PreHash::Shake128.oid_der(),
            [
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b
            ]
        );
        assert_eq!(
            PreHash::Shake256.oid_der(),
            [
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c
            ]
        );
        let mut arcs: std::vec::Vec<u8> = PreHash::ALL.iter().map(|p| p.oid_der()[10]).collect();
        arcs.sort_unstable();
        assert_eq!(arcs, (1..=12).collect::<std::vec::Vec<u8>>());
    }

    /// Strengths follow from the digest length (half of it, capped at the
    /// XOF's capacity strength for SHAKE), and the adequacy check of FIPS
    /// 205, Section 10.2 accepts exactly the functions of at least 8n bits.
    #[test]
    fn security_strengths_and_adequacy() {
        for prehash in PreHash::ALL {
            let half_digest_bits = u16::try_from(prehash.digest_len() * 4).unwrap();
            let expected = match prehash {
                PreHash::Shake128 => half_digest_bits.min(128),
                PreHash::Shake256 => half_digest_bits.min(256),
                _ => half_digest_bits,
            };
            assert_eq!(prehash.security_strength(), expected, "{prehash:?}");
        }
        let adequate = |lambda| {
            PreHash::ALL
                .iter()
                .filter(|p| p.is_adequate_for(lambda))
                .count()
        };
        // 128: all but the three 112-bit functions; 192: SHA2/3-384 and -512,
        // SHAKE256; 256: SHA2-512, SHA3-512, SHAKE256.
        assert_eq!(adequate(crate::shake128s::PREHASH_STRENGTH), 9);
        assert_eq!(adequate(crate::shake128f::PREHASH_STRENGTH), 9);
        assert_eq!(adequate(crate::shake192s::PREHASH_STRENGTH), 5);
        assert_eq!(adequate(crate::shake192f::PREHASH_STRENGTH), 5);
        assert_eq!(adequate(crate::shake256s::PREHASH_STRENGTH), 3);
        assert_eq!(adequate(crate::shake256f::PREHASH_STRENGTH), 3);
        // Section 10.2.2: SHA-256 and SHAKE128 only for category 1.
        for prehash in [PreHash::Sha2_256, PreHash::Shake128] {
            assert!(prehash.is_adequate_for(crate::shake128s::PREHASH_STRENGTH));
            assert!(!prehash.is_adequate_for(crate::shake192s::PREHASH_STRENGTH));
        }
        assert!(PreHash::Shake256.is_adequate_for(crate::shake256f::PREHASH_STRENGTH));
    }
}
