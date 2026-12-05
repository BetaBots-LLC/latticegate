//! Encoding boundaries that the vector suites do not reach (added from the
//! independent specification review).
//!
//! * All-zero and all-0xff public keys, signatures, expanded private keys
//!   and seeds, for every parameter set: decoding never panics, every
//!   malformed or forged input is rejected, seeds at both extremes produce
//!   keys that sign and verify.
//! * HintBitUnpack (FIPS 204, Algorithm 21) at its limits inside an
//!   otherwise valid signature: exactly ω indices (a well-formed encoding,
//!   so verification must reach the c̃ comparison and fail there, not
//!   panic), ω + 1 in the last count byte (line 4), an index equal to 255,
//!   and indices that restart at a polynomial boundary (allowed).
//! * z at the extremes of its encoding: raw 0 (z = γ1) and raw 2^c − 1
//!   (z = −γ1 + 1) are both outside ‖z‖∞ < γ1 − β (Algorithm 8, line 13).

#![allow(missing_docs, clippy::print_stdout, clippy::cast_possible_truncation)]

macro_rules! boundary_tests {
    ($name:ident, $module:ident, $omega:literal, $k:literal, $ctilde:literal, $gamma1_bits:literal, $l:literal) => {
        #[test]
        fn $name() {
            use latticegate_mldsa::Error;
            use latticegate_mldsa::$module::{
                SIGNATURE_LEN, SIGNING_KEY_LEN, SigningKey, VERIFYING_KEY_LEN, VerifyingKey,
            };
            const OMEGA: usize = $omega;
            const K: usize = $k;
            let hint_start = SIGNATURE_LEN - OMEGA - K;
            let z_start = $ctilde;
            let z_poly_bytes = 32 * $gamma1_bits;
            assert_eq!(z_start + $l * z_poly_bytes, hint_start);

            // Extreme public keys and signatures.
            for pk_byte in [0x00u8, 0xff] {
                let vk = VerifyingKey::from_bytes(&[pk_byte; VERIFYING_KEY_LEN]).unwrap();
                for sig_byte in [0x00u8, 0xff] {
                    assert_eq!(
                        vk.verify(b"", b"", &[sig_byte; SIGNATURE_LEN]),
                        Err(Error::Verification)
                    );
                    assert_eq!(
                        vk.verify_mu(&[sig_byte; 64], &[sig_byte; SIGNATURE_LEN]),
                        Err(Error::Verification)
                    );
                }
            }
            // Extreme expanded private keys are not consistent keys.
            for byte in [0x00u8, 0xff] {
                assert_eq!(
                    SigningKey::from_expanded_bytes(&[byte; SIGNING_KEY_LEN]).map(|_| ()),
                    Err(Error::InvalidKey)
                );
            }

            for seed in [[0x00u8; 32], [0xff; 32]] {
                let sk = SigningKey::from_seed(&seed);
                let vk = sk.verifying_key();
                // Round trip through both key encodings.
                let again = SigningKey::from_expanded_bytes(&sk.to_expanded_bytes()[..]).unwrap();
                assert_eq!(again.verifying_key(), vk);
                let ctx255 = [0xffu8; 255];
                let sig = sk.sign_deterministic(&[0xff; 64], &ctx255).unwrap();
                assert_eq!(vk.verify(&[0xff; 64], &ctx255, &sig), Ok(()));
                // A 256-byte context is rejected by every verifier.
                assert_eq!(
                    vk.verify(&[0xff; 64], &[0xff; 256], &sig),
                    Err(Error::Verification)
                );

                // z at both ends of its encoding range, in the first coefficient.
                for raw in [0u32, (1 << $gamma1_bits) - 1] {
                    let mut bad = sig;
                    // The first coefficient occupies the low gamma1_bits bits
                    // of the z area (little-endian bit order, Algorithm 16).
                    let mut acc =
                        u32::from_le_bytes([bad[z_start], bad[z_start + 1], bad[z_start + 2], 0]);
                    acc = (acc & !((1 << $gamma1_bits) - 1)) | raw;
                    let bytes = acc.to_le_bytes();
                    bad[z_start..z_start + 3].copy_from_slice(&bytes[..3]);
                    assert_eq!(
                        vk.verify(&[0xff; 64], &ctx255, &bad),
                        Err(Error::Verification),
                        "raw {raw}"
                    );
                }

                // Hint area: exactly ω strictly increasing indices in the
                // last polynomial, ending at index 255 — a well-formed
                // encoding (Algorithm 21 returns h); verification fails on c̃.
                let mut full = sig;
                for i in 0..OMEGA {
                    full[hint_start + i] = (256 - OMEGA + i) as u8;
                }
                for i in 0..K - 1 {
                    full[hint_start + OMEGA + i] = 0;
                }
                full[hint_start + OMEGA + K - 1] = OMEGA as u8;
                assert_eq!(
                    vk.verify(&[0xff; 64], &ctx255, &full),
                    Err(Error::Verification)
                );
                // The same with ω + 1 in the last count (line 4: > ω).
                let mut over = full;
                over[hint_start + OMEGA + K - 1] = (OMEGA + 1) as u8;
                assert_eq!(
                    vk.verify(&[0xff; 64], &ctx255, &over),
                    Err(Error::Verification)
                );
                // Indices restarting at a polynomial boundary: [255] then [0..].
                let mut restart = sig;
                restart[hint_start..hint_start + OMEGA].fill(0);
                restart[hint_start] = 255;
                restart[hint_start + 1] = 0;
                restart[hint_start + 2] = 1;
                restart[hint_start + OMEGA] = 1;
                for i in 1..K {
                    restart[hint_start + OMEGA + i] = 3;
                }
                assert_eq!(
                    vk.verify(&[0xff; 64], &ctx255, &restart),
                    Err(Error::Verification)
                );
            }
        }
    };
}

boundary_tests!(boundaries_mldsa44, mldsa44, 80, 4, 32, 18, 4);
boundary_tests!(boundaries_mldsa65, mldsa65, 55, 6, 48, 20, 5);
boundary_tests!(boundaries_mldsa87, mldsa87, 75, 8, 64, 20, 7);
