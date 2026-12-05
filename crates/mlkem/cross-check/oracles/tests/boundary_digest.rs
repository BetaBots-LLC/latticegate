//! Computes the boundary-input digests of `tests/boundaries.rs` with
//! libcrux-ml-kem 0.0.12 and fips203 0.5.0 (the oracles). The input sets and
//! the absorption order are exactly those of `tests/boundaries.rs`; both
//! oracles must print the digests pinned there. Written during the
//! independent specification review of latticegate-mlkem.
#![allow(clippy::print_stdout, clippy::cast_possible_truncation)]
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use latticegate_keccak::{Sha3_256, Shake128};

fn fill_coeffs(out: &mut [u8], v: u16) {
    for chunk in out.chunks_exact_mut(3) {
        chunk[0] = (v & 0xff) as u8;
        chunk[1] = ((v >> 8) as u8) | (((v & 0xf) as u8) << 4);
        chunk[2] = (v >> 4) as u8;
    }
}

macro_rules! digest {
    ($name:ident, $lc:ident, $f:ident, $k:literal, $ek:literal, $dk:literal, $ct:literal) => {
        #[test]
        fn $name() {
            use fips203::$f as f;
            use libcrux_ml_kem::$lc as lc;
            for oracle in ["libcrux", "fips203"] {
                let mut o = Shake128::new();
                for v in [0u16, 1, 1664, 1665, 3327, 3328] {
                    for rho in [[0u8; 32], [0xffu8; 32]] {
                        for m in [[0u8; 32], [0xffu8; 32]] {
                            let mut ek = [0u8; $ek];
                            fill_coeffs(&mut ek[..384 * $k], v);
                            ek[384 * $k..].copy_from_slice(&rho);
                            if oracle == "libcrux" {
                                let (c, k) =
                                    lc::encapsulate(&libcrux_ml_kem::MlKemPublicKey::from(ek), m);
                                o.absorb(c.as_slice());
                                o.absorb(k.as_slice());
                            } else {
                                let (k, c) = f::EncapsKey::try_from_bytes(ek)
                                    .unwrap()
                                    .encaps_from_seed(&m);
                                o.absorb(&c.into_bytes());
                                o.absorb(&k.into_bytes());
                            }
                        }
                    }
                }
                for sv in [0u16, 1, 1664, 1665, 3328] {
                    for ev in [0u16, 3328] {
                        let mut dk = [0u8; $dk];
                        fill_coeffs(&mut dk[..384 * $k], sv);
                        fill_coeffs(&mut dk[384 * $k..768 * $k], ev);
                        dk[768 * $k..768 * $k + 32].copy_from_slice(&[0xa5; 32]);
                        let h = Sha3_256::digest(&dk[384 * $k..768 * $k + 32]);
                        dk[768 * $k + 32..768 * $k + 64].copy_from_slice(&h);
                        dk[$dk - 32..].copy_from_slice(&[0x3c; 32]);
                        for cb in [0x00u8, 0xff, 0x55, 0xaa] {
                            let c = [cb; $ct];
                            if oracle == "libcrux" {
                                let k = lc::decapsulate(
                                    &libcrux_ml_kem::MlKemPrivateKey::from(dk),
                                    &libcrux_ml_kem::MlKemCiphertext::from(c),
                                );
                                o.absorb(k.as_slice());
                            } else {
                                let k = f::DecapsKey::try_from_bytes(dk)
                                    .unwrap()
                                    .try_decaps(&f::CipherText::try_from_bytes(c).unwrap())
                                    .unwrap();
                                o.absorb(&k.into_bytes());
                            }
                        }
                    }
                }
                for seed in [[0u8; 64], [0xffu8; 64]] {
                    if oracle == "libcrux" {
                        let kp = lc::generate_key_pair(seed);
                        o.absorb(kp.pk());
                        o.absorb(kp.sk());
                    } else {
                        let (ek, dk) = f::KG::keygen_from_seed(
                            seed[..32].try_into().unwrap(),
                            seed[32..].try_into().unwrap(),
                        );
                        o.absorb(&ek.into_bytes());
                        o.absorb(&dk.into_bytes());
                    }
                }
                let mut d = [0u8; 32];
                o.finalize().squeeze(&mut d);
                println!(
                    "{} {oracle}: {}",
                    stringify!($name),
                    d.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
            }
        }
    };
}
digest!(d512, mlkem512, ml_kem_512, 2, 800, 1632, 768);
digest!(d768, mlkem768, ml_kem_768, 3, 1184, 2400, 1088);
digest!(d1024, mlkem1024, ml_kem_1024, 4, 1568, 3168, 1568);
