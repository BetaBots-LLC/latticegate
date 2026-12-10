//! ML-KEM (latticegate-mlkem, and the run-time API of `latticegate` over
//! it): encapsulation-key decoding (the modulus check of FIPS 203, Section
//! 7.2), expanded decapsulation-key import (the hash check of Section 7.3),
//! and decapsulation of arbitrary ciphertexts, for ML-KEM-512, -768 and
//! -1024.
//!
//! Input: one byte that selects the parameter set (byte % 3) and the mode
//! (byte / 3 % 4), then
//!
//! - mode 0: an encapsulation key;
//! - mode 1: an expanded decapsulation key;
//! - mode 2: a ciphertext, decapsulated with a fixed key;
//! - mode 3: changes to a fixed valid ciphertext, as (offset high, offset
//!   low, XOR mask) triples.
//!
//! Checked beyond "no panic": an accepted key encodes back to the same
//! bytes; the primitive and `latticegate` accept the same encapsulation
//! keys, and every expanded key `latticegate` accepts (it adds a
//! pairwise-consistency test) the primitive accepts (with the AWS-LC
//! backend: once ŝ is reduced mod q, the one documented difference); decapsulation is
//! deterministic, fails exactly on a wrong length, and both APIs derive the
//! same secret; a changed ciphertext never yields the encapsulated secret
//! (implicit rejection) and the unchanged one does.

#![no_main]

use std::sync::LazyLock;

use latticegate::KemAlgorithm;
use latticegate_fuzz_fixtures::FixedRandom;
use libfuzzer_sys::fuzz_target;

/// Whether `latticegate` runs on its AWS-LC backend, as it reports.
fn aws_lc() -> bool {
    latticegate::backend::active().id() == latticegate::backend::BackendId::AwsLc
}

/// `bytes` with every coefficient of ŝ (the first `s_hat_len` bytes of an
/// expanded decapsulation key, ByteEncode12, FIPS 203 Algorithm 5) reduced
/// mod q = 3329.
fn reduce_s_hat(bytes: &[u8], s_hat_len: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for chunk in out[..s_hat_len].chunks_exact_mut(3) {
        let first = (u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8)) % 3329;
        let second = (u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4)) % 3329;
        let [first_low, first_high] = first.to_le_bytes();
        let [second_low, second_high] = (second << 4).to_le_bytes();
        chunk[0] = first_low;
        chunk[1] = first_high | second_low;
        chunk[2] = second_high;
    }
    out
}

/// The 64-byte seed (d ‖ z) of the fixed key of each parameter set.
fn kem_seed(index: u8) -> [u8; 64] {
    [0x20_u8.wrapping_add(index); 64]
}

macro_rules! parameter_set {
    ($name:ident, $module:ident, $algorithm:expr, $index:expr) => {
        mod $name {
            use super::*;
            use latticegate_mlkem::$module::{
                CIPHERTEXT_LEN, DecapsulationKey, ENCAPSULATION_KEY_LEN, EncapsulationKey,
            };

            const ALGORITHM: KemAlgorithm = $algorithm;

            struct Fixed {
                key: DecapsulationKey,
                wrapped: latticegate::DecapsulationKey,
                ciphertext: [u8; CIPHERTEXT_LEN],
                secret: [u8; 32],
            }

            static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
                let seed = kem_seed($index);
                let key = DecapsulationKey::from_seed(&seed);
                // The AWS-LC backend cannot make a key from a seed (decision
                // record 0016): it imports the primitive's expanded key.
                let wrapped = if aws_lc() {
                    latticegate::DecapsulationKey::from_expanded_bytes(
                        ALGORITHM,
                        &key.to_expanded_bytes()[..],
                    )
                    .expect("the primitive's expanded key")
                } else {
                    latticegate::DecapsulationKey::from_seed(ALGORITHM, &seed)
                        .expect("a 64-byte seed")
                };
                let (ciphertext, secret) = key
                    .encapsulation_key()
                    .encapsulate(&mut FixedRandom::new(3))
                    .expect("a working random source");
                Fixed {
                    key,
                    wrapped,
                    ciphertext,
                    secret: *secret.as_bytes(),
                }
            });

            pub(crate) fn run(mode: u8, input: &[u8]) {
                match mode {
                    0 => encapsulation_key(input),
                    1 => decapsulation_key(input),
                    2 => decapsulate(input),
                    _ => changed_ciphertext(input),
                }
            }

            fn encapsulation_key(bytes: &[u8]) {
                let primitive = EncapsulationKey::from_bytes(bytes);
                let wrapped = latticegate::EncapsulationKey::from_bytes(ALGORITHM, bytes);
                assert_eq!(primitive.is_ok(), wrapped.is_ok(), "the two APIs disagree");
                let Ok(key) = primitive else {
                    return;
                };
                assert_eq!(bytes.len(), ENCAPSULATION_KEY_LEN);
                assert_eq!(
                    &key.to_bytes()[..],
                    bytes,
                    "decode then encode is the identity"
                );
                let _ = key.encapsulate(&mut FixedRandom::new(5));
            }

            fn decapsulation_key(bytes: &[u8]) {
                let primitive = DecapsulationKey::from_expanded_bytes(bytes);
                let wrapped = latticegate::DecapsulationKey::from_expanded_bytes(ALGORITHM, bytes);
                // AWS-LC makes the checks of FIPS 203, Section 7.3 and a
                // pairwise-consistency test, but not the primitive's stricter
                // range check on ŝ (a documented difference, interop/README.md).
                // So with the AWS-LC backend a key the primitive refuses may be
                // accepted only for that reason: with ŝ reduced mod q, the
                // primitive must accept it.
                if wrapped.is_ok() && primitive.is_err() {
                    assert!(aws_lc(), "latticegate accepted a key the primitive refuses");
                    assert!(
                        DecapsulationKey::from_expanded_bytes(&reduce_s_hat(
                            bytes,
                            ENCAPSULATION_KEY_LEN - 32
                        ))
                        .is_ok(),
                        "latticegate (aws-lc) accepted a key the primitive refuses for a \
                         reason other than a coefficient of ŝ at or above q"
                    );
                }
                let Ok(key) = primitive else {
                    return;
                };
                assert_eq!(
                    &key.to_expanded_bytes()[..],
                    bytes,
                    "import then export is the identity"
                );
                let ciphertext = &FIXED.ciphertext;
                let first = key.decapsulate(ciphertext);
                let second = key.decapsulate(ciphertext);
                assert_eq!(
                    first.as_bytes(),
                    second.as_bytes(),
                    "decapsulation is deterministic"
                );
                if let Ok(wrapped) = wrapped {
                    let other = wrapped.decapsulate(ciphertext).expect("the right length");
                    assert_eq!(other.as_bytes(), first.as_bytes(), "the two APIs disagree");
                }
            }

            fn decapsulate(ciphertext: &[u8]) {
                let fixed = &*FIXED;
                let first = fixed.key.decapsulate_slice(ciphertext);
                assert_eq!(
                    first.is_ok(),
                    ciphertext.len() == CIPHERTEXT_LEN,
                    "only the length decides"
                );
                let second = fixed.key.decapsulate_slice(ciphertext);
                let wrapped = fixed.wrapped.decapsulate(ciphertext);
                match (first, second, wrapped) {
                    (Ok(a), Ok(b), Ok(c)) => {
                        assert_eq!(a.as_bytes(), b.as_bytes(), "decapsulation is deterministic");
                        assert_eq!(&a.as_bytes()[..], c.as_bytes(), "the two APIs disagree");
                    }
                    (Err(_), Err(_), Err(_)) => {}
                    _ => panic!("the two APIs disagree on whether to decapsulate"),
                }
            }

            fn changed_ciphertext(changes: &[u8]) {
                let fixed = &*FIXED;
                let mut ciphertext = fixed.ciphertext;
                for change in changes.chunks_exact(3) {
                    let offset = usize::from(u16::from_be_bytes([change[0], change[1]]));
                    ciphertext[offset % CIPHERTEXT_LEN] ^= change[2];
                }
                let secret = fixed.key.decapsulate(&ciphertext);
                assert_eq!(
                    *secret.as_bytes() == fixed.secret,
                    ciphertext == fixed.ciphertext,
                    "a changed ciphertext gave the encapsulated secret, or the valid one did not"
                );
            }
        }
    };
}

parameter_set!(set512, mlkem512, KemAlgorithm::MlKem512, 0);
parameter_set!(set768, mlkem768, KemAlgorithm::MlKem768, 1);
parameter_set!(set1024, mlkem1024, KemAlgorithm::MlKem1024, 2);

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let mode = selector / 3 % 4;
    match selector % 3 {
        0 => set512::run(mode, input),
        1 => set768::run(mode, input),
        _ => set1024::run(mode, input),
    }
});
