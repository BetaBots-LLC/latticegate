//! SLH-DSA (latticegate-slhdsa), the six SHAKE parameter sets: verifying-key
//! decoding, verification of arbitrary signatures, fixed valid signatures
//! with changes, and private-key import with the key check of FIPS 205,
//! Section 3.1.
//!
//! Input: one byte that selects the parameter set (byte % 6: 128s, 128f,
//! 192s, 192f, 256s, 256f) and the mode (byte / 6 % 4), then
//!
//! - mode 0: a verifying key;
//! - mode 1: verifying key ‖ context length (1 byte) ‖ context ‖ message
//!   length (1 byte) ‖ message ‖ signature;
//! - mode 2: changes to a fixed valid signature, as (offset high, offset
//!   low, XOR mask) triples (fast sets only: the parameter set is byte % 3
//!   of 128f, 192f, 256f);
//! - mode 3: a private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (fast sets
//!   only, as in mode 2: a correct-length import costs a key generation,
//!   65 to 100 ms for the "s" sets before instrumentation).
//!
//! Checked beyond "no panic": an accepted verifying key encodes back to the
//! same bytes; `verify` and `verify_internal` on M′ = 0 ‖ |ctx| ‖ ctx ‖ M
//! (FIPS 205, Algorithm 24) agree; a changed signature never verifies and
//! the unchanged one does; an accepted private key exports to the same
//! bytes, its seed is the first 3n bytes and its verifying key the last 2n.
//! The fixed signatures are made at build time (`fuzz/build.rs`): nothing
//! is signed in the loop.

#![no_main]

use libfuzzer_sys::fuzz_target;

const MESSAGE: &[u8] = b"latticegate fuzz fixture";

macro_rules! parameter_set {
    ($name:ident, $module:ident) => {
        mod $name {
            use latticegate_slhdsa::$module::{
                SEED_LEN, SIGNING_KEY_LEN, SigningKey, VERIFYING_KEY_LEN, VerifyingKey,
            };

            pub(crate) fn verifying_key(bytes: &[u8]) {
                if let Ok(key) = VerifyingKey::from_bytes(bytes) {
                    assert_eq!(bytes.len(), VERIFYING_KEY_LEN, "a key of the wrong length");
                    assert_eq!(
                        &key.to_bytes()[..],
                        bytes,
                        "decode then encode is the identity"
                    );
                }
            }

            pub(crate) fn verify(input: &[u8]) {
                if input.len() < VERIFYING_KEY_LEN {
                    return;
                }
                let (public, rest) = input.split_at(VERIFYING_KEY_LEN);
                let (context, rest) = super::take_prefixed(rest);
                let (message, signature) = super::take_prefixed(rest);
                let key = VerifyingKey::from_bytes(public).expect("the right length");
                let direct = key.verify(message, context, signature).is_ok();
                let mut m_prime = vec![0, u8::try_from(context.len()).expect("at most 255")];
                m_prime.extend_from_slice(context);
                m_prime.extend_from_slice(message);
                let internal = key.verify_internal(&m_prime, signature).is_ok();
                assert_eq!(direct, internal, "verify and verify_internal disagree");
            }

            // Called for the fast sets only (mode 3).
            #[allow(dead_code)]
            pub(crate) fn private_key(bytes: &[u8]) {
                let Ok(key) = SigningKey::from_expanded_bytes(bytes) else {
                    return;
                };
                assert_eq!(bytes.len(), SIGNING_KEY_LEN, "a key of the wrong length");
                assert_eq!(
                    &key.to_expanded_bytes()[..],
                    bytes,
                    "import then export is the identity"
                );
                assert_eq!(
                    &key.to_seed()[..],
                    &bytes[..SEED_LEN],
                    "the seed is the first 3n bytes"
                );
                assert_eq!(
                    &key.verifying_key().to_bytes()[..],
                    &bytes[SEED_LEN - VERIFYING_KEY_LEN / 2..],
                    "the verifying key is PK.seed ‖ PK.root"
                );
            }
        }
    };
}

parameter_set!(set128s, shake128s);
parameter_set!(set128f, shake128f);
parameter_set!(set192s, shake192s);
parameter_set!(set192f, shake192f);
parameter_set!(set256s, shake256s);
parameter_set!(set256f, shake256f);

macro_rules! fixed_signature {
    ($name:ident, $module:ident, $set:literal) => {
        mod $name {
            use latticegate_slhdsa::$module::{SIGNATURE_LEN, VerifyingKey};

            const PUBLIC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/slhdsa-", $set, ".pk"));
            const SIGNATURE: &[u8; SIGNATURE_LEN] =
                include_bytes!(concat!(env!("OUT_DIR"), "/slhdsa-", $set, ".sig"));

            pub(crate) fn changed_signature(changes: &[u8]) {
                let key = VerifyingKey::from_bytes(PUBLIC).expect("the fixed key");
                let mut signature = *SIGNATURE;
                for change in changes.chunks_exact(3) {
                    let offset = usize::from(u16::from_be_bytes([change[0], change[1]]));
                    signature[offset % SIGNATURE_LEN] ^= change[2];
                }
                let verifies = key.verify(super::MESSAGE, b"", &signature).is_ok();
                assert_eq!(
                    verifies,
                    signature == *SIGNATURE,
                    "a changed signature verified, or the valid one did not"
                );
            }
        }
    };
}

fixed_signature!(fixed128f, shake128f, "128f");
fixed_signature!(fixed192f, shake192f, "192f");
fixed_signature!(fixed256f, shake256f, "256f");

/// Splits off a field prefixed with its one-byte length (shorter if the
/// input ends first).
fn take_prefixed(input: &[u8]) -> (&[u8], &[u8]) {
    let Some((&len, rest)) = input.split_first() else {
        return (&[], &[]);
    };
    rest.split_at(usize::from(len).min(rest.len()))
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let set = selector % 6;
    match selector / 6 % 4 {
        0 => match set {
            0 => set128s::verifying_key(input),
            1 => set128f::verifying_key(input),
            2 => set192s::verifying_key(input),
            3 => set192f::verifying_key(input),
            4 => set256s::verifying_key(input),
            _ => set256f::verifying_key(input),
        },
        1 => match set {
            0 => set128s::verify(input),
            1 => set128f::verify(input),
            2 => set192s::verify(input),
            3 => set192f::verify(input),
            4 => set256s::verify(input),
            _ => set256f::verify(input),
        },
        2 => match set % 3 {
            0 => fixed128f::changed_signature(input),
            1 => fixed192f::changed_signature(input),
            _ => fixed256f::changed_signature(input),
        },
        _ => match set % 3 {
            0 => set128f::private_key(input),
            1 => set192f::private_key(input),
            _ => set256f::private_key(input),
        },
    }
});
