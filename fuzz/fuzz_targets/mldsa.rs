//! ML-DSA (latticegate-mldsa, and the run-time API of `latticegate` over
//! it): verifying-key decoding, signature decoding and verification of
//! arbitrary bytes, and expanded signing-key import, for ML-DSA-44, -65 and
//! -87.
//!
//! Input: one byte that selects the parameter set (byte % 3) and the mode
//! (byte / 3 % 4), then
//!
//! - mode 0: a verifying key;
//! - mode 1: verifying key ‖ context length (1 byte) ‖ context ‖ message
//!   length (1 byte) ‖ message ‖ signature;
//! - mode 2: changes to a fixed valid signature, as (offset high, offset
//!   low, XOR mask) triples;
//! - mode 3: an expanded signing key (FIPS 204 skEncode).
//!
//! Checked beyond "no panic": an accepted key encodes back to the same
//! bytes, and the primitive and `latticegate` accept the same keys; the
//! one-shot verification, verification through an externally computed μ
//! and `latticegate`'s verification agree; HashML-DSA verification of the
//! same bytes (the first byte of the message picks one of the twelve
//! pre-hash functions, the rest is the digest) refuses exactly the
//! functions weaker than the parameter set, with `PreHashTooWeak` in the
//! primitive and `WeakPreHash` in `latticegate`, and the two agree on the
//! others; a changed signature never verifies and the unchanged one does;
//! an imported expanded key encodes back to the same bytes and its
//! signatures verify.

#![no_main]

use std::sync::LazyLock;

use latticegate::{PreHash, SignatureAlgorithm};
use latticegate_fuzz_fixtures::{FixedRandom, seed};
use libfuzzer_sys::fuzz_target;

const MESSAGE: &[u8] = b"latticegate fuzz fixture";

macro_rules! parameter_set {
    ($name:ident, $module:ident, $algorithm:expr, $index:expr) => {
        mod $name {
            use super::*;
            use latticegate_mldsa::$module::{
                LAMBDA, SIGNATURE_LEN, SigningKey, VERIFYING_KEY_LEN, VerifyingKey,
            };

            const ALGORITHM: SignatureAlgorithm = $algorithm;

            static SIGNED: LazyLock<(VerifyingKey, [u8; SIGNATURE_LEN])> = LazyLock::new(|| {
                let key = SigningKey::from_seed(&seed($index));
                let signature = key
                    .sign(&mut FixedRandom::new(7), MESSAGE, b"")
                    .expect("signing with a working random source");
                (key.verifying_key(), signature)
            });

            pub(crate) fn run(mode: u8, input: &[u8]) {
                match mode {
                    0 => verifying_key(input),
                    1 => verify(input),
                    2 => changed_signature(input),
                    _ => expanded_key(input),
                }
            }

            fn verifying_key(bytes: &[u8]) {
                let primitive = VerifyingKey::from_bytes(bytes);
                let wrapped = latticegate::VerifyingKey::from_bytes(ALGORITHM, bytes);
                assert_eq!(primitive.is_ok(), wrapped.is_ok(), "the two APIs disagree");
                if let Ok(key) = primitive {
                    assert_eq!(
                        &key.to_bytes()[..],
                        bytes,
                        "decode then encode is the identity"
                    );
                }
            }

            fn verify(input: &[u8]) {
                if input.len() < VERIFYING_KEY_LEN {
                    return;
                }
                let (public, rest) = input.split_at(VERIFYING_KEY_LEN);
                let (context, rest) = take_prefixed(rest);
                let (message, signature) = take_prefixed(rest);
                let Ok(key) = VerifyingKey::from_bytes(public) else {
                    return;
                };
                let direct = key.verify(message, context, signature).is_ok();
                let mut hasher = key
                    .mu_hasher(context)
                    .expect("a context of at most 255 bytes");
                hasher.update(message);
                let through_mu = key.verify_mu(&hasher.finalize(), signature).is_ok();
                let wrapped_key = latticegate::VerifyingKey::from_bytes(ALGORITHM, public)
                    .expect("the primitive accepted this key");
                let wrapped = wrapped_key.verify(message, context, signature);
                assert_eq!(direct, through_mu, "verify and verify_mu disagree");
                if let Some((&pick, digest)) = message.split_first() {
                    prehashed(&key, &wrapped_key, pick, digest, context, signature);
                }
                // The AWS-LC backend verifies with the empty context only and
                // refuses any other (decision record 0016).
                if latticegate::backend::active().id() == latticegate::backend::BackendId::AwsLc
                    && !context.is_empty()
                {
                    assert!(
                        matches!(
                            wrapped,
                            Err(latticegate::Error::NotSupportedByBackend { .. })
                        ),
                        "a non-empty context was not refused"
                    );
                    return;
                }
                assert_eq!(direct, wrapped.is_ok(), "the two APIs disagree");
            }

            /// HashML-DSA verification of `digest` with the function `pick`
            /// selects: the primitive refuses exactly the functions weaker
            /// than the parameter set (FIPS 204, Section 5.4), and
            /// `latticegate` refuses the same ones with its own error and
            /// otherwise agrees with the primitive (or, on the AWS-LC
            /// backend, refuses HashML-DSA).
            fn prehashed(
                key: &VerifyingKey,
                wrapped: &latticegate::VerifyingKey,
                pick: u8,
                digest: &[u8],
                context: &[u8],
                signature: &[u8],
            ) {
                let prehash = PreHash::ALL[usize::from(pick) % PreHash::ALL.len()];
                let primitive = key.verify_prehashed(prehash, digest, context, signature);
                let wrapped = wrapped.verify_prehashed(prehash, digest, context, signature);
                if !prehash.is_adequate_for(LAMBDA) {
                    assert_eq!(
                        primitive,
                        Err(latticegate_mldsa::Error::PreHashTooWeak),
                        "a weak pre-hash was not refused"
                    );
                    assert!(
                        matches!(wrapped, Err(latticegate::Error::WeakPreHash { .. })),
                        "latticegate did not refuse a weak pre-hash: {wrapped:?}"
                    );
                    return;
                }
                assert!(
                    matches!(
                        primitive,
                        Ok(()) | Err(latticegate_mldsa::Error::Verification)
                    ),
                    "an adequate pre-hash was refused: {primitive:?}"
                );
                if latticegate::backend::active().id() == latticegate::backend::BackendId::AwsLc {
                    assert!(
                        matches!(
                            wrapped,
                            Err(latticegate::Error::NotSupportedByBackend { .. })
                        ),
                        "HashML-DSA was not refused by the AWS-LC backend"
                    );
                    return;
                }
                assert_eq!(
                    primitive.is_ok(),
                    wrapped.is_ok(),
                    "the two APIs disagree on a pre-hash signature"
                );
            }

            fn changed_signature(changes: &[u8]) {
                let (key, valid) = &*SIGNED;
                let mut signature = *valid;
                for change in changes.chunks_exact(3) {
                    let offset = usize::from(u16::from_be_bytes([change[0], change[1]]));
                    signature[offset % SIGNATURE_LEN] ^= change[2];
                }
                let verifies = key.verify(MESSAGE, b"", &signature).is_ok();
                assert_eq!(
                    verifies,
                    signature == *valid,
                    "a changed signature verified, or the valid one did not"
                );
            }

            fn expanded_key(bytes: &[u8]) {
                let primitive = SigningKey::from_expanded_bytes(bytes);
                let wrapped = latticegate::SigningKey::from_expanded_bytes(ALGORITHM, bytes);
                assert_eq!(primitive.is_ok(), wrapped.is_ok(), "the two APIs disagree");
                let Ok(key) = primitive else {
                    return;
                };
                assert_eq!(
                    &key.to_expanded_bytes()[..],
                    bytes,
                    "import then export is the identity"
                );
                let signature = key
                    .sign(&mut FixedRandom::new(1), MESSAGE, b"")
                    .expect("signing with a working random source");
                key.verifying_key()
                    .verify(MESSAGE, b"", &signature)
                    .expect("an imported key's signature verifies");
            }
        }
    };
}

parameter_set!(set44, mldsa44, SignatureAlgorithm::MlDsa44, 0);
parameter_set!(set65, mldsa65, SignatureAlgorithm::MlDsa65, 1);
parameter_set!(set87, mldsa87, SignatureAlgorithm::MlDsa87, 2);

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
    let mode = selector / 3 % 4;
    match selector % 3 {
        0 => set44::run(mode, input),
        1 => set65::run(mode, input),
        _ => set87::run(mode, input),
    }
});
