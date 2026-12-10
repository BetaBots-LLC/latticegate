//! The `aws-lc` backend (decision record 0016) against the first-party
//! backend, and every row of its capability table.
//!
//! One build has one backend, so the first-party side here is the
//! first-party primitives themselves (`latticegate-mldsa`,
//! `latticegate-mlkem`), which are what the `native` backend runs:
//!
//! - keys from seeds agree byte for byte (public keys, and the expanded
//!   private keys through the PKCS#8 `both` check);
//! - signatures made by each verify under the other (hedged signatures
//!   differ in bytes; AWS-LC cannot sign deterministically, so no
//!   byte-identical comparison of signatures is possible);
//! - an encapsulation by each decapsulates under the other to the same
//!   secret, and implicit rejection gives the same secret on both;
//! - malformed public keys, signatures and ciphertexts are refused by both;
//! - each capability the table marks "refused" is refused with
//!   `Error::NotSupportedByBackend`, before anything is computed.

#![cfg(feature = "aws-lc")]
#![allow(missing_docs)]

mod common;

use common::{Scripted, assert_refused, mlkem_expanded};
use latticegate::SecureRandom as _;
use latticegate::{
    DecapsulationKey, EncapsulationKey, Error, KemAlgorithm, PreHash, SignatureAlgorithm,
    SigningKey, SystemRandom, VerifyingKey, backend,
};
use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
use latticegate_mlkem::{mlkem512, mlkem768, mlkem1024};

const ML_DSA: [SignatureAlgorithm; 3] = [
    SignatureAlgorithm::MlDsa44,
    SignatureAlgorithm::MlDsa65,
    SignatureAlgorithm::MlDsa87,
];
const ML_KEM: [KemAlgorithm; 3] = [
    KemAlgorithm::MlKem512,
    KemAlgorithm::MlKem768,
    KemAlgorithm::MlKem1024,
];

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    SystemRandom.fill(&mut out).unwrap();
    out
}

/// Seeds for the agreement tests: the all-zero and all-one seeds and
/// random ones.
fn seeds<const N: usize>(random_count: usize) -> Vec<[u8; N]> {
    let mut seeds = vec![[0u8; N], [0xffu8; N]];
    seeds.extend((0..random_count).map(|_| random::<N>()));
    seeds
}

// ---- First-party ML-DSA, by parameter set ----------------------------------

/// (public key, expanded private key) of the first-party primitive.
fn native_keygen(algorithm: SignatureAlgorithm, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => {
            let key = mldsa44::SigningKey::from_seed(seed);
            (
                key.verifying_key().to_bytes().to_vec(),
                key.to_expanded_bytes().to_vec(),
            )
        }
        SignatureAlgorithm::MlDsa65 => {
            let key = mldsa65::SigningKey::from_seed(seed);
            (
                key.verifying_key().to_bytes().to_vec(),
                key.to_expanded_bytes().to_vec(),
            )
        }
        _ => {
            let key = mldsa87::SigningKey::from_seed(seed);
            (
                key.verifying_key().to_bytes().to_vec(),
                key.to_expanded_bytes().to_vec(),
            )
        }
    }
}

/// A hedged first-party signature (fresh randomness) with `context`.
fn native_sign(
    algorithm: SignatureAlgorithm,
    seed: &[u8; 32],
    message: &[u8],
    context: &[u8],
    rnd: &[u8; 32],
) -> Vec<u8> {
    let mut rng = Scripted::new(rnd);
    match algorithm {
        SignatureAlgorithm::MlDsa44 => mldsa44::SigningKey::from_seed(seed)
            .sign(&mut rng, message, context)
            .unwrap()
            .to_vec(),
        SignatureAlgorithm::MlDsa65 => mldsa65::SigningKey::from_seed(seed)
            .sign(&mut rng, message, context)
            .unwrap()
            .to_vec(),
        _ => mldsa87::SigningKey::from_seed(seed)
            .sign(&mut rng, message, context)
            .unwrap()
            .to_vec(),
    }
}

/// The first-party verifier's verdict.
fn native_verify(
    algorithm: SignatureAlgorithm,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => mldsa44::VerifyingKey::from_bytes(public)
            .unwrap()
            .verify(message, context, signature)
            .is_ok(),
        SignatureAlgorithm::MlDsa65 => mldsa65::VerifyingKey::from_bytes(public)
            .unwrap()
            .verify(message, context, signature)
            .is_ok(),
        _ => mldsa87::VerifyingKey::from_bytes(public)
            .unwrap()
            .verify(message, context, signature)
            .is_ok(),
    }
}

/// PKCS#8 `both` (RFC 9881, Section 6): imports only if the backend's
/// expansion of `seed` equals `expanded` byte for byte.
fn pkcs8_both(algorithm: SignatureAlgorithm, seed: &[u8], expanded: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = contents.len();
        if len < 0x100 {
            out.extend([0x81, u8::try_from(len).unwrap()]);
        } else {
            out.extend([
                0x82,
                u8::try_from(len >> 8).unwrap(),
                u8::try_from(len & 0xff).unwrap(),
            ]);
        }
        out.extend_from_slice(contents);
        out
    }
    fn short(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(contents.len()).unwrap()];
        out.extend_from_slice(contents);
        out
    }
    let last = match algorithm {
        SignatureAlgorithm::MlDsa44 => 0x11,
        SignatureAlgorithm::MlDsa65 => 0x12,
        _ => 0x13,
    };
    let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last];
    let both = tlv(0x30, &[short(0x04, seed), tlv(0x04, expanded)].concat());
    let mut contents = short(0x02, &[0]);
    contents.extend(short(0x30, &short(0x06, &oid)));
    contents.extend(tlv(0x04, &both));
    tlv(0x30, &contents)
}

// ---- ML-DSA agreement -------------------------------------------------------

/// A seed gives the same public key and the same expanded private key under
/// AWS-LC as under the first-party primitive, whichever way the key is
/// made: from the seed, from `generate_with_rng`, from the PKCS#8 seed
/// form, or (for a key AWS-LC generated) from the seed read back from it.
#[test]
fn ml_dsa_keys_from_seeds_agree_byte_for_byte() {
    for algorithm in ML_DSA {
        for seed in seeds::<32>(30) {
            let (public, expanded) = native_keygen(algorithm, &seed);
            let key = SigningKey::from_seed(algorithm, &seed).unwrap();
            assert_eq!(key.verifying_key().to_bytes(), public, "{algorithm}");
            assert_eq!(key.to_seed().unwrap().as_bytes(), &seed[..]);
            // The `both` form imports only if AWS-LC's expansion of the
            // seed is the first-party expansion, byte for byte.
            let both =
                SigningKey::from_pkcs8_der(algorithm, &pkcs8_both(algorithm, &seed, &expanded))
                    .unwrap();
            assert_eq!(both.verifying_key().to_bytes(), public);
            // ...and the first-party expanded key imports into AWS-LC.
            let imported = SigningKey::from_expanded_bytes(algorithm, &expanded).unwrap();
            assert_eq!(imported.verifying_key().to_bytes(), public);
            assert_eq!(imported.to_seed().unwrap_err(), Error::SeedUnavailable);
            // generate_with_rng draws exactly the seed.
            let mut rng = Scripted::new(&seed);
            let drawn = SigningKey::generate_with_rng(algorithm, &mut rng).unwrap();
            assert!(rng.exhausted());
            assert_eq!(drawn.verifying_key().to_bytes(), public);
            // PKCS#8 export is the seed form, which round-trips.
            let pem = key.to_pkcs8_pem().unwrap();
            let restored = SigningKey::from_pkcs8_pem(algorithm, pem.as_str()).unwrap();
            assert_eq!(restored.verifying_key().to_bytes(), public);
        }
        // A key AWS-LC generates keeps its seed (read back from AWS-LC's
        // own PKCS#8), and the first-party primitive derives the same key
        // from it.
        for _ in 0..10 {
            let key = SigningKey::generate(algorithm).unwrap();
            let seed: [u8; 32] = key.to_seed().unwrap().as_bytes().try_into().unwrap();
            assert_eq!(
                native_keygen(algorithm, &seed).0,
                key.verifying_key().to_bytes()
            );
            assert_eq!(key.to_pkcs8_der().unwrap().len(), 54);
        }
    }
}

/// Signatures cross: AWS-LC's verify under the first-party verifier, the
/// first-party primitive's (with its own fresh randomness) verify under
/// AWS-LC, and a modified message, signature or key fails on both.
#[test]
fn ml_dsa_signatures_verify_under_the_other_backend() {
    let messages: [&[u8]; 4] = [b"", b"a", &[0x5a; 135], &[0x01; 4096]];
    for algorithm in ML_DSA {
        for seed in seeds::<32>(5) {
            let key = SigningKey::from_seed(algorithm, &seed).unwrap();
            let public = key.verifying_key().to_bytes();
            let verifier = VerifyingKey::from_bytes(algorithm, &public).unwrap();
            for message in messages {
                // AWS-LC signs; both verify. Hedged: two signatures differ.
                let signature = key.sign(message, b"").unwrap();
                let again = key.sign(message, b"").unwrap();
                assert_ne!(signature, again, "hedged signing");
                for s in [&signature, &again] {
                    assert!(native_verify(algorithm, &public, message, b"", s));
                    verifier.verify(message, b"", s).unwrap();
                }
                // The first-party primitive signs; AWS-LC verifies.
                let native = native_sign(algorithm, &seed, message, b"", &random::<32>());
                verifier.verify(message, b"", &native).unwrap();
                // Modified inputs fail on both sides.
                let mut tampered = signature.clone();
                tampered[signature.len() / 2] ^= 0x10;
                assert_eq!(
                    verifier.verify(message, b"", &tampered),
                    Err(Error::InvalidSignature)
                );
                assert!(!native_verify(algorithm, &public, message, b"", &tampered));
                let other = [message, b"!"].concat();
                assert_eq!(
                    verifier.verify(&other, b"", &signature),
                    Err(Error::InvalidSignature)
                );
                assert!(!native_verify(algorithm, &public, &other, b"", &signature));
                // A signature made with a context does not verify as one
                // made without: AWS-LC rejects it, never ignores the
                // context it was not given.
                let with_context = native_sign(algorithm, &seed, message, b"ctx", &random::<32>());
                assert_eq!(
                    verifier.verify(message, b"", &with_context),
                    Err(Error::InvalidSignature)
                );
                assert_refused(verifier.verify(message, b"ctx", &with_context));
            }
            // Under another key: both reject.
            let other = SigningKey::generate(algorithm).unwrap();
            let signature = other.sign(b"m", b"").unwrap();
            assert_eq!(
                verifier.verify(b"m", b"", &signature),
                Err(Error::InvalidSignature)
            );
            assert!(!native_verify(algorithm, &public, b"m", b"", &signature));
        }
    }
}

/// Malformed public keys and signatures: refused by both, with the same
/// error class through this crate's API (tests/wycheproof.rs runs the
/// Wycheproof files under each backend with the same expectations).
#[test]
fn ml_dsa_malformed_inputs_are_refused_alike() {
    for algorithm in ML_DSA {
        let key = SigningKey::generate(algorithm).unwrap();
        let public = key.verifying_key().to_bytes();
        let signature = key.sign(b"m", b"").unwrap();
        let verifier = key.verifying_key();
        for len in [0, 1, public.len() - 1, public.len() + 1] {
            assert!(matches!(
                VerifyingKey::from_bytes(algorithm, &vec![0u8; len]),
                Err(Error::InvalidLength { .. })
            ));
        }
        for len in [0, 1, signature.len() - 1, signature.len() + 1] {
            let mut wrong = signature.clone();
            wrong.resize(len, 0);
            assert_eq!(
                verifier.verify(b"m", b"", &wrong),
                Err(Error::InvalidSignature)
            );
            assert!(!native_verify(algorithm, &public, b"m", b"", &wrong));
        }
        // The all-zero and all-one signatures.
        for fill in [0x00, 0xff] {
            let wrong = vec![fill; signature.len()];
            assert_eq!(
                verifier.verify(b"m", b"", &wrong),
                Err(Error::InvalidSignature)
            );
            assert!(!native_verify(algorithm, &public, b"m", b"", &wrong));
        }
        // Contexts longer than 255 bytes: the first-party errors.
        assert_eq!(key.sign(b"m", &[0; 256]), Err(Error::ContextTooLong));
        assert_eq!(
            verifier.verify(b"m", &[0; 256], &signature),
            Err(Error::InvalidSignature)
        );
    }
}

/// μ is computed by `latticegate-mldsa` under either backend and equals
/// the first-party value; a signer that accepts μ (not AWS-LC through
/// aws-lc-rs) can use it.
#[test]
fn mu_is_the_first_party_value() {
    let seed = random::<32>();
    let typed = mldsa65::SigningKey::from_seed(&seed);
    let key = SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &seed).unwrap();
    let mut ours = key.verifying_key().mu_hasher(b"context").unwrap();
    let mut theirs = typed.verifying_key().mu_hasher(b"context").unwrap();
    ours.update(b"message");
    theirs.update(b"message");
    let mu = ours.finalize();
    assert_eq!(mu, theirs.finalize());
    // The first-party signature of μ verifies under AWS-LC as a pure
    // signature of the message (with that context, which AWS-LC refuses;
    // so with the empty context).
    let mut empty = key.verifying_key().mu_hasher(b"").unwrap();
    empty.update(b"message");
    let signature = typed
        .sign_mu(&mut Scripted::new(&random::<32>()), &empty.finalize())
        .unwrap();
    key.verifying_key()
        .verify(b"message", b"", &signature)
        .unwrap();
}

// ---- ML-KEM agreement -------------------------------------------------------

/// Decapsulation by the first-party primitive.
type Decapsulate = Box<dyn Fn(&[u8]) -> Vec<u8>>;
/// Encapsulation with `m` by the first-party primitive: (c, K).
type Encapsulate = Box<dyn Fn(&[u8; 32]) -> (Vec<u8>, Vec<u8>)>;

/// The first-party primitive's key for a seed.
struct NativeKem {
    ek: Vec<u8>,
    decapsulate: Decapsulate,
    encapsulate: Encapsulate,
}

fn native_kem(algorithm: KemAlgorithm, seed: &[u8; 64]) -> NativeKem {
    macro_rules! build {
        ($module:ident) => {{
            let key = $module::DecapsulationKey::from_seed(seed);
            let ek = key.encapsulation_key();
            let ek_bytes = ek.to_bytes().to_vec();
            NativeKem {
                ek: ek_bytes,
                decapsulate: Box::new(move |c| {
                    key.decapsulate_slice(c).unwrap().as_bytes().to_vec()
                }),
                encapsulate: Box::new(move |m| {
                    let (c, k) = ek.encapsulate(&mut Scripted::new(m)).unwrap();
                    (c.to_vec(), k.as_bytes().to_vec())
                }),
            }
        }};
    }
    match algorithm {
        KemAlgorithm::MlKem512 => build!(mlkem512),
        KemAlgorithm::MlKem768 => build!(mlkem768),
        _ => build!(mlkem1024),
    }
}

/// An encapsulation by either side decapsulates under the other to the
/// same secret; a modified ciphertext gives the same implicit-rejection
/// secret on both (it is a function of z and c only). AWS-LC's key is the
/// first-party expanded key for the seed, imported: aws-lc-rs 1.19 cannot
/// make one from the seed.
#[test]
fn ml_kem_encapsulations_cross_both_ways() {
    for algorithm in ML_KEM {
        for seed in seeds::<64>(10) {
            let native = native_kem(algorithm, &seed);
            let key =
                DecapsulationKey::from_expanded_bytes(algorithm, &mlkem_expanded(algorithm, &seed))
                    .unwrap();
            assert_eq!(key.encapsulation_key().to_bytes(), native.ek);
            let public = EncapsulationKey::from_bytes(algorithm, &native.ek).unwrap();
            for _ in 0..5 {
                // AWS-LC encapsulates, the first-party primitive decapsulates.
                let (ciphertext, secret) = public.encapsulate().unwrap();
                assert_eq!((native.decapsulate)(&ciphertext), secret.as_bytes());
                assert!(key.decapsulate(&ciphertext).unwrap().ct_eq(&secret));
                // The first-party primitive encapsulates, AWS-LC decapsulates.
                let (ciphertext, secret) = (native.encapsulate)(&random::<32>());
                assert_eq!(
                    key.decapsulate(&ciphertext).unwrap().as_bytes(),
                    &secret[..]
                );
                // Implicit rejection agrees.
                let mut modified = ciphertext.clone();
                modified[0] ^= 1;
                let rejected = key.decapsulate(&modified).unwrap();
                assert_eq!(rejected.as_bytes(), &(native.decapsulate)(&modified)[..]);
                assert_ne!(rejected.as_bytes(), &secret[..]);
            }
        }
    }
}

/// Malformed encapsulation keys (a coefficient at or above q, in every
/// position class) and ciphertexts of the wrong length: refused by both.
#[test]
fn ml_kem_malformed_inputs_are_refused_alike() {
    for algorithm in ML_KEM {
        let native = native_kem(algorithm, &random::<64>());
        let mut state = 0x5eed_a051u64;
        let low = |value: u16, bits: u16| u8::try_from(value & ((1 << bits) - 1)).unwrap();
        for _ in 0..200 {
            let mut ek = native.ek.clone();
            // Coefficient i (12 bits, little-endian packing) := a value in
            // [q, 4095].
            let i = usize::try_from(common::next_u64(&mut state) % 256).unwrap();
            let value = 3329 + u16::try_from(common::next_u64(&mut state) % 767).unwrap();
            let byte = 3 * (i / 2);
            if i % 2 == 0 {
                ek[byte] = low(value, 8);
                ek[byte + 1] = (ek[byte + 1] & 0xf0) | low(value >> 8, 4);
            } else {
                ek[byte + 1] = (ek[byte + 1] & 0x0f) | (low(value, 4) << 4);
                ek[byte + 2] = low(value >> 4, 8);
            }
            let ours = EncapsulationKey::from_bytes(algorithm, &ek);
            let theirs = match algorithm {
                KemAlgorithm::MlKem512 => mlkem512::EncapsulationKey::from_bytes(&ek).is_ok(),
                KemAlgorithm::MlKem768 => mlkem768::EncapsulationKey::from_bytes(&ek).is_ok(),
                _ => mlkem1024::EncapsulationKey::from_bytes(&ek).is_ok(),
            };
            assert!(!theirs);
            assert_eq!(ours.unwrap_err(), Error::InvalidEncapsulationKey);
        }
        let key = DecapsulationKey::from_expanded_bytes(
            algorithm,
            &mlkem_expanded(algorithm, &random::<64>()),
        )
        .unwrap();
        let length = algorithm.ciphertext_len();
        for len in [0, 1, length - 1, length + 1] {
            assert!(matches!(
                key.decapsulate(&vec![0u8; len]),
                Err(Error::InvalidLength { .. })
            ));
        }
        for len in [0, native.ek.len() - 1, native.ek.len() + 1] {
            assert!(matches!(
                EncapsulationKey::from_bytes(algorithm, &vec![0u8; len]),
                Err(Error::InvalidLength { .. })
            ));
        }
    }
}

// ---- The capability table ---------------------------------------------------

/// Asserts a refusal whose message names one of the capabilities that
/// `Backend::refused` lists.
#[track_caller]
fn listed<T: core::fmt::Debug>(result: Result<T, Error>) -> String {
    let message = assert_refused(result);
    assert!(
        backend::active()
            .refused()
            .iter()
            .any(|capability| message.contains(capability)),
        "{message}"
    );
    message
}

/// Every row marked "refused" in decision record 0016, in the order of
/// `Backend::refused`, and the error each gives.
#[test]
fn every_refused_capability_is_refused() {
    let refused = backend::active().refused();
    let key = SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap();
    let verifier = key.verifying_key();
    let signature = key.sign(b"m", b"").unwrap();
    let mu = [0u8; 64];
    let digest = [0u8; 64];

    // 1. A non-empty context, signing and verifying.
    listed(key.sign(b"m", b"ctx"));
    listed(verifier.verify(b"m", b"ctx", &signature));
    // 2. HashML-DSA.
    listed(key.sign_prehashed(PreHash::Sha2_512, &digest, b""));
    listed(key.sign_prehashed_with_rng(
        &mut Scripted::new(&[0; 32]),
        PreHash::Sha2_512,
        &digest,
        b"",
    ));
    listed(verifier.verify_prehashed(PreHash::Sha2_512, &digest, b"", &signature));
    // 3. External μ (signing and verifying; computing μ is allowed).
    listed(key.sign_mu(&mu));
    listed(key.sign_mu_with_rng(&mut Scripted::new(&[0; 32]), &mu));
    listed(verifier.verify_mu(&mu, &signature));
    verifier.mu_hasher(b"").unwrap();
    // 4. Signing randomness from the caller.
    listed(key.sign_with_rng(&mut Scripted::new(&[0; 32]), b"m", b""));
    for algorithm in ML_KEM {
        // 5. ML-KEM key generation and seeds.
        listed(DecapsulationKey::generate(algorithm));
        listed(DecapsulationKey::generate_with_rng(
            algorithm,
            &mut Scripted::new(&[0; 64]),
        ));
        listed(DecapsulationKey::from_seed(algorithm, &[0; 64]));
        let expanded = mlkem_expanded(algorithm, &random::<64>());
        let key = DecapsulationKey::from_expanded_bytes(algorithm, &expanded).unwrap();
        assert_eq!(key.to_seed().unwrap_err(), Error::SeedUnavailable);
        assert_eq!(key.to_pkcs8_der().unwrap_err(), Error::SeedUnavailable);
        // 6. Encapsulation randomness from the caller.
        listed(
            key.encapsulation_key()
                .encapsulate_with_rng(&mut Scripted::new(&[0; 32])),
        );
        // 7. The import's consistency test with the caller's randomness.
        listed(DecapsulationKey::from_expanded_bytes_with_rng(
            algorithm,
            &expanded,
            &mut Scripted::new(&[0; 32]),
        ));
    }
    // 8. SLH-DSA: tests/slh_dsa.rs (needs the `slh-dsa` feature).
    // 9 and 10. The hybrids (need the `hybrid` feature).
    #[cfg(feature = "hybrid")]
    for algorithm in [KemAlgorithm::XWing, KemAlgorithm::X25519MlKem768] {
        listed(DecapsulationKey::generate(algorithm));
        listed(DecapsulationKey::from_seed(algorithm, &[0; 32]));
        listed(EncapsulationKey::from_bytes(
            algorithm,
            &vec![0; algorithm.encapsulation_key_len()],
        ));
    }
    #[cfg(feature = "hybrid")]
    {
        let pem = common::data("xwing/xwing11-D-1-private-key.pem");
        listed(DecapsulationKey::from_pkcs8_pem(KemAlgorithm::XWing, &pem));
        let pem = common::data("xwing/xwing11-D-2-public-key.pem");
        listed(EncapsulationKey::from_public_key_pem(
            KemAlgorithm::XWing,
            &pem,
        ));
    }
    assert_eq!(refused.len(), 10);
}

/// Every refusal names the capability and the way out, and computes
/// nothing (the inputs that would be invalid are not even looked at).
#[test]
fn refusals_say_what_to_do_next() {
    let error = DecapsulationKey::generate(KemAlgorithm::MlKem768).unwrap_err();
    let text = error.to_string();
    assert!(text.starts_with("the aws-lc backend of this build cannot do this: ML-KEM"));
    assert!(text.contains("Nothing was computed"));
    assert!(text.contains("build latticegate without the `aws-lc` Cargo feature"));
    for word in ["validated", "certified", "compliant", "approved"] {
        assert!(!text.contains(word), "{word}");
    }
}
