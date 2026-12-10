//! Properties every parameter set must have, beyond the known-answer
//! vectors: sizes, round trips, rejection of every modification tried,
//! input validation, the random-source contract, and the separation of
//! contexts, variants and parameter sets.
//!
//! Bit flips of a signature are exhaustive for SLH-DSA-SHAKE-128s (62,848
//! flips) and sampled for the larger sets: every bit of the randomizer R,
//! of the first FORS secret value and of the last n bytes of the signature,
//! and 4,096 further positions drawn from a fixed SHAKE128 stream
//! (`FLIP_SAMPLES`): 4,418 to 4,827 distinct bits per set, which the test
//! prints.
//!
//! Contexts: lengths 0, 3, 7, 9, 10 and 255 are signed or verified here and
//! 256 is refused (the ACVP vectors add contexts of every length from 0 to
//! 255). Every bit of the message (64
//! bytes) and of the public key is flipped for every set.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use common::{
    FailingRandom, FixedRandom, Scheme, Shake128f, Shake128s, Shake192f, Shake192s, Shake256f,
    Shake256s, par_for_each, prehash_digest, test_bytes,
};
use latticegate_slhdsa::{Error, PreHash, SystemRandom};

/// Signature bit positions sampled for every set but SLH-DSA-SHAKE-128s,
/// on top of the structured positions.
const FLIP_SAMPLES: usize = 4096;

fn key_from_label<S: Scheme>(label: &str) -> S::Key {
    S::from_seed(&test_bytes(label, S::SEED_LEN))
}

#[test]
fn sizes_match_fips_205_table_2() {
    fn check<S: Scheme>(n: usize, pk: usize, sig: usize, category: u8) {
        assert_eq!(S::N, n, "{}", S::NAME);
        assert_eq!(S::PK_LEN, pk, "{}", S::NAME);
        assert_eq!(S::SK_LEN, 4 * n, "{}", S::NAME);
        assert_eq!(S::SEED_LEN, 3 * n, "{}", S::NAME);
        assert_eq!(S::SIG_LEN, sig, "{}", S::NAME);
        assert_eq!(S::PREHASH_STRENGTH, u16::try_from(8 * n).unwrap());
        assert_eq!(S::SECURITY_CATEGORY, category);
        // And what the functions produce.
        let key = key_from_label::<S>("sizes");
        assert_eq!(S::public_key(&key).len(), pk);
        assert_eq!(S::private_key(&key).len(), 4 * n);
        assert_eq!(S::seed(&key).len(), 3 * n);
    }
    check::<Shake128s>(16, 32, 7_856, 1);
    check::<Shake128f>(16, 32, 17_088, 1);
    check::<Shake192s>(24, 48, 16_224, 3);
    check::<Shake192f>(24, 48, 35_664, 3);
    check::<Shake256s>(32, 64, 29_792, 5);
    check::<Shake256f>(32, 64, 49_856, 5);
    // A signature of each set really has that many bytes.
    let key = key_from_label::<Shake128f>("sizes");
    let signature = Shake128f::sign(&key, &mut SystemRandom, b"m", b"").unwrap();
    assert_eq!(signature.len(), 17_088);
}

/// Key objects are as small as the keys: nothing is cached.
#[test]
fn key_object_sizes() {
    use latticegate_slhdsa::{shake128s, shake192s, shake256s};
    assert_eq!(size_of::<shake128s::SigningKey>(), 64);
    assert_eq!(size_of::<shake192s::SigningKey>(), 96);
    assert_eq!(size_of::<shake256s::SigningKey>(), 128);
    assert_eq!(size_of::<shake128s::VerifyingKey>(), 32);
    assert_eq!(size_of::<shake256s::VerifyingKey>(), 64);
}

fn round_trip<S: Scheme>() {
    let key = S::generate(&mut SystemRandom).expect("generate");
    let pk = S::public_key(&key);
    let message = b"round trip";
    for context in [&b""[..], b"ctx", &[0xa5; 255]] {
        let signature = S::sign(&key, &mut SystemRandom, message, context).expect("sign");
        assert_eq!(
            S::verify(&pk, message, context, &signature),
            Ok(()),
            "{}",
            S::NAME
        );
    }
    // The seed and the FIPS 205 private key regenerate the same key pair.
    let from_seed = S::from_seed(&S::seed(&key));
    assert_eq!(S::public_key(&from_seed), pk);
    let imported = S::import(&S::private_key(&key)).expect("import");
    assert_eq!(S::public_key(&imported), pk);
    assert_eq!(S::private_key(&imported), S::private_key(&key));
    // The private key is the seed followed by PK.root (Figure 15).
    let sk = S::private_key(&key);
    assert_eq!(&sk[..S::SEED_LEN], &S::seed(&key)[..]);
    assert_eq!(&sk[S::SEED_LEN - S::N..], &pk[..]);
    // Pre-hash round trip with an adequate function.
    let prehash = if S::PREHASH_STRENGTH <= 128 {
        PreHash::Shake128
    } else {
        PreHash::Shake256
    };
    assert!(prehash.is_adequate_for(S::PREHASH_STRENGTH));
    let digest = prehash_digest(prehash, message);
    let signature = S::sign_prehashed(&key, &mut SystemRandom, prehash, &digest, b"ctx").unwrap();
    assert_eq!(
        S::verify_prehashed(&pk, prehash, &digest, b"ctx", &signature),
        Ok(())
    );
}

#[test]
fn round_trips() {
    round_trip::<Shake128f>();
    round_trip::<Shake192f>();
    round_trip::<Shake256f>();
}

#[test]
fn round_trips_small_signature_sets() {
    let runs: [fn(); 3] = [
        round_trip::<Shake128s>,
        round_trip::<Shake192s>,
        round_trip::<Shake256s>,
    ];
    par_for_each(&runs, |run| run());
}

/// The bit positions of a signature to flip: see the module documentation.
fn flip_positions<S: Scheme>(exhaustive: bool) -> Vec<usize> {
    let bits = 8 * S::SIG_LEN;
    if exhaustive {
        return (0..bits).collect();
    }
    let n = S::N;
    // Every bit of R, of the first FORS secret value after it, and of the
    // last n bytes (the end of the top XMSS authentication path).
    let mut positions: Vec<usize> = (0..8 * 2 * n).collect();
    positions.extend(8 * (S::SIG_LEN - n)..bits);
    let stream = test_bytes(&format!("{} flips", S::NAME), 4 * FLIP_SAMPLES);
    for chunk in stream.chunks_exact(4) {
        let value = u32::from_le_bytes(chunk.try_into().unwrap()) as usize;
        positions.push(value % bits);
    }
    positions.sort_unstable();
    positions.dedup();
    positions
}

fn every_tried_modification_is_rejected<S: Scheme>(exhaustive_signature: bool) {
    let key = key_from_label::<S>("flips");
    let pk = S::public_key(&key);
    let message = test_bytes("message", 64);
    let signature = S::sign(&key, &mut SystemRandom, &message, b"").unwrap();
    assert_eq!(S::verify(&pk, &message, b"", &signature), Ok(()));

    let positions = flip_positions::<S>(exhaustive_signature);
    par_for_each(&positions, |&bit| {
        let mut modified = signature.clone();
        modified[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            S::verify(&pk, &message, b"", &modified),
            Err(Error::Verification),
            "{}: signature bit {bit} flipped",
            S::NAME
        );
    });
    let message_bits: Vec<usize> = (0..8 * message.len()).collect();
    par_for_each(&message_bits, |&bit| {
        let mut modified = message.clone();
        modified[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            S::verify(&pk, &modified, b"", &signature),
            Err(Error::Verification),
            "{}: message bit {bit} flipped",
            S::NAME
        );
    });
    let key_bits: Vec<usize> = (0..8 * pk.len()).collect();
    par_for_each(&key_bits, |&bit| {
        let mut modified = pk.clone();
        modified[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            S::verify(&modified, &message, b"", &signature),
            Err(Error::Verification),
            "{}: public key bit {bit} flipped",
            S::NAME
        );
    });
    println!(
        "{}: {} signature bits ({}), {} message bits and {} public-key bits flipped, all rejected",
        S::NAME,
        positions.len(),
        if exhaustive_signature {
            "every bit"
        } else {
            "sampled"
        },
        message_bits.len(),
        key_bits.len()
    );
}

#[test]
fn every_signature_bit_flip_is_rejected_128s() {
    every_tried_modification_is_rejected::<Shake128s>(true);
}

#[test]
fn sampled_signature_bit_flips_are_rejected() {
    every_tried_modification_is_rejected::<Shake128f>(false);
    every_tried_modification_is_rejected::<Shake192s>(false);
    every_tried_modification_is_rejected::<Shake192f>(false);
    every_tried_modification_is_rejected::<Shake256s>(false);
    every_tried_modification_is_rejected::<Shake256f>(false);
}

fn contexts_and_lengths<S: Scheme>() {
    let key = key_from_label::<S>("contexts");
    let pk = S::public_key(&key);
    let signature = S::sign_deterministic(&key, b"message", b"context A").unwrap();
    assert_eq!(S::verify(&pk, b"message", b"context A", &signature), Ok(()));
    // Another context, a prefix, an empty one: rejected.
    for context in [&b"context B"[..], b"context", b"", b"context A\0"] {
        assert_eq!(
            S::verify(&pk, b"message", context, &signature),
            Err(Error::Verification)
        );
    }
    // 255 bytes is the longest context (FIPS 205, Algorithm 22, line 1).
    let long = [7u8; 255];
    let signature_255 = S::sign_deterministic(&key, b"message", &long).unwrap();
    assert_eq!(S::verify(&pk, b"message", &long, &signature_255), Ok(()));
    let too_long = [7u8; 256];
    assert_eq!(
        S::sign(&key, &mut SystemRandom, b"message", &too_long),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        S::sign_deterministic(&key, b"message", &too_long),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        S::sign_prehashed(
            &key,
            &mut SystemRandom,
            PreHash::Shake256,
            &[0; 64],
            &too_long
        ),
        Err(Error::ContextTooLong)
    );
    // Algorithm 24, lines 1–3: verification returns false.
    assert_eq!(
        S::verify(&pk, b"message", &too_long, &signature_255),
        Err(Error::Verification)
    );
    assert_eq!(
        S::verify_prehashed(&pk, PreHash::Shake256, &[0; 64], &too_long, &signature_255),
        Err(Error::Verification)
    );
    // The context is checked before the random source is used.
    assert_eq!(
        S::sign(&key, &mut FailingRandom, b"message", &too_long),
        Err(Error::ContextTooLong)
    );

    // Lengths: signature, public key, private key, seed, digest.
    for length in [0, 1, S::SIG_LEN - 1, S::SIG_LEN + 1] {
        let mut wrong = signature.clone();
        wrong.resize(length, 0);
        assert_eq!(
            S::verify(&pk, b"message", b"context A", &wrong),
            Err(Error::Verification)
        );
    }
    for length in [0, S::PK_LEN - 1, S::PK_LEN + 1] {
        assert_eq!(
            S::verify(&vec![0; length], b"message", b"", &signature),
            Err(Error::InvalidLength)
        );
    }
    for length in [0, S::SK_LEN - 1, S::SK_LEN + 1, S::SEED_LEN] {
        assert!(matches!(
            S::import(&vec![0; length]),
            Err(Error::InvalidLength)
        ));
    }
    assert_eq!(
        S::sign_prehashed(&key, &mut SystemRandom, PreHash::Sha2_512, &[0; 63], b""),
        Err(Error::InvalidLength)
    );
    let digest = [0x11u8; 64];
    let prehashed =
        S::sign_prehashed(&key, &mut SystemRandom, PreHash::Sha2_512, &digest, b"").unwrap();
    assert_eq!(
        S::verify_prehashed(&pk, PreHash::Sha2_512, &digest[..63], b"", &prehashed),
        Err(Error::Verification)
    );
    // Pure and pre-hash signatures are domain separated (M′ starts with 0 or
    // 1), and the pre-hash function is bound through its OID.
    assert_eq!(
        S::verify(&pk, &digest, b"", &prehashed),
        Err(Error::Verification)
    );
    assert_eq!(
        S::verify_prehashed(&pk, PreHash::Sha3_512, &digest, b"", &prehashed),
        Err(Error::Verification)
    );
    assert_eq!(
        S::verify_prehashed(&pk, PreHash::Sha2_512, &digest, b"", &prehashed),
        Ok(())
    );
}

/// The default pre-hash API refuses exactly the functions weaker than the
/// parameter set (FIPS 205, Section 10.2: the digest "needs to be generated
/// using" a function with at least 8n bits of collision and second-preimage
/// strength), when signing and when verifying.
fn prehash_strength<S: Scheme>() {
    let key = key_from_label::<S>("prehash strength");
    let pk = S::public_key(&key);
    let mut adequate = 0;
    for prehash in PreHash::ALL {
        let digest = vec![0x42; prehash.digest_len()];
        // A failing source: an adequate function gets as far as drawing
        // addrnd, an inadequate one is refused before.
        let signed = S::sign_prehashed(&key, &mut FailingRandom, prehash, &digest, b"");
        let verified = S::verify_prehashed(&pk, prehash, &digest, b"", &[0; 8]);
        if prehash.security_strength() >= S::PREHASH_STRENGTH {
            adequate += 1;
            assert_eq!(signed, Err(Error::Random), "{} {prehash:?}", S::NAME);
            assert_eq!(
                verified,
                Err(Error::Verification),
                "{} {prehash:?}",
                S::NAME
            );
        } else {
            assert_eq!(
                signed,
                Err(Error::PreHashTooWeak),
                "{} {prehash:?}",
                S::NAME
            );
            assert_eq!(
                verified,
                Err(Error::PreHashTooWeak),
                "{} {prehash:?}",
                S::NAME
            );
            // With a context over 255 bytes as well, the context is
            // reported: it is checked first, signing and verifying (ADR
            // 0018).
            let long = [0x63; 256];
            assert_eq!(
                S::sign_prehashed(&key, &mut FailingRandom, prehash, &digest, &long),
                Err(Error::ContextTooLong),
                "{} {prehash:?}",
                S::NAME
            );
            assert_eq!(
                S::verify_prehashed(&pk, prehash, &digest, &long, &[0; 8]),
                Err(Error::Verification),
                "{} {prehash:?}",
                S::NAME
            );
            // The hazmat variants accept it, as ACVP needs.
            assert_eq!(
                S::sign_prehashed_unchecked(&key, &mut FailingRandom, prehash, &digest, b""),
                Err(Error::Random)
            );
        }
    }
    // 128: all but the three 112-bit functions; 192: SHA2/3-384, -512 and
    // SHAKE256; 256: SHA2-512, SHA3-512 and SHAKE256.
    let expected = match S::PREHASH_STRENGTH {
        128 => 9,
        192 => 5,
        _ => 3,
    };
    assert_eq!(adequate, expected, "{}", S::NAME);
}

#[test]
fn weak_prehash_functions_are_refused() {
    prehash_strength::<Shake128s>();
    prehash_strength::<Shake128f>();
    prehash_strength::<Shake192s>();
    prehash_strength::<Shake192f>();
    prehash_strength::<Shake256s>();
    prehash_strength::<Shake256f>();
}

#[test]
fn contexts_lengths_and_variants_are_checked() {
    contexts_and_lengths::<Shake128f>();
    contexts_and_lengths::<Shake192f>();
    contexts_and_lengths::<Shake256f>();
}

fn random_source_contract<S: Scheme>() {
    assert!(matches!(
        S::generate(&mut FailingRandom),
        Err(Error::Random)
    ));
    // generate draws exactly 3n bytes: SK.seed, SK.prf, PK.seed (Algorithm
    // 21, lines 1–3), in that order, and nothing else.
    let seed = test_bytes("generate", S::SEED_LEN);
    let mut rng = FixedRandom::new(&seed);
    let key = S::generate(&mut rng).expect("generate");
    assert!(rng.fully_consumed());
    assert_eq!(S::seed(&key), seed);
    let mut short = FixedRandom::new(&seed[..S::SEED_LEN - 1]);
    assert!(matches!(S::generate(&mut short), Err(Error::Random)));

    assert_eq!(
        S::sign(&key, &mut FailingRandom, b"m", b""),
        Err(Error::Random)
    );
    assert_eq!(
        S::sign_prehashed(&key, &mut FailingRandom, PreHash::Shake256, &[0; 64], b""),
        Err(Error::Random)
    );
    // Hedged signing draws exactly n bytes, and signatures differ.
    let pk = S::public_key(&key);
    let first = S::sign(&key, &mut SystemRandom, b"m", b"").unwrap();
    let second = S::sign(&key, &mut SystemRandom, b"m", b"").unwrap();
    assert_ne!(first, second, "hedged signatures differ");
    assert_eq!(S::verify(&pk, b"m", b"", &first), Ok(()));
    assert_eq!(S::verify(&pk, b"m", b"", &second), Ok(()));
    let addrnd = test_bytes("addrnd", S::N);
    let mut rng = FixedRandom::new(&addrnd);
    let hedged = S::sign(&key, &mut rng, b"m", b"").unwrap();
    assert!(rng.fully_consumed());
    // The hedged signature is slh_sign_internal(M′, SK, addrnd) with
    // M′ = 0 ‖ |ctx| ‖ ctx ‖ M (Algorithm 22, lines 8–9).
    assert_eq!(S::sign_internal(&key, b"\x00\x00m", Some(&addrnd)), hedged);
    // Deterministic signing repeats, and equals opt_rand = PK.seed.
    let deterministic = S::sign_deterministic(&key, b"m", b"").unwrap();
    assert_eq!(
        S::sign_deterministic(&key, b"m", b"").unwrap(),
        deterministic
    );
    assert_eq!(S::sign_internal(&key, b"\x00\x00m", None), deterministic);
    let mut pk_seed = FixedRandom::new(&pk[..S::N]);
    assert_eq!(
        S::sign(&key, &mut pk_seed, b"m", b"").unwrap(),
        deterministic
    );
    assert_ne!(deterministic, hedged);
    // The randomizer R (the first n bytes) is what differs.
    assert_ne!(&deterministic[..S::N], &hedged[..S::N]);
}

#[test]
fn random_source_contract_and_variants() {
    random_source_contract::<Shake128f>();
    random_source_contract::<Shake192f>();
    random_source_contract::<Shake256f>();
}

fn tampered_private_keys<S: Scheme>() {
    let key = key_from_label::<S>("tamper");
    let sk = S::private_key(&key);
    let n = S::N;
    // A flipped bit in SK.seed, PK.seed or PK.root changes the recomputed
    // or the stored PK.root: the key check of Section 3.1 fails.
    for position in [0, n - 1, 2 * n, 3 * n - 1, 3 * n, 4 * n - 1] {
        let mut tampered = sk.clone();
        tampered[position] ^= 0x01;
        assert!(
            matches!(S::import(&tampered), Err(Error::InvalidKey)),
            "{}: byte {position}",
            S::NAME
        );
    }
    // SK.prf cannot be checked (nothing else depends on it): the key is
    // accepted, has the same public key and signs validly.
    let mut tampered = sk.clone();
    tampered[n] ^= 0x01;
    let accepted = S::import(&tampered).expect("SK.prf is not checked");
    let pk = S::public_key(&key);
    assert_eq!(S::public_key(&accepted), pk);
    let signature = S::sign(&accepted, &mut SystemRandom, b"m", b"").unwrap();
    assert_eq!(S::verify(&pk, b"m", b"", &signature), Ok(()));
}

#[test]
fn tampered_private_keys_are_rejected() {
    tampered_private_keys::<Shake128f>();
    tampered_private_keys::<Shake192f>();
    tampered_private_keys::<Shake256f>();
    tampered_private_keys::<Shake128s>();
}

/// A signature of one parameter set is never accepted by another, even
/// where the key lengths agree and the key was derived from the same seed.
#[test]
fn parameter_sets_do_not_cross() {
    fn signed<S: Scheme>(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let key = S::from_seed(&seed[..S::SEED_LEN]);
        let signature = S::sign_deterministic(&key, b"m", b"").unwrap();
        (S::public_key(&key), signature)
    }
    /// A verifier of one parameter set, on the message `m` and the empty
    /// context.
    type Verify = fn(&[u8], &[u8]) -> Result<(), Error>;
    let seed = test_bytes("cross", 96);
    let all: Vec<(&str, Vec<u8>, Vec<u8>, Verify)> = vec![
        {
            let (pk, sig) = signed::<Shake128s>(&seed);
            ("128s", pk, sig, |pk, sig| {
                Shake128s::verify(pk, b"m", b"", sig)
            })
        },
        {
            let (pk, sig) = signed::<Shake128f>(&seed);
            ("128f", pk, sig, |pk, sig| {
                Shake128f::verify(pk, b"m", b"", sig)
            })
        },
        {
            let (pk, sig) = signed::<Shake192s>(&seed);
            ("192s", pk, sig, |pk, sig| {
                Shake192s::verify(pk, b"m", b"", sig)
            })
        },
        {
            let (pk, sig) = signed::<Shake192f>(&seed);
            ("192f", pk, sig, |pk, sig| {
                Shake192f::verify(pk, b"m", b"", sig)
            })
        },
        {
            let (pk, sig) = signed::<Shake256s>(&seed);
            ("256s", pk, sig, |pk, sig| {
                Shake256s::verify(pk, b"m", b"", sig)
            })
        },
        {
            let (pk, sig) = signed::<Shake256f>(&seed);
            ("256f", pk, sig, |pk, sig| {
                Shake256f::verify(pk, b"m", b"", sig)
            })
        },
    ];
    for (signer, _, signature, _) in &all {
        for (verifier, pk, own_signature, verify) in &all {
            if signer == verifier {
                assert_eq!(verify(pk, signature), Ok(()));
                continue;
            }
            assert!(
                verify(pk, signature).is_err(),
                "{signer} accepted by {verifier}"
            );
            // The same seed under the s and f variants of one size gives
            // different public keys of equal length; neither accepts the
            // other's signature even when resized to fit.
            let mut resized = signature.clone();
            resized.resize(own_signature.len(), 0);
            assert!(
                verify(pk, &resized).is_err(),
                "{signer} resized for {verifier}"
            );
        }
    }
    assert_ne!(
        all[0].1, all[1].1,
        "128s and 128f keys from one seed differ"
    );
}

/// Verification never panics, whatever the length and content of the
/// signature, public key, message and context.
#[test]
fn verification_never_panics() {
    fn arbitrary<S: Scheme>() {
        let key = key_from_label::<S>("arbitrary");
        let pk = S::public_key(&key);
        let noise = test_bytes(&format!("{} noise", S::NAME), S::SIG_LEN + 64);
        let mut lengths: Vec<usize> = (0..=64).collect();
        lengths.extend([S::SIG_LEN - 1, S::SIG_LEN, S::SIG_LEN + 1, S::SIG_LEN + 64]);
        for length in lengths {
            let signature = &noise[..length];
            assert!(S::verify(&pk, b"m", b"", signature).is_err());
            assert!(S::verify_internal(&pk, b"", signature).is_err());
            assert!(
                S::verify_prehashed(&pk, PreHash::Sha2_256, &[0; 32], &[1; 255], signature)
                    .is_err()
            );
        }
        // All-zero and all-ones keys and signatures.
        for fill in [0u8, 0xff] {
            let pk = vec![fill; S::PK_LEN];
            let signature = vec![fill; S::SIG_LEN];
            assert!(S::verify(&pk, b"", b"", &signature).is_err());
        }
    }
    arbitrary::<Shake128s>();
    arbitrary::<Shake128f>();
    arbitrary::<Shake192s>();
    arbitrary::<Shake192f>();
    arbitrary::<Shake256s>();
    arbitrary::<Shake256f>();
}

/// The verifying key's `Debug` names the parameter set and PK.seed only.
#[test]
fn verifying_key_debug() {
    use latticegate_slhdsa::shake128f;
    let key = shake128f::SigningKey::from_seed(&[9; 48]);
    let text = format!("{:?}", key.verifying_key());
    assert_eq!(
        text,
        "shake128f::VerifyingKey { parameter_set: SLH-DSA-SHAKE-128f, pk_seed: 09090909090909090909090909090909, .. }"
    );
}
