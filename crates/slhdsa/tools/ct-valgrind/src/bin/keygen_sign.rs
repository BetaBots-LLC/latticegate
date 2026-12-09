//! Key derivation from a secret seed (`from_seed`, every byte of
//! SK.seed ‖ SK.prf ‖ PK.seed marked secret), then hedged signing with a
//! secret addrnd, deterministic signing, and signing through the internal
//! interface, for the three fast parameter sets. For SLH-DSA-SHAKE-128s,
//! -192s and -256s, key derivation only: each set is a monomorphisation of
//! its own, but their signatures are slow under Valgrind, so the one
//! "s"-set signature that is checked is in `sign_small`, run on demand.

use latticegate_ct_grind::{poison, running_on_valgrind};
use latticegate_slhdsa::{shake128f, shake128s, shake192f, shake192s, shake256f, shake256s};
use latticegate_slhdsa_ct_valgrind::PoisonRandom;

macro_rules! check {
    ($module:ident, $tag:literal, $messages:literal) => {{
        let mut seed = [0u8; $module::SEED_LEN];
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = u8::try_from(i).unwrap().wrapping_mul(31).wrapping_add($tag);
        }
        poison(&seed);
        let key = Box::new($module::SigningKey::from_seed(&seed));
        let verifying_key = key.verifying_key();
        let mut rng = PoisonRandom(u64::from($tag as u8));
        for message in 0..$messages {
            let signature = key.sign(&mut rng, &[message], b"ctx").unwrap();
            assert!(verifying_key.verify(&[message], b"ctx", &signature).is_ok());
        }
        let signature = key.sign_deterministic(b"deterministic", b"").unwrap();
        assert!(
            verifying_key
                .verify(b"deterministic", b"", &signature)
                .is_ok()
        );
        let addrnd = [0x33u8; $module::SEED_LEN / 3];
        poison(&addrnd);
        let signature = key.sign_internal(b"internal", Some(&addrnd));
        assert!(
            verifying_key
                .verify_internal(b"internal", &signature)
                .is_ok()
        );
        eprintln!("{} ok", stringify!($module));
    }};
}

/// Key derivation of an "s" set from a secret seed.
macro_rules! derive_only {
    ($module:ident, $tag:literal) => {{
        let mut seed = [0u8; $module::SEED_LEN];
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = u8::try_from(i).unwrap().wrapping_mul(37).wrapping_add($tag);
        }
        poison(&seed);
        let key = Box::new($module::SigningKey::from_seed(&seed));
        let _ = key.verifying_key();
        eprintln!("{} (key derivation) ok", stringify!($module));
    }};
}

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    check!(shake128f, 7, 2);
    check!(shake192f, 9, 1);
    check!(shake256f, 11, 1);
    // The "s" sets: key derivation only, from a secret seed (a signature
    // is slow under Valgrind: see `sign_small`).
    derive_only!(shake128s, 13);
    derive_only!(shake192s, 15);
    derive_only!(shake256s, 17);
}
