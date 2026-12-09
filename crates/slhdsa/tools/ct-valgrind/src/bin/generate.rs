//! `generate` with a secret random source (SK.seed, SK.prf and PK.seed),
//! then `sign` and `sign_prehashed` with a secret addrnd, for the fast
//! parameter sets.

use latticegate_ct_grind::running_on_valgrind;
use latticegate_slhdsa::{PreHash, shake128f, shake192f, shake256f};
use latticegate_slhdsa_ct_valgrind::PoisonRandom;

macro_rules! check {
    ($module:ident, $tag:literal) => {{
        let mut rng = PoisonRandom($tag);
        let key = Box::new($module::SigningKey::generate(&mut rng).unwrap());
        let verifying_key = key.verifying_key();
        let signature = key.sign(&mut rng, b"message", b"context").unwrap();
        assert!(
            verifying_key
                .verify(b"message", b"context", &signature)
                .is_ok()
        );
        let digest = [0x5a; 64];
        let signature = key
            .sign_prehashed(&mut rng, PreHash::Shake256, &digest, b"")
            .unwrap();
        assert!(
            verifying_key
                .verify_prehashed(PreHash::Shake256, &digest, b"", &signature)
                .is_ok()
        );
        let _ = key.to_seed();
        let _ = key.to_expanded_bytes();
        eprintln!("{} ok", stringify!($module));
    }};
}

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    check!(shake128f, 3);
    check!(shake192f, 5);
    check!(shake256f, 7);
}
