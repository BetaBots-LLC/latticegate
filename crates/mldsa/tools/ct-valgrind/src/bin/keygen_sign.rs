//! Key derivation from a secret seed (`from_seed`), then hedged signing of
//! external μ with secret rnd, for every parameter set.

use latticegate_ct_grind::{poison, running_on_valgrind};
use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
use latticegate_mldsa_ct_valgrind::{PoisonRandom, SIGNATURES_PER_KEY};

macro_rules! check {
    ($module:ident, $tag:literal) => {{
        let mut seed = [0u8; 32];
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = u8::try_from(i).unwrap().wrapping_mul(31).wrapping_add($tag);
        }
        poison(&seed);
        let key = Box::new($module::SigningKey::from_seed(&seed));
        let verifying_key = key.verifying_key();
        let mut rng = PoisonRandom(u64::from($tag as u8));
        for message in 0..SIGNATURES_PER_KEY {
            let mut hasher = verifying_key.mu_hasher(b"").unwrap();
            hasher.update(&[message]);
            let mu = hasher.finalize();
            let signature = key.sign_mu(&mut rng, &mu).unwrap();
            assert!(verifying_key.verify_mu(&mu, &signature).is_ok());
        }
        eprintln!("{} ok", stringify!($module));
    }};
}

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    check!(mldsa44, 7);
    check!(mldsa65, 9);
    check!(mldsa87, 11);
}
