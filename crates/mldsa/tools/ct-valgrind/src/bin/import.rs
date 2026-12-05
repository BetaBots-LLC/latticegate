//! `from_expanded_bytes` on a secret, valid key (then signing with it) and
//! on secret, invalid keys (s1 out of range, inconsistent t0), for every
//! parameter set: the validation must disclose one bit and nothing else.

use latticegate_ct_grind::{poison, running_on_valgrind, unpoison};
use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
use latticegate_mldsa_ct_valgrind::PoisonRandom;

macro_rules! check {
    ($module:ident, $tag:literal) => {{
        let source = $module::SigningKey::from_seed(&[$tag; 32]);
        let mut bytes = source.to_expanded_bytes();
        poison(&bytes[..]);
        let imported = Box::new($module::SigningKey::from_expanded_bytes(&bytes[..]).unwrap());
        let mut rng = PoisonRandom(u64::from($tag as u8));
        let _ = imported.sign(&mut rng, b"m", b"").unwrap();
        // The last t0 byte changed: t0 no longer matches.
        unpoison(&bytes[..]);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        poison(&bytes[..]);
        assert!($module::SigningKey::from_expanded_bytes(&bytes[..]).is_err());
        // An s1 coefficient out of range: the first packed byte all ones.
        unpoison(&bytes[..]);
        bytes[last] ^= 1;
        bytes[128] = 0xff;
        poison(&bytes[..]);
        assert!($module::SigningKey::from_expanded_bytes(&bytes[..]).is_err());
        eprintln!("{} ok", stringify!($module));
    }};
}

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    check!(mldsa44, 5);
    check!(mldsa65, 6);
    check!(mldsa87, 8);
}
