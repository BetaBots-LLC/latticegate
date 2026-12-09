//! `from_expanded_bytes` on a secret, valid private key (then signing with
//! it) and on secret, invalid keys (PK.root and SK.seed changed), for the
//! fast parameter sets, and on a valid and an invalid key (without signing)
//! for SLH-DSA-SHAKE-128s, -192s and -256s: the key check of FIPS 205,
//! Section 3.1 must disclose one bit and nothing else.

use latticegate_ct_grind::{poison, running_on_valgrind, unpoison};
use latticegate_slhdsa::{shake128f, shake128s, shake192f, shake192s, shake256f, shake256s};
use latticegate_slhdsa_ct_valgrind::PoisonRandom;

macro_rules! check {
    ($module:ident, $tag:literal) => {{
        let source = $module::SigningKey::from_seed(&[$tag; $module::SEED_LEN]);
        let mut bytes = source.to_expanded_bytes();
        poison(&bytes[..]);
        let imported = Box::new($module::SigningKey::from_expanded_bytes(&bytes[..]).unwrap());
        let mut rng = PoisonRandom(u64::from($tag as u8));
        let _ = imported.sign(&mut rng, b"m", b"").unwrap();
        // The last byte of PK.root changed: the recomputed root differs.
        unpoison(&bytes[..]);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        poison(&bytes[..]);
        assert!($module::SigningKey::from_expanded_bytes(&bytes[..]).is_err());
        // SK.seed changed instead.
        unpoison(&bytes[..]);
        bytes[last] ^= 1;
        bytes[0] ^= 0x80;
        poison(&bytes[..]);
        assert!($module::SigningKey::from_expanded_bytes(&bytes[..]).is_err());
        eprintln!("{} ok", stringify!($module));
    }};
}

/// A secret, valid private key of an "s" set, imported (the key check
/// recomputes PK.root), and one with PK.root changed, refused.
macro_rules! import_only {
    ($module:ident, $tag:literal) => {{
        let source = $module::SigningKey::from_seed(&[$tag; $module::SEED_LEN]);
        let mut bytes = source.to_expanded_bytes();
        poison(&bytes[..]);
        let _ = Box::new($module::SigningKey::from_expanded_bytes(&bytes[..]).unwrap());
        unpoison(&bytes[..]);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        poison(&bytes[..]);
        assert!($module::SigningKey::from_expanded_bytes(&bytes[..]).is_err());
        eprintln!("{} ok", stringify!($module));
    }};
}

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    check!(shake128f, 5);
    check!(shake192f, 6);
    check!(shake256f, 8);
    // The "s" sets: import only (no signature).
    import_only!(shake128s, 9);
    import_only!(shake192s, 10);
    import_only!(shake256s, 12);
}
