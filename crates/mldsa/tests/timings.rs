//! Wall-clock timings per operation and parameter set (median of many runs),
//! the source of the figures in the README. A measurement, not a check: it
//! is `#[ignore]`d and prints its results. Run it with
//! `cargo test -p latticegate-mldsa --release --test timings -- --ignored --nocapture`.
//!
//! (Added from the independent robustness review; its stack-depth probes
//! were replaced by `tests/stack_budget.rs` and `tools/stack-residue`.)

#![allow(missing_docs, clippy::print_stdout)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use latticegate_mldsa::SystemRandom;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v[v.len() / 2]
}

macro_rules! time_set {
    ($name:literal, $module:ident) => {{
        use latticegate_mldsa::$module::{SigningKey, VerifyingKey};
        let mut rng = SystemRandom;
        let mut keygen = Vec::new();
        let mut from_seed = Vec::new();
        let mut sign = Vec::new();
        let mut verify = Vec::new();
        let mut pk_parse = Vec::new();
        let mut sk_import = Vec::new();
        let msg = [0x42u8; 1024];
        for i in 0..300u32 {
            let t = Instant::now();
            let sk = Box::new(SigningKey::generate(&mut rng).unwrap());
            keygen.push(t.elapsed());
            let t = Instant::now();
            black_box(Box::new(SigningKey::from_seed(black_box(&[i.to_le_bytes()[0]; 32]))));
            from_seed.push(t.elapsed());
            let vk = Box::new(sk.verifying_key());
            let pk = vk.to_bytes();
            let t = Instant::now();
            black_box(Box::new(VerifyingKey::from_bytes(black_box(&pk)).unwrap()));
            pk_parse.push(t.elapsed());
            let expanded = sk.to_expanded_bytes();
            let t = Instant::now();
            black_box(Box::new(SigningKey::from_expanded_bytes(black_box(&expanded[..])).unwrap()));
            sk_import.push(t.elapsed());
            for _ in 0..5 {
                let t = Instant::now();
                let sig = sk.sign(&mut rng, &msg, b"").unwrap();
                sign.push(t.elapsed());
                let t = Instant::now();
                vk.verify(&msg, b"", black_box(&sig)).unwrap();
                verify.push(t.elapsed());
            }
        }
        let max_sign = sign.iter().max().copied().unwrap();
        println!(
            "ML-DSA-{}: generate(+PCT) {:?} | from_seed {:?} | sign(1KiB) median {:?} max {:?} | verify(1KiB) {:?} | VerifyingKey::from_bytes {:?} | from_expanded_bytes {:?}",
            $name,
            median(keygen),
            median(from_seed),
            median(sign),
            max_sign,
            median(verify),
            median(pk_parse),
            median(sk_import),
        );
    }};
}

#[test]
#[ignore = "measurement only: prints median timings; see the module documentation"]
fn timings() {
    time_set!("44", mldsa44);
    time_set!("65", mldsa65);
    time_set!("87", mldsa87);
}
