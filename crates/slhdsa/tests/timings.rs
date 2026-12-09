//! Median wall-clock times of the public operations, for the README table.
//!
//! ```sh
//! cargo test -p latticegate-slhdsa --release --test timings -- --ignored --nocapture
//! ```

#![allow(missing_docs, clippy::print_stdout)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use latticegate_slhdsa::{
    SystemRandom, shake128f, shake128s, shake192f, shake192s, shake256f, shake256s,
};

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn time(runs: usize, mut operation: impl FnMut()) -> Duration {
    operation();
    median(
        (0..runs)
            .map(|_| {
                let start = Instant::now();
                operation();
                start.elapsed()
            })
            .collect(),
    )
}

macro_rules! measure {
    ($module:ident, $runs:literal) => {{
        let message = [0x42u8; 1024];
        let key = $module::SigningKey::from_seed(&[7; $module::SEED_LEN]);
        let verifying_key = key.verifying_key();
        let expanded = key.to_expanded_bytes();
        let signature = key.sign(&mut SystemRandom, &message, b"").unwrap();
        let generate = time($runs, || {
            black_box($module::SigningKey::generate(&mut SystemRandom).unwrap());
        });
        let from_seed = time($runs, || {
            black_box($module::SigningKey::from_seed(black_box(
                &[7; $module::SEED_LEN],
            )));
        });
        let import = time($runs, || {
            black_box($module::SigningKey::from_expanded_bytes(&expanded[..]).unwrap());
        });
        let sign = time($runs, || {
            black_box(key.sign(&mut SystemRandom, &message, b"").unwrap());
        });
        let verify = time(5 * $runs, || {
            verifying_key.verify(&message, b"", &signature).unwrap();
        });
        println!(
            "| {} | {:?} | {:?} | {:?} | {:?} | {:?} |",
            stringify!($module),
            generate,
            from_seed,
            import,
            sign,
            verify
        );
    }};
}

#[test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
fn timings() {
    println!("| set | generate | from_seed | from_expanded_bytes | sign | verify |");
    measure!(shake128f, 21);
    measure!(shake192f, 21);
    measure!(shake256f, 21);
    measure!(shake128s, 5);
    measure!(shake192s, 5);
    measure!(shake256s, 5);
}
