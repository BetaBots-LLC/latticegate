//! Measurement: the smallest thread stack on which each public operation
//! completes, on the machine and in the build profile the test runs in.
//!
//! ```sh
//! cargo test -p latticegate-mldsa --all-features --test stack_usage -- --ignored --nocapture smallest_stack
//! cargo test -p latticegate-mldsa --all-features --profile dev --test stack_usage -- --ignored --nocapture smallest_stack
//! ```
//!
//! The first line measures the workspace test profile (optimised, with debug
//! assertions), the second an unoptimised build, which is what `cargo run`
//! and `cargo test` give an application that sets no profile.
//!
//! Method: a child process runs one operation on a thread with a stack of a
//! given size; it either finishes or dies of a stack overflow. A bisection
//! finds the smallest size, in steps of 4 KiB, at which it finishes. The
//! figure includes what the operation returns and the few kilobytes a thread
//! needs to start. It is what a caller must provide, which is why it is
//! larger than the peaks `tools/stack-residue` reports. Windows reserves
//! stacks in units of 64 KiB, so figures there move in those steps. Linux
//! on AArch64 gives no thread less than 128 KiB, so an operation that needs
//! less than that reads there as the smallest size tried (12 KiB).
//!
//! Continuous integration prints this table on every platform it tests
//! (issue 54 asked for the Windows figures). `tests/stack_budget.rs` is the
//! regression test; this file measures, and asserts that the measurement
//! itself works and one limit: with `LATTICEGATE_README_EXAMPLE_MAX_KIB`
//! set, the README's usage example must need no more than that. CI sets it
//! to 960 for the unoptimised build, on every platform, because that is
//! what fits the 1 MiB main thread of a Windows program.

#![allow(missing_docs, clippy::print_stdout)]

use std::hint::black_box;
use std::process::Command;

use latticegate_mldsa::{Error, SystemRandom, mldsa44, mldsa65, mldsa87};

/// Bisection bounds, in KiB. Every operation must fail below the first and
/// complete at the second, or the measurement is meaningless.
const SMALLEST: usize = 8;
const LARGEST: usize = 8 * 1024;

type Operation = (String, Box<dyn Fn() + Send + Sync>);

/// The example under "Usage" in the README, statement for statement: the
/// first code a new user runs.
fn readme_usage_example() -> Result<(), Error> {
    let mut rng = SystemRandom;
    let signing_key = mldsa65::SigningKey::generate(&mut rng)?;
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key.sign(&mut rng, b"message", b"my-protocol v1")?;
    verifying_key.verify(b"message", b"my-protocol v1", &signature)?;
    let seed = signing_key
        .to_seed()
        .expect("generated keys keep their seed");
    let restored = mldsa65::SigningKey::from_seed(&seed);
    let public: [u8; mldsa65::VERIFYING_KEY_LEN] = verifying_key.to_bytes();
    let imported = mldsa65::VerifyingKey::from_bytes(&public)?;
    assert_eq!(imported, restored.verifying_key());
    Ok(())
}

macro_rules! operations {
    ($module:ident, $name:literal, $out:ident) => {{
        let key = Box::new($module::SigningKey::from_seed(&[7; 32]));
        let expanded = key.to_expanded_bytes().to_vec();
        let public = key.verifying_key().to_bytes().to_vec();
        let signature = key
            .sign(&mut SystemRandom, b"message", b"ctx")
            .expect("sign")
            .to_vec();
        $out.push((
            format!("{} generate", $name),
            Box::new(|| {
                black_box($module::SigningKey::generate(&mut SystemRandom).expect("generate"));
            }) as Box<dyn Fn() + Send + Sync>,
        ));
        $out.push((
            format!("{} from_seed", $name),
            Box::new(|| {
                black_box($module::SigningKey::from_seed(black_box(&[7; 32])));
            }),
        ));
        $out.push((
            format!("{} from_expanded_bytes", $name),
            Box::new(move || {
                black_box($module::SigningKey::from_expanded_bytes(&expanded).expect("import"));
            }),
        ));
        $out.push((format!("{} sign", $name), {
            let key = Box::new($module::SigningKey::from_seed(&[7; 32]));
            Box::new(move || {
                black_box(
                    key.sign(&mut SystemRandom, b"message", b"ctx")
                        .expect("sign"),
                );
            })
        }));
        $out.push((format!("{} verifying_key", $name), {
            let key = Box::new($module::SigningKey::from_seed(&[7; 32]));
            Box::new(move || {
                black_box(key.verifying_key());
            })
        }));
        $out.push((format!("{} VerifyingKey::from_bytes", $name), {
            let public = public.clone();
            Box::new(move || {
                black_box($module::VerifyingKey::from_bytes(&public).expect("public key"));
            })
        }));
        $out.push((format!("{} verify", $name), {
            let verifying_key =
                Box::new($module::VerifyingKey::from_bytes(&public).expect("public key"));
            Box::new(move || {
                verifying_key
                    .verify(b"message", b"ctx", &signature)
                    .expect("valid");
            })
        }));
    }};
}

/// Every measured operation, in the order of the table.
fn all_operations() -> Vec<Operation> {
    let mut out: Vec<Operation> = vec![
        ("nothing (thread start only)".to_owned(), Box::new(|| {})),
        (
            "README usage example (ML-DSA-65)".to_owned(),
            Box::new(|| readme_usage_example().expect("example")),
        ),
    ];
    operations!(mldsa44, "ML-DSA-44", out);
    operations!(mldsa65, "ML-DSA-65", out);
    operations!(mldsa87, "ML-DSA-87", out);
    out
}

/// Child side: runs operation `PROBE_OP` on a thread with `PROBE_KIB` of
/// stack and prints a marker when it finished. Does nothing unless started
/// by [`smallest_stack_per_operation`].
#[test]
#[ignore = "child process of smallest_stack_per_operation"]
fn stack_probe_child() {
    let (Ok(index), Ok(kib)) = (
        std::env::var("PROBE_OP").map(|v| v.parse::<usize>().expect("operation index")),
        std::env::var("PROBE_KIB").map(|v| v.parse::<usize>().expect("stack size")),
    ) else {
        return;
    };
    // Built on the test's own thread, which has room; only the operation
    // runs on the small stack.
    let operations = all_operations();
    std::thread::Builder::new()
        .stack_size(kib * 1024)
        .spawn(move || (operations[index].1)())
        .expect("spawn")
        .join()
        .expect("the operation itself does not panic");
    println!("PROBE_DONE");
}

/// Whether operation `index` completes on a thread with `kib` KiB of stack.
fn completes(index: usize, kib: usize) -> bool {
    let out = Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            "--exact",
            "stack_probe_child",
            "--ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env("PROBE_OP", index.to_string())
        .env("PROBE_KIB", kib.to_string())
        .output()
        .expect("run the child");
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("PROBE_DONE")
}

/// The smallest stack, in KiB and to within 4 KiB, on which operation
/// `index` completes.
fn smallest_stack(index: usize, name: &str) -> usize {
    assert!(
        completes(index, LARGEST),
        "{name} does not complete even with {LARGEST} KiB"
    );
    // In units of 4 KiB: `low` fails (or is below every thread), `high` completes.
    let (mut low, mut high) = (SMALLEST / 4, LARGEST / 4);
    while high - low > 1 {
        let middle = usize::midpoint(low, high);
        if completes(index, middle * 4) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high * 4
}

#[test]
#[ignore = "measurement; run with --ignored --nocapture"]
fn smallest_stack_per_operation() {
    let operations = all_operations();
    let profile = if cfg!(debug_assertions) {
        "debug assertions on"
    } else {
        "debug assertions off"
    };
    println!(
        "smallest thread stack per operation, {}-{}, {profile}:",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    let mut figures = Vec::new();
    for (index, (name, _)) in operations.iter().enumerate() {
        let kib = smallest_stack(index, name);
        println!("stack: {name:<40} {kib:>6} KiB");
        figures.push(kib);
    }
    // The measurement works: starting a thread costs something, every
    // operation costs more than nothing, and the bisection found a size
    // below its upper bound for each.
    assert_eq!(operations.len(), 2 + 3 * 7);
    let nothing = figures[0];
    assert!((SMALLEST..LARGEST).contains(&nothing));
    for ((name, _), kib) in operations.iter().zip(&figures).skip(1) {
        assert!(
            *kib >= nothing,
            "{name}: {kib} KiB is less than an empty thread"
        );
        assert!(*kib < LARGEST, "{name}: no size below {LARGEST} KiB works");
    }
    if let Ok(limit) = std::env::var("LATTICEGATE_README_EXAMPLE_MAX_KIB") {
        let limit: usize = limit.parse().expect("a number of KiB");
        let example = figures[1];
        assert!(
            example <= limit,
            "the README usage example needs {example} KiB of stack in this build, more than \
             {limit} KiB: it would not fit the 1 MiB main thread of a Windows program. Find \
             what grew with `cargo run` in tools/stack-residue (crates/mldsa/README.md, \
             \"Memory footprint\")."
        );
        println!("stack: the README usage example fits {limit} KiB");
    }
}
