//! Measurement: the smallest thread stack on which each public operation
//! completes, on the machine and in the build profile the test runs in.
//!
//! ```sh
//! cargo test -p latticegate-slhdsa --all-features --test stack_usage -- --ignored --nocapture smallest_stack
//! cargo test -p latticegate-slhdsa --all-features --profile dev --test stack_usage -- --ignored --nocapture smallest_stack
//! ```
//!
//! The first line measures the workspace test profile (optimised, with debug
//! assertions), the second an unoptimised build, which is what `cargo run`
//! and `cargo test` give an application that sets no profile. An
//! unoptimised "s"-set signature takes minutes, and a bisection runs a dozen
//! of them per operation: set `LATTICEGATE_STACK_ONLY` to part of the
//! operation names (for example `"f "`, `"README"` or `"s from"`) to measure
//! only those.
//!
//! Method (as in `latticegate-mldsa`): a child process runs one operation on
//! a thread with a stack of a given size; it either finishes or dies of a
//! stack overflow. A bisection finds the smallest size, in steps of 4 KiB,
//! at which it finishes. The figure includes what the operation returns (a
//! signature of up to 49,856 bytes) and the few kilobytes a thread needs to
//! start. Windows reserves stacks in units of 64 KiB, Linux on AArch64
//! gives no thread less than 128 KiB, and aarch64 macOS rounds a request up
//! to its 16 KiB pages and adds 12 KiB (16 KiB gives 28, 20 KiB gives 44),
//! so figures there understate what an operation uses: a key operation
//! reads 20 KiB here and writes 36 KiB of stack. The README's per-operation
//! figures come from `tools/stack-residue`, which measures the bytes
//! written.
//!
//! The figures include the 32 KiB the scrub of `src/scrub.rs` overwrites,
//! so they cannot show whether the operations' own frames below the
//! scrub's guard fit inside it. That check needs a build whose scrub writes
//! a marker instead of zeros, and a read of dead stack (`unsafe`, which
//! this crate's tests forbid): `tools/stack-residue`, built with
//! `--cfg latticegate_slhdsa_measure_frames`, fails if any key operation or
//! signature of any set uses more than 24 KiB there (the scrub less a
//! quarter), and CI runs it under the test profile and in release.
//! `tests/stack_budget.rs` is the regression test for the total.

#![allow(missing_docs, clippy::print_stdout)]

use std::hint::black_box;
use std::process::Command;

use latticegate_slhdsa::{
    Error, PreHash, SystemRandom, shake128f, shake128s, shake192f, shake192s, shake256f, shake256s,
};

/// Bisection bounds, in KiB. Every operation must fail below the first and
/// complete at the second, or the measurement is meaningless.
const SMALLEST: usize = 8;
const LARGEST: usize = 8 * 1024;

/// A measured operation: its name, and a setup function that runs on the
/// test's own thread (which has room) and returns the operation, which then
/// runs on the small stack. Each probe sets up only the operation it
/// measures: in an unoptimised build an "s"-set signature takes minutes.
type Operation = (
    String,
    Box<dyn Fn() -> Box<dyn FnOnce() + Send> + Send + Sync>,
);

/// The example under "Usage" in the README, statement for statement.
fn readme_usage_example() -> Result<(), Error> {
    let mut rng = SystemRandom;
    let signing_key = shake128f::SigningKey::generate(&mut rng)?;
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key.sign(&mut rng, b"message", b"my-protocol v1")?;
    verifying_key.verify(b"message", b"my-protocol v1", &signature)?;
    let seed = signing_key.to_seed();
    let restored = shake128f::SigningKey::from_seed(&seed);
    let public: [u8; shake128f::VERIFYING_KEY_LEN] = verifying_key.to_bytes();
    let imported = shake128f::VerifyingKey::from_bytes(&public)?;
    assert_eq!(imported, restored.verifying_key());
    Ok(())
}

macro_rules! operations {
    ($module:ident, $name:literal, $out:ident) => {{
        const SEED: [u8; $module::SEED_LEN] = [7u8; $module::SEED_LEN];
        $out.push((
            format!("{} generate", $name),
            Box::new(|| {
                Box::new(|| {
                    black_box($module::SigningKey::generate(&mut SystemRandom).expect("generate"));
                }) as Box<dyn FnOnce() + Send>
            }) as Box<dyn Fn() -> Box<dyn FnOnce() + Send> + Send + Sync>,
        ));
        $out.push((
            format!("{} from_seed", $name),
            Box::new(|| {
                Box::new(|| {
                    black_box($module::SigningKey::from_seed(black_box(&SEED)));
                })
            }),
        ));
        $out.push((
            format!("{} from_expanded_bytes", $name),
            Box::new(|| {
                let expanded = $module::SigningKey::from_seed(&SEED)
                    .to_expanded_bytes()
                    .to_vec();
                Box::new(move || {
                    black_box($module::SigningKey::from_expanded_bytes(&expanded).expect("import"));
                })
            }),
        ));
        $out.push((
            format!("{} sign", $name),
            Box::new(|| {
                let key = $module::SigningKey::from_seed(&SEED);
                Box::new(move || {
                    black_box(
                        key.sign(&mut SystemRandom, b"message", b"ctx")
                            .expect("sign"),
                    );
                })
            }),
        ));
        $out.push((
            format!("{} sign_prehashed", $name),
            Box::new(|| {
                let key = $module::SigningKey::from_seed(&SEED);
                Box::new(move || {
                    black_box(
                        key.sign_prehashed(&mut SystemRandom, PreHash::Shake256, &[1; 64], b"")
                            .expect("sign"),
                    );
                })
            }),
        ));
        $out.push((
            format!("{} verify", $name),
            Box::new(|| {
                let key = $module::SigningKey::from_seed(&SEED);
                let signature = key
                    .sign(&mut SystemRandom, b"message", b"ctx")
                    .expect("sign")
                    .to_vec();
                let verifying_key = key.verifying_key();
                Box::new(move || {
                    verifying_key
                        .verify(b"message", b"ctx", &signature)
                        .expect("valid");
                })
            }),
        ));
    }};
}

/// Every measured operation, in the order of the table.
fn all_operations() -> Vec<Operation> {
    let mut out: Vec<Operation> = vec![
        (
            "nothing (thread start only)".to_owned(),
            Box::new(|| Box::new(|| {})),
        ),
        (
            "README usage example (SLH-DSA-SHAKE-128f)".to_owned(),
            Box::new(|| Box::new(|| readme_usage_example().expect("example"))),
        ),
    ];
    operations!(shake128s, "SLH-DSA-SHAKE-128s", out);
    operations!(shake128f, "SLH-DSA-SHAKE-128f", out);
    operations!(shake192s, "SLH-DSA-SHAKE-192s", out);
    operations!(shake192f, "SLH-DSA-SHAKE-192f", out);
    operations!(shake256s, "SLH-DSA-SHAKE-256s", out);
    operations!(shake256f, "SLH-DSA-SHAKE-256f", out);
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
    // Set up on the test's own thread; only the operation runs on the
    // small stack.
    let operation = (all_operations()[index].1)();
    std::thread::Builder::new()
        .stack_size(kib * 1024)
        .spawn(operation)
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
    assert_eq!(operations.len(), 2 + 6 * 6);
    // LATTICEGATE_STACK_ONLY=<text> measures only the operations whose name
    // contains the text (and the empty thread), for example "128f" or
    // "verify": unoptimised "s"-set signatures make a full run take hours.
    let only = std::env::var("LATTICEGATE_STACK_ONLY").unwrap_or_default();
    let selected: Vec<usize> = (0..operations.len())
        .filter(|&index| index == 0 || operations[index].0.contains(only.as_str()))
        .collect();
    let figures: Vec<(usize, usize)> = std::thread::scope(|scope| {
        let handles: Vec<_> = selected
            .iter()
            .map(|&index| {
                let name = &operations[index].0;
                scope.spawn(move || (index, smallest_stack(index, name)))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("measurement"))
            .collect()
    });
    for &(index, kib) in &figures {
        println!("stack: {:<44} {kib:>6} KiB", operations[index].0);
    }
    // The measurement works: starting a thread costs something, every
    // operation costs at least as much, and the bisection found a size
    // below its upper bound for each.
    let nothing = figures[0].1;
    assert!((SMALLEST..LARGEST).contains(&nothing));
    for &(index, kib) in figures.iter().skip(1) {
        let name = &operations[index].0;
        assert!(
            kib >= nothing,
            "{name}: {kib} KiB is less than an empty thread"
        );
        assert!(kib < LARGEST, "{name}: no size below {LARGEST} KiB works");
    }
}
