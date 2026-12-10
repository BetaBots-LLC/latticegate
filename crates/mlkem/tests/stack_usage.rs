//! Peak stack use of every public operation, against the budgets documented
//! in the README, and the in-memory sizes of the public types.
//!
//! The stack test is a release-mode measurement and runs in the
//! `--release -- --ignored` gate:
//!
//! ```sh
//! CARGO_TARGET_DIR=target/mlkem cargo test -p latticegate-mlkem --all-features \
//!   --release --test stack_usage -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Method (differential probing in child processes): a child thread with a
//! fixed stack first recurses through `depth` padding frames and then runs
//! the operation; the largest `depth` that does not overflow is found by
//! binary search, the padding it consumed is measured from local addresses,
//! and the same is done for a no-op. The difference is the operation's peak
//! stack use, to within one padding frame (about 100 bytes). It includes the
//! caller's slot for the returned value.
//!
//! The budgets are the release-mode measurements on aarch64-apple-darwin
//! (rustc 1.96) rounded up by about 25 %. Before keys were built in place
//! (see `src/kem.rs`), ML-KEM-1024 key generation needed about 94 KB and
//! expanded-key import about 93 KB; this test then failed.

#![allow(missing_docs, clippy::print_stdout)]

use std::hint::black_box;
use std::process::Command;

use latticegate_mlkem::{
    RandomError, SEED_LEN, SecureRandom, SharedSecret, mlkem512, mlkem768, mlkem1024,
};

const CHILD_STACK: usize = 1 << 20;

/// Deterministic, cheap source so that the source itself costs no stack.
struct Counter(u8);

impl SecureRandom for Counter {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        for b in destination {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

fn address_of<T>(value: &T) -> usize {
    core::ptr::from_ref(value) as usize
}

#[inline(never)]
fn descend(depth: usize, top: usize, op: &dyn Fn()) -> usize {
    let pad = black_box([depth.to_le_bytes()[0]; 64]);
    if depth == 0 {
        let here = black_box(0u8);
        op();
        return top - address_of(&here);
    }
    let r = descend(depth - 1, top, op);
    black_box(&pad);
    // Uses `pad` after the call so the frame is not a tail call.
    r + usize::from(black_box(pad[0]) == 0 && depth == usize::MAX)
}

type Operation = (String, usize, Box<dyn Fn() + Send + Sync>);

/// `(name, budget in bytes, operation)` for one parameter set.
macro_rules! ops_for {
    ($m:ident, $name:literal, [$generate:expr, $from_seed:expr, $ek_import:expr, $dk_import:expr, $encapsulate:expr, $decapsulate:expr], $out:ident) => {{
        let dk = Box::new($m::DecapsulationKey::from_seed(&[7; SEED_LEN]));
        let ek = Box::new(dk.encapsulation_key());
        let ek_bytes = Box::new(ek.to_bytes());
        let dk_bytes = Box::new(*dk.to_expanded_bytes());
        let (c, _) = ek.encapsulate_deterministic(&[9; 32]);
        let c = Box::new(c);
        let ops: Vec<Operation> = vec![
            (
                format!("{} generate (incl. PCT)", $name),
                $generate,
                Box::new(|| {
                    black_box($m::DecapsulationKey::generate(&mut Counter(0)).expect("ok"));
                }),
            ),
            (
                format!("{} from_seed", $name),
                $from_seed,
                Box::new(|| {
                    black_box($m::DecapsulationKey::from_seed(&[1; SEED_LEN]));
                }),
            ),
            (
                format!("{} EncapsulationKey::from_bytes", $name),
                $ek_import,
                {
                    let b = ek_bytes.clone();
                    Box::new(move || {
                        black_box($m::EncapsulationKey::from_bytes(&*b).expect("ok"));
                    })
                },
            ),
            (format!("{} from_expanded_bytes", $name), $dk_import, {
                let b = dk_bytes.clone();
                Box::new(move || {
                    black_box($m::DecapsulationKey::from_expanded_bytes(&*b).expect("ok"));
                })
            }),
            (
                format!("{} from_expanded_bytes_expecting", $name),
                $dk_import,
                {
                    let b = dk_bytes.clone();
                    let ek = ek.clone();
                    Box::new(move || {
                        black_box(
                            $m::DecapsulationKey::from_expanded_bytes_expecting(&ek, &*b)
                                .expect("ok"),
                        );
                    })
                },
            ),
            (format!("{} encapsulate", $name), $encapsulate, {
                let ek = ek.clone();
                Box::new(move || {
                    black_box(ek.encapsulate(&mut Counter(0)).expect("ok"));
                })
            }),
            (format!("{} decapsulate", $name), $decapsulate, {
                let dk = $m::DecapsulationKey::from_seed(&[7; SEED_LEN]);
                let c = c.clone();
                Box::new(move || {
                    black_box(dk.decapsulate(&c));
                })
            }),
        ];
        $out.extend(ops);
    }};
}

fn all_ops() -> Vec<Operation> {
    let mut out: Vec<Operation> = vec![("noop".to_owned(), 0, Box::new(|| {}))];
    // Budgets: generate, from_seed, EncapsulationKey::from_bytes,
    // from_expanded_bytes (also for from_expanded_bytes_expecting),
    // encapsulate, decapsulate.
    ops_for!(
        mlkem512,
        "ML-KEM-512",
        [28_000, 16_000, 10_000, 18_000, 8_000, 9_500],
        out
    );
    ops_for!(
        mlkem768,
        "ML-KEM-768",
        [42_000, 26_000, 18_000, 32_000, 10_000, 10_500],
        out
    );
    ops_for!(
        mlkem1024,
        "ML-KEM-1024",
        [61_000, 38_000, 28_000, 49_000, 12_500, 12_000],
        out
    );
    out
}

/// Child side: run op `index` after `depth` padding frames; print the
/// padding size. Does nothing unless started by `stack_use_is_within_budget`.
#[test]
#[ignore = "child process of stack_use_is_within_budget"]
fn stack_probe_child() {
    let (Ok(index), Ok(depth)) = (
        std::env::var("PROBE_OP").map(|v| v.parse::<usize>().expect("op")),
        std::env::var("PROBE_DEPTH").map(|v| v.parse::<usize>().expect("depth")),
    ) else {
        return;
    };
    let handle = std::thread::Builder::new()
        .stack_size(CHILD_STACK)
        .spawn(move || {
            let ops = all_ops();
            let top = black_box(0u8);
            let pad = descend(depth, address_of(&top), &*ops[index].2);
            println!("PAD={pad}");
        })
        .expect("spawn");
    handle.join().expect("join");
}

/// Runs a child; `Some(padding)` if it completed, `None` if it crashed.
fn probe(index: usize, depth: usize) -> Option<usize> {
    let out = Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "stack_probe_child",
            "--ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env("PROBE_OP", index.to_string())
        .env("PROBE_DEPTH", depth.to_string())
        .output()
        .expect("run child");
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let at = text.find("PAD=")? + 4;
    let digits: String = text[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Largest padding (bytes) under which op `index` still completes.
fn max_padding(index: usize) -> usize {
    let (mut lo, mut hi) = (0usize, 40_000usize);
    assert!(
        probe(index, lo).is_some(),
        "op {index} fails without padding"
    );
    assert!(probe(index, hi).is_none(), "upper bound too small");
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if probe(index, mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    probe(index, lo).expect("last good depth")
}

#[test]
#[ignore = "release-mode measurement; run with --release -- --ignored"]
fn stack_use_is_within_budget() {
    if cfg!(debug_assertions) && std::env::var_os("LATTICEGATE_STACK_ANY_PROFILE").is_none() {
        // The budgets are for optimised code; the test profile keeps debug
        // assertions on and its frames are not comparable.
        println!("skipped: build with --release (or set LATTICEGATE_STACK_ANY_PROFILE)");
        return;
    }
    let ops = all_ops();
    let base = max_padding(0);
    let mut over = Vec::new();
    for (index, (name, budget, _)) in ops.iter().enumerate().skip(1) {
        let used = base.saturating_sub(max_padding(index));
        println!("stack: {name:<40} ~{used:>6} bytes (budget {budget})");
        if used > *budget {
            over.push(format!("{name}: {used} > {budget}"));
        }
    }
    assert_eq!(ops.len(), 1 + 3 * 7);
    assert!(over.is_empty(), "over budget: {over:?}");
}

/// The in-memory sizes of the public types, as documented in the README.
/// The decoded keys cache `Â` (FIPS 203 Section 3.3 allows it), which is
/// most of their size; every move of a key copies this much.
#[test]
fn public_type_sizes() {
    assert_eq!(size_of::<mlkem512::DecapsulationKey>(), 4258);
    assert_eq!(size_of::<mlkem512::EncapsulationKey>(), 3136);
    assert_eq!(size_of::<mlkem768::DecapsulationKey>(), 7842);
    assert_eq!(size_of::<mlkem768::EncapsulationKey>(), 6208);
    assert_eq!(size_of::<mlkem1024::DecapsulationKey>(), 12_450);
    assert_eq!(size_of::<mlkem1024::EncapsulationKey>(), 10_304);
    assert_eq!(size_of::<SharedSecret>(), 32);
}
