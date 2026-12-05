//! C2SP CCTV accumulated ML-DSA tests (`vectors/cctv/ML-DSA/accumulated/
//! README.md`).
//!
//! Seeds are read from one SHAKE128 instance (empty input); for each seed,
//! the public key and the deterministic signature of the empty message with
//! the empty context are written to a second SHAKE128 instance, and the
//! signature must verify. The first 32 bytes of the second instance are
//! compared with the published digest.
//!
//! The 100- and 10 000-iteration runs are ordinary tests. The 60 000 000-
//! iteration runs are `#[ignore]`d and use every available core; run them
//! with `cargo test -p latticegate-mldsa --release -- --ignored`.

#![allow(missing_docs, clippy::print_stdout)]

use latticegate_keccak::{Shake128, Shake128Reader};

/// One parameter set: name, iteration counts and digests from the README,
/// and a function computing `pk ‖ σ` for a seed (verifying σ on the way).
struct Accumulated {
    name: &'static str,
    digests: [(u64, &'static str); 3],
    step: fn(&[u8; 32], &mut Vec<u8>),
}

macro_rules! step {
    ($module:ident) => {
        |seed: &[u8; 32], out: &mut Vec<u8>| {
            use latticegate_mldsa::$module::SigningKey;
            let key = SigningKey::from_seed(seed);
            let verifying_key = key.verifying_key();
            let signature = key
                .sign_deterministic(b"", b"")
                .expect("empty context is valid");
            assert!(
                verifying_key.verify(b"", b"", &signature).is_ok(),
                "signature does not verify for seed {}",
                hex::encode(seed)
            );
            out.extend_from_slice(&verifying_key.to_bytes());
            out.extend_from_slice(&signature);
        }
    };
}

const MLDSA_44: Accumulated = Accumulated {
    name: "ML-DSA-44",
    digests: [
        (
            100,
            "d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4",
        ),
        (
            10_000,
            "e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143",
        ),
        (
            60_000_000,
            "080b48049257f5cd30dee17d6aa393d6c42fe52a29099df84a460ebaf4b02330",
        ),
    ],
    step: step!(mldsa44),
};

const MLDSA_65: Accumulated = Accumulated {
    name: "ML-DSA-65",
    digests: [
        (
            100,
            "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199",
        ),
        (
            10_000,
            "5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329",
        ),
        (
            60_000_000,
            "0af0165db2b180f7a83dbecad1ccb758b9c2d834b7f801fc49dd572a9d4b1e83",
        ),
    ],
    step: step!(mldsa65),
};

const MLDSA_87: Accumulated = Accumulated {
    name: "ML-DSA-87",
    digests: [
        (
            100,
            "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b",
        ),
        (
            10_000,
            "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60",
        ),
        (
            60_000_000,
            "011166e9d5032c9bdc5c9bbb5dbb6c86df1c3d9bf3570b65ebae942dd9830057",
        ),
    ],
    step: step!(mldsa87),
};

fn expected(set: &Accumulated, iterations: u64) -> &'static str {
    set.digests
        .iter()
        .find(|(n, _)| *n == iterations)
        .map(|(_, digest)| *digest)
        .expect("iteration count listed in the README")
}

/// Runs the accumulated test sequentially and returns the digest and the
/// number of iterations actually performed.
fn run_sequential(set: &Accumulated, iterations: u64) -> (String, u64) {
    let mut seeds: Shake128Reader = Shake128::new().finalize();
    let mut accumulator = Shake128::new();
    let mut buffer = Vec::new();
    let mut done = 0;
    for _ in 0..iterations {
        let mut seed = [0u8; 32];
        seeds.squeeze(&mut seed);
        buffer.clear();
        (set.step)(&seed, &mut buffer);
        accumulator.absorb(&buffer);
        done += 1;
    }
    let mut digest = [0u8; 32];
    accumulator.finalize().squeeze(&mut digest);
    (hex::encode(digest), done)
}

/// The same computation spread over all cores: seeds are drawn in order,
/// each worker produces `pk ‖ σ` for a contiguous slice of them, and the
/// outputs are absorbed in seed order (while the next batch is computed).
fn run_parallel(set: &Accumulated, iterations: u64) -> (String, u64) {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let per_thread: u64 = 2048;
    let batch = per_thread * u64::try_from(threads).unwrap();
    let mut seeds: Shake128Reader = Shake128::new().finalize();
    let mut accumulator = Shake128::new();
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut done = 0u64;
    let started = std::time::Instant::now();
    while done < iterations {
        let count = batch.min(iterations - done);
        let mut batch_seeds = vec![[0u8; 32]; usize::try_from(count).unwrap()];
        for seed in &mut batch_seeds {
            seeds.squeeze(seed);
        }
        let to_absorb = std::mem::take(&mut pending);
        let accumulator_ref = &mut accumulator;
        pending = std::thread::scope(|scope| {
            let absorber = scope.spawn(move || {
                for chunk in &to_absorb {
                    accumulator_ref.absorb(chunk);
                }
            });
            let workers: Vec<_> = batch_seeds
                .chunks(usize::try_from(per_thread).unwrap())
                .map(|chunk| {
                    scope.spawn(move || {
                        let mut out = Vec::with_capacity(chunk.len() * 7300);
                        for seed in chunk {
                            (set.step)(seed, &mut out);
                        }
                        out
                    })
                })
                .collect();
            let outputs = workers
                .into_iter()
                .map(|w| w.join().expect("worker panicked"))
                .collect();
            absorber.join().expect("absorber panicked");
            outputs
        });
        done += count;
        if done % (batch * 64) < batch {
            println!(
                "{}: {done} / {iterations} iterations, {:.0?} elapsed",
                set.name,
                started.elapsed()
            );
        }
    }
    for chunk in &pending {
        accumulator.absorb(chunk);
    }
    let mut digest = [0u8; 32];
    accumulator.finalize().squeeze(&mut digest);
    (hex::encode(digest), done)
}

fn check(set: &Accumulated, iterations: u64, parallel: bool) {
    let (digest, done) = if parallel {
        run_parallel(set, iterations)
    } else {
        run_sequential(set, iterations)
    };
    println!("{} accumulated {done} iterations: {digest}", set.name);
    assert_eq!(done, iterations, "{}", set.name);
    assert_eq!(
        digest,
        expected(set, iterations),
        "{} {iterations}",
        set.name
    );
}

#[test]
fn mldsa_44_100() {
    check(&MLDSA_44, 100, false);
}

#[test]
fn mldsa_65_100() {
    check(&MLDSA_65, 100, false);
}

#[test]
fn mldsa_87_100() {
    check(&MLDSA_87, 100, false);
}

#[test]
fn mldsa_44_10000() {
    check(&MLDSA_44, 10_000, false);
}

#[test]
fn mldsa_65_10000() {
    check(&MLDSA_65, 10_000, false);
}

#[test]
fn mldsa_87_10000() {
    check(&MLDSA_87, 10_000, false);
}

/// The parallel driver must agree with the sequential one.
#[test]
fn parallel_driver_matches_sequential() {
    check(&MLDSA_44, 10_000, true);
}

#[test]
#[ignore = "60 million key generations, signatures and verifications; run explicitly"]
fn mldsa_44_60_million() {
    check(&MLDSA_44, 60_000_000, true);
}

#[test]
#[ignore = "60 million key generations, signatures and verifications; run explicitly"]
fn mldsa_65_60_million() {
    check(&MLDSA_65, 60_000_000, true);
}

#[test]
#[ignore = "60 million key generations, signatures and verifications; run explicitly"]
fn mldsa_87_60_million() {
    check(&MLDSA_87, 60_000_000, true);
}
