//! Times the operations whose speed changes with the backend: ML-DSA
//! signing and verification, ML-KEM expanded-key import (its checks run in
//! `latticegate-mlkem` under either backend, decision record 0021),
//! encapsulation and decapsulation, and key generation where the backend
//! has it. Run it under each backend
//! (decision record 0016):
//!
//! ```sh
//! cargo run --release -p latticegate --example backend_timing
//! cargo run --release -p latticegate --example backend_timing --features aws-lc
//! ```
//!
//! Prints the median of 200 runs of each operation (20 for key
//! generation), in microseconds. A rough comparison on one machine, not a
//! benchmark suite.

#![allow(clippy::print_stdout, missing_docs)]

use std::time::{Duration, Instant};

use latticegate::{
    DecapsulationKey, EncapsulationKey, KemAlgorithm, SignatureAlgorithm, SigningKey,
};

fn median(runs: usize, mut operation: impl FnMut()) -> Duration {
    let mut times: Vec<Duration> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            operation();
            start.elapsed()
        })
        .collect();
    times.sort();
    times[runs / 2]
}

/// Prints `time` in microseconds with one decimal (integer arithmetic: the
/// workspace denies floating point).
fn line(name: &str, algorithm: &str, time: Duration) {
    let tenths = time.as_nanos() / 100;
    println!(
        "{name:<12} {algorithm:<12} {:>7}.{} µs",
        tenths / 10,
        tenths % 10
    );
}

fn main() -> Result<(), latticegate::Error> {
    let backend = latticegate::backend::active();
    println!("backend: {} {}", backend.name(), backend.version());
    let message = [0x5au8; 1024];
    for algorithm in [
        SignatureAlgorithm::MlDsa44,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::MlDsa87,
    ] {
        let name = algorithm.name();
        line(
            "keygen",
            name,
            median(20, || {
                SigningKey::generate(algorithm).expect("key generation");
            }),
        );
        let key = SigningKey::from_seed(algorithm, &[7u8; 32])?;
        line(
            "sign",
            name,
            median(200, || {
                key.sign(&message, b"").expect("signing");
            }),
        );
        let signature = key.sign(&message, b"")?;
        let verifier = key.verifying_key();
        line(
            "verify",
            name,
            median(200, || {
                verifier
                    .verify(&message, b"", &signature)
                    .expect("verification");
            }),
        );
    }
    for (algorithm, expanded) in [
        (
            KemAlgorithm::MlKem512,
            latticegate_mlkem::mlkem512::DecapsulationKey::from_seed(&[3u8; 64])
                .to_expanded_bytes()
                .to_vec(),
        ),
        (
            KemAlgorithm::MlKem768,
            latticegate_mlkem::mlkem768::DecapsulationKey::from_seed(&[3u8; 64])
                .to_expanded_bytes()
                .to_vec(),
        ),
        (
            KemAlgorithm::MlKem1024,
            latticegate_mlkem::mlkem1024::DecapsulationKey::from_seed(&[3u8; 64])
                .to_expanded_bytes()
                .to_vec(),
        ),
    ] {
        let name = algorithm.name();
        // The AWS-LC backend generates no ML-KEM keys (it cannot keep the
        // seed): the expanded key is imported under both backends.
        if DecapsulationKey::generate(algorithm).is_ok() {
            line(
                "keygen",
                name,
                median(20, || {
                    DecapsulationKey::generate(algorithm).expect("key generation");
                }),
            );
        } else {
            println!("{:<12} {name:<12} {:>12}", "keygen", "refused");
        }
        line(
            "import",
            name,
            median(200, || {
                DecapsulationKey::from_expanded_bytes(algorithm, &expanded).expect("import");
            }),
        );
        let receiver = DecapsulationKey::from_expanded_bytes(algorithm, &expanded)?;
        let public =
            EncapsulationKey::from_bytes(algorithm, &receiver.encapsulation_key().to_bytes())?;
        line(
            "encapsulate",
            name,
            median(200, || {
                public.encapsulate().expect("encapsulation");
            }),
        );
        let (ciphertext, _) = public.encapsulate()?;
        line(
            "decapsulate",
            name,
            median(200, || {
                receiver.decapsulate(&ciphertext).expect("decapsulation");
            }),
        );
    }
    Ok(())
}
