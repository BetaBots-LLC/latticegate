//! Helpers shared by the integration tests.

#![allow(dead_code)]

use std::path::PathBuf;

use latticegate::{RandomError, SecureRandom};

/// Decodes lowercase or uppercase hexadecimal; panics on malformed input
/// (test data only).
pub(crate) fn hex(text: &str) -> Vec<u8> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(text.len() % 2 == 0, "odd-length hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Reads a file from `tests/data`.
pub(crate) fn data(path: &str) -> String {
    let full: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "data", path]
        .iter()
        .collect();
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

/// A `SecureRandom` that hands out a fixed byte string, in order, and then
/// fails. For known-answer tests only.
pub(crate) struct Scripted {
    bytes: Vec<u8>,
    position: usize,
    /// The length of every `fill` call, in order.
    pub(crate) calls: Vec<usize>,
}

impl Scripted {
    pub(crate) fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            position: 0,
            calls: Vec::new(),
        }
    }

    /// Whether every scripted byte was consumed.
    pub(crate) fn exhausted(&self) -> bool {
        self.position == self.bytes.len()
    }
}

impl SecureRandom for Scripted {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        self.calls.push(destination.len());
        let end = self.position + destination.len();
        if end > self.bytes.len() {
            return Err(RandomError);
        }
        destination.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}

/// A `SecureRandom` that draws from a deterministic generator and records
/// every call, so that a test can recompute what the library did.
pub(crate) struct Recording {
    state: u64,
    /// Every `fill` call's output, in order.
    pub(crate) draws: Vec<Vec<u8>>,
}

impl Recording {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            state: seed | 1,
            draws: Vec::new(),
        }
    }
}

impl SecureRandom for Recording {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        for byte in destination.iter_mut() {
            *byte = next_byte(&mut self.state);
        }
        self.draws.push(destination.to_vec());
        Ok(())
    }
}

/// A source that always fails.
pub(crate) struct Failing;

impl SecureRandom for Failing {
    fn fill(&mut self, _destination: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

/// xorshift64*: a deterministic, non-cryptographic generator for test
/// inputs.
pub(crate) fn next_u64(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

/// One byte from [`next_u64`].
pub(crate) fn next_byte(state: &mut u64) -> u8 {
    next_u64(state).to_le_bytes()[0]
}

/// `len` bytes from [`next_u64`].
pub(crate) fn random_bytes(state: &mut u64, len: usize) -> Vec<u8> {
    (0..len).map(|_| next_byte(state)).collect()
}

/// The PEM body of `pem`, decoded (test-side, independent of the crate's
/// decoder), for building malformed variants.
pub(crate) fn pem_to_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64_decode(&body)
}

/// A minimal standard Base64 decoder for test data.
pub(crate) fn base64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for c in text
        .bytes()
        .filter(|&c| c != b'=' && !c.is_ascii_whitespace())
    {
        let value = ALPHABET
            .iter()
            .position(|&a| a == c)
            .expect("base64 character");
        buffer = (buffer << 6) | u32::try_from(value).expect("6 bits");
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).expect("8 bits"));
        }
    }
    out
}

// ---- Backends (decision record 0016) ---------------------------------------

/// Whether this build uses the AWS-LC backend (the `aws-lc` feature).
pub(crate) const AWS_LC: bool = cfg!(feature = "aws-lc");

/// Asserts that `result` is the refusal of a capability the backend of
/// this build lacks, and returns its message.
#[track_caller]
pub(crate) fn assert_refused<T: core::fmt::Debug>(result: Result<T, latticegate::Error>) -> String {
    match result {
        Err(error @ latticegate::Error::NotSupportedByBackend { backend, .. }) => {
            assert_eq!(backend, "aws-lc");
            let message = error.to_string();
            assert!(
                message.contains("without the `aws-lc` Cargo feature"),
                "{message}"
            );
            message
        }
        other => panic!("expected a NotSupportedByBackend refusal, got {other:?}"),
    }
}

/// The expanded FIPS 203 decapsulation key that the first-party primitive
/// derives from `seed` (`d‖z`).
pub(crate) fn mlkem_expanded(algorithm: latticegate::KemAlgorithm, seed: &[u8; 64]) -> Vec<u8> {
    use latticegate::KemAlgorithm;
    use latticegate_mlkem::{mlkem512, mlkem768, mlkem1024};
    match algorithm {
        KemAlgorithm::MlKem512 => mlkem512::DecapsulationKey::from_seed(seed)
            .to_expanded_bytes()
            .to_vec(),
        KemAlgorithm::MlKem768 => mlkem768::DecapsulationKey::from_seed(seed)
            .to_expanded_bytes()
            .to_vec(),
        KemAlgorithm::MlKem1024 => mlkem1024::DecapsulationKey::from_seed(seed)
            .to_expanded_bytes()
            .to_vec(),
        #[allow(unreachable_patterns)]
        other => panic!("{other} has no expanded FIPS 203 key"),
    }
}

/// An ML-KEM decapsulation key under either backend: made from `seed`
/// under `native`; under `aws-lc`, which cannot make an ML-KEM key from a
/// seed, the first-party primitive's expanded key for `seed`, imported
/// (so it has no seed).
pub(crate) fn mlkem_key(
    algorithm: latticegate::KemAlgorithm,
    seed: &[u8; 64],
) -> latticegate::DecapsulationKey {
    if AWS_LC {
        latticegate::DecapsulationKey::from_expanded_bytes(
            algorithm,
            &mlkem_expanded(algorithm, seed),
        )
        .expect("expanded import")
    } else {
        latticegate::DecapsulationKey::from_seed(algorithm, seed).expect("from_seed")
    }
}

/// A fresh decapsulation key of `algorithm` under either backend:
/// generated where the backend can generate one, otherwise
/// [`mlkem_key`] for a seed from the operating system.
pub(crate) fn fresh_kem_key(algorithm: latticegate::KemAlgorithm) -> latticegate::DecapsulationKey {
    if AWS_LC {
        let mut seed = [0u8; 64];
        latticegate::SystemRandom.fill(&mut seed).expect("random");
        mlkem_key(algorithm, &seed)
    } else {
        latticegate::DecapsulationKey::generate(algorithm).expect("generate")
    }
}

/// The context string for round trips: aws-lc-rs signs and verifies with
/// the empty context only.
pub(crate) const CONTEXT: &[u8] = if AWS_LC { b"" } else { b"ctx" };
