//! NIST ACVP sample vectors for SHA-3 and SHAKE.
//!
//! Vector files are vendored under `vectors/acvp/` at the workspace root; see
//! `vectors/README.md` for provenance. Each test asserts how many cases it ran
//! so that a format change upstream cannot silently turn a test into a no-op.

#![allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::print_stdout
)]

use std::path::PathBuf;

use latticegate_keccak::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
use serde::Deserialize;

#[derive(Deserialize)]
struct VectorSet {
    #[serde(rename = "testGroups")]
    test_groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    #[serde(rename = "testType")]
    test_type: String,
    #[serde(default, rename = "maxOutLen")]
    max_out_len: Option<usize>,
    #[serde(default, rename = "minOutLen")]
    min_out_len: Option<usize>,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(default)]
    msg: Option<String>,
    /// Message length in bits.
    #[serde(default)]
    len: Option<usize>,
    #[serde(default)]
    md: Option<String>,
    /// Output length in bits (SHAKE only).
    #[serde(default, rename = "outLen")]
    out_len: Option<usize>,
    #[serde(default, rename = "resultsArray")]
    results_array: Option<Vec<MctResult>>,
    #[serde(default, rename = "largeMsg")]
    large_msg: Option<LargeMsg>,
}

#[derive(Deserialize)]
struct MctResult {
    md: String,
    #[serde(default, rename = "outLen")]
    out_len: Option<usize>,
}

#[derive(Deserialize)]
struct LargeMsg {
    content: String,
    /// Length of `content` in bits.
    #[serde(rename = "contentLength")]
    content_length: usize,
    /// Length of the full message in bits.
    #[serde(rename = "fullLength")]
    full_length: u64,
    #[serde(rename = "expansionTechnique")]
    expansion_technique: String,
}

fn load(directory: &str) -> VectorSet {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/acvp")
        .join(directory)
        .join("internalProjection.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector file contains invalid hex")
}

/// One of the four fixed-output hash functions, erased to a common shape.
struct Hash {
    directory: &'static str,
    one_shot: fn(&[u8]) -> Vec<u8>,
    /// Hashes `chunk` repeated until `total` bytes have been absorbed.
    repeated: fn(&[u8], u64) -> Vec<u8>,
    /// Expected number of byte-aligned functional tests in the vendored file.
    expected_aft: usize,
}

macro_rules! hash_entry {
    ($ty:ident, $dir:literal, $aft:literal) => {
        Hash {
            directory: $dir,
            one_shot: |m| $ty::digest(m).to_vec(),
            repeated: |chunk, total| {
                let mut hasher = $ty::new();
                let mut remaining = total;
                while remaining > 0 {
                    let take = remaining.min(chunk.len() as u64) as usize;
                    hasher.update(&chunk[..take]);
                    remaining -= take as u64;
                }
                hasher.finalize().to_vec()
            },
            expected_aft: $aft,
        }
    };
}

const HASHES: [Hash; 4] = [
    hash_entry!(Sha3_224, "SHA3-224-2.0", 163),
    hash_entry!(Sha3_256, "SHA3-256-2.0", 151),
    hash_entry!(Sha3_384, "SHA3-384-2.0", 118),
    hash_entry!(Sha3_512, "SHA3-512-2.0", 86),
];

#[test]
fn sha3_functional_tests() {
    for hash in &HASHES {
        let set = load(hash.directory);
        let mut ran = 0usize;
        let mut skipped_bit_oriented = 0usize;
        for group in set.test_groups.iter().filter(|g| g.test_type == "AFT") {
            for case in &group.tests {
                let bits = case.len.expect("AFT case has a length");
                if bits % 8 != 0 {
                    // The crate exposes a byte-oriented interface only.
                    skipped_bit_oriented += 1;
                    continue;
                }
                let msg = unhex(case.msg.as_deref().expect("AFT case has a message"));
                let msg = &msg[..bits / 8];
                let expected = unhex(case.md.as_deref().expect("AFT case has a digest"));
                assert_eq!(
                    (hash.one_shot)(msg),
                    expected,
                    "{} tcId {}",
                    hash.directory,
                    case.tc_id
                );
                ran += 1;
            }
        }
        println!(
            "{}: {ran} byte-aligned AFT cases passed, {skipped_bit_oriented} bit-oriented cases not applicable",
            hash.directory
        );
        assert_eq!(ran, hash.expected_aft, "{}", hash.directory);
    }
}

/// The "standard" SHA-3 Monte Carlo test of the SHA3VS: 100 checkpoints of
/// 1000 chained hashes each.
#[test]
fn sha3_monte_carlo_tests() {
    for hash in &HASHES {
        let set = load(hash.directory);
        let mut ran = 0usize;
        for group in set.test_groups.iter().filter(|g| g.test_type == "MCT") {
            for case in &group.tests {
                let mut md = unhex(case.msg.as_deref().expect("MCT case has a seed"));
                let results = case.results_array.as_ref().expect("MCT case has results");
                assert_eq!(results.len(), 100);
                for (checkpoint, result) in results.iter().enumerate() {
                    for _ in 0..1000 {
                        md = (hash.one_shot)(&md);
                    }
                    assert_eq!(
                        md,
                        unhex(&result.md),
                        "{} tcId {} checkpoint {checkpoint}",
                        hash.directory,
                        case.tc_id
                    );
                }
                ran += 1;
            }
        }
        assert!(ran >= 1, "{}: no MCT case ran", hash.directory);
    }
}

/// Large-data tests: a short pattern repeated up to several gibibytes.
/// Slow in unoptimised builds; run with `cargo test --release -- --ignored`.
#[test]
#[ignore = "hashes several gibibytes; run explicitly"]
fn sha3_large_data_tests() {
    for hash in &HASHES {
        let set = load(hash.directory);
        let mut ran = 0usize;
        for group in set.test_groups.iter().filter(|g| g.test_type == "LDT") {
            for case in &group.tests {
                let large = case
                    .large_msg
                    .as_ref()
                    .expect("LDT case has a large message");
                assert_eq!(large.expansion_technique, "repeating");
                assert_eq!(large.content_length % 8, 0);
                assert_eq!(large.full_length % 8, 0);
                let content = unhex(&large.content);
                assert_eq!(content.len(), large.content_length / 8);
                // Repeat the pattern into a large buffer so that `update`
                // sees long inputs as well as the lane-unaligned tail.
                let mut chunk = Vec::with_capacity(content.len() * 4096);
                for _ in 0..4096 {
                    chunk.extend_from_slice(&content);
                }
                let expected = unhex(case.md.as_deref().expect("LDT case has a digest"));
                assert_eq!(
                    (hash.repeated)(&chunk, large.full_length / 8),
                    expected,
                    "{} tcId {}",
                    hash.directory,
                    case.tc_id
                );
                ran += 1;
            }
        }
        assert!(ran >= 1, "{}: no LDT case ran", hash.directory);
    }
}

struct Xof {
    directory: &'static str,
    digest: fn(&[u8], &mut [u8]),
    /// Expected number of byte-aligned AFT and VOT cases in the vendored file.
    expected_cases: usize,
    /// Expected number of Monte Carlo cases in the vendored file.
    expected_mct: usize,
}

const XOFS: [Xof; 4] = [
    Xof {
        directory: "SHAKE-128-FIPS202",
        digest: Shake128::digest,
        expected_cases: 269,
        expected_mct: 0,
    },
    Xof {
        directory: "SHAKE-256-FIPS202",
        digest: Shake256::digest,
        expected_cases: 41,
        expected_mct: 0,
    },
    Xof {
        directory: "SHAKE-128-1.0",
        digest: Shake128::digest,
        expected_cases: 236,
        expected_mct: 1,
    },
    Xof {
        directory: "SHAKE-256-1.0",
        digest: Shake256::digest,
        expected_cases: 210,
        expected_mct: 1,
    },
];

#[test]
fn shake_functional_and_variable_output_tests() {
    for xof in &XOFS {
        let set = load(xof.directory);
        let mut ran = 0usize;
        let mut skipped_bit_oriented = 0usize;
        for group in set
            .test_groups
            .iter()
            .filter(|g| g.test_type == "AFT" || g.test_type == "VOT")
        {
            for case in &group.tests {
                let bits = case.len.expect("case has a length");
                let out_bits = case.out_len.expect("case has an output length");
                if bits % 8 != 0 || out_bits % 8 != 0 {
                    skipped_bit_oriented += 1;
                    continue;
                }
                let msg = unhex(case.msg.as_deref().expect("case has a message"));
                let msg = &msg[..bits / 8];
                let expected = unhex(case.md.as_deref().expect("case has a digest"));
                assert_eq!(expected.len(), out_bits / 8);
                let mut out = vec![0u8; out_bits / 8];
                (xof.digest)(msg, &mut out);
                assert_eq!(out, expected, "{} tcId {}", xof.directory, case.tc_id);
                ran += 1;
            }
        }
        println!(
            "{}: {ran} byte-aligned AFT/VOT cases passed, {skipped_bit_oriented} bit-oriented cases not applicable",
            xof.directory
        );
        assert_eq!(ran, xof.expected_cases, "{}", xof.directory);
    }
}

/// The SHAKE Monte Carlo test of the SHA3VS (variable output length chained
/// through the two rightmost output bytes).
#[test]
fn shake_monte_carlo_tests() {
    for xof in &XOFS {
        let set = load(xof.directory);
        let mut ran = 0usize;
        for group in set.test_groups.iter().filter(|g| g.test_type == "MCT") {
            let max_bytes = group.max_out_len.expect("MCT group has maxOutLen") / 8;
            let min_bytes = group.min_out_len.expect("MCT group has minOutLen") / 8;
            let range = max_bytes - min_bytes + 1;
            for case in &group.tests {
                let mut output = unhex(case.msg.as_deref().expect("MCT case has a seed"));
                let mut out_len = max_bytes;
                let results = case.results_array.as_ref().expect("MCT case has results");
                for (checkpoint, result) in results.iter().enumerate() {
                    for _ in 0..1000 {
                        // The next message is the leftmost 128 bits of the
                        // previous output, zero-padded if it was shorter.
                        let mut msg = [0u8; 16];
                        let take = output.len().min(16);
                        msg[..take].copy_from_slice(&output[..take]);
                        output = vec![0u8; out_len];
                        (xof.digest)(&msg, &mut output);
                        let tail = &output[output.len() - 2..];
                        let rightmost = usize::from(u16::from_be_bytes([tail[0], tail[1]]));
                        out_len = min_bytes + rightmost % range;
                    }
                    assert_eq!(
                        output,
                        unhex(&result.md),
                        "{} tcId {} checkpoint {checkpoint}",
                        xof.directory,
                        case.tc_id
                    );
                    if let Some(bits) = result.out_len {
                        assert_eq!(output.len() * 8, bits);
                    }
                }
                ran += 1;
            }
        }
        assert_eq!(ran, xof.expected_mct, "{}", xof.directory);
    }
}
