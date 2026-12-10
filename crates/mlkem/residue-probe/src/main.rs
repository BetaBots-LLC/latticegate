//! Dead-stack residue probe for `latticegate-mlkem` (FIPS 203 Section 3.3,
//! "destruction of intermediate values"; requirements KEM-R11, KEM-R12,
//! KEM-R16).
//!
//! For every public operation: wipe a large region of the stack, run the
//! operation below a 16 KiB padding frame, let every secret object it handed
//! back go out of scope *in place* (so its `Drop` zeroizes it where it
//! lives), then scan the dead stack below the padding for copies of known
//! secret values: the seed halves `d` and `z`, `σ`, the first coefficients of
//! `ŝ`, of `s = NTT⁻¹(ŝ)` and of `e` (which the expanded-key import
//! recomputes) in their in-memory form, the message `m`, `r`, the shared
//! secret `K` and the implicit-rejection key `K_bar`. The import is probed
//! on an accepted key, on a refused one (its `t̂` altered so that one
//! coefficient of `e` leaves the range, `H(ek)` recomputed: the refusal
//! path computes `s` and `e` too) and through
//! `from_expanded_bytes_expecting`. Any copy found is a secret the
//! library left behind in its stack frames (or in the caller's frame, for
//! the `#[inline(always)]` constructors, which become part of the caller).
//!
//! A positive control (a function that deliberately leaves a copy behind)
//! must be found, and a value that is never written must not be, or the run
//! fails. The exit status is non-zero if any operation leaves a copy.
//!
//! Limits: this sees the stack only, at one moment, on one target, with one
//! compiler and one opt-level. Registers, the heap, swap and core dumps are
//! out of its view; the scan reads memory below the stack pointer, which is
//! only meaningful in this controlled harness.
//!
//! Run from the workspace root (any target dir works):
//!
//! ```text
//! CARGO_TARGET_DIR=target/mlkem-probe \
//!   cargo run --release --manifest-path crates/mlkem/residue-probe/Cargo.toml
//! ```
//!
//! and with `CARGO_PROFILE_RELEASE_OPT_LEVEL=1` (or `s`, `z`) for other
//! optimisation levels.

#![allow(clippy::print_stdout)]

use std::hint::black_box;

use latticegate_keccak::{Sha3_256, Sha3_512, Shake256};
use latticegate_mlkem::{RandomError, SecureRandom, mlkem512, mlkem768, mlkem1024};

/// How far below the padding frame the scan reaches.
const WINDOW: usize = 192 * 1024;
/// The padding frame the operations run below.
const PAD: usize = 16 * 1024;

#[inline(never)]
fn wipe_stack() {
    let mut buffer = [0u8; WINDOW + 2 * PAD];
    for byte in &mut buffer {
        // SAFETY: a volatile write to a byte of a live local array.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    black_box(&buffer);
}

/// Runs `operation` below a padding frame and returns the lowest address of
/// that frame's padding: everything the operation wrote lies below it.
#[inline(never)]
fn run_below_padding(operation: &dyn Fn()) -> usize {
    let pad = [0u8; PAD];
    black_box(&pad);
    operation();
    black_box(&pad);
    pad.as_ptr() as usize
}

/// Counts copies of `needle` in `[top - WINDOW, top)`.
#[inline(never)]
fn count(top: usize, needle: &[u8]) -> usize {
    let bottom = top - WINDOW;
    let mut hits = 0;
    let mut address = bottom;
    while address + needle.len() <= top {
        let mut equal = true;
        for (offset, &expected) in needle.iter().enumerate() {
            // SAFETY: the address lies in this thread's stack, below the
            // frame of `run_below_padding` and above `bottom`, which
            // `wipe_stack` wrote; the main thread's stack is far larger.
            let byte = unsafe { core::ptr::read_volatile((address + offset) as *const u8) };
            if byte != expected {
                equal = false;
                break;
            }
        }
        hits += usize::from(equal);
        address += 1;
    }
    hits
}

struct Needles {
    named: Vec<(&'static str, Vec<u8>)>,
}

struct Report {
    failures: usize,
    operations: usize,
}

impl Report {
    fn check(&mut self, label: &str, needles: &Needles, operation: &dyn Fn()) {
        wipe_stack();
        let top = run_below_padding(operation);
        let mut found = Vec::new();
        for (name, needle) in &needles.named {
            let hits = count(top, needle);
            if hits != 0 {
                found.push(format!("{name}×{hits}"));
            }
        }
        self.operations += 1;
        if found.is_empty() {
            println!("  ok    {label}");
        } else {
            self.failures += 1;
            println!("  LEFT  {label}: {}", found.join(", "));
        }
    }
}

/// A random source that returns a fixed byte string, from the heap.
struct Fixed(Box<[u8]>, usize);

impl SecureRandom for Fixed {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        for byte in destination {
            *byte = self.0[self.1 % self.0.len()];
            self.1 += 1;
        }
        Ok(())
    }
}

fn distinct(multiplier: u8, offset: u8, length: usize) -> Box<[u8]> {
    (0..length)
        .map(|i| {
            u8::try_from(i % 256)
                .expect("small")
                .wrapping_mul(multiplier)
                .wrapping_add(offset)
        })
        .collect()
}

fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha3_512::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

fn shake256_32(parts: &[&[u8]]) -> Vec<u8> {
    let mut xof = Shake256::new();
    for part in parts {
        xof.absorb(part);
    }
    let mut out = vec![0u8; 32];
    xof.finalize().squeeze(&mut out);
    out
}

/// The first 16 coefficients of `ŝ[0]` as they sit in memory (`u16`,
/// little-endian), decoded from the expanded key.
fn s_hat_in_memory(expanded: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..16 {
        let b = &expanded[3 * (i / 2)..3 * (i / 2) + 3];
        let value = if i % 2 == 0 {
            u16::from(b[0]) | (u16::from(b[1] & 15) << 8)
        } else {
            u16::from(b[1] >> 4) | (u16::from(b[2]) << 4)
        };
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

/// The first 16 coefficients of `SamplePolyCBD_η(PRF_η(σ, n))` (FIPS 203,
/// Algorithms 8 and 13) as they sit in memory (`u16` in `[0, q)`,
/// little-endian): `s[i]` for `n = i`, `e[i]` for `n = k + i`.
fn cbd_in_memory(sigma: &[u8], n: u8, eta: usize) -> Vec<u8> {
    let mut xof = Shake256::new();
    xof.absorb(sigma);
    xof.absorb(&[n]);
    let mut bytes = vec![0u8; 64 * eta];
    xof.finalize().squeeze(&mut bytes);
    let bit = |i: usize| u16::from((bytes[i / 8] >> (i % 8)) & 1);
    let mut out = Vec::new();
    for i in 0..16 {
        let x: u16 = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
        let y: u16 = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
        out.extend_from_slice(&((x + 3329 - y) % 3329).to_le_bytes());
    }
    out
}

/// The expanded key with `d` added to every even-indexed coefficient of the
/// last polynomial of `t̂` (the NTT form of the constant `d`), `H(ek)`
/// recomputed: its `e` differs only in coefficient 0 of the last
/// polynomial, which leaves the range for `d = 2η1 + 1`, so the import
/// refuses it after computing `s` and `e`.
fn with_last_error_shifted(expanded: &[u8], k: usize, d: u16) -> Box<[u8]> {
    let mut out = expanded.to_vec();
    let last = &mut out[384 * k + 384 * (k - 1)..384 * k + 384 * k];
    for pair in last.chunks_exact_mut(3) {
        let value = u16::from(pair[0]) | (u16::from(pair[1] & 15) << 8);
        let shifted = (value + d) % 3329;
        pair[0] = shifted.to_le_bytes()[0];
        pair[1] = (pair[1] & 0xf0) | shifted.to_le_bytes()[1];
    }
    let h = Sha3_256::digest(&out[384 * k..768 * k + 32]);
    out[768 * k + 32..768 * k + 64].copy_from_slice(&h);
    out.into_boxed_slice()
}

macro_rules! probe_parameter_set {
    ($report:ident, $module:ident, $k:literal, $eta1:literal) => {{
        use $module::{CIPHERTEXT_LEN, DecapsulationKey, EncapsulationKey};
        println!("{}:", stringify!($module));

        let seed: Box<[u8; 64]> = distinct(37, 11, 64)
            .as_ref()
            .try_into()
            .map(Box::new)
            .expect("64");
        let m: Box<[u8; 32]> = distinct(53, 201, 32)
            .as_ref()
            .try_into()
            .map(Box::new)
            .expect("32");
        let pct_m = distinct(29, 7, 32);
        let dk = Box::new(DecapsulationKey::from_seed(&seed));
        let ek = Box::new(dk.encapsulation_key());
        let ek_bytes: Box<[u8]> = Box::new(ek.to_bytes());
        let expanded: Box<[u8]> = Box::from(&dk.to_expanded_bytes()[..]);
        let refused = with_last_error_shifted(&expanded, $k, 2 * $eta1 + 1);
        let other_ek = Box::new(DecapsulationKey::from_seed(&[0x77; 64]).encapsulation_key());
        let (c, k) = ek.encapsulate_deterministic(&m);
        let c: Box<[u8; CIPHERTEXT_LEN]> = Box::new(c);
        let mut bad: Box<[u8; CIPHERTEXT_LEN]> = c.clone();
        bad[CIPHERTEXT_LEN / 2] ^= 1;

        let h = Sha3_256::digest(&ek_bytes);
        let g_d = sha3_512(&[&seed[..32], &[$k]]);
        let g_m = sha3_512(&[&m[..], &h]);
        let needles = Needles {
            named: vec![
                ("d", seed[..32].to_vec()),
                ("z", seed[32..].to_vec()),
                ("sigma", g_d[32..].to_vec()),
                ("s_hat", s_hat_in_memory(&expanded)),
                ("s", cbd_in_memory(&g_d[32..], 0, $eta1)),
                ("e", cbd_in_memory(&g_d[32..], $k, $eta1)),
                ("m", m.to_vec()),
                ("r", g_m[32..].to_vec()),
                ("K", k.as_bytes().to_vec()),
                ("K_bar", shake256_32(&[&seed[32..], &bad[..]])),
                ("pct_m", pct_m.to_vec()),
                // First output block of PRF(σ, 0) and PRF(r, 0): what a
                // sponge holds right after its final permutation.
                ("prf(sigma,0)", shake256_32(&[&g_d[32..], &[0]])),
                ("prf(r,0)", shake256_32(&[&g_m[32..], &[0]])),
            ],
        };
        drop(k);
        let generate_source: Box<[u8]> = [&seed[..], &pct_m[..]].concat().into();

        $report.check("from_seed", &needles, &|| {
            let key = DecapsulationKey::from_seed(&seed);
            black_box(&key);
        });
        $report.check("from_seed_slice", &needles, &|| {
            let key = DecapsulationKey::from_seed_slice(&seed[..]);
            black_box(&key);
        });
        $report.check("generate", &needles, &|| {
            let mut rng = Fixed(generate_source.clone(), 0);
            let key = DecapsulationKey::generate(&mut rng);
            black_box(&key);
        });
        $report.check("from_expanded_bytes", &needles, &|| {
            let key = DecapsulationKey::from_expanded_bytes(&expanded);
            black_box(&key);
        });
        $report.check(
            "from_expanded_bytes (refused: e out of range)",
            &needles,
            &|| {
                let key = DecapsulationKey::from_expanded_bytes(&refused);
                assert!(key.is_err(), "the altered key must be refused");
                black_box(&key);
            },
        );
        $report.check("from_expanded_bytes_expecting", &needles, &|| {
            let key = DecapsulationKey::from_expanded_bytes_expecting(&ek, &expanded);
            black_box(&key);
        });
        $report.check(
            "from_expanded_bytes_expecting (another key)",
            &needles,
            &|| {
                let key = DecapsulationKey::from_expanded_bytes_expecting(&other_ek, &expanded);
                assert!(key.is_err(), "another key's ek must be refused");
                black_box(&key);
            },
        );
        $report.check("to_seed", &needles, &|| {
            let exported = dk.to_seed();
            black_box(&exported);
        });
        $report.check("to_expanded_bytes", &needles, &|| {
            let exported = dk.to_expanded_bytes();
            black_box(&exported);
        });
        $report.check("check_key_pair", &needles, &|| {
            let mut rng = Fixed(pct_m.clone(), 0);
            let outcome = dk.check_key_pair(&mut rng);
            black_box(&outcome);
        });
        $report.check("encapsulate", &needles, &|| {
            let mut rng = Fixed(Box::new(*m), 0);
            let result = ek.encapsulate(&mut rng);
            black_box(&result);
        });
        $report.check("encapsulate_deterministic", &needles, &|| {
            let result = ek.encapsulate_deterministic(&m);
            black_box(&result);
        });
        $report.check("decapsulate (accept)", &needles, &|| {
            let secret = dk.decapsulate(&c);
            black_box(&secret);
        });
        $report.check("decapsulate (reject)", &needles, &|| {
            let secret = dk.decapsulate(&bad);
            black_box(&secret);
        });
        $report.check("decapsulate_slice (accept)", &needles, &|| {
            let secret = dk.decapsulate_slice(&c[..]);
            black_box(&secret);
        });
        $report.check("decapsulate_slice (reject)", &needles, &|| {
            let secret = dk.decapsulate_slice(&bad[..]);
            black_box(&secret);
        });
        $report.check("EncapsulationKey::from_bytes", &needles, &|| {
            let key = EncapsulationKey::from_bytes(&ek_bytes);
            black_box(&key);
        });
    }};
}

/// Leaves a copy of `needle` in its dead frame on purpose.
#[inline(never)]
fn leaky(needle: &[u8]) {
    let mut copy = [0u8; 32];
    copy.copy_from_slice(&needle[..32]);
    black_box(&mut copy);
}

fn main() {
    // Controls: the probe must find a planted copy and must not find a
    // value that is never written.
    let planted = distinct(91, 3, 32);
    wipe_stack();
    let top = run_below_padding(&|| leaky(&planted));
    let planted_hits = count(top, &planted);
    let never_written = [0xa5u8; 32];
    let phantom_hits = count(top, &never_written);
    println!(
        "controls: planted copy found {planted_hits}×, never-written value found {phantom_hits}×"
    );
    let controls_ok = planted_hits >= 1 && phantom_hits == 0;

    let mut report = Report {
        failures: 0,
        operations: 0,
    };
    probe_parameter_set!(report, mlkem512, 2, 3);
    probe_parameter_set!(report, mlkem768, 3, 2);
    probe_parameter_set!(report, mlkem1024, 4, 2);

    println!(
        "{} of {} operations left secret copies in dead stack; controls {}",
        report.failures,
        report.operations,
        if controls_ok { "ok" } else { "FAILED" }
    );
    if report.failures != 0 || !controls_ok {
        std::process::exit(1);
    }
}
