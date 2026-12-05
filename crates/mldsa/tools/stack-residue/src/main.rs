//! Peak stack use, and secret bytes left in dead stack frames, for each
//! secret-handling operation of latticegate-mldsa.
//!
//! For every operation and parameter set, on a fresh thread:
//!
//! 1. a region of stack below the measuring frame is painted with a known
//!    byte (`paint`);
//! 2. the operation runs, with its result kept alive in the measuring frame
//!    (or on the heap), so that everything below that frame is dead stack
//!    the library used;
//! 3. the region is read back (`scan`): the lowest byte that no longer
//!    holds the paint gives the peak stack depth, and every secret of the
//!    operation (ξ, K, ρ′, packed s1 and t0, rnd, K ‖ rnd, ρ″) is searched
//!    for in it.
//!
//! The secrets are computed on another thread first, so that computing them
//! leaves nothing on the measured stack. Exit status 1 if any secret is
//! found. Reading uninitialised memory is outside the Rust memory model; this
//! tool does it on purpose, through volatile reads, to observe what the
//! compiled library leaves behind. It is a diagnostic, not part of the
//! library or of its test suite.
//!
//! Run from this directory: `cargo run --release` (opt-level 3, as the
//! library's release profile), and for other levels
//! `CARGO_PROFILE_RELEASE_OPT_LEVEL=z cargo run --release`.
//!
//! Origin: the review of latticegate-mldsa (finding SC-2) used a scratch
//! version of this scan; this is the maintained form.

use std::hint::black_box;
use std::mem::MaybeUninit;

use latticegate_keccak::Shake256;
use latticegate_mldsa::{RandomError, SecureRandom};

/// Size of the painted and scanned region below the measuring frame.
const REGION: usize = 4 << 20;
/// Stack of every measuring thread.
const THREAD_STACK: usize = 64 << 20;
const PAINT: u8 = 0xa5;

enum Mode<'a> {
    Paint,
    Scan(
        &'a [(&'static str, Vec<u8>)],
        &'a mut Vec<(&'static str, usize)>,
        &'a mut usize,
    ),
}

/// Paints, or scans, the `REGION` bytes of stack directly below the frame
/// that calls it. Both modes run in the same function so that the buffer
/// lies at the same addresses.
#[inline(never)]
fn region(mode: Mode<'_>) {
    let mut buf = MaybeUninit::<[u8; REGION]>::uninit();
    let p = buf.as_mut_ptr().cast::<u8>();
    match mode {
        Mode::Paint => {
            for i in 0..REGION {
                // SAFETY: `p + i` is inside `buf`.
                unsafe { p.add(i).write_volatile(PAINT) };
            }
        }
        Mode::Scan(needles, counts, depth) => {
            // Copy first (no call between the copy and the paint that could
            // use this stack), then search the copy.
            let mut copy = Vec::with_capacity(REGION);
            for i in 0..REGION {
                // SAFETY: `p + i` is inside `buf`; it was written by `Paint`
                // or by the library since.
                copy.push(unsafe { p.add(i).read_volatile() });
            }
            // buf[0] is the deepest byte; the operation grew down to the
            // lowest index that no longer holds the paint. Stack probes
            // (one 8-byte store per 4 KiB page when a large frame is
            // entered, including this function's own frame in scan mode)
            // also overwrite the paint, so a byte counts as used only if
            // its 4 KiB window holds more than 8 changed bytes.
            let mut changed = vec![0usize; REGION + 1];
            for (i, &b) in copy.iter().enumerate() {
                changed[i + 1] = changed[i] + usize::from(b != PAINT);
            }
            let window = 4096;
            let lowest = (0..REGION - window)
                .find(|&i| changed[i + window] - changed[i] > 8)
                .unwrap_or(REGION);
            *depth = REGION - lowest;
            for (name, needle) in needles {
                let hits = copy
                    .windows(needle.len())
                    .filter(|w| w == &needle.as_slice())
                    .count();
                counts.push((name, hits));
            }
        }
    }
    black_box(&buf);
}

/// A random source that hands out fixed bytes, in order.
struct Fixed {
    bytes: Vec<u8>,
    position: usize,
}

impl SecureRandom for Fixed {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        let end = self.position + destination.len();
        destination.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}

fn shake256(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut xof = Shake256::new();
    for part in parts {
        xof.absorb(part);
    }
    let mut out = vec![0u8; out_len];
    xof.finalize().squeeze(&mut out);
    out
}

/// Prints one measurement and returns the number of secrets found.
fn report(set: &str, op: &str, depth: usize, counts: &[(&'static str, usize)]) -> usize {
    let found: usize = counts.iter().map(|(_, n)| n).sum();
    let list: Vec<String> = counts
        .iter()
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    println!(
        "{set:<9} {op:<24} peak stack {:>5} KiB   secrets in dead stack: {}{}",
        depth.div_ceil(1024),
        list.join(", "),
        if found == 0 { "" } else { "   <-- FOUND" }
    );
    found
}

macro_rules! measure_set {
    ($set:literal, $module:ident, $k:literal, $l:literal, $eta_poly_bytes:literal) => {{
        use latticegate_mldsa::$module::{SigningKey, VerifyingKey};
        let xi: [u8; 32] = core::array::from_fn(|i| 0xa0 ^ (i as u8).wrapping_mul(37));
        let rnd: [u8; 32] = core::array::from_fn(|i| 0x5c ^ (i as u8).wrapping_mul(11));
        let pct_rnd: [u8; 32] = core::array::from_fn(|i| 0x3e ^ (i as u8).wrapping_mul(13));
        let mu: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(3));

        // Secrets, computed on another thread.
        let (expanded, needles) = std::thread::spawn(move || {
            let sk = SigningKey::from_seed(&xi);
            let expanded = sk.to_expanded_bytes().to_vec();
            let key = &expanded[32..64];
            let seed_expansion = shake256(&[&xi, &[$k, $l]], 128);
            let rho_prime = seed_expansion[32..96].to_vec();
            let t0_offset = 128 + ($k + $l) * $eta_poly_bytes;
            let mut k_rnd = key.to_vec();
            k_rnd.extend_from_slice(&rnd);
            let rho_double_prime = shake256(&[key, &rnd, &mu], 64);
            let needles: Vec<(&'static str, Vec<u8>)> = vec![
                ("xi", xi.to_vec()),
                ("K", key.to_vec()),
                ("rho'", rho_prime[..32].to_vec()),
                ("s1", expanded[128..160].to_vec()),
                ("t0", expanded[t0_offset..t0_offset + 32].to_vec()),
                ("rnd", rnd.to_vec()),
                ("K||rnd", k_rnd),
                ("rho''", rho_double_prime[..32].to_vec()),
            ];
            (expanded, needles)
        })
        .join()
        .unwrap();

        type Needles = [(&'static str, Vec<u8>)];
        type Measured = (usize, Vec<(&'static str, usize)>);
        let mut found = 0;
        let run = |op: &'static str, f: Box<dyn FnOnce(&Needles) -> Measured + Send>| -> usize {
            let needles = needles.clone();
            std::thread::Builder::new()
                .stack_size(THREAD_STACK)
                .spawn(move || {
                    let (depth, counts) = f(&needles);
                    report($set, op, depth, &counts)
                })
                .unwrap()
                .join()
                .unwrap()
        };
        // Each closure paints, runs the operation with its result in the
        // closure's own frame, and scans, all from that same frame.
        macro_rules! scan {
            ($needles:expr) => {{
                let mut depth = 0;
                let mut counts = Vec::new();
                region(Mode::Scan($needles, &mut counts, &mut depth));
                (depth, counts)
            }};
        }

        found += run(
            "from_seed",
            Box::new(move |needles: &Needles| {
                region(Mode::Paint);
                let key = SigningKey::from_seed(black_box(&xi));
                black_box(&key);
                scan!(needles)
            }),
        );
        found += run(
            "generate",
            Box::new(move |needles: &Needles| {
                let mut rng = Fixed {
                    bytes: [xi, pct_rnd].concat(),
                    position: 0,
                };
                region(Mode::Paint);
                let key = SigningKey::generate(&mut rng).unwrap();
                black_box(&key);
                scan!(needles)
            }),
        );
        let bytes = expanded.clone();
        found += run(
            "from_expanded_bytes",
            Box::new(move |needles: &Needles| {
                region(Mode::Paint);
                let key = SigningKey::from_expanded_bytes(black_box(&bytes)).unwrap();
                black_box(&key);
                scan!(needles)
            }),
        );
        found += run(
            "to_expanded_bytes",
            Box::new(move |needles: &Needles| {
                let key = Box::new(SigningKey::from_seed(&xi));
                region(Mode::Paint);
                let bytes = key.to_expanded_bytes();
                black_box(&bytes);
                scan!(needles)
            }),
        );
        found += run(
            "sign_mu",
            Box::new(move |needles: &Needles| {
                let key = Box::new(SigningKey::from_seed(&xi));
                let mut rng = Fixed {
                    bytes: rnd.to_vec(),
                    position: 0,
                };
                region(Mode::Paint);
                let signature = key.sign_mu(&mut rng, black_box(&mu)).unwrap();
                black_box(&signature);
                scan!(needles)
            }),
        );
        // Public-key operations, for their stack use (no secret involved).
        let public = SigningKey::from_seed(&xi)
            .verifying_key()
            .to_bytes()
            .to_vec();
        found += run(
            "VerifyingKey::from_bytes",
            Box::new(move |needles: &Needles| {
                region(Mode::Paint);
                let verifying_key = VerifyingKey::from_bytes(black_box(&public)).unwrap();
                black_box(&verifying_key);
                scan!(needles)
            }),
        );
        found += run(
            "verify_mu",
            Box::new(move |needles: &Needles| {
                let key = Box::new(SigningKey::from_seed(&xi));
                let verifying_key = Box::new(key.verifying_key());
                let mut rng = Fixed {
                    bytes: rnd.to_vec(),
                    position: 0,
                };
                let signature = key.sign_mu(&mut rng, &mu).unwrap();
                region(Mode::Paint);
                verifying_key
                    .verify_mu(black_box(&mu), black_box(&signature))
                    .unwrap();
                scan!(needles)
            }),
        );
        found
    }};
}

fn main() {
    let mut found = 0;
    found += measure_set!("ML-DSA-44", mldsa44, 4, 4, 96);
    found += measure_set!("ML-DSA-65", mldsa65, 6, 5, 128);
    found += measure_set!("ML-DSA-87", mldsa87, 8, 7, 96);
    if found == 0 {
        println!("OK: no secret found in dead stack");
    } else {
        println!("FAILED: {found} copies of secrets found in dead stack");
        std::process::exit(1);
    }
}
