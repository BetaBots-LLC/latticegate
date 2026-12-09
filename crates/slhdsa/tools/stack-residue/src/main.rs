//! Peak stack use, the frames below the scrub's guard, and secret bytes left
//! in dead stack, for each secret-handling operation of latticegate-slhdsa.
//!
//! The method of `crates/mldsa/tools/stack-residue`. For every operation and
//! parameter set, on a fresh thread:
//!
//! 1. a region of stack below the measuring frame is painted with a known
//!    byte (`paint`);
//! 2. the operation runs, with its result kept in the measuring frame and
//!    every secret input on the heap, so that everything below that frame is
//!    dead stack the library used;
//! 3. the region is read back (`scan`): the lowest byte that no longer holds
//!    the paint gives the peak stack depth, and every secret of the
//!    operation is searched for in it, and in the live frames between it and
//!    the thread's entry (where an inlined part of the library could leave a
//!    copy), the operation's own result excepted.
//!
//! What is searched for (see `needles`): SK.seed, SK.prf and addrnd, whole
//! and as 8-byte pieces (one Keccak lane: the SHAKE256 sponges of PRF and
//! PRF_msg hold their inputs lane by lane before the first permutation);
//! WOTS+ secret values of the top XMSS tree (computed by key generation)
//! and of layer 0 (the key that signs, and its neighbour, whose chains
//! signing computes for the authentication path); a chain value of that
//! neighbour one step from its secret value, which no signature publishes;
//! and two FORS secret values that the signature does not reveal (the
//! siblings of the revealed leaves of the first and the last tree). A value
//! that the signature itself contains (a WOTS+ secret value whose base-w
//! digit is 0 is its own chain value, FIPS 205, Algorithm 7) is reported as
//! published and not counted.
//!
//! Two builds:
//!
//! * normal (`cargo run --release`, `cargo run` for opt-level 0): the
//!   residue check. Exit status 1 if any secret is found.
//! * measurement (`RUSTFLAGS="--cfg latticegate_slhdsa_measure_frames"`):
//!   the library's scrub writes a marker instead of 32 KiB of zeros, and the
//!   tool measures how far the frames below the guard reached. Exit status 1
//!   if any exceeds `FRAMES_LIMIT` (the scrub's 32 KiB less a margin) or if
//!   an operation that must scrub left no marker. Such a build leaves
//!   secrets in dead stack by design; it is for this measurement only.
//!
//! Reading uninitialised and live stack memory is outside the Rust memory
//! model; this tool does it on purpose, through volatile reads. It is a
//! diagnostic, not part of the library or of its test suite. Set
//! `SLHDSA_RESIDUE_SKIP_SMALL_SIGNING=1` to leave out signing with the "s"
//! sets, which takes minutes per signature at opt-level 0.

use std::hint::black_box;
use std::mem::MaybeUninit;

use latticegate_keccak::Shake256;
use latticegate_slhdsa::{PreHash, RandomError, SecureRandom};

/// Size of the painted and scanned region below the measuring frame.
const REGION: usize = 4 << 20;
/// Stack of every measuring thread.
const THREAD_STACK: usize = 64 << 20;
const PAINT: u8 = 0xa5;
/// The size of the library's scrub (`OPERATION_WORDS` in `src/scrub.rs`).
const SCRUB_BYTES: usize = 32 << 10;
/// The most the frames below the guard may use: the scrub less a quarter.
const FRAMES_LIMIT: usize = SCRUB_BYTES - (8 << 10);
/// The scrub's marker in a measurement build (`MARKER` in `src/scrub.rs`):
/// 8 of the 64 words it writes, enough to find its top.
const MARKER: [u8; 64] = {
    let word = 0x534c_4844_5341_4d4b_u64.to_ne_bytes();
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = word[i % 8];
        i += 1;
    }
    out
};
const MEASURE_FRAMES: bool = cfg!(latticegate_slhdsa_measure_frames);

type Needles = [(&'static str, Vec<u8>)];

/// What one scan found.
struct Scan {
    /// Bytes below the measuring frame that the operation used.
    depth: usize,
    /// Bytes from the top of the marker down to the deepest byte used, in a
    /// measurement build: the frames below the guard.
    frames: Option<usize>,
    /// Copies of each needle in dead stack, and in the live frames above.
    dead: Vec<(&'static str, usize)>,
    live: Vec<(&'static str, usize)>,
    /// Needles the operation's own (public) output contains.
    published: Vec<&'static str>,
}

fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

enum Mode<'a> {
    Paint,
    /// Needles; the address of a byte in the thread's entry frame (the top
    /// of the live frames to search); address ranges to leave out (the
    /// operation's result); the operation's public output.
    Scan(
        &'a Needles,
        usize,
        &'a [(usize, usize)],
        &'a [u8],
        &'a mut Option<Scan>,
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
        Mode::Scan(needles, anchor, excluded, public, out) => {
            // Copy first (no call between the copy and the paint that could
            // use this stack), then search the copy.
            let mut copy = Vec::with_capacity(REGION);
            for i in 0..REGION {
                // SAFETY: `p + i` is inside `buf`; it was written by `Paint`
                // or by the library since.
                copy.push(unsafe { p.add(i).read_volatile() });
            }
            // The live frames between this buffer and the thread's entry.
            let top = p as usize + REGION;
            let mut live = Vec::new();
            if anchor > top {
                for address in top..anchor {
                    let left_out = excluded
                        .iter()
                        .any(|&(start, len)| address >= start && address < start + len);
                    // SAFETY: the address lies in this thread's stack,
                    // between this frame's buffer and a live local of the
                    // thread's entry function.
                    let byte = unsafe { (address as *const u8).read_volatile() };
                    live.push(if left_out { 0 } else { byte });
                }
            }
            // buf[0] is the deepest byte; the operation grew down to the
            // lowest index that no longer holds the paint. Stack probes (one
            // 8-byte store per 4 KiB page when a large frame is entered)
            // also overwrite the paint, so a byte counts as used only if its
            // 4 KiB window holds more than 8 changed bytes.
            let mut changed = vec![0usize; REGION + 1];
            for (i, &b) in copy.iter().enumerate() {
                changed[i + 1] = changed[i] + usize::from(b != PAINT);
            }
            let window = 4096;
            let lowest = (0..REGION - window)
                .find(|&i| changed[i + window] - changed[i] > 8)
                .unwrap_or(REGION);
            // The highest marker (the last scrub, just below the guard).
            let frames = copy
                .windows(MARKER.len())
                .rposition(|w| w == MARKER)
                .map(|at| at + MARKER.len() - lowest.min(at));
            let mut scan = Scan {
                depth: REGION - lowest,
                frames,
                dead: Vec::new(),
                live: Vec::new(),
                published: Vec::new(),
            };
            for (name, needle) in needles {
                scan.dead.push((name, count(&copy, needle)));
                scan.live.push((name, count(&live, needle)));
                if count(public, needle) > 0 {
                    scan.published.push(name);
                }
            }
            *out = Some(scan);
        }
    }
    black_box(&buf);
}

/// A random source that hands out fixed bytes (from the heap), in order.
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

// ---------------------------------------------------------------------------
// FIPS 205 values, computed independently of the library (Section 11.1).

fn shake256(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut xof = Shake256::new();
    for part in parts {
        xof.absorb(part);
    }
    let mut out = vec![0u8; out_len];
    xof.finalize().squeeze(&mut out);
    out
}

/// An address (FIPS 205, Figure 2).
fn address(layer: u32, tree: u64, kind: u32, key_pair: u32, word3: u32, word4: u32) -> [u8; 32] {
    let mut adrs = [0u8; 32];
    adrs[0..4].copy_from_slice(&layer.to_be_bytes());
    adrs[8..16].copy_from_slice(&tree.to_be_bytes());
    adrs[16..20].copy_from_slice(&kind.to_be_bytes());
    adrs[20..24].copy_from_slice(&key_pair.to_be_bytes());
    adrs[24..28].copy_from_slice(&word3.to_be_bytes());
    adrs[28..32].copy_from_slice(&word4.to_be_bytes());
    adrs
}

const WOTS_HASH: u32 = 0;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

/// The parameters of one set (FIPS 205, Table 2).
#[derive(Clone, Copy)]
struct Set {
    n: usize,
    h: usize,
    d: usize,
    hp: usize,
    a: usize,
    k: usize,
    m: usize,
}

/// The secret inputs of a key: SK.seed, SK.prf, PK.seed, PK.root.
struct Key {
    sk_seed: Vec<u8>,
    sk_prf: Vec<u8>,
    pk_seed: Vec<u8>,
    pk_root: Vec<u8>,
}

/// A WOTS+ secret value (PRF with a WOTS_PRF address).
fn wots_secret(key: &Key, layer: u32, tree: u64, key_pair: u32, chain: u32) -> Vec<u8> {
    let adrs = address(layer, tree, WOTS_PRF, key_pair, chain, 0);
    shake256(&[&key.pk_seed, &adrs, &key.sk_seed], key.sk_seed.len())
}

/// The needles of key generation and import: SK.seed and SK.prf, whole and
/// lane by lane, and WOTS+ values of the top tree.
fn key_needles(set: Set, key: &Key) -> Vec<(&'static str, Vec<u8>)> {
    let mut needles = vec![
        ("SK.seed", key.sk_seed.clone()),
        ("SK.prf", key.sk_prf.clone()),
    ];
    for (lane, piece) in key.sk_seed.chunks(8).enumerate() {
        needles.push((
            [
                "SK.seed lane 0",
                "SK.seed lane 1",
                "SK.seed lane 2",
                "SK.seed lane 3",
            ][lane],
            piece.to_vec(),
        ));
    }
    for (lane, piece) in key.sk_prf.chunks(8).enumerate() {
        needles.push((
            [
                "SK.prf lane 0",
                "SK.prf lane 1",
                "SK.prf lane 2",
                "SK.prf lane 3",
            ][lane],
            piece.to_vec(),
        ));
    }
    let top = u32::try_from(set.d - 1).unwrap();
    let len = u32::try_from(2 * set.n + 3).unwrap();
    let last = (1u32 << set.hp) - 1;
    needles.push(("top WOTS+ sk (first)", wots_secret(key, top, 0, 0, 0)));
    needles.push((
        "top WOTS+ sk (last)",
        wots_secret(key, top, 0, last, len - 1),
    ));
    needles
}

/// The needles of signing M′ with opt_rand: the key's, addrnd whole and
/// lane by lane, and values of layer 0 and of FORS that the signature does
/// not reveal (or, for the signing WOTS+ key, may reveal).
fn sign_needles(
    set: Set,
    key: &Key,
    opt_rand: &[u8],
    m_prime: &[u8],
) -> Vec<(&'static str, Vec<u8>)> {
    let mut needles = key_needles(set, key);
    needles.push(("addrnd", opt_rand.to_vec()));
    for (lane, piece) in opt_rand.chunks(8).enumerate() {
        needles.push((
            [
                "addrnd lane 0",
                "addrnd lane 1",
                "addrnd lane 2",
                "addrnd lane 3",
            ][lane],
            piece.to_vec(),
        ));
    }
    // Algorithm 19, lines 3–10.
    let r = shake256(&[&key.sk_prf, opt_rand, m_prime], set.n);
    let digest = shake256(&[&r, &key.pk_seed, &key.pk_root, m_prime], set.m);
    let md_len = (set.k * set.a).div_ceil(8);
    let tree_len = (set.h - set.hp).div_ceil(8);
    let leaf_len = set.hp.div_ceil(8);
    let mut tree = 0u64;
    for &byte in &digest[md_len..md_len + tree_len] {
        tree = (tree << 8) | u64::from(byte);
    }
    let tree_bits = set.h - set.hp;
    let tree = tree & (u64::MAX >> (64 - tree_bits));
    let mut leaf = 0u32;
    for &byte in &digest[md_len + tree_len..md_len + tree_len + leaf_len] {
        leaf = (leaf << 8) | u32::from(byte);
    }
    let leaf = leaf & ((1 << set.hp) - 1);
    // base_2b(md, a, k) (Algorithm 4).
    let mut indices = Vec::new();
    let (mut bits, mut total, mut input) = (0usize, 0u64, 0usize);
    for _ in 0..set.k {
        while bits < set.a {
            total = (total << 8) | u64::from(digest[input]);
            input += 1;
            bits += 8;
        }
        bits -= set.a;
        indices.push(u32::try_from((total >> bits) & ((1 << set.a) - 1)).unwrap());
    }
    // Layer 0: the signing WOTS+ key (may be published: digit 0) and its
    // neighbour, whose chains the authentication path computes.
    let neighbour = leaf ^ 1;
    needles.push((
        "layer-0 WOTS+ sk (signing key)",
        wots_secret(key, 0, tree, leaf, 0),
    ));
    let secret = wots_secret(key, 0, tree, neighbour, 0);
    // One step of its chain: F at hash address 0 (Algorithm 5).
    let adrs = address(0, tree, WOTS_HASH, neighbour, 0, 0);
    let step = shake256(&[&key.pk_seed, &adrs, &secret], set.n);
    needles.push(("layer-0 WOTS+ sk (neighbour)", secret));
    needles.push(("layer-0 chain value (neighbour, step 1)", step));
    // FORS: the siblings of the revealed leaves of the first and last tree.
    let fors = |tree_index: usize| {
        let index = u32::try_from(tree_index << set.a).unwrap() + (indices[tree_index] ^ 1);
        let adrs = address(0, tree, FORS_PRF, leaf, 0, index);
        shake256(&[&key.pk_seed, &adrs, &key.sk_seed], set.n)
    };
    needles.push(("FORS sk (tree 0, sibling)", fors(0)));
    needles.push(("FORS sk (last tree, sibling)", fors(set.k - 1)));
    needles
}

// ---------------------------------------------------------------------------

/// The copies of needles found in `list`, published ones left out.
fn found(scan: &Scan, list: &[(&'static str, usize)]) -> usize {
    list.iter()
        .filter(|(name, _)| !scan.published.contains(name))
        .map(|(_, n)| n)
        .sum()
}

/// Prints one measurement and returns the number of failures.
fn report(set: &str, op: &str, scan: &Scan, scrubs: bool) -> usize {
    if MEASURE_FRAMES {
        // Without the scrub, secrets are expected in dead stack: the count
        // is the negative control of the residue check.
        let left = found(scan, &scan.dead);
        let Some(frames) = scan.frames else {
            if scrubs {
                println!("{set:<19} {op:<22} NO MARKER: the scrub did not run   <-- FAILED");
                return 1;
            }
            println!(
                "{set:<19} {op:<22} peak {:>4} KiB (no scrub)",
                scan.depth.div_ceil(1024)
            );
            return 0;
        };
        let over = frames > FRAMES_LIMIT;
        println!(
            "{set:<19} {op:<22} frames below the guard {:>3} KiB (limit {} KiB); without the scrub {left} copies of secrets{}",
            frames.div_ceil(1024),
            FRAMES_LIMIT >> 10,
            if over { "   <-- FAILED" } else { "" }
        );
        return usize::from(over);
    }
    let dead = found(scan, &scan.dead);
    let live = found(scan, &scan.live);
    let mut notes = Vec::new();
    for (place, list) in [("dead", &scan.dead), ("live", &scan.live)] {
        for (name, n) in list.iter().filter(|(_, n)| *n > 0) {
            let tag = if scan.published.contains(name) {
                " (published in the signature)"
            } else {
                ""
            };
            notes.push(format!("{place} {name} {n}{tag}"));
        }
    }
    println!(
        "{set:<19} {op:<22} peak {:>4} KiB  {} needles: {}{}",
        scan.depth.div_ceil(1024),
        scan.dead.len(),
        if notes.is_empty() {
            "none found".to_owned()
        } else {
            notes.join(", ")
        },
        if dead + live == 0 { "" } else { "   <-- FOUND" }
    );
    dead + live
}

/// Runs `operation` on a fresh thread with a large stack; it gets the
/// address of a byte in the thread's entry frame.
fn run(
    set: &str,
    op: &str,
    scrubs: bool,
    operation: Box<dyn FnOnce(usize) -> Scan + Send>,
) -> usize {
    let set = set.to_owned();
    let op = op.to_owned();
    std::thread::Builder::new()
        .stack_size(THREAD_STACK)
        .spawn(move || {
            let anchor = black_box(0u8);
            let scan = operation(&anchor as *const u8 as usize);
            black_box(&anchor);
            report(&set, &op, &scan, scrubs)
        })
        .unwrap()
        .join()
        .unwrap()
}

/// Runs `operation` 4 KiB further down the stack. In a measurement build
/// every operation runs through this: the frame of `region`, called from
/// the same frame as the operation, keeps its own locals above its buffer
/// and would overwrite a marker written there.
#[inline(never)]
fn deeper<T>(operation: impl FnOnce() -> T) -> T {
    let mut pad = [0u8; 4096];
    black_box(&mut pad);
    let result = operation();
    black_box(&pad);
    result
}

/// Runs the operation directly (the residue check), or through [`deeper`]
/// (the frame measurement).
macro_rules! call {
    ($operation:expr) => {
        if MEASURE_FRAMES {
            deeper(|| $operation)
        } else {
            $operation
        }
    };
}

/// The range of `value` in memory, to leave out of the live-frame search.
fn range_of<T>(value: &T) -> (usize, usize) {
    (value as *const T as usize, size_of::<T>())
}

macro_rules! scan {
    ($needles:expr, $anchor:expr, $excluded:expr, $public:expr) => {{
        let mut out = None;
        region(Mode::Scan($needles, $anchor, $excluded, $public, &mut out));
        out.expect("scanned")
    }};
}

macro_rules! measure_set {
    ($name:literal, $module:ident, $set:expr, $small:literal) => {{
        use latticegate_slhdsa::$module::{SEED_LEN, SigningKey, VerifyingKey};
        let set: Set = $set;
        let n = set.n;
        // Secrets on the heap only: a captured array would be moved onto
        // the measuring thread's stack when the closure is called.
        let seed: Box<[u8; SEED_LEN]> =
            Box::new(core::array::from_fn(|i| 0xa0 ^ (i as u8).wrapping_mul(37)));
        let addrnd: Vec<u8> = (0..n).map(|i| 0x5c ^ (i as u8).wrapping_mul(11)).collect();
        let key = std::thread::spawn({
            let seed = seed.clone();
            move || {
                let expanded = SigningKey::from_seed(&seed).to_expanded_bytes().to_vec();
                Key {
                    sk_seed: expanded[..n].to_vec(),
                    sk_prf: expanded[n..2 * n].to_vec(),
                    pk_seed: expanded[2 * n..3 * n].to_vec(),
                    pk_root: expanded[3 * n..].to_vec(),
                }
            }
        })
        .join()
        .unwrap();
        let expanded: Vec<u8> = [&key.sk_seed[..], &key.sk_prf, &key.pk_seed, &key.pk_root].concat();
        let keys = std::sync::Arc::new(key_needles(set, &key));
        let mut failures = 0;

        failures += run($name, "from_seed", true, {
            let (seed, needles) = (seed.clone(), keys.clone());
            Box::new(move |anchor| {
                region(Mode::Paint);
                let key = call!(SigningKey::from_seed(black_box(&seed)));
                black_box(&key);
                scan!(&needles, anchor, &[range_of(&key)], &[])
            })
        });
        failures += run($name, "generate", true, {
            let (seed, needles) = (seed.clone(), keys.clone());
            Box::new(move |anchor| {
                let mut rng = Fixed { bytes: seed.to_vec(), position: 0 };
                region(Mode::Paint);
                let key = call!(SigningKey::generate(&mut rng));
                black_box(&key);
                scan!(&needles, anchor, &[range_of(&key)], &[])
            })
        });
        failures += run($name, "from_expanded_bytes", true, {
            let (bytes, needles) = (expanded.clone(), keys.clone());
            Box::new(move |anchor| {
                region(Mode::Paint);
                let key = call!(SigningKey::from_expanded_bytes(black_box(&bytes)));
                black_box(&key);
                scan!(&needles, anchor, &[range_of(&key)], &[])
            })
        });
        failures += run($name, "to_expanded_bytes", true, {
            // Keys are built here, on this thread, and only the box moves
            // to the measuring thread: building one there would leave the
            // measuring code's own copy in the frames it searches.
            let (key, needles) = (Box::new(SigningKey::from_seed(&seed)), keys.clone());
            Box::new(move |anchor| {
                region(Mode::Paint);
                let bytes = call!(key.to_expanded_bytes());
                black_box(&bytes);
                scan!(&needles, anchor, &[range_of(&bytes)], &[])
            })
        });
        failures += run($name, "to_seed", true, {
            let (key, needles) = (Box::new(SigningKey::from_seed(&seed)), keys.clone());
            Box::new(move |anchor| {
                region(Mode::Paint);
                let bytes = call!(key.to_seed());
                black_box(&bytes);
                scan!(&needles, anchor, &[range_of(&bytes)], &[])
            })
        });
        let sign_too = !($small && std::env::var_os("SLHDSA_RESIDUE_SKIP_SMALL_SIGNING").is_some());
        if sign_too {
            let message = b"message";
            let m_prime: Vec<u8> = [&[0u8, 0][..], message].concat();
            let needles = std::sync::Arc::new(sign_needles(set, &key, &addrnd, &m_prime));
            failures += run($name, "sign", true, {
                let (key, addrnd, needles) = (Box::new(SigningKey::from_seed(&seed)), addrnd.clone(), needles.clone());
                Box::new(move |anchor| {
                    let mut rng = Fixed { bytes: addrnd, position: 0 };
                    region(Mode::Paint);
                    let signature = call!(key.sign(&mut rng, black_box(message), b""));
                    black_box(&signature);
                    let public = signature.as_ref().map(|s| s.to_vec()).unwrap_or_default();
                    scan!(&needles, anchor, &[], &public)
                })
            });
            let digest = [7u8; 64];
            let m_prime: Vec<u8> = [&[1u8, 0][..], &PreHash::Shake256.oid_der(), &digest].concat();
            let needles = std::sync::Arc::new(sign_needles(set, &key, &addrnd, &m_prime));
            failures += run($name, "sign_prehashed", true, {
                let (key, addrnd, needles) = (Box::new(SigningKey::from_seed(&seed)), addrnd.clone(), needles.clone());
                Box::new(move |anchor| {
                    let mut rng = Fixed { bytes: addrnd, position: 0 };
                    region(Mode::Paint);
                    let signature = call!(key.sign_prehashed(&mut rng, PreHash::Shake256, black_box(&digest), b""));
                    black_box(&signature);
                    let public = signature.as_ref().map(|s| s.to_vec()).unwrap_or_default();
                    scan!(&needles, anchor, &[], &public)
                })
            });
            let internal = b"internal".to_vec();
            let needles = std::sync::Arc::new(sign_needles(set, &key, &addrnd, &internal));
            failures += run($name, "sign_internal (hazmat)", true, {
                let key = Box::new(SigningKey::from_seed(&seed));
                let addrnd: Box<[u8; SEED_LEN / 3]> = Box::new(addrnd.clone().try_into().unwrap());
                let needles = needles.clone();
                Box::new(move |anchor| {
                    region(Mode::Paint);
                    let signature = call!(key.sign_internal(black_box(&internal), Some(&addrnd)));
                    black_box(&signature);
                    scan!(&needles, anchor, &[], &signature)
                })
            });
            // Verification, for its stack use (no secret involved).
            let signer = SigningKey::from_seed(&seed);
            let public = signer.verifying_key().to_bytes().to_vec();
            let signature = signer
                .sign(&mut Fixed { bytes: addrnd.clone(), position: 0 }, message, b"")
                .unwrap()
                .to_vec();
            failures += run($name, "verify", false, {
                let needles = keys.clone();
                Box::new(move |anchor| {
                    let verifying_key = VerifyingKey::from_bytes(&public).unwrap();
                    region(Mode::Paint);
                    let verified = call!(verifying_key.verify(black_box(message), b"", black_box(&signature)));
                    black_box(&verified);
                    scan!(&needles, anchor, &[], &signature)
                })
            });
        } else {
            println!("{:<19} sign, sign_prehashed, sign_internal, verify: skipped (SLHDSA_RESIDUE_SKIP_SMALL_SIGNING)", $name);
        }
        failures
    }};
}

fn main() {
    let level =
        if cfg!(debug_assertions) && option_env!("CARGO_PROFILE_RELEASE_OPT_LEVEL").is_none() {
            "0 (dev profile)"
        } else {
            option_env!("CARGO_PROFILE_RELEASE_OPT_LEVEL").unwrap_or("3")
        };
    println!(
        "{}: opt-level {level}, debug assertions {}, {}-{}",
        if MEASURE_FRAMES {
            "frames below the scrub's guard (measurement build)"
        } else {
            "secrets in dead stack"
        },
        if cfg!(debug_assertions) { "on" } else { "off" },
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    let mut failures = 0;
    failures += measure_set!(
        "SLH-DSA-SHAKE-128f",
        shake128f,
        Set {
            n: 16,
            h: 66,
            d: 22,
            hp: 3,
            a: 6,
            k: 33,
            m: 34
        },
        false
    );
    failures += measure_set!(
        "SLH-DSA-SHAKE-192f",
        shake192f,
        Set {
            n: 24,
            h: 66,
            d: 22,
            hp: 3,
            a: 8,
            k: 33,
            m: 42
        },
        false
    );
    failures += measure_set!(
        "SLH-DSA-SHAKE-256f",
        shake256f,
        Set {
            n: 32,
            h: 68,
            d: 17,
            hp: 4,
            a: 9,
            k: 35,
            m: 49
        },
        false
    );
    failures += measure_set!(
        "SLH-DSA-SHAKE-128s",
        shake128s,
        Set {
            n: 16,
            h: 63,
            d: 7,
            hp: 9,
            a: 12,
            k: 14,
            m: 30
        },
        true
    );
    failures += measure_set!(
        "SLH-DSA-SHAKE-192s",
        shake192s,
        Set {
            n: 24,
            h: 63,
            d: 7,
            hp: 9,
            a: 14,
            k: 17,
            m: 39
        },
        true
    );
    failures += measure_set!(
        "SLH-DSA-SHAKE-256s",
        shake256s,
        Set {
            n: 32,
            h: 64,
            d: 8,
            hp: 8,
            a: 14,
            k: 22,
            m: 47
        },
        true
    );
    if failures == 0 {
        println!(
            "{}",
            if MEASURE_FRAMES {
                "OK: the frames below the guard stay within the limit"
            } else {
                "OK: no secret found in dead stack or in the live frames above it"
            }
        );
    } else {
        println!("FAILED: {failures}");
        std::process::exit(1);
    }
}
