//! Differential tests of latticegate-slhdsa (FIPS 205, the six SHAKE
//! parameter sets) against the Rust-callable SLH-DSA oracles: RustCrypto
//! `slh-dsa` and integritychain `fips205`.
//!
//! Each case `i` of suite `slhdsa-shake-128s` (and so on) draws its inputs
//! from [`CaseRng::new("slhdsa-shake-128s", i)`](crate::stream::CaseRng) and
//! compares:
//!
//! * key generation from SK.seed ‖ SK.prf ‖ PK.seed (FIPS 205, Algorithm
//!   18): the public key and the 4n-byte private key, byte for byte;
//! * private-key import (Section 3.1: PK.root recomputed and compared) of the
//!   valid key and of a key with one bit flipped in SK.seed, SK.prf, PK.seed
//!   or PK.root;
//! * deterministic signatures (Algorithm 22 with opt_rand = PK.seed) with an
//!   empty and with a 1–255-byte context, hedged signatures with an injected
//!   addrnd, and slh_sign_internal on a raw M′ (Algorithm 19);
//! * verification in both directions: every oracle verifies latticegate's
//!   signatures, and latticegate verifies signatures each oracle produced
//!   with an addrnd latticegate never used;
//! * verification verdicts on mutated signatures (a bit of R, of the FORS
//!   part, of the hypertree part, the last byte; truncated and extended
//!   signatures) and on a wrong message, context or key; every verifier must
//!   reject all of them;
//! * contexts longer than 255 bytes: signing must fail, and verification must
//!   reject a signature that a verifier truncating the context length to one
//!   byte would accept;
//! * HashSLH-DSA (Algorithms 23 and 25) with the twelve pre-hash functions,
//!   the OID and digest coming from the harness's own table
//!   ([`harness_prehash`]), deterministic and with an injected addrnd.
//!
//! SLH-DSA is slow (about a second per signature for the "s" sets), so the
//! cases of all selected suites run on a pool of threads ([`run`]); each case
//! writes its own [`Report`], and the reports are merged in case order, so
//! the result does not depend on the scheduling.

use std::sync::atomic::{AtomicUsize, Ordering};

use latticegate_slhdsa::PreHash;
use serde::{Deserialize, Serialize};

use crate::mldsa::{FixedRandom, harness_prehash};
use crate::mlkem::repro;
use crate::report::Report;
use crate::stream::{CaseRng, Cases};

/// RustCrypto `slh-dsa`.
pub const RUSTCRYPTO: &str = "RustCrypto slh-dsa 0.2.0";
/// integritychain `fips205`.
pub const FIPS205: &str = "fips205 0.5.0";
/// What FIPS 205 requires of every implementation, checked on latticegate.
pub const HARNESS_SPEC: &str = "FIPS 205 expectation (checked by the harness)";

/// Operation names (rows of the matrix).
pub mod op {
    /// Algorithm 18 from SK.seed ‖ SK.prf ‖ PK.seed: public key.
    pub const KEYGEN_PK: &str = "keygen(SK.seed, SK.prf, PK.seed): public key";
    /// Algorithm 18: the 4n-byte private key SK.seed ‖ SK.prf ‖ PK.seed ‖
    /// PK.root.
    pub const KEYGEN_SK: &str = "keygen(SK.seed, SK.prf, PK.seed): 4n-byte private key";
    /// Import of a 4n-byte private key, valid or with one bit flipped
    /// (Section 3.1: PK.root recomputed from SK.seed and PK.seed).
    pub const SK_IMPORT: &str = "private-key check verdict (valid and mutated 4n-byte keys)";
    /// Algorithm 22 with opt_rand = PK.seed and an empty context.
    pub const SIGN_DET_EMPTY: &str = "sign deterministic, empty context";
    /// Algorithm 22 with opt_rand = PK.seed and a non-empty context.
    pub const SIGN_DET_CTX: &str = "sign deterministic, 1-255 byte context";
    /// Algorithm 22 with an injected addrnd.
    pub const SIGN_HEDGED: &str = "sign hedged with injected addrnd";
    /// Algorithm 19 on a raw M′, deterministic or with an injected addrnd.
    pub const SIGN_INTERNAL: &str = "slh_sign_internal(M', addrnd or PK.seed)";
    /// The oracle verifies latticegate's signatures (pure and internal).
    pub const VERIFY_OURS: &str = "verifies latticegate signatures";
    /// latticegate verifies the oracle's signatures.
    pub const VERIFY_THEIRS: &str = "latticegate verifies its signatures";
    /// Verdicts on mutated signatures.
    pub const VERDICT_SIG: &str =
        "verify verdict, mutated signature (R, FORS, HT, last byte, truncated, extended)";
    /// Verdicts on a valid signature checked against a wrong message,
    /// context or key, or in the wrong mode (pure versus HashSLH-DSA).
    pub const VERDICT_INPUT: &str = "verify verdict, wrong message, context, key or mode";
    /// latticegate rejects every mutated signature and wrong input.
    pub const MUTATED_REJECTED: &str = "latticegate rejects mutated signatures and wrong inputs";
    /// Contexts of 256 bytes or more: signing fails, verification rejects.
    pub const LONG_CONTEXT: &str = "context longer than 255 bytes: sign fails, verify rejects";
    /// The pre-hash OID and digest length of latticegate equal the harness's.
    pub const PREHASH_TABLE: &str = "HashSLH-DSA OID and digest length";
    /// HashSLH-DSA signing, deterministic or with an injected addrnd.
    pub const PREHASH_SIGN: &str = "HashSLH-DSA sign (deterministic or injected addrnd)";
    /// HashSLH-DSA verification in both directions.
    pub const PREHASH_VERIFY: &str = "HashSLH-DSA verify, both directions";
    /// The other side imports latticegate's private key, signs with it, and
    /// the signature verifies under latticegate's public key (which holds
    /// only if PK.root is the root that SK.seed and PK.seed generate).
    pub const KEY_CONSISTENT: &str =
        "signs with latticegate's private key; verifies under its public key";
    /// The other side's SPKI and PKCS#8 DER encodings equal the RFC 9909
    /// encodings the harness builds from the raw keys.
    pub const DER_ENCODING: &str = "SPKI and PKCS#8 DER of its keys = RFC 9909 encoding";
}

/// The sizes of FIPS 205, Table 2 that fix the layout of a signature:
/// `R (n) ‖ SIG_FORS (k (1 + a) n) ‖ SIG_HT (d (len + h′) n)`, with
/// `len = 2n + 3` (Section 5, lg w = 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Security parameter n in bytes.
    pub n: usize,
    /// Number of FORS trees k.
    pub k: usize,
    /// Height of a FORS tree a.
    pub a: usize,
    /// Number of hypertree layers d.
    pub d: usize,
    /// Height of an XMSS tree h′.
    pub h_prime: usize,
}

impl Layout {
    /// Length of the FORS signature: k (1 + a) n bytes.
    #[must_use]
    pub const fn fors_len(self) -> usize {
        self.k * (1 + self.a) * self.n
    }

    /// Length of the hypertree signature: d (len + h′) n bytes.
    #[must_use]
    pub const fn ht_len(self) -> usize {
        self.d * (2 * self.n + 3 + self.h_prime) * self.n
    }

    /// Length of a signature: n + FORS + HT.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.n + self.fors_len() + self.ht_len()
    }
}

/// One SLH-DSA parameter set as the harness runs it.
#[derive(Clone, Copy, Debug)]
pub struct ParameterSet {
    /// Suite name for `--only` and the input streams (`slhdsa-shake-128s`).
    pub suite: &'static str,
    /// FIPS 205 name (`SLH-DSA-SHAKE-128s`), the column of the matrix.
    pub name: &'static str,
    /// Sizes of FIPS 205, Table 2.
    pub layout: Layout,
    /// Whether this is an "s" (small, slow) set; these get fewer cases.
    pub slow: bool,
    run_case: fn(&mut Report, u64),
    finish: fn(&mut Report, &'static str),
}

/// The six SHAKE parameter sets, in the order of FIPS 205, Table 2.
pub const PARAMETER_SETS: [ParameterSet; 6] = [
    ParameterSet {
        suite: "slhdsa-shake-128s",
        name: "SLH-DSA-SHAKE-128s",
        layout: Layout {
            n: 16,
            k: 14,
            a: 12,
            d: 7,
            h_prime: 9,
        },
        slow: true,
        run_case: case_shake128s,
        finish,
    },
    ParameterSet {
        suite: "slhdsa-shake-128f",
        name: "SLH-DSA-SHAKE-128f",
        layout: Layout {
            n: 16,
            k: 33,
            a: 6,
            d: 22,
            h_prime: 3,
        },
        slow: false,
        run_case: case_shake128f,
        finish,
    },
    ParameterSet {
        suite: "slhdsa-shake-192s",
        name: "SLH-DSA-SHAKE-192s",
        layout: Layout {
            n: 24,
            k: 17,
            a: 14,
            d: 7,
            h_prime: 9,
        },
        slow: true,
        run_case: case_shake192s,
        finish,
    },
    ParameterSet {
        suite: "slhdsa-shake-192f",
        name: "SLH-DSA-SHAKE-192f",
        layout: Layout {
            n: 24,
            k: 33,
            a: 8,
            d: 22,
            h_prime: 3,
        },
        slow: false,
        run_case: case_shake192f,
        finish,
    },
    ParameterSet {
        suite: "slhdsa-shake-256s",
        name: "SLH-DSA-SHAKE-256s",
        layout: Layout {
            n: 32,
            k: 22,
            a: 14,
            d: 8,
            h_prime: 8,
        },
        slow: true,
        run_case: case_shake256s,
        finish,
    },
    ParameterSet {
        suite: "slhdsa-shake-256f",
        name: "SLH-DSA-SHAKE-256f",
        layout: Layout {
            n: 32,
            k: 35,
            a: 9,
            d: 17,
            h_prime: 4,
        },
        slow: false,
        run_case: case_shake256f,
        finish,
    },
];

/// The parameter set with FIPS 205 name `name`.
#[must_use]
pub fn parameter_set(name: &str) -> Option<&'static ParameterSet> {
    PARAMETER_SETS.iter().find(|set| set.name == name)
}

fn layout_of(name: &str) -> Layout {
    parameter_set(name).map_or(
        Layout {
            n: 0,
            k: 0,
            a: 0,
            d: 0,
            h_prime: 0,
        },
        |set| set.layout,
    )
}

/// Runs `work(0..count)` on a pool of threads and returns the results in
/// index order. Items are handed out in index order, so callers put the
/// slowest items first. A panic in `work` is re-raised in the caller.
pub fn parallel<T: Send>(count: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    /// SLH-DSA signatures (up to 49,856 bytes) and the oracles' intermediate
    /// values live on the stack.
    const STACK: usize = 32 << 20;
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= count {
                return done;
            }
            done.push((index, work(index)));
        }
    };
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(count);
    let mut slots: Vec<Option<T>> = (0..count).map(|_| None).collect();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..threads {
            match std::thread::Builder::new()
                .stack_size(STACK)
                .spawn_scoped(scope, worker)
            {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let inline = if handles.is_empty() {
            worker()
        } else {
            Vec::new()
        };
        for (index, value) in inline {
            slots[index] = Some(value);
        }
        for handle in handles {
            match handle.join() {
                Ok(done) => {
                    for (index, value) in done {
                        slots[index] = Some(value);
                    }
                }
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
    slots.into_iter().flatten().collect()
}

/// Runs the cases `cases` of each selected parameter set on a pool of
/// threads ("s" sets first, since their cases take longest) and merges the
/// per-case reports into `report` in parameter-set and case order.
pub fn run(report: &mut Report, jobs: &[(&'static ParameterSet, Cases)]) {
    let mut items: Vec<(usize, u64)> = Vec::new();
    for slow in [true, false] {
        for (job, (set, cases)) in jobs.iter().enumerate() {
            if set.slow == slow {
                items.extend(cases.indices().map(|case| (job, case)));
            }
        }
    }
    let reports = parallel(items.len(), |index| {
        let (job, case) = items[index];
        let mut case_report = Report::new();
        (jobs[job].0.run_case)(&mut case_report, case);
        case_report
    });
    let mut ordered: Vec<((usize, u64), Report)> = items.into_iter().zip(reports).collect();
    ordered.sort_by_key(|(key, _)| *key);
    for (_, case_report) in ordered {
        report.merge(case_report);
    }
    for (set, _) in jobs {
        (set.finish)(report, set.name);
    }
}

macro_rules! run_one {
    ($(#[$attr:meta])* $run:ident, $index:literal) => {
        $(#[$attr])*
        pub fn $run(report: &mut Report, cases: &Cases) {
            run(report, &[(&PARAMETER_SETS[$index], cases.clone())]);
        }
    };
}

run_one!(
    /// SLH-DSA-SHAKE-128s against every Rust-callable oracle.
    run_shake128s, 0
);
run_one!(
    /// SLH-DSA-SHAKE-128f against every Rust-callable oracle.
    run_shake128f, 1
);
run_one!(
    /// SLH-DSA-SHAKE-192s against every Rust-callable oracle.
    run_shake192s, 2
);
run_one!(
    /// SLH-DSA-SHAKE-192f against every Rust-callable oracle.
    run_shake192f, 3
);
run_one!(
    /// SLH-DSA-SHAKE-256s against every Rust-callable oracle.
    run_shake256s, 4
);
run_one!(
    /// SLH-DSA-SHAKE-256f against every Rust-callable oracle.
    run_shake256f, 5
);

/// Rows that an oracle cannot fill, recorded once per parameter set.
fn finish(report: &mut Report, ps: &'static str) {
    report.unsupported(
        RUSTCRYPTO,
        op::PREHASH_SIGN,
        ps,
        "RustCrypto slh-dsa 0.2.0 has no HashSLH-DSA",
    );
    report.unsupported(
        RUSTCRYPTO,
        op::PREHASH_VERIFY,
        ps,
        "RustCrypto slh-dsa 0.2.0 has no HashSLH-DSA",
    );
    report.note(RUSTCRYPTO, op::SK_IMPORT, ps, "slh-dsa 0.2.0 imports a 4n-byte private key without the PK.root check of FIPS 205, Section 3.1 (SigningKey::try_from); its verdict here is whether a signature made with the imported key verifies under the key's own public part, which fails exactly when PK.root does not match");
    report.note(FIPS205, op::VERDICT_SIG, ps, "fips205 takes signatures as fixed-size arrays; a truncated or extended signature is refused by the harness's conversion, so for those two mutations the row compares latticegate with the length rule of FIPS 205, Algorithm 20, line 1");
}

// --------------------------------------------------------------- pre-hash

/// The names of the twelve pre-hash functions in case files, in the order
/// of [`PreHash::ALL`].
pub const PREHASH_NAMES: [&str; 12] = [
    "SHA2-224",
    "SHA2-256",
    "SHA2-384",
    "SHA2-512",
    "SHA2-512/224",
    "SHA2-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "SHAKE128",
    "SHAKE256",
];

/// The case-file name of a pre-hash function.
#[must_use]
pub fn prehash_name(prehash: PreHash) -> &'static str {
    PreHash::ALL
        .iter()
        .position(|&p| p == prehash)
        .map_or("unknown", |i| PREHASH_NAMES[i])
}

/// The pre-hash function with case-file name `name`.
#[must_use]
pub fn prehash_by_name(name: &str) -> Option<PreHash> {
    PREHASH_NAMES
        .iter()
        .position(|&n| n == name)
        .map(|i| PreHash::ALL[i])
}

/// The DER-encoded OID and the digest of `message` for `prehash`, from the
/// harness's own table ([`harness_prehash`]: RustCrypto `sha2`, `sha3` and `shake`, OIDs
/// from RFC 5754, RFC 8702 and the NIST register), never from latticegate.
/// Only the choice of function comes from latticegate's variant.
#[must_use]
pub fn harness_digest(prehash: PreHash, message: &[u8]) -> Option<([u8; 11], Vec<u8>)> {
    use latticegate_mldsa::PreHash as Table;
    let same = match prehash {
        PreHash::Sha2_224 => Table::Sha2_224,
        PreHash::Sha2_256 => Table::Sha2_256,
        PreHash::Sha2_384 => Table::Sha2_384,
        PreHash::Sha2_512 => Table::Sha2_512,
        PreHash::Sha2_512_224 => Table::Sha2_512_224,
        PreHash::Sha2_512_256 => Table::Sha2_512_256,
        PreHash::Sha3_224 => Table::Sha3_224,
        PreHash::Sha3_256 => Table::Sha3_256,
        PreHash::Sha3_384 => Table::Sha3_384,
        PreHash::Sha3_512 => Table::Sha3_512,
        PreHash::Shake128 => Table::Shake128,
        PreHash::Shake256 => Table::Shake256,
        _ => return None,
    };
    harness_prehash(same, message)
}

// -------------------------------------------------------------- mutations

/// A change to a valid (public key, message, context, signature) that every
/// verifier must reject. The same format travels in case files, so that Go
/// and Node.js apply exactly the mutation latticegate made, and the reverse.
/// Each field that is present replaces or edits the case's value; applied
/// in the order pk, msg, ctx, flip, truncate, append.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mutation {
    /// What was changed: `R bit`, `FORS bit`, `HT bit`, `last byte`,
    /// `truncated`, `extended`, `wrong message`, `wrong context`,
    /// `wrong key`.
    pub kind: String,
    /// Index of the signature byte to flip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flip_byte: Option<u64>,
    /// The bits to flip in that byte (non-zero).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flip_mask: Option<u8>,
    /// Truncate the signature to this many bytes (fewer than it has).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncate: Option<u64>,
    /// Append these bytes to the signature (hex, non-empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub append: Option<String>,
    /// Verify against this message instead (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg: Option<String>,
    /// Verify with this context instead (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx: Option<String>,
    /// Verify under this public key instead (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk: Option<String>,
    /// Whether the producer's implementation accepted the result.
    #[serde(default)]
    pub valid: Option<bool>,
}

/// The inputs of a verification after a [`Mutation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    /// Public key.
    pub pk: Vec<u8>,
    /// Message.
    pub msg: Vec<u8>,
    /// Context.
    pub ctx: Vec<u8>,
    /// Signature.
    pub sig: Vec<u8>,
}

fn decode(field: &str, value: &str) -> Result<Vec<u8>, String> {
    hex::decode(value)
        .map_err(|error| format!("{field}: not hex ({error}); fix the producer of the case file"))
}

impl Mutation {
    /// The matrix row of this mutation: a changed signature, or a valid
    /// signature checked against a changed message, context or key.
    #[must_use]
    pub fn row(&self) -> &'static str {
        if self.msg.is_some() || self.ctx.is_some() || self.pk.is_some() {
            op::VERDICT_INPUT
        } else {
            op::VERDICT_SIG
        }
    }

    /// A one-line description for failure reports.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut parts = vec![self.kind.clone()];
        if let (Some(byte), Some(mask)) = (self.flip_byte, self.flip_mask) {
            parts.push(format!("signature byte {byte} ^= 0x{mask:02x}"));
        }
        if let Some(len) = self.truncate {
            parts.push(format!("signature truncated to {len} bytes"));
        }
        if let Some(extra) = &self.append {
            parts.push(format!("signature extended by {extra}"));
        }
        for (name, value) in [("msg", &self.msg), ("ctx", &self.ctx), ("pk", &self.pk)] {
            if let Some(value) = value {
                parts.push(format!("{name} {value}"));
            }
        }
        parts.join(", ")
    }

    /// Applies the mutation to a valid (pk, msg, ctx, sig).
    ///
    /// # Errors
    ///
    /// If a field is not hex, a byte index or length is out of range, a
    /// mask or an appended string is empty, or the mutation changes nothing.
    pub fn apply(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<Applied, String> {
        let mut out = Applied {
            pk: pk.to_vec(),
            msg: msg.to_vec(),
            ctx: ctx.to_vec(),
            sig: sig.to_vec(),
        };
        if let Some(value) = &self.pk {
            out.pk = decode("mutation pk", value)?;
        }
        if let Some(value) = &self.msg {
            out.msg = decode("mutation msg", value)?;
        }
        if let Some(value) = &self.ctx {
            out.ctx = decode("mutation ctx", value)?;
        }
        match (self.flip_byte, self.flip_mask) {
            (None, None) => {}
            (Some(byte), Some(mask)) if mask != 0 => {
                let target = usize::try_from(byte)
                    .ok()
                    .and_then(|byte| out.sig.get_mut(byte))
                    .ok_or_else(|| {
                        format!(
                            "flip_byte {byte} is beyond the {}-byte signature",
                            sig.len()
                        )
                    })?;
                *target ^= mask;
            }
            _ => return Err("flip_byte needs a non-zero flip_mask and the reverse".to_owned()),
        }
        if let Some(len) = self.truncate {
            match usize::try_from(len) {
                Ok(len) if len < out.sig.len() => out.sig.truncate(len),
                _ => {
                    return Err(format!(
                        "truncate {len} does not shorten the {}-byte signature",
                        out.sig.len()
                    ));
                }
            }
        }
        if let Some(extra) = &self.append {
            let extra = decode("mutation append", extra)?;
            if extra.is_empty() {
                return Err("append is empty".to_owned());
            }
            out.sig.extend_from_slice(&extra);
        }
        if out.pk == pk && out.msg == msg && out.ctx == ctx && out.sig == sig {
            return Err(format!("mutation {:?} changes nothing", self.kind));
        }
        Ok(out)
    }
}

fn flip(kind: &str, byte: usize, bit: usize) -> Mutation {
    Mutation {
        kind: kind.to_owned(),
        flip_byte: u64::try_from(byte).ok(),
        flip_mask: Some(1 << (bit % 8)),
        ..Mutation::default()
    }
}

/// The mutations of one case, in a fixed order: a random bit of R, of the
/// FORS part and of the hypertree part, a bit of the last byte (the top
/// XMSS authentication path), the signature truncated by 1..=n bytes and
/// extended by 1..=n bytes; then the message changed (one bit, or a byte
/// added to an empty message), the context changed (one bit flipped, or a
/// byte appended or removed), and a bit of PK.seed or PK.root flipped.
/// `valid` is left empty for the caller to fill in.
#[must_use]
pub fn mutations(
    layout: Layout,
    rng: &mut CaseRng,
    case: u64,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Vec<Mutation> {
    let n = layout.n;
    let len = layout.signature_len();
    let fors = layout.fors_len();
    let mut flips = Vec::new();
    for (kind, start, span) in [
        ("R bit", 0, n),
        ("FORS bit", n, fors),
        ("HT bit", n + fors, layout.ht_len()),
    ] {
        let byte = start + rng.below(span);
        flips.push(flip(kind, byte, rng.below(8)));
    }
    let last_bit = rng.below(8);
    let cut = 1 + rng.below(n);
    let extra_len = 1 + rng.below(n);
    let mut out = flips;
    out.extend([
        flip("last byte", len - 1, last_bit),
        Mutation {
            kind: "truncated".to_owned(),
            truncate: u64::try_from(len - cut).ok(),
            ..Mutation::default()
        },
        Mutation {
            kind: "extended".to_owned(),
            append: Some(hex::encode(rng.bytes(extra_len))),
            ..Mutation::default()
        },
    ]);
    let mut wrong_msg = msg.to_vec();
    if wrong_msg.is_empty() {
        wrong_msg.push(0);
    } else {
        let bit = rng.below(wrong_msg.len() * 8);
        wrong_msg[bit / 8] ^= 1 << (bit % 8);
    }
    let mut wrong_ctx = ctx.to_vec();
    match (wrong_ctx.len(), case % 3) {
        (0, _) => wrong_ctx.push(0),
        (len, 0) if len < 255 => wrong_ctx.push(0),
        (_, 1) => {
            wrong_ctx.pop();
        }
        (len, _) => {
            let bit = rng.below(len * 8);
            wrong_ctx[bit / 8] ^= 1 << (bit % 8);
        }
    }
    let mut wrong_pk = pk.to_vec();
    let half = if case % 2 == 0 { 0 } else { n };
    let bit = rng.below(n * 8);
    if let Some(byte) = wrong_pk.get_mut(half + bit / 8) {
        *byte ^= 1 << (bit % 8);
    }
    out.push(Mutation {
        kind: "wrong message".to_owned(),
        msg: Some(hex::encode(wrong_msg)),
        ..Mutation::default()
    });
    out.push(Mutation {
        kind: "wrong context".to_owned(),
        ctx: Some(hex::encode(wrong_ctx)),
        ..Mutation::default()
    });
    out.push(Mutation {
        kind: if half == 0 {
            "wrong key (PK.seed)"
        } else {
            "wrong key (PK.root)"
        }
        .to_owned(),
        pk: Some(hex::encode(wrong_pk)),
        ..Mutation::default()
    });
    out
}

/// The private-key part flipped in case `case`: 0 SK.seed, 1 SK.prf,
/// 2 PK.seed, 3 PK.root. Only an SK.prf change leaves a key that passes the
/// check of FIPS 205, Section 3.1, since nothing else depends on SK.prf.
#[must_use]
pub fn mutated_private_key(
    sk: &[u8],
    n: usize,
    case: u64,
    rng: &mut CaseRng,
) -> (Vec<u8>, &'static str, bool) {
    let part = usize::try_from(case % 4).unwrap_or(0);
    let mut bad = sk.to_vec();
    let bit = rng.below(n * 8);
    if let Some(byte) = bad.get_mut(part * n + bit / 8) {
        *byte ^= 1 << (bit % 8);
    }
    let name = ["SK.seed", "SK.prf", "PK.seed", "PK.root"][part];
    (bad, name, part == 1)
}

fn hx(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

fn ok_word(accepts: bool) -> &'static str {
    if accepts { "accepts" } else { "rejects" }
}

/// rand_core 0.6 source of fixed bytes (repeated if more are asked for),
/// for `fips205`'s injected addrnd.
pub struct Fixed06(Vec<u8>);

impl Fixed06 {
    /// A source that returns `bytes`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl rand_core_06::RngCore for Fixed06 {
    fn next_u32(&mut self) -> u32 {
        let mut word = [0u8; 4];
        self.fill_bytes(&mut word);
        u32::from_le_bytes(word)
    }
    fn next_u64(&mut self) -> u64 {
        let mut word = [0u8; 8];
        self.fill_bytes(&mut word);
        u64::from_le_bytes(word)
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        for (out, byte) in destination.iter_mut().zip(self.0.iter().cycle()) {
            *out = *byte;
        }
    }
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(destination);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for Fixed06 {}

/// SHAKE256 with a 64-byte output (RustCrypto `shake`), the digest of the
/// long-context HashSLH-DSA check.
fn shake256_64(message: &[u8]) -> [u8; 64] {
    use shake::{ExtendableOutput, Update, XofReader};
    let mut shake = shake::Shake256::default();
    shake.update(message);
    let mut out = [0u8; 64];
    shake.finalize_xof().read(&mut out);
    out
}

// ------------------------------------------------------------------ suite

macro_rules! slhdsa_case {
    (
        $(#[$attr:meta])*
        $case_fn:ident,
        suite: $suite:literal,
        name: $name:literal,
        ours: $ours:ident,
        rustcrypto: $rc:ident,
        fips205: $fips:ident,
        n: $n:literal $(,)?
    ) => {
        $(#[$attr])*
        #[allow(deprecated, clippy::too_many_lines)]
        fn $case_fn(report: &mut Report, case: u64) {
            use fips205::$fips as f;
            use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
            use latticegate_slhdsa::$ours as ours;

            type RcSk = slh_dsa::SigningKey<slh_dsa::$rc>;
            type RcVk = slh_dsa::VerifyingKey<slh_dsa::$rc>;
            type RcSig = slh_dsa::Signature<slh_dsa::$rc>;
            const SUITE: &str = $suite;
            const PS: &str = $name;
            const N: usize = $n;
            const SIG_LEN: usize = ours::SIGNATURE_LEN;
            let layout = layout_of(PS);

            let ours_verify = |pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| -> bool {
                ours::VerifyingKey::from_bytes(pk).is_ok_and(|k| k.verify(msg, ctx, sig).is_ok())
            };
            let rc_verify = |pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| -> bool {
                let (Ok(vk), Ok(sig)) = (RcVk::try_from(pk), RcSig::try_from(sig)) else { return false };
                vk.try_verify_with_context(msg, ctx, &sig).is_ok()
            };
            let f_verify = |pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| -> bool {
                let (Ok(pk), Ok(sig)) = (<[u8; f::PK_LEN]>::try_from(pk), <&[u8; f::SIG_LEN]>::try_from(sig)) else {
                    return false;
                };
                f::PublicKey::try_from_bytes(pk).is_ok_and(|k| k.verify(msg, sig, ctx))
            };

            let mut rng = CaseRng::new(SUITE, case);
            let at = |detail: &str| repro(SUITE, case, detail);

            // ------------------------------------------------------ KeyGen
            let seed: [u8; 3 * N] = rng.edge_or_random(case);
            let mut sk_seed = [0u8; N];
            let mut sk_prf = [0u8; N];
            let mut pk_seed = [0u8; N];
            sk_seed.copy_from_slice(&seed[..N]);
            sk_prf.copy_from_slice(&seed[N..2 * N]);
            pk_seed.copy_from_slice(&seed[2 * N..]);
            let key = ours::SigningKey::from_seed(&seed);
            let vk = key.verifying_key();
            let pk = vk.to_bytes();
            let sk = key.to_expanded_bytes();
            let by_seed = || at(&format!("seed {}", hx(seed)));

            let rc_sk = RcSk::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
            let rc_vk: &RcVk = rc_sk.as_ref();
            report.check(RUSTCRYPTO, op::KEYGEN_PK, PS, rc_vk.to_bytes().as_slice() == pk, by_seed);
            report.check(RUSTCRYPTO, op::KEYGEN_SK, PS, rc_sk.to_bytes().as_slice() == &sk[..], by_seed);
            let (f_pk, f_sk) = f::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
            report.check(FIPS205, op::KEYGEN_PK, PS, f_pk.clone().into_bytes() == pk, by_seed);
            report.check(FIPS205, op::KEYGEN_SK, PS, f_sk.clone().into_bytes()[..] == sk[..], by_seed);

            // ---------------------------------------- Private-key check
            // FIPS 205, Section 3.1: PK.root is recomputed from SK.seed and
            // PK.seed and compared; SK.prf cannot be checked.
            let (bad_sk, part, expected) = mutated_private_key(&sk[..], N, case, &mut rng);
            let mut ours_bad_ok = false;
            for (what, bytes, expect) in [("valid key, nothing", &sk[..], true), (part, &bad_sk[..], expected)] {
                let ours_ok = ours::SigningKey::from_expanded_bytes(bytes).is_ok();
                ours_bad_ok = ours_ok;
                let describe = || at(&format!("private key ({what} flipped) {}: latticegate {}", hx(bytes), ok_word(ours_ok)));
                report.check(HARNESS_SPEC, op::SK_IMPORT, PS, ours_ok == expect, describe);
                let f_ok = <[u8; f::SK_LEN]>::try_from(bytes).is_ok_and(|b| f::PrivateKey::try_from_bytes(b).is_ok());
                report.check(FIPS205, op::SK_IMPORT, PS, f_ok == ours_ok, describe);
            }
            let rc_consistent = RcSk::try_from(&bad_sk[..]).ok().is_some_and(|k| {
                let k_vk: &RcVk = k.as_ref();
                k.try_sign_with_context(b"", b"", None)
                    .is_ok_and(|s| k_vk.try_verify_with_context(b"", b"", &s).is_ok())
            });
            report.check(RUSTCRYPTO, op::SK_IMPORT, PS, rc_consistent == ours_bad_ok, || {
                at(&format!("private key ({part} flipped) {}: latticegate {}, RustCrypto's signature with it {}", hx(&bad_sk), ok_word(ours_bad_ok), if rc_consistent { "verifies" } else { "does not verify" }))
            });

            // ----------------------------------------------------- Signing
            let message = rng.message();
            let context = rng.context();
            let addrnd: [u8; N] = rng.edge_or_random(case);
            let input = || {
                at(&format!("seed {} msg {} ctx {} addrnd {}", hx(seed), hx(&message), hx(&context), hx(addrnd)))
            };

            let det_empty = key.sign_deterministic(&message, b"").unwrap_or([0; SIG_LEN]);
            let det_ctx = key.sign_deterministic(&message, &context).unwrap_or([0; SIG_LEN]);
            let hedged = key.sign(&mut FixedRandom::new(&addrnd), &message, &context).unwrap_or([0; SIG_LEN]);

            for (operation, ctx, opt_rand, expected) in [
                (op::SIGN_DET_EMPTY, &b""[..], None, &det_empty),
                (op::SIGN_DET_CTX, &context[..], None, &det_ctx),
                (op::SIGN_HEDGED, &context[..], Some(addrnd), &hedged),
            ] {
                let rc_sig = rc_sk.try_sign_with_context(&message, ctx, opt_rand.as_ref().map(|r| &r[..]));
                report.check(RUSTCRYPTO, operation, PS, rc_sig.is_ok_and(|s| s.to_bytes().as_slice() == &expected[..]), input);
                let f_sig = f_sk.try_sign_with_rng(&mut Fixed06::new(&opt_rand.unwrap_or([0; N])), &message, ctx, opt_rand.is_some());
                report.check(FIPS205, operation, PS, f_sig.is_ok_and(|s| s[..] == expected[..]), input);
            }

            // slh_sign_internal: deterministic in even cases, hedged in odd.
            let m_prime = rng.message();
            let internal_rand: Option<[u8; N]> = if case % 2 == 0 { None } else { Some(addrnd) };
            let internal = key.sign_internal(&m_prime, internal_rand.as_ref());
            let with_m_prime = || {
                at(&format!("seed {} M' {} addrnd {}", hx(seed), hx(&m_prime), internal_rand.map_or_else(|| "none (PK.seed)".to_owned(), hx)))
            };
            let rc_internal = rc_sk.slh_sign_internal(&[&m_prime[..]], internal_rand.as_ref().map(|r| &r[..]));
            report.check(RUSTCRYPTO, op::SIGN_INTERNAL, PS, rc_internal.to_bytes().as_slice() == &internal[..], with_m_prime);
            let f_internal = f_sk.sign_internal(&mut Fixed06::new(&internal_rand.unwrap_or([0; N])), &m_prime, internal_rand.is_some());
            report.check(FIPS205, op::SIGN_INTERNAL, PS, f_internal.is_ok_and(|s| s[..] == internal[..]), with_m_prime);

            // --------------------------------- They verify our signatures
            for (ctx, signature) in [(&b""[..], &det_empty), (&context[..], &det_ctx), (&context[..], &hedged)] {
                report.check(RUSTCRYPTO, op::VERIFY_OURS, PS, rc_verify(&pk, &message, ctx, signature), input);
                report.check(FIPS205, op::VERIFY_OURS, PS, f_verify(&pk, &message, ctx, signature), input);
            }
            let rc_internal_ok = RcSig::try_from(&internal[..]).is_ok_and(|s| rc_vk.slh_verify_internal(&[&m_prime[..]], &s).is_ok());
            report.check(RUSTCRYPTO, op::VERIFY_OURS, PS, rc_internal_ok, with_m_prime);
            report.check(FIPS205, op::VERIFY_OURS, PS, f_pk.verify_internal(&m_prime, &internal), with_m_prime);

            // ------------------------ We verify signatures they produced
            // Each oracle signs with an addrnd that latticegate never used,
            // through its own hedged path.
            let rnd2: [u8; N] = rng.array();
            let rnd3: [u8; N] = rng.array();
            let theirs = |who: &str, rnd: &[u8], s: &[u8]| {
                at(&format!("seed {} msg {} ctx {} addrnd {} {who} signature {}", hx(seed), hx(&message), hx(&context), hx(rnd), hx(s)))
            };
            match rc_sk.try_sign_with_context(&message, &context, Some(&rnd2)) {
                Ok(s) => {
                    let s = s.to_bytes();
                    report.check(RUSTCRYPTO, op::VERIFY_THEIRS, PS, ours_verify(&pk, &message, &context, &s), || theirs("RustCrypto", &rnd2, &s));
                }
                Err(_) => report.check(RUSTCRYPTO, op::VERIFY_THEIRS, PS, false, || {
                    at(&format!("RustCrypto refused to sign msg {} ctx {} with addrnd {}", hx(&message), hx(&context), hx(rnd2)))
                }),
            }
            match f_sk.try_sign_with_rng(&mut Fixed06::new(&rnd3), &message, &context, true) {
                Ok(s) => report.check(FIPS205, op::VERIFY_THEIRS, PS, ours_verify(&pk, &message, &context, &s), || theirs("fips205", &rnd3, &s)),
                Err(error) => report.check(FIPS205, op::VERIFY_THEIRS, PS, false, || {
                    at(&format!("fips205 refused to sign msg {} ctx {} with addrnd {}: {error}", hx(&message), hx(&context), hx(rnd3)))
                }),
            }

            // ------------------------- Mutated signatures, wrong inputs
            for mutation in mutations(layout, &mut rng, case, &pk, &message, &context) {
                match mutation.apply(&pk, &message, &context, &det_ctx) {
                    Ok(a) => {
                        let ours_ok = ours_verify(&a.pk, &a.msg, &a.ctx, &a.sig);
                        let describe = || {
                            at(&format!("seed {} msg {} ctx {}, deterministic signature with {}: latticegate {}", hx(seed), hx(&message), hx(&context), mutation.describe(), ok_word(ours_ok)))
                        };
                        let row = mutation.row();
                        report.check(HARNESS_SPEC, op::MUTATED_REJECTED, PS, !ours_ok, describe);
                        report.check(RUSTCRYPTO, row, PS, rc_verify(&a.pk, &a.msg, &a.ctx, &a.sig) == ours_ok, describe);
                        report.check(FIPS205, row, PS, f_verify(&a.pk, &a.msg, &a.ctx, &a.sig) == ours_ok, describe);
                    }
                    Err(error) => report.check(HARNESS_SPEC, op::MUTATED_REJECTED, PS, false, || {
                        at(&format!("the harness could not apply its own mutation {}: {error}", mutation.describe()))
                    }),
                }
            }

            // ------------------------------------------------ HashSLH-DSA
            // The OID and the digest come from the harness's own table, never
            // from latticegate. Deterministic (opt_rand = PK.seed) in even
            // cases, an injected addrnd in odd ones.
            let prehash = PreHash::ALL[usize::try_from(case % 12).unwrap_or(0)];
            match harness_digest(prehash, &message) {
                Some((oid, digest)) => {
                    let hedged_ph = case % 2 == 1;
                    let opt_rand = if hedged_ph { addrnd } else { pk_seed };
                    let ph_input = || {
                        at(&format!("seed {} {} msg {} digest {} ctx {} opt_rand {}", hx(seed), prehash_name(prehash), hx(&message), hx(&digest), hx(&context), hx(opt_rand)))
                    };
                    report.check(HARNESS_SPEC, op::PREHASH_TABLE, PS, prehash.oid_der() == oid && prehash.digest_len() == digest.len(), || {
                        format!("latticegate {prehash:?}: OID {} digest length {}; harness: OID {} digest length {}", hx(prehash.oid_der()), prehash.digest_len(), hx(oid), digest.len())
                    });
                    // The hazmat variant without the strength check: every
                    // function with every set, as fips205 signs them.
                    let ours_ph = key.sign_prehashed_unchecked(&mut FixedRandom::new(&opt_rand), prehash, &digest, &context).unwrap_or([0; SIG_LEN]);
                    let f_ph = f_sk.try_hash_sign_with_rng(&mut Fixed06::new(&opt_rand), &digest, &context, &oid, hedged_ph);
                    report.check(FIPS205, op::PREHASH_SIGN, PS, f_ph.as_ref().is_ok_and(|s| s[..] == ours_ph[..]), ph_input);
                    report.check(FIPS205, op::PREHASH_VERIFY, PS, f_pk.hash_verify(&digest, &ours_ph, &context, &oid), ph_input);
                    if let Ok(s) = &f_ph {
                        report.check(FIPS205, op::PREHASH_VERIFY, PS, vk.verify_prehashed_unchecked(prehash, &digest, &context, s).is_ok(), ph_input);
                    }
                    // A HashSLH-DSA signature is not a pure signature of the
                    // message (M' starts with 1, not 0).
                    let ours_ok = ours_verify(&pk, &message, &context, &ours_ph);
                    let describe = || format!("HashSLH-DSA signature checked as a pure signature: latticegate {}; {}", ok_word(ours_ok), ph_input());
                    report.check(HARNESS_SPEC, op::MUTATED_REJECTED, PS, !ours_ok, describe);
                    report.check(RUSTCRYPTO, op::VERDICT_INPUT, PS, rc_verify(&pk, &message, &context, &ours_ph) == ours_ok, describe);
                    report.check(FIPS205, op::VERDICT_INPUT, PS, f_verify(&pk, &message, &context, &ours_ph) == ours_ok, describe);
                }
                None => report.check(HARNESS_SPEC, op::PREHASH_TABLE, PS, false, || {
                    at(&format!("latticegate has a pre-hash function this harness does not know: {prehash:?}"))
                }),
            }

            // ----------------------------- Contexts longer than 255 bytes
            // FIPS 205, Algorithms 22-25, line 1. The trap targets a verifier
            // that truncates |ctx| to one byte: for a context of L bytes it
            // would build M' = 0 ‖ (L mod 256) ‖ ctx ‖ M, which is also the
            // M' of the pure signature of ctx[w..] ‖ M under ctx[..w],
            // w = L mod 256. RustCrypto signs that M' (slh_sign_internal);
            // no verifier may accept it for (M, ctx).
            let long_len = 256 + rng.below(300);
            let long_ctx = rng.bytes(long_len);
            let wrap = long_len % 256;
            let long_input = || at(&format!("seed {} msg {} context of {long_len} bytes {}", hx(seed), hx(&message), hx(&long_ctx)));
            let ours_refuses = key.sign_deterministic(&message, &long_ctx).is_err();
            report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, ours_refuses, || format!("latticegate signs; {}", long_input()));
            report.check(RUSTCRYPTO, op::LONG_CONTEXT, PS, rc_sk.try_sign_with_context(&message, &long_ctx, None).is_err() == ours_refuses, long_input);
            report.check(FIPS205, op::LONG_CONTEXT, PS, f_sk.try_sign_with_rng(&mut Fixed06::new(&[0; N]), &message, &long_ctx, false).is_err() == ours_refuses, long_input);
            let shake_digest = shake256_64(&message);
            let ours_ph_refuses = key.sign_prehashed(&mut FixedRandom::new(&addrnd), PreHash::Shake256, &shake_digest, &long_ctx).is_err();
            report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, ours_ph_refuses, || format!("latticegate signs (HashSLH-DSA); {}", long_input()));
            let f_ph_refuses = f_sk.try_hash_sign_with_rng(&mut Fixed06::new(&addrnd), &shake_digest, &long_ctx, &PreHash::Shake256.oid_der(), true).is_err();
            report.check(FIPS205, op::LONG_CONTEXT, PS, f_ph_refuses == ours_ph_refuses, long_input);
            let wrap_byte = u8::try_from(wrap).unwrap_or(0);
            let trap = rc_sk.slh_sign_internal(&[&[0, wrap_byte][..], &long_ctx[..], &message[..]], None).to_bytes();
            let mut spliced = long_ctx[wrap..].to_vec();
            spliced.extend_from_slice(&message);
            report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, ours_verify(&pk, &spliced, &long_ctx[..wrap], &trap), || {
                format!("the trap signature (RustCrypto) of ctx[{wrap}..] || msg under ctx[..{wrap}] does not verify there, so it tests nothing; {}", long_input())
            });
            let ours_ok = ours_verify(&pk, &message, &long_ctx, &trap);
            let describe = || format!("signature of ctx[{wrap}..] || msg under ctx[..{wrap}]: latticegate {}; {}", ok_word(ours_ok), long_input());
            report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, !ours_ok, describe);
            report.check(RUSTCRYPTO, op::LONG_CONTEXT, PS, rc_verify(&pk, &message, &long_ctx, &trap) == ours_ok, describe);
            report.check(FIPS205, op::LONG_CONTEXT, PS, f_verify(&pk, &message, &long_ctx, &trap) == ours_ok, describe);
        }
    };
}

slhdsa_case! {
    /// One case of SLH-DSA-SHAKE-128s.
    case_shake128s,
    suite: "slhdsa-shake-128s",
    name: "SLH-DSA-SHAKE-128s",
    ours: shake128s,
    rustcrypto: Shake128s,
    fips205: slh_dsa_shake_128s,
    n: 16,
}

slhdsa_case! {
    /// One case of SLH-DSA-SHAKE-128f.
    case_shake128f,
    suite: "slhdsa-shake-128f",
    name: "SLH-DSA-SHAKE-128f",
    ours: shake128f,
    rustcrypto: Shake128f,
    fips205: slh_dsa_shake_128f,
    n: 16,
}

slhdsa_case! {
    /// One case of SLH-DSA-SHAKE-192s.
    case_shake192s,
    suite: "slhdsa-shake-192s",
    name: "SLH-DSA-SHAKE-192s",
    ours: shake192s,
    rustcrypto: Shake192s,
    fips205: slh_dsa_shake_192s,
    n: 24,
}

slhdsa_case! {
    /// One case of SLH-DSA-SHAKE-192f.
    case_shake192f,
    suite: "slhdsa-shake-192f",
    name: "SLH-DSA-SHAKE-192f",
    ours: shake192f,
    rustcrypto: Shake192f,
    fips205: slh_dsa_shake_192f,
    n: 24,
}

slhdsa_case! {
    /// One case of SLH-DSA-SHAKE-256s.
    case_shake256s,
    suite: "slhdsa-shake-256s",
    name: "SLH-DSA-SHAKE-256s",
    ours: shake256s,
    rustcrypto: Shake256s,
    fips205: slh_dsa_shake_256s,
    n: 32,
}

slhdsa_case! {
    /// One case of SLH-DSA-SHAKE-256f.
    case_shake256f,
    suite: "slhdsa-shake-256f",
    name: "SLH-DSA-SHAKE-256f",
    ours: shake256f,
    rustcrypto: Shake256f,
    fips205: slh_dsa_shake_256f,
    n: 32,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The harness's layout reproduces every signature length of FIPS 205,
    /// Table 2, as latticegate and both oracles state them.
    #[test]
    fn layouts_match_table_2_and_every_implementation() {
        use latticegate_slhdsa as lg;
        let expected = [
            (
                lg::shake128s::SIGNATURE_LEN,
                fips205::slh_dsa_shake_128s::SIG_LEN,
                7856,
            ),
            (
                lg::shake128f::SIGNATURE_LEN,
                fips205::slh_dsa_shake_128f::SIG_LEN,
                17_088,
            ),
            (
                lg::shake192s::SIGNATURE_LEN,
                fips205::slh_dsa_shake_192s::SIG_LEN,
                16_224,
            ),
            (
                lg::shake192f::SIGNATURE_LEN,
                fips205::slh_dsa_shake_192f::SIG_LEN,
                35_664,
            ),
            (
                lg::shake256s::SIGNATURE_LEN,
                fips205::slh_dsa_shake_256s::SIG_LEN,
                29_792,
            ),
            (
                lg::shake256f::SIGNATURE_LEN,
                fips205::slh_dsa_shake_256f::SIG_LEN,
                49_856,
            ),
        ];
        for (set, (ours, theirs, table)) in PARAMETER_SETS.iter().zip(expected) {
            assert_eq!(set.layout.signature_len(), table, "{}", set.name);
            assert_eq!(ours, table, "{}", set.name);
            assert_eq!(theirs, table, "{}", set.name);
        }
    }

    /// Every mutation applies, changes the input, lands in the part it
    /// names, and is rejected by latticegate.
    #[test]
    fn mutations_apply_and_are_rejected() {
        use latticegate_slhdsa::shake128f as ours;
        let layout = PARAMETER_SETS[1].layout;
        let key = ours::SigningKey::from_seed(&[3; 48]);
        let pk = key.verifying_key().to_bytes();
        for case in 0..6u64 {
            let msg: Vec<u8> = if case == 0 { Vec::new() } else { vec![7; 10] };
            let ctx: Vec<u8> = if case == 1 { Vec::new() } else { vec![9; 3] };
            let sig = key.sign_deterministic(&msg, &ctx).expect("sign");
            let mut rng = CaseRng::new("mutation-test", case);
            let all = mutations(layout, &mut rng, case, &pk, &msg, &ctx);
            assert_eq!(all.len(), 9);
            for (i, m) in all.iter().enumerate() {
                let a = m.apply(&pk, &msg, &ctx, &sig).expect("applies");
                assert!(
                    !ours::VerifyingKey::from_bytes(&a.pk)
                        .is_ok_and(|k| k.verify(&a.msg, &a.ctx, &a.sig).is_ok()),
                    "{}",
                    m.describe()
                );
                let byte = m.flip_byte.and_then(|b| usize::try_from(b).ok());
                match i {
                    0 => assert!(byte.is_some_and(|b| b < layout.n)),
                    1 => assert!(
                        byte.is_some_and(|b| (layout.n..layout.n + layout.fors_len()).contains(&b))
                    ),
                    2 => assert!(byte.is_some_and(|b| b >= layout.n + layout.fors_len())),
                    3 => assert_eq!(byte, Some(layout.signature_len() - 1)),
                    _ => {}
                }
            }
        }
        // Malformed mutations are errors, not panics.
        let sig = key.sign_deterministic(b"", b"").expect("sign");
        for bad in [
            Mutation {
                flip_byte: Some(u64::MAX),
                flip_mask: Some(1),
                ..Mutation::default()
            },
            Mutation {
                flip_byte: Some(0),
                flip_mask: Some(0),
                ..Mutation::default()
            },
            Mutation {
                flip_byte: Some(0),
                ..Mutation::default()
            },
            Mutation {
                truncate: Some(17_088),
                ..Mutation::default()
            },
            Mutation {
                append: Some(String::new()),
                ..Mutation::default()
            },
            Mutation {
                msg: Some("zz".to_owned()),
                ..Mutation::default()
            },
            Mutation::default(),
        ] {
            assert!(bad.apply(&pk, b"", b"", &sig).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn private_key_mutations_flip_the_named_part() {
        let sk = [0u8; 64];
        for case in 0..8u64 {
            let mut rng = CaseRng::new("sk-test", case);
            let (bad, name, valid) = mutated_private_key(&sk, 16, case, &mut rng);
            let part = bad.iter().position(|&b| b != 0).expect("changed") / 16;
            assert_eq!(name, ["SK.seed", "SK.prf", "PK.seed", "PK.root"][part]);
            assert_eq!(valid, part == 1);
        }
    }

    #[test]
    fn prehash_names_round_trip_and_match_the_harness_table() {
        for (prehash, name) in PreHash::ALL.iter().zip(PREHASH_NAMES) {
            assert_eq!(prehash_by_name(name), Some(*prehash));
            assert_eq!(prehash_name(*prehash), name);
            let (oid, digest) = harness_digest(*prehash, b"abc").expect("known");
            assert_eq!(oid, prehash.oid_der(), "{name}");
            assert_eq!(digest.len(), prehash.digest_len(), "{name}");
        }
        assert_eq!(prehash_by_name("SHA-1"), None);
    }

    #[test]
    fn parallel_keeps_index_order() {
        let out = parallel(100, |i| i * 2);
        assert_eq!(out, (0..100).map(|i| i * 2).collect::<Vec<_>>());
        assert!(parallel(0, |i| i).is_empty());
    }
}
