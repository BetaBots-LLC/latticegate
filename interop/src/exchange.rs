//! File exchange with implementations that are not callable from Rust: the
//! Go standard library and Cloudflare circl (`interop/go`) and Node.js
//! `node:crypto` (`interop/node`).
//!
//! Both directions use one JSON format, `latticegate-interop-cases/v1`:
//!
//! * `latticegate-interop emit` writes cases computed by latticegate; the Go
//!   program and the Node script recompute what they can and write a results
//!   file (`latticegate-interop-results/v1`);
//! * the Go program and the Node script write cases computed by their
//!   implementation; `latticegate-interop check` recomputes them with
//!   latticegate and writes a results file.
//!
//! Every field except `case` and `seed` is optional, because no
//! implementation can produce everything (Node cannot encapsulate or sign
//! deterministically; Go has no ML-DSA in its public standard library).
//! All byte strings are lowercase hexadecimal. SLH-DSA mutations travel as
//! edits ([`Mutation`]: a byte to flip, a length to truncate to, bytes to
//! append, or a replaced message, context or key), so that a case file stays
//! small although an SLH-DSA signature has up to 49,856 bytes.
//!
//! Untrusted input: a case file comes from another program, so every
//! function here returns an error or records a disagreement for malformed
//! content and never panics (see `tests/parse_fuzz.rs`).

use serde::{Deserialize, Serialize};

use crate::mldsa::{FixedRandom, op as dsa_op};
use crate::mlkem::op as kem_op;
use crate::report::Report;
pub use crate::slhdsa::Mutation;
use crate::slhdsa::{self, op as slh_op};
use crate::stream::CaseRng;

/// Format tag of a case file.
pub const CASES_FORMAT: &str = "latticegate-interop-cases/v1";

/// Producer name that latticegate writes into its own case files.
pub const LATTICEGATE: &str = "latticegate";

/// A case file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaseFile {
    /// Always [`CASES_FORMAT`].
    pub format: String,
    /// The implementation (with version) that computed the expected values.
    pub producer: String,
    /// ML-KEM cases, per parameter set.
    #[serde(default)]
    pub mlkem: Vec<KemSet>,
    /// ML-DSA cases, per parameter set.
    #[serde(default)]
    pub mldsa: Vec<DsaSet>,
    /// SLH-DSA cases, per parameter set.
    #[serde(default)]
    pub slhdsa: Vec<SlhSet>,
}

/// The ML-KEM cases of one parameter set.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KemSet {
    /// `ML-KEM-512`, `ML-KEM-768` or `ML-KEM-1024`.
    pub parameter_set: String,
    /// The cases.
    pub cases: Vec<KemCase>,
}

/// One ML-KEM case. The producer filled in what its implementation can
/// compute.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KemCase {
    /// Case index (for reproduction).
    pub case: u64,
    /// The 64-byte seed `d‖z`.
    pub seed: String,
    /// The encapsulation key derived from `seed`.
    #[serde(default)]
    pub ek: Option<String>,
    /// Message `m` of a deterministic encapsulation to `ek`.
    #[serde(default)]
    pub m: Option<String>,
    /// Ciphertext of that deterministic encapsulation.
    #[serde(default)]
    pub det_ct: Option<String>,
    /// Shared secret of that deterministic encapsulation.
    #[serde(default)]
    pub det_ss: Option<String>,
    /// Ciphertext of a randomized encapsulation to `ek`.
    #[serde(default)]
    pub enc_ct: Option<String>,
    /// Shared secret of that randomized encapsulation.
    #[serde(default)]
    pub enc_ss: Option<String>,
    /// A random ciphertext.
    #[serde(default)]
    pub random_ct: Option<String>,
    /// Its decapsulation (the implicit-rejection secret).
    #[serde(default)]
    pub random_ss: Option<String>,
    /// A valid ciphertext with one bit flipped.
    #[serde(default)]
    pub flipped_ct: Option<String>,
    /// Its decapsulation (the implicit-rejection secret).
    #[serde(default)]
    pub flipped_ss: Option<String>,
    /// A mutated encapsulation key.
    #[serde(default)]
    pub mutated_ek: Option<String>,
    /// Whether the producer accepted `mutated_ek`.
    #[serde(default)]
    pub mutated_ek_valid: Option<bool>,
}

/// The ML-DSA cases of one parameter set.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DsaSet {
    /// `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`.
    pub parameter_set: String,
    /// The cases.
    pub cases: Vec<DsaCase>,
}

/// One ML-DSA case.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DsaCase {
    /// Case index (for reproduction).
    pub case: u64,
    /// The 32-byte seed ξ.
    pub seed: String,
    /// The public key derived from `seed`.
    #[serde(default)]
    pub pk: Option<String>,
    /// Message.
    #[serde(default)]
    pub msg: String,
    /// Context string (at most 255 bytes).
    #[serde(default)]
    pub ctx: String,
    /// A signature on (`msg`, `ctx`) by the producer.
    #[serde(default)]
    pub sig: Option<String>,
    /// Whether `sig` is deterministic (rnd = 0^32), so that it can be
    /// compared byte for byte.
    #[serde(default)]
    pub deterministic: bool,
    /// A mutated copy of `sig`.
    #[serde(default)]
    pub mutated_sig: Option<String>,
    /// Whether the producer accepted `mutated_sig`.
    #[serde(default)]
    pub mutated_sig_valid: Option<bool>,
    /// A mutated copy of `pk`.
    #[serde(default)]
    pub mutated_pk: Option<String>,
    /// Whether the producer accepted `sig` under `mutated_pk`.
    #[serde(default)]
    pub mutated_pk_valid: Option<bool>,
}

/// The SLH-DSA cases of one parameter set.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SlhSet {
    /// `SLH-DSA-SHAKE-128s` and so on (FIPS 205 names).
    pub parameter_set: String,
    /// The implementation that computed these cases, if it is not the
    /// file's `producer` (Go writes ML-KEM cases from its standard library
    /// and SLH-DSA cases from circl).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    /// The cases.
    pub cases: Vec<SlhCase>,
}

/// One SLH-DSA case.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SlhCase {
    /// Case index (for reproduction).
    pub case: u64,
    /// SK.seed ‖ SK.prf ‖ PK.seed (3n bytes), the input of FIPS 205,
    /// Algorithm 18.
    pub seed: String,
    /// The 4n-byte private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sk: Option<String>,
    /// The public key PK.seed ‖ PK.root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk: Option<String>,
    /// Message.
    #[serde(default)]
    pub msg: String,
    /// Context string (at most 255 bytes).
    #[serde(default)]
    pub ctx: String,
    /// A pure signature on (`msg`, `ctx`) by the producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// Whether `sig` and `ph_sig` are deterministic (opt_rand = PK.seed), so
    /// that they can be compared byte for byte.
    #[serde(default)]
    pub deterministic: bool,
    /// An n-byte addrnd, and the hedged signature on (`msg`, `ctx`) with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addrnd: Option<String>,
    /// The hedged signature made with `addrnd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hedged_sig: Option<String>,
    /// A pre-hash function ([`slhdsa::PREHASH_NAMES`]); the receiver computes
    /// PH(`msg`) itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ph: Option<String>,
    /// The HashSLH-DSA signature of PH(`msg`) with `ctx`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ph_sig: Option<String>,
    /// Edits of (`pk`, `msg`, `ctx`, `sig`) that every verifier must reject,
    /// each with the producer's verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutated: Vec<Mutation>,
    /// `sk` with one bit flipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutated_sk: Option<String>,
    /// The producer's verdict on `mutated_sk`: whether it passes the check of
    /// FIPS 205, Section 3.1 (or, for an implementation without that check,
    /// whether a signature made with it verifies under its own public part).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutated_sk_valid: Option<bool>,
}

impl CaseFile {
    /// Parses a case file.
    ///
    /// # Errors
    ///
    /// If `text` is not a case file of the expected format.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let file: CaseFile =
            serde_json::from_str(text).map_err(|error| format!("not a case file: {error}"))?;
        if file.format != CASES_FORMAT {
            return Err(format!(
                "case file has format {:?}, expected {CASES_FORMAT:?}",
                file.format
            ));
        }
        if file.producer.trim().is_empty() {
            return Err("case file names no producer".to_owned());
        }
        Ok(file)
    }

    /// Serializes the case file.
    ///
    /// # Errors
    ///
    /// If serialization fails (it does not for this type).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

fn hx(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

/// Decodes an optional hex field into exactly `N` bytes.
fn fixed<const N: usize>(field: &str, value: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(value).map_err(|error| format!("{field}: not hex ({error})"))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{field}: {} bytes, expected {N}", bytes.len()))
}

fn bytes(field: &str, value: &str) -> Result<Vec<u8>, String> {
    hex::decode(value).map_err(|error| format!("{field}: not hex ({error})"))
}

/// Records a malformed case under every operation it could have fed, so that
/// it cannot pass unnoticed.
fn malformed(
    report: &mut Report,
    implementation: &str,
    operation: &str,
    parameter_set: &str,
    case: u64,
    error: &str,
) {
    report.check(implementation, operation, parameter_set, false, || {
        format!("case {case}: malformed case-file entry: {error}")
    });
}

// ------------------------------------------------------------------ emit

/// Mutates an encapsulation key (one bit, or a coefficient forced to
/// `q..4095`), alternating by case.
fn mutate_ek(ek: &mut [u8], k: usize, case: u64, rng: &mut CaseRng) {
    if case % 2 == 0 {
        let bit = rng.below(ek.len() * 8);
        ek[bit / 8] ^= 1 << (bit % 8);
    } else {
        let index = rng.below(256 * k);
        let value = 3329 + u16::try_from(rng.below(4096 - 3329)).unwrap_or(0);
        crate::mlkem::set_coefficient(&mut ek[..384 * k], index, value);
    }
}

macro_rules! emit_kem {
    ($name:ident, $ours:ident, $ps:literal, $k:literal) => {
        fn $name(count: u64) -> KemSet {
            use latticegate_mlkem::$ours as ours;
            let suite = concat!("exchange-", $ps);
            let mut cases = Vec::new();
            for case in 0..count {
                let mut rng = CaseRng::new(suite, case);
                let seed: [u8; 64] = rng.edge_or_random(case);
                let dk = ours::DecapsulationKey::from_seed(&seed);
                let ek = dk.encapsulation_key();
                let ek_bytes = ek.to_bytes();
                let m: [u8; 32] = rng.edge_or_random(case);
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                let random_ct: [u8; ours::CIPHERTEXT_LEN] = rng.edge_or_random(case);
                let random_ss = dk.decapsulate(&random_ct);
                let mut flipped_ct = ct;
                let bit = rng.below(ours::CIPHERTEXT_LEN * 8);
                flipped_ct[bit / 8] ^= 1 << (bit % 8);
                let flipped_ss = dk.decapsulate(&flipped_ct);
                let mut mutated_ek = ek_bytes;
                mutate_ek(&mut mutated_ek, $k, case, &mut rng);
                let mutated_ek_valid = ours::EncapsulationKey::from_bytes(&mutated_ek).is_ok();
                cases.push(KemCase {
                    case,
                    seed: hx(seed),
                    ek: Some(hx(ek_bytes)),
                    m: Some(hx(m)),
                    det_ct: Some(hx(ct)),
                    det_ss: Some(hx(ss.as_bytes())),
                    enc_ct: None,
                    enc_ss: None,
                    random_ct: Some(hx(random_ct)),
                    random_ss: Some(hx(random_ss.as_bytes())),
                    flipped_ct: Some(hx(flipped_ct)),
                    flipped_ss: Some(hx(flipped_ss.as_bytes())),
                    mutated_ek: Some(hx(mutated_ek)),
                    mutated_ek_valid: Some(mutated_ek_valid),
                });
            }
            KemSet {
                parameter_set: $ps.to_owned(),
                cases,
            }
        }
    };
}

emit_kem!(emit_kem_512, mlkem512, "ML-KEM-512", 2);
emit_kem!(emit_kem_768, mlkem768, "ML-KEM-768", 3);
emit_kem!(emit_kem_1024, mlkem1024, "ML-KEM-1024", 4);

macro_rules! emit_dsa {
    ($name:ident, $ours:ident, $ps:literal) => {
        fn $name(count: u64) -> DsaSet {
            use latticegate_mldsa::$ours as ours;
            let suite = concat!("exchange-", $ps);
            let mut cases = Vec::new();
            for case in 0..count {
                let mut rng = CaseRng::new(suite, case);
                let seed: [u8; 32] = rng.edge_or_random(case);
                let key = ours::SigningKey::from_seed(&seed);
                let vk = key.verifying_key();
                let pk = vk.to_bytes();
                let msg = rng.message();
                // Every other case uses an empty context.
                let ctx = if case % 2 == 0 {
                    Vec::new()
                } else {
                    rng.context()
                };
                let Ok(sig) = key.sign_deterministic(&msg, &ctx) else {
                    continue;
                };
                let mut mutated_sig = sig;
                let bit = rng.below(ours::SIGNATURE_LEN * 8);
                mutated_sig[bit / 8] ^= 1 << (bit % 8);
                let mutated_sig_valid = vk.verify(&msg, &ctx, &mutated_sig).is_ok();
                let mut mutated_pk = pk;
                let bit = rng.below(ours::VERIFYING_KEY_LEN * 8);
                mutated_pk[bit / 8] ^= 1 << (bit % 8);
                let mutated_pk_valid = ours::VerifyingKey::from_bytes(&mutated_pk)
                    .is_ok_and(|k| k.verify(&msg, &ctx, &sig).is_ok());
                cases.push(DsaCase {
                    case,
                    seed: hx(seed),
                    pk: Some(hx(pk)),
                    msg: hx(&msg),
                    ctx: hx(&ctx),
                    sig: Some(hx(sig)),
                    deterministic: true,
                    mutated_sig: Some(hx(mutated_sig)),
                    mutated_sig_valid: Some(mutated_sig_valid),
                    mutated_pk: Some(hx(mutated_pk)),
                    mutated_pk_valid: Some(mutated_pk_valid),
                });
            }
            DsaSet {
                parameter_set: $ps.to_owned(),
                cases,
            }
        }
    };
}

emit_dsa!(emit_dsa_44, mldsa44, "ML-DSA-44");
emit_dsa!(emit_dsa_65, mldsa65, "ML-DSA-65");
emit_dsa!(emit_dsa_87, mldsa87, "ML-DSA-87");

/// The case file latticegate writes for Go and Node: `kem_cases` ML-KEM and
/// `dsa_cases` ML-DSA cases per parameter set, from the input streams
/// `exchange-<parameter set>`.
#[must_use]
pub fn emit(kem_cases: u64, dsa_cases: u64) -> CaseFile {
    CaseFile {
        format: CASES_FORMAT.to_owned(),
        producer: LATTICEGATE.to_owned(),
        mlkem: vec![
            emit_kem_512(kem_cases),
            emit_kem_768(kem_cases),
            emit_kem_1024(kem_cases),
        ],
        mldsa: vec![
            emit_dsa_44(dsa_cases),
            emit_dsa_65(dsa_cases),
            emit_dsa_87(dsa_cases),
        ],
        slhdsa: Vec::new(),
    }
}

macro_rules! emit_slh {
    ($name:ident, $ours:ident, $ps:literal, $n:literal) => {
        fn $name(case: u64) -> SlhCase {
            use latticegate_slhdsa::$ours as ours;
            const N: usize = $n;
            let layout = slhdsa::parameter_set($ps)
                .map(|set| set.layout)
                .unwrap_or(slhdsa::PARAMETER_SETS[0].layout);
            let mut rng = CaseRng::new(concat!("exchange-", $ps), case);
            let seed: [u8; 3 * N] = rng.edge_or_random(case);
            let key = ours::SigningKey::from_seed(&seed);
            let vk = key.verifying_key();
            let pk = vk.to_bytes();
            let sk = key.to_expanded_bytes();
            let msg = rng.message();
            // Every other case uses an empty context.
            let ctx = if case % 2 == 0 {
                Vec::new()
            } else {
                rng.context()
            };
            let sig = key
                .sign_deterministic(&msg, &ctx)
                .unwrap_or([0; ours::SIGNATURE_LEN]);
            let addrnd: [u8; N] = rng.edge_or_random(case);
            let hedged = key
                .sign(&mut FixedRandom::new(&addrnd), &msg, &ctx)
                .unwrap_or([0; ours::SIGNATURE_LEN]);
            let prehash = latticegate_slhdsa::PreHash::ALL[usize::try_from(case % 12).unwrap_or(0)];
            let mut pk_seed = [0u8; N];
            pk_seed.copy_from_slice(&seed[2 * N..]);
            let ph_sig = slhdsa::harness_digest(prehash, &msg).and_then(|(_, digest)| {
                // Every function with every set, as the other side signs
                // them: the hazmat variant without the strength check.
                key.sign_prehashed_unchecked(
                    &mut FixedRandom::new(&pk_seed),
                    prehash,
                    &digest,
                    &ctx,
                )
                .ok()
            });
            let mut mutated = slhdsa::mutations(layout, &mut rng, case, &pk, &msg, &ctx);
            for mutation in &mut mutated {
                mutation.valid = Some(mutation.apply(&pk, &msg, &ctx, &sig).is_ok_and(|a| {
                    ours::VerifyingKey::from_bytes(&a.pk)
                        .is_ok_and(|k| k.verify(&a.msg, &a.ctx, &a.sig).is_ok())
                }));
            }
            let (bad_sk, _, _) = slhdsa::mutated_private_key(&sk[..], N, case, &mut rng);
            let bad_sk_valid = ours::SigningKey::from_expanded_bytes(&bad_sk).is_ok();
            SlhCase {
                case,
                seed: hx(seed),
                sk: Some(hx(&sk[..])),
                pk: Some(hx(pk)),
                msg: hx(&msg),
                ctx: hx(&ctx),
                sig: Some(hx(sig)),
                deterministic: true,
                addrnd: Some(hx(addrnd)),
                hedged_sig: Some(hx(hedged)),
                ph: ph_sig.map(|_| slhdsa::prehash_name(prehash).to_owned()),
                ph_sig: ph_sig.map(hx),
                mutated,
                mutated_sk: Some(hx(bad_sk)),
                mutated_sk_valid: Some(bad_sk_valid),
            }
        }
    };
}

emit_slh!(emit_slh_128s, shake128s, "SLH-DSA-SHAKE-128s", 16);
emit_slh!(emit_slh_128f, shake128f, "SLH-DSA-SHAKE-128f", 16);
emit_slh!(emit_slh_192s, shake192s, "SLH-DSA-SHAKE-192s", 24);
emit_slh!(emit_slh_192f, shake192f, "SLH-DSA-SHAKE-192f", 24);
emit_slh!(emit_slh_256s, shake256s, "SLH-DSA-SHAKE-256s", 32);
emit_slh!(emit_slh_256f, shake256f, "SLH-DSA-SHAKE-256f", 32);

/// The SLH-DSA cases latticegate writes for Go and Node: `f_cases` per "f"
/// parameter set and `s_cases` per "s" set, from the input streams
/// `exchange-<parameter set>`, computed on a pool of threads. Each case
/// carries the key (seed, private and public key), a deterministic and a
/// hedged signature, a deterministic HashSLH-DSA signature, the mutations of
/// [`slhdsa::mutations`] and a private key with one bit flipped, all with
/// latticegate's verdicts.
#[must_use]
pub fn emit_slhdsa(f_cases: u64, s_cases: u64) -> Vec<SlhSet> {
    type Emit = fn(u64) -> SlhCase;
    let sets: [(&str, Emit, bool); 6] = [
        ("SLH-DSA-SHAKE-128s", emit_slh_128s, true),
        ("SLH-DSA-SHAKE-128f", emit_slh_128f, false),
        ("SLH-DSA-SHAKE-192s", emit_slh_192s, true),
        ("SLH-DSA-SHAKE-192f", emit_slh_192f, false),
        ("SLH-DSA-SHAKE-256s", emit_slh_256s, true),
        ("SLH-DSA-SHAKE-256f", emit_slh_256f, false),
    ];
    // Slow sets first, so that their long cases start early.
    let mut items: Vec<(usize, u64)> = Vec::new();
    for slow in [true, false] {
        for (index, (_, _, is_slow)) in sets.iter().enumerate() {
            if *is_slow == slow {
                let count = if slow { s_cases } else { f_cases };
                items.extend((0..count).map(|case| (index, case)));
            }
        }
    }
    let cases = slhdsa::parallel(items.len(), |i| {
        let (index, case) = items[i];
        (sets[index].1)(case)
    });
    let mut out: Vec<SlhSet> = sets
        .iter()
        .map(|(name, _, _)| SlhSet {
            parameter_set: (*name).to_owned(),
            producer: None,
            cases: Vec::new(),
        })
        .collect();
    let mut ordered: Vec<((usize, u64), SlhCase)> = items.into_iter().zip(cases).collect();
    ordered.sort_by_key(|(key, _)| *key);
    for ((index, _), case) in ordered {
        out[index].cases.push(case);
    }
    out
}

// ----------------------------------------------------------------- check

macro_rules! check_kem {
    ($name:ident, $ours:ident) => {
        fn $name(report: &mut Report, producer: &str, set: &KemSet, file: &str) {
            use latticegate_mlkem::$ours as ours;
            const CT: usize = ours::CIPHERTEXT_LEN;
            const EK: usize = ours::ENCAPSULATION_KEY_LEN;
            let ps = set.parameter_set.as_str();
            for c in &set.cases {
                let at = |what: &str| format!("{file} {ps} case {}: {what}", c.case);
                let seed = match fixed::<64>("seed", &c.seed) {
                    Ok(seed) => seed,
                    Err(error) => {
                        malformed(report, producer, kem_op::KEYGEN_EK, ps, c.case, &error);
                        continue;
                    }
                };
                let dk = ours::DecapsulationKey::from_seed(&seed);
                let ek = dk.encapsulation_key();
                if let Some(expected) = &c.ek {
                    match fixed::<EK>("ek", expected) {
                        Ok(expected) => report.check(
                            producer,
                            kem_op::KEYGEN_EK,
                            ps,
                            ek.to_bytes() == expected,
                            || {
                                at(&format!(
                                    "latticegate ek {} for seed {}",
                                    hx(ek.to_bytes()),
                                    c.seed
                                ))
                            },
                        ),
                        Err(error) => {
                            malformed(report, producer, kem_op::KEYGEN_EK, ps, c.case, &error)
                        }
                    }
                }
                if let (Some(m), Some(det_ct), Some(det_ss)) = (&c.m, &c.det_ct, &c.det_ss) {
                    match (
                        fixed::<32>("m", m),
                        fixed::<CT>("det_ct", det_ct),
                        fixed::<32>("det_ss", det_ss),
                    ) {
                        (Ok(m), Ok(expected_ct), Ok(expected_ss)) => {
                            let (ct, ss) = ek.encapsulate_deterministic(&m);
                            report.check(
                                producer,
                                kem_op::ENCAPS_DET,
                                ps,
                                ct == expected_ct && *ss.as_bytes() == expected_ss,
                                || {
                                    at(&format!(
                                        "latticegate ct {} K {}",
                                        hx(ct),
                                        hx(ss.as_bytes())
                                    ))
                                },
                            );
                            report.check(
                                producer,
                                kem_op::DECAPS_VALID,
                                ps,
                                *dk.decapsulate(&expected_ct).as_bytes() == expected_ss,
                                || at("latticegate decapsulation of det_ct differs from det_ss"),
                            );
                        }
                        (m, ct, ss) => {
                            let error = [m.err(), ct.err(), ss.err()]
                                .into_iter()
                                .flatten()
                                .collect::<Vec<_>>()
                                .join("; ");
                            malformed(report, producer, kem_op::ENCAPS_DET, ps, c.case, &error);
                        }
                    }
                }
                let pairs = [
                    (kem_op::DECAPS_FOREIGN, &c.enc_ct, &c.enc_ss),
                    (kem_op::DECAPS_RANDOM, &c.random_ct, &c.random_ss),
                    (kem_op::DECAPS_FLIPPED, &c.flipped_ct, &c.flipped_ss),
                ];
                for (operation, ct, ss) in pairs {
                    if let (Some(ct), Some(ss)) = (ct, ss) {
                        match (
                            fixed::<CT>("ciphertext", ct),
                            fixed::<32>("shared secret", ss),
                        ) {
                            (Ok(ct), Ok(expected)) => {
                                let ours_ss = dk.decapsulate(&ct);
                                report.check(
                                    producer,
                                    operation,
                                    ps,
                                    *ours_ss.as_bytes() == expected,
                                    || {
                                        at(&format!(
                                            "latticegate decapsulates {} to {}",
                                            hx(ct),
                                            hx(ours_ss.as_bytes())
                                        ))
                                    },
                                );
                            }
                            (ct, ss) => {
                                let error = [ct.err(), ss.err()]
                                    .into_iter()
                                    .flatten()
                                    .collect::<Vec<_>>()
                                    .join("; ");
                                malformed(report, producer, operation, ps, c.case, &error);
                            }
                        }
                    }
                }
                if let (Some(mutated), Some(valid)) = (&c.mutated_ek, c.mutated_ek_valid) {
                    match bytes("mutated_ek", mutated) {
                        Ok(mutated) => {
                            let ours_ok = ours::EncapsulationKey::from_bytes(&mutated).is_ok();
                            report.check(
                                producer,
                                kem_op::EK_VERDICT,
                                ps,
                                ours_ok == valid,
                                || {
                                    at(&format!(
                                        "latticegate {} / producer {} ek {}",
                                        ok_word(ours_ok),
                                        ok_word(valid),
                                        hx(&mutated)
                                    ))
                                },
                            );
                        }
                        Err(error) => {
                            malformed(report, producer, kem_op::EK_VERDICT, ps, c.case, &error)
                        }
                    }
                }
            }
        }
    };
}

check_kem!(check_kem_512, mlkem512);
check_kem!(check_kem_768, mlkem768);
check_kem!(check_kem_1024, mlkem1024);

fn ok_word(accepts: bool) -> &'static str {
    if accepts { "accepts" } else { "rejects" }
}

macro_rules! check_dsa {
    ($name:ident, $ours:ident) => {
        fn $name(report: &mut Report, producer: &str, set: &DsaSet, file: &str) {
            use latticegate_mldsa::$ours as ours;
            let ps = set.parameter_set.as_str();
            for c in &set.cases {
                let at = |what: &str| format!("{file} {ps} case {}: {what}", c.case);
                let parsed = (
                    fixed::<32>("seed", &c.seed),
                    bytes("msg", &c.msg),
                    bytes("ctx", &c.ctx),
                );
                let (seed, msg, ctx) = match parsed {
                    (Ok(seed), Ok(msg), Ok(ctx)) => (seed, msg, ctx),
                    (seed, msg, ctx) => {
                        let error = [seed.err(), msg.err(), ctx.err()]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join("; ");
                        malformed(report, producer, dsa_op::KEYGEN_PK, ps, c.case, &error);
                        continue;
                    }
                };
                let key = ours::SigningKey::from_seed(&seed);
                let vk = key.verifying_key();
                if let Some(pk) = &c.pk {
                    match bytes("pk", pk) {
                        Ok(pk) => report.check(
                            producer,
                            dsa_op::KEYGEN_PK,
                            ps,
                            vk.to_bytes()[..] == pk[..],
                            || at(&format!("latticegate pk {}", hx(vk.to_bytes()))),
                        ),
                        Err(error) => {
                            malformed(report, producer, dsa_op::KEYGEN_PK, ps, c.case, &error)
                        }
                    }
                }
                let Some(sig) = &c.sig else { continue };
                let sig = match bytes("sig", sig) {
                    Ok(sig) => sig,
                    Err(error) => {
                        malformed(report, producer, dsa_op::VERIFY_THEIRS, ps, c.case, &error);
                        continue;
                    }
                };
                report.check(
                    producer,
                    dsa_op::VERIFY_THEIRS,
                    ps,
                    vk.verify(&msg, &ctx, &sig).is_ok(),
                    || at("latticegate rejects the producer's signature"),
                );
                if c.deterministic {
                    let operation = if ctx.is_empty() {
                        dsa_op::SIGN_DET_EMPTY
                    } else {
                        dsa_op::SIGN_DET_CTX
                    };
                    let ours_sig = key.sign_deterministic(&msg, &ctx);
                    report.check(
                        producer,
                        operation,
                        ps,
                        ours_sig.is_ok_and(|s| s[..] == sig[..]),
                        || at("latticegate's deterministic signature differs"),
                    );
                }
                if let (Some(mutated), Some(valid)) = (&c.mutated_sig, c.mutated_sig_valid) {
                    match bytes("mutated_sig", mutated) {
                        Ok(mutated) => {
                            let ours_ok = vk.verify(&msg, &ctx, &mutated).is_ok();
                            report.check(
                                producer,
                                dsa_op::VERDICT_SIG,
                                ps,
                                ours_ok == valid,
                                || {
                                    at(&format!(
                                        "latticegate {} / producer {} signature {}",
                                        ok_word(ours_ok),
                                        ok_word(valid),
                                        hx(&mutated)
                                    ))
                                },
                            );
                        }
                        Err(error) => {
                            malformed(report, producer, dsa_op::VERDICT_SIG, ps, c.case, &error)
                        }
                    }
                }
                if let (Some(mutated), Some(valid)) = (&c.mutated_pk, c.mutated_pk_valid) {
                    match bytes("mutated_pk", mutated) {
                        Ok(mutated) => {
                            let ours_ok = ours::VerifyingKey::from_bytes(&mutated)
                                .is_ok_and(|k| k.verify(&msg, &ctx, &sig).is_ok());
                            report.check(
                                producer,
                                dsa_op::VERDICT_PK,
                                ps,
                                ours_ok == valid,
                                || {
                                    at(&format!(
                                        "latticegate {} / producer {} public key {}",
                                        ok_word(ours_ok),
                                        ok_word(valid),
                                        hx(&mutated)
                                    ))
                                },
                            );
                        }
                        Err(error) => {
                            malformed(report, producer, dsa_op::VERDICT_PK, ps, c.case, &error)
                        }
                    }
                }
            }
        }
    };
}

check_dsa!(check_dsa_44, mldsa44);
check_dsa!(check_dsa_65, mldsa65);
check_dsa!(check_dsa_87, mldsa87);

fn hex_or_malformed(
    report: &mut Report,
    producer: &str,
    operation: &str,
    ps: &str,
    case: u64,
    field: &str,
    value: &str,
) -> Option<Vec<u8>> {
    match bytes(field, value) {
        Ok(value) => Some(value),
        Err(error) => {
            malformed(report, producer, operation, ps, case, &error);
            None
        }
    }
}

macro_rules! check_slh {
    ($name:ident, $ours:ident, $n:literal) => {
        #[allow(clippy::too_many_lines)]
        fn $name(report: &mut Report, producer: &str, ps: &str, c: &SlhCase, file: &str) {
            use latticegate_slhdsa::$ours as ours;
            const N: usize = $n;
            let at = |what: &str| format!("{file} {ps} case {}: {what}", c.case);
            let parsed = (fixed::<{ 3 * N }>("seed", &c.seed), bytes("msg", &c.msg), bytes("ctx", &c.ctx));
            let (seed, msg, ctx) = match parsed {
                (Ok(seed), Ok(msg), Ok(ctx)) => (seed, msg, ctx),
                (seed, msg, ctx) => {
                    let error = [seed.err(), msg.err(), ctx.err()].into_iter().flatten().collect::<Vec<_>>().join("; ");
                    malformed(report, producer, slh_op::KEYGEN_PK, ps, c.case, &error);
                    return;
                }
            };
            let key = ours::SigningKey::from_seed(&seed);
            let vk = key.verifying_key();
            let ours_pk = vk.to_bytes();
            let mut pk = ours_pk.to_vec();
            if let Some(value) = &c.pk {
                let Some(theirs) = hex_or_malformed(report, producer, slh_op::KEYGEN_PK, ps, c.case, "pk", value) else { return };
                report.check(producer, slh_op::KEYGEN_PK, ps, theirs[..] == ours_pk[..], || {
                    at(&format!("latticegate derives pk {} from seed {}", hx(ours_pk), c.seed))
                });
                pk = theirs;
            }
            if let Some(value) = &c.sk {
                if let Some(theirs) = hex_or_malformed(report, producer, slh_op::KEYGEN_SK, ps, c.case, "sk", value) {
                    let ours_sk = key.to_expanded_bytes();
                    let imported = ours::SigningKey::from_expanded_bytes(&theirs).is_ok();
                    report.check(producer, slh_op::KEYGEN_SK, ps, theirs[..] == ours_sk[..] && imported, || {
                        at(&format!("latticegate derives private key {} from seed {}; latticegate {} the producer's private key", hx(&ours_sk[..]), c.seed, if imported { "imports" } else { "refuses" }))
                    });
                }
            }
            let mut pk_seed = [0u8; N];
            pk_seed.copy_from_slice(&seed[2 * N..]);
            let verify = |pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| {
                ours::VerifyingKey::from_bytes(pk).is_ok_and(|k| k.verify(msg, ctx, sig).is_ok())
            };

            let mut sig = None;
            if let Some(value) = &c.sig {
                let Some(theirs) = hex_or_malformed(report, producer, slh_op::VERIFY_THEIRS, ps, c.case, "sig", value) else { return };
                report.check(producer, slh_op::VERIFY_THEIRS, ps, verify(&pk, &msg, &ctx, &theirs), || {
                    at("latticegate rejects the producer's signature")
                });
                if c.deterministic {
                    let operation = if ctx.is_empty() { slh_op::SIGN_DET_EMPTY } else { slh_op::SIGN_DET_CTX };
                    let ours_sig = key.sign_deterministic(&msg, &ctx);
                    report.check(producer, operation, ps, ours_sig.is_ok_and(|s| s[..] == theirs[..]), || {
                        at("latticegate's deterministic signature differs")
                    });
                }
                sig = Some(theirs);
            }
            if let (Some(addrnd), Some(hedged)) = (&c.addrnd, &c.hedged_sig) {
                match (fixed::<N>("addrnd", addrnd), bytes("hedged_sig", hedged)) {
                    (Ok(addrnd), Ok(theirs)) => {
                        let ours_sig = key.sign(&mut FixedRandom::new(&addrnd), &msg, &ctx);
                        report.check(producer, slh_op::SIGN_HEDGED, ps, ours_sig.is_ok_and(|s| s[..] == theirs[..]), || {
                            at("latticegate's signature with the same addrnd differs")
                        });
                        report.check(producer, slh_op::VERIFY_THEIRS, ps, verify(&pk, &msg, &ctx, &theirs), || {
                            at("latticegate rejects the producer's hedged signature")
                        });
                    }
                    (addrnd, hedged) => {
                        let error = [addrnd.err(), hedged.err()].into_iter().flatten().collect::<Vec<_>>().join("; ");
                        malformed(report, producer, slh_op::SIGN_HEDGED, ps, c.case, &error);
                    }
                }
            }
            if let (Some(name), Some(ph_sig)) = (&c.ph, &c.ph_sig) {
                let prehash = slhdsa::prehash_by_name(name);
                match (prehash.and_then(|p| slhdsa::harness_digest(p, &msg).map(|d| (p, d))), bytes("ph_sig", ph_sig)) {
                    (Some((prehash, (_, digest))), Ok(theirs)) => {
                        if c.deterministic {
                            let ours_sig = key.sign_prehashed_unchecked(&mut FixedRandom::new(&pk_seed), prehash, &digest, &ctx);
                            report.check(producer, slh_op::PREHASH_SIGN, ps, ours_sig.is_ok_and(|s| s[..] == theirs[..]), || {
                                at(&format!("latticegate's deterministic HashSLH-DSA ({name}) signature differs"))
                            });
                        }
                        report.check(producer, slh_op::PREHASH_VERIFY, ps, vk.verify_prehashed_unchecked(prehash, &digest, &ctx, &theirs).is_ok(), || {
                            at(&format!("latticegate rejects the producer's HashSLH-DSA ({name}) signature"))
                        });
                    }
                    (prehash, theirs) => {
                        let mut error = theirs.err().unwrap_or_default();
                        if prehash.is_none() {
                            error = format!("unknown pre-hash function {name:?}; use one of {:?}. {error}", slhdsa::PREHASH_NAMES);
                        }
                        malformed(report, producer, slh_op::PREHASH_SIGN, ps, c.case, &error);
                    }
                }
            }
            match (&sig, c.mutated.is_empty()) {
                (_, true) => {}
                (None, false) => malformed(report, producer, slh_op::VERDICT_SIG, ps, c.case, "mutations without the signature they edit; add sig"),
                (Some(sig), false) => {
                    for mutation in &c.mutated {
                        let row = mutation.row();
                        let Some(valid) = mutation.valid else {
                            malformed(report, producer, row, ps, c.case, &format!("mutation {} has no verdict (valid)", mutation.describe()));
                            continue;
                        };
                        match mutation.apply(&pk, &msg, &ctx, sig) {
                            Ok(a) => {
                                let ours_ok = verify(&a.pk, &a.msg, &a.ctx, &a.sig);
                                let describe = || at(&format!("{}: latticegate {} / producer {}", mutation.describe(), ok_word(ours_ok), ok_word(valid)));
                                report.check(producer, row, ps, ours_ok == valid, describe);
                                report.check(slhdsa::HARNESS_SPEC, slh_op::MUTATED_REJECTED, ps, !ours_ok, describe);
                            }
                            Err(error) => malformed(report, producer, row, ps, c.case, &error),
                        }
                    }
                }
            }
            if let (Some(bad), Some(valid)) = (&c.mutated_sk, c.mutated_sk_valid) {
                if let Some(bad) = hex_or_malformed(report, producer, slh_op::SK_IMPORT, ps, c.case, "mutated_sk", bad) {
                    let ours_ok = ours::SigningKey::from_expanded_bytes(&bad).is_ok();
                    report.check(producer, slh_op::SK_IMPORT, ps, ours_ok == valid, || {
                        at(&format!("latticegate {} / producer {} private key {}", ok_word(ours_ok), ok_word(valid), hx(&bad)))
                    });
                }
            }
        }
    };
}

check_slh!(check_slh_128s, shake128s, 16);
check_slh!(check_slh_128f, shake128f, 16);
check_slh!(check_slh_192s, shake192s, 24);
check_slh!(check_slh_192f, shake192f, 24);
check_slh!(check_slh_256s, shake256s, 32);
check_slh!(check_slh_256f, shake256f, 32);

type SlhCheck = fn(&mut Report, &str, &str, &SlhCase, &str);

/// The checker of an SLH-DSA parameter set, by FIPS 205 name.
fn slh_checker(name: &str) -> Option<SlhCheck> {
    Some(match name {
        "SLH-DSA-SHAKE-128s" => check_slh_128s,
        "SLH-DSA-SHAKE-128f" => check_slh_128f,
        "SLH-DSA-SHAKE-192s" => check_slh_192s,
        "SLH-DSA-SHAKE-192f" => check_slh_192f,
        "SLH-DSA-SHAKE-256s" => check_slh_256s,
        "SLH-DSA-SHAKE-256f" => check_slh_256f,
        _ => return None,
    })
}

/// Checks the SLH-DSA sets of a file on a pool of threads (a case signs up
/// to three times) and merges the per-case reports in file order.
fn check_slh_sets(report: &mut Report, cases: &CaseFile, file: &str) {
    let mut items: Vec<(SlhCheck, &str, &str, &SlhCase)> = Vec::new();
    for set in &cases.slhdsa {
        let producer = set.producer.as_deref().unwrap_or(&cases.producer);
        let Some(checker) = slh_checker(&set.parameter_set) else {
            report.check(producer, "unknown parameter set", &set.parameter_set, false, || {
                format!("{file}: unknown SLH-DSA parameter set {:?}; this harness knows the six SHAKE sets (SLH-DSA-SHAKE-128s ... SLH-DSA-SHAKE-256f)", set.parameter_set)
            });
            continue;
        };
        for case in &set.cases {
            items.push((checker, producer, &set.parameter_set, case));
        }
    }
    let reports = slhdsa::parallel(items.len(), |i| {
        let (checker, producer, ps, case) = items[i];
        let mut case_report = Report::new();
        checker(&mut case_report, producer, ps, case, file);
        case_report
    });
    for case_report in reports {
        report.merge(case_report);
    }
}

/// Recomputes, with latticegate, every case in a file another
/// implementation produced. `file` names the file in failure messages.
/// Unknown parameter sets are recorded as disagreements, never skipped.
#[must_use]
pub fn check(cases: &CaseFile, file: &str) -> Report {
    let mut report = Report::new();
    let producer = cases.producer.as_str();
    for set in &cases.mlkem {
        match set.parameter_set.as_str() {
            "ML-KEM-512" => check_kem_512(&mut report, producer, set, file),
            "ML-KEM-768" => check_kem_768(&mut report, producer, set, file),
            "ML-KEM-1024" => check_kem_1024(&mut report, producer, set, file),
            other => report.check(producer, "unknown parameter set", other, false, || {
                format!("{file}: unknown ML-KEM parameter set {other:?}")
            }),
        }
    }
    for set in &cases.mldsa {
        match set.parameter_set.as_str() {
            "ML-DSA-44" => check_dsa_44(&mut report, producer, set, file),
            "ML-DSA-65" => check_dsa_65(&mut report, producer, set, file),
            "ML-DSA-87" => check_dsa_87(&mut report, producer, set, file),
            other => report.check(producer, "unknown parameter set", other, false, || {
                format!("{file}: unknown ML-DSA parameter set {other:?}")
            }),
        }
    }
    check_slh_sets(&mut report, cases, file);
    report
}
