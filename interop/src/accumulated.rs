//! The accumulated known-answer procedure of Go's `TestAccumulated`, run
//! through the oracles instead of through latticegate.
//!
//! `crates/mlkem/tests/accumulated.rs` pins digests for 100, 10 000 and
//! 1 000 000 iterations. For ML-KEM-768 they are Go's published values; for
//! ML-KEM-512 and ML-KEM-1024 no published values exist, and latticegate
//! pinned digests it produced itself. Before this harness, ML-KEM-1024 had
//! been reproduced by Go 1.26.0 and OpenSSL 3.6.5, and ML-KEM-512 by OpenSSL
//! 3.6.5 only (Go has no ML-KEM-512), through the programs in
//! `crates/mlkem/cross-check/`. Recomputing them here with RustCrypto,
//! libcrux and fips203 adds three implementations for both sets; for
//! ML-KEM-512 this is the first confirmation beyond OpenSSL.
//!
//! Procedure (Go 1.26.0, `src/crypto/mlkem/mlkem_test.go`, as transcribed in
//! `crates/mlkem/tests/accumulated.rs`): `s` = SHAKE128 of the empty string,
//! read as a stream; `o` = a SHAKE128 accumulator. Per iteration: read a
//! 64-byte seed `d‖z` from `s`, derive the key, write `ek` to `o`; read
//! 32 bytes `m`, encapsulate deterministically, write the ciphertext and then
//! the shared secret to `o` (decapsulation must return the same secret);
//! read one ciphertext's worth of bytes from `s`, decapsulate it (implicit
//! rejection) and write that secret to `o`. The digest is the first 32 bytes
//! of `o`. SHAKE128 comes from RustCrypto `sha3`, so neither the stream nor
//! the accumulator uses latticegate code.

use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};

use crate::report::Report;

/// The pinned digests of `crates/mlkem/tests/accumulated.rs`:
/// (parameter set, iterations, digest).
pub const PINNED: [(&str, u64, &str); 9] = [
    (
        "ML-KEM-512",
        100,
        "86b1b4703b8ffef6f7f3290c6dbce4ad954498a0673ded401a94828e8c519a59",
    ),
    (
        "ML-KEM-512",
        10_000,
        "e0112db334d4240ca6feed5b0beab1318925edd4ff7d840c2ebe6d61971fc14c",
    ),
    (
        "ML-KEM-512",
        1_000_000,
        "a3e16deb5dc7fb037a72f0642975a220270bc2adc80718fb97f7de91c3caa6f1",
    ),
    (
        "ML-KEM-768",
        100,
        "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415",
    ),
    (
        "ML-KEM-768",
        10_000,
        "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc",
    ),
    (
        "ML-KEM-768",
        1_000_000,
        "424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0",
    ),
    (
        "ML-KEM-1024",
        100,
        "800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00",
    ),
    (
        "ML-KEM-1024",
        10_000,
        "f1a3925c9cf8538bb104c56efb2f5ecb74cc3df25087460b73f6c873e96bcb6a",
    ),
    (
        "ML-KEM-1024",
        1_000_000,
        "2254e1f80327f405dd4c8c35ab3234c66c4b7b66360324b06caea551235ceab2",
    ),
];

/// latticegate itself, run through this harness's transcription of the
/// procedure (checks the harness, not the oracles).
pub const SELF: &str = "latticegate-mlkem (through this harness)";

/// One step of the procedure: from `(seed, m, random ciphertext)` return
/// `(ek, ciphertext, shared secret, implicit-rejection secret)`, or a
/// description of what went wrong (for example decapsulation not returning
/// the encapsulated secret).
pub type Step<'a> = dyn FnMut(&[u8; 64], &[u8; 32], &[u8]) -> Result<KemOutputs, String> + 'a;

/// The outputs of one step.
pub struct KemOutputs {
    /// Encapsulation key.
    pub ek: Vec<u8>,
    /// Ciphertext of the deterministic encapsulation.
    pub ciphertext: Vec<u8>,
    /// Its shared secret.
    pub shared_secret: [u8; 32],
    /// Decapsulation of the random ciphertext.
    pub rejection: [u8; 32],
}

/// Runs the procedure for `iterations` iterations and returns the digest.
///
/// # Errors
///
/// The first step error, with its iteration number.
pub fn accumulate(
    iterations: u64,
    ciphertext_len: usize,
    step: &mut Step<'_>,
) -> Result<String, String> {
    let mut s = Shake128::default().finalize_xof();
    let mut o = Shake128::default();
    let mut seed = [0u8; 64];
    let mut m = [0u8; 32];
    let mut random_ciphertext = vec![0u8; ciphertext_len];
    for iteration in 0..iterations {
        s.read(&mut seed);
        s.read(&mut m);
        s.read(&mut random_ciphertext);
        let out = step(&seed, &m, &random_ciphertext)
            .map_err(|error| format!("iteration {iteration}: {error}"))?;
        o.update(&out.ek);
        o.update(&out.ciphertext);
        o.update(&out.shared_secret);
        o.update(&out.rejection);
    }
    let mut digest = [0u8; 32];
    o.finalize_xof().read(&mut digest);
    Ok(hex::encode(digest))
}

macro_rules! steps {
    ($name:ident, $ours:ident, $rc:ident, $lc:ident, $fips:ident) => {
        #[allow(deprecated)]
        fn $name() -> Vec<(&'static str, usize, Box<Step<'static>>)> {
            use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
            use ml_kem::array::Array;
            use ml_kem::{Decapsulate as _, KeyExport as _};
            const CT_LEN: usize = latticegate_mlkem::$ours::CIPHERTEXT_LEN;
            let ours: Box<Step<'static>> = Box::new(|seed, m, random| {
                use latticegate_mlkem::$ours as ours;
                let dk = ours::DecapsulationKey::from_seed(seed);
                let ek = dk.encapsulation_key();
                let (ct, k) = ek.encapsulate_deterministic(m);
                if dk.decapsulate(&ct).as_bytes() != k.as_bytes() {
                    return Err("decapsulation did not return the shared secret".to_owned());
                }
                let rejection = dk.decapsulate_slice(random).map_err(|e| e.to_string())?;
                Ok(KemOutputs {
                    ek: ek.to_bytes().to_vec(),
                    ciphertext: ct.to_vec(),
                    shared_secret: *k.as_bytes(),
                    rejection: *rejection.as_bytes(),
                })
            });
            let rustcrypto: Box<Step<'static>> = Box::new(|seed, m, random| {
                let dk = ml_kem::DecapsulationKey::<ml_kem::$rc>::from_seed(Array::from(*seed));
                let ek = dk.encapsulation_key();
                let (ct, k) = ek.encapsulate_deterministic(&Array::from(*m));
                if dk.decapsulate(&ct) != k {
                    return Err("decapsulation did not return the shared secret".to_owned());
                }
                let random = Array::try_from(random).map_err(|e| e.to_string())?;
                let mut rejection = [0u8; 32];
                rejection.copy_from_slice(dk.decapsulate(&random).as_slice());
                let mut shared_secret = [0u8; 32];
                shared_secret.copy_from_slice(k.as_slice());
                Ok(KemOutputs {
                    ek: ek.to_bytes().to_vec(),
                    ciphertext: ct.to_vec(),
                    shared_secret,
                    rejection,
                })
            });
            let libcrux: Box<Step<'static>> = Box::new(|seed, m, random| {
                use libcrux_ml_kem::$lc as lc;
                let kp = lc::generate_key_pair(*seed);
                let (ct, k) = lc::encapsulate(kp.public_key(), *m);
                if lc::decapsulate(kp.private_key(), &ct) != k {
                    return Err("decapsulation did not return the shared secret".to_owned());
                }
                let random: [u8; CT_LEN] = random.try_into().map_err(|_| "length".to_owned())?;
                let rejection = lc::decapsulate(
                    kp.private_key(),
                    &libcrux_ml_kem::MlKemCiphertext::from(random),
                );
                Ok(KemOutputs {
                    ek: kp.pk().to_vec(),
                    ciphertext: ct.as_slice().to_vec(),
                    shared_secret: k,
                    rejection,
                })
            });
            let fips: Box<Step<'static>> = Box::new(|seed, m, random| {
                use fips203::$fips as f;
                let mut d = [0u8; 32];
                let mut z = [0u8; 32];
                d.copy_from_slice(&seed[..32]);
                z.copy_from_slice(&seed[32..]);
                let (ek, dk) = f::KG::keygen_from_seed(d, z);
                let (k, ct) = ek.encaps_from_seed(m);
                let k = k.into_bytes();
                let back = dk.try_decaps(&ct).map_err(str::to_owned)?.into_bytes();
                if back != k {
                    return Err("decapsulation did not return the shared secret".to_owned());
                }
                let random: [u8; CT_LEN] = random.try_into().map_err(|_| "length".to_owned())?;
                let random = f::CipherText::try_from_bytes(random).map_err(str::to_owned)?;
                let rejection = dk.try_decaps(&random).map_err(str::to_owned)?.into_bytes();
                Ok(KemOutputs {
                    ek: ek.into_bytes().to_vec(),
                    ciphertext: ct.into_bytes().to_vec(),
                    shared_secret: k,
                    rejection,
                })
            });
            vec![
                (SELF, CT_LEN, ours),
                (crate::mlkem::RUSTCRYPTO, CT_LEN, rustcrypto),
                (crate::mlkem::LIBCRUX, CT_LEN, libcrux),
                (crate::mlkem::FIPS203, CT_LEN, fips),
            ]
        }
    };
}

steps!(steps_512, mlkem512, MlKem512, mlkem512, ml_kem_512);
steps!(steps_768, mlkem768, MlKem768, mlkem768, ml_kem_768);
steps!(steps_1024, mlkem1024, MlKem1024, mlkem1024, ml_kem_1024);

/// The operation name of the accumulated run with `iterations` iterations.
#[must_use]
pub fn operation(iterations: u64) -> String {
    format!("accumulated KAT (Go TestAccumulated), {iterations} iterations: digest = pinned")
}

/// Runs the procedure through latticegate and every oracle that can express
/// it (seed import, deterministic encapsulation and decapsulation), for the
/// given iteration counts, and checks each digest against the pinned value.
/// AWS-LC cannot import seeds or encapsulate deterministically, so it cannot
/// run the procedure.
pub fn run(report: &mut Report, iteration_counts: &[u64]) {
    for (parameter_set, mut steps) in [
        ("ML-KEM-512", steps_512()),
        ("ML-KEM-768", steps_768()),
        ("ML-KEM-1024", steps_1024()),
    ] {
        for &iterations in iteration_counts {
            let operation = operation(iterations);
            let Some(&(_, _, pinned)) = PINNED
                .iter()
                .find(|(ps, n, _)| *ps == parameter_set && *n == iterations)
            else {
                continue;
            };
            report.unsupported(
                crate::mlkem::AWS_LC,
                &operation,
                parameter_set,
                "needs seed import and deterministic encapsulation, which aws-lc-rs does not expose",
            );
            for (implementation, ciphertext_len, step) in &mut steps {
                let implementation: &str = implementation;
                let result = accumulate(iterations, *ciphertext_len, step.as_mut());
                let agreed = result.as_deref() == Ok(pinned);
                report.check(implementation, &operation, parameter_set, agreed, || {
                    format!(
                        "{parameter_set}, {iterations} iterations: got {result:?}, pinned {pinned}"
                    )
                });
                if let Ok(digest) = result {
                    report.note(
                        implementation,
                        &operation,
                        parameter_set,
                        &format!("digest {digest}"),
                    );
                }
            }
        }
    }
}
