//! The `latticegate` crate's public API, with the backend it was built
//! with (decision record 0016), as the implementation under test.
//!
//! The other suites of this package test the first-party primitives
//! directly. This one runs the operations the public API offers under both
//! backends (`SigningKey::from_seed`, hedged `sign`, `verify`,
//! `EncapsulationKey::from_bytes`, `encapsulate`, `decapsulate`) through
//! `latticegate`, built with the first-party backend by default or with
//! AWS-LC when this package's `backend-aws-lc` feature is on
//! (`LATTICEGATE_INTEROP_BACKEND=aws-lc scripts/interop.sh`), and compares
//! them with the first-party primitive and the independent oracles:
//!
//! * ML-DSA: the public key from a seed; the API's hedged signatures (empty
//!   context) verify under every oracle; the API verifies signatures each
//!   oracle made; and a mutated signature is rejected by everyone.
//! * ML-KEM: the encapsulation key of a seed (the AWS-LC backend cannot make
//!   a key from a seed: there the first-party primitive's expanded key is
//!   imported, and the import must give the same encapsulation key); the
//!   API's encapsulations decapsulate under every oracle; the API
//!   decapsulates the oracles' deterministic encapsulations, and gives the
//!   same implicit-rejection secret for a modified ciphertext; the API's
//!   verdict on an encapsulation key with a coefficient at or above q is
//!   the FIPS 203 Section 7.2 verdict.
//!
//! Signatures and encapsulations of the API are random (AWS-LC takes no
//! injected randomness), so a failure line carries the bytes involved
//! rather than a `--case` command.

use crate::mldsa::{FIPS204, LIBCRUX as LIBCRUX_DSA, RUSTCRYPTO as RUSTCRYPTO_DSA};
use crate::mlkem::{
    FIPS203, HARNESS_SPEC as KEM_SPEC, LIBCRUX as LIBCRUX_KEM, RUSTCRYPTO as RUSTCRYPTO_KEM,
    modulus_check, repro_bytes_only, set_coefficient,
};
use crate::report::Report;
use crate::stream::{CaseRng, Cases};

/// The first-party primitive, as an oracle for the API.
pub const FIRST_PARTY_DSA: &str = "latticegate-mldsa (the first-party primitive)";
/// The first-party primitive, as an oracle for the API.
pub const FIRST_PARTY_KEM: &str = "latticegate-mlkem (the first-party primitive)";

/// The backend of the `latticegate` crate in this build.
pub fn backend_name() -> &'static str {
    latticegate::backend::active().name()
}

/// Operation names (rows of the matrix): prefixed, so that they never mix
/// with the rows of the primitive suites.
pub mod op {
    /// `SigningKey::from_seed`: the public key.
    pub const DSA_KEYGEN: &str = "latticegate API: keygen(seed): public key";
    /// The oracle verifies the API's hedged signature.
    pub const DSA_VERIFY_OURS: &str = "latticegate API: its hedged signatures verify";
    /// The API verifies the oracle's signature.
    pub const DSA_VERIFY_THEIRS: &str = "latticegate API: verifies the other's signatures";
    /// Both reject a signature with one bit flipped.
    pub const DSA_MUTATED: &str = "latticegate API: verdict on a mutated signature";
    /// `DecapsulationKey::from_seed`: the encapsulation key.
    pub const KEM_KEYGEN: &str = "latticegate API: keygen(seed): encapsulation key";
    /// `DecapsulationKey::from_expanded_bytes`: the encapsulation key.
    pub const KEM_IMPORT: &str = "latticegate API: expanded-key import: encapsulation key";
    /// The oracle decapsulates the API's encapsulation.
    pub const KEM_DECAPS_OURS: &str = "latticegate API: its encapsulations decapsulate";
    /// The API decapsulates the oracle's encapsulation.
    pub const KEM_DECAPS_THEIRS: &str = "latticegate API: decapsulates the other's ciphertexts";
    /// Implicit rejection of a modified ciphertext.
    pub const KEM_REJECTION: &str = "latticegate API: implicit rejection (modified ciphertext)";
    /// The encapsulation-key check of FIPS 203, Section 7.2.
    pub const KEM_EK_CHECK: &str = "latticegate API: encapsulation-key check verdict";
}

fn hx(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

macro_rules! dsa_suite {
    (
        $run:ident,
        suite: $suite:literal,
        algorithm: $algorithm:ident,
        ours: $ours:ident,
        rustcrypto: $rc:ident,
        libcrux: $lc:ident,
        lc_vk: $lc_vk:ident,
        lc_sig: $lc_sig:ident,
        fips204: $fips:ident $(,)?
    ) => {
        /// The ML-DSA rows of the API under test for one parameter set.
        #[allow(clippy::too_many_lines)]
        pub fn $run(report: &mut Report, cases: &Cases) {
            use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
            use fips204::$fips as f;
            use latticegate_mldsa::$ours as ours;
            use libcrux_ml_dsa::$lc as lc;
            use ml_dsa::Keypair as _;
            use ml_dsa::common::array::Array;

            type RcSk = ml_dsa::SigningKey<ml_dsa::$rc>;
            type RcVk = ml_dsa::VerifyingKey<ml_dsa::$rc>;
            type RcSig = ml_dsa::Signature<ml_dsa::$rc>;
            const SUITE: &str = $suite;
            const SIG_LEN: usize = ours::SIGNATURE_LEN;
            const PK_LEN: usize = ours::VERIFYING_KEY_LEN;
            let algorithm = latticegate::SignatureAlgorithm::$algorithm;
            let ps = algorithm.name();

            for case in cases.indices() {
                let mut rng = CaseRng::new(SUITE, case);
                let xi: [u8; 32] = rng.edge_or_random(case);
                let by_seed = || repro_bytes_only(SUITE, case, &format!("xi {}", hx(xi)));
                let Ok(key) = latticegate::SigningKey::from_seed(algorithm, &xi) else {
                    report.check(FIRST_PARTY_DSA, op::DSA_KEYGEN, ps, false, by_seed);
                    continue;
                };
                let pk = key.verifying_key().to_bytes();
                let pk_array: [u8; PK_LEN] = pk.as_slice().try_into().unwrap_or([0; PK_LEN]);

                // --------------------------------------------- Key from seed
                let first = ours::SigningKey::from_seed(&xi);
                report.check(
                    FIRST_PARTY_DSA,
                    op::DSA_KEYGEN,
                    ps,
                    first.verifying_key().to_bytes()[..] == pk[..],
                    by_seed,
                );
                let rc_sk = RcSk::from_seed(&Array::from(xi));
                report.check(
                    RUSTCRYPTO_DSA,
                    op::DSA_KEYGEN,
                    ps,
                    rc_sk.verifying_key().encode().as_slice() == pk,
                    by_seed,
                );
                let (f_pk, f_sk) = f::KG::keygen_from_seed(&xi);
                report.check(
                    FIPS204,
                    op::DSA_KEYGEN,
                    ps,
                    f_pk.into_bytes()[..] == pk[..],
                    by_seed,
                );

                // ---------------------- The oracles verify the API's signature
                let message = rng.message();
                let signature = key.sign(&message, b"").unwrap_or_default();
                let sig_array: [u8; SIG_LEN] =
                    signature.as_slice().try_into().unwrap_or([0; SIG_LEN]);
                let ours_sig = || {
                    repro_bytes_only(
                        SUITE,
                        case,
                        &format!(
                            "xi {} msg {} API signature {}",
                            hx(xi),
                            hx(&message),
                            hx(&signature)
                        ),
                    )
                };
                report.check(
                    FIRST_PARTY_DSA,
                    op::DSA_VERIFY_OURS,
                    ps,
                    first
                        .verifying_key()
                        .verify(&message, b"", &signature)
                        .is_ok(),
                    ours_sig,
                );
                let rc_ok = Array::try_from(signature.as_slice())
                    .ok()
                    .and_then(|s| RcSig::decode(&s))
                    .is_some_and(|s| {
                        RcVk::decode(&Array::from(pk_array)).verify_with_context(&message, b"", &s)
                    });
                report.check(RUSTCRYPTO_DSA, op::DSA_VERIFY_OURS, ps, rc_ok, ours_sig);
                let lc_ok = lc::verify(
                    &lc::$lc_vk::new(pk_array),
                    &message,
                    b"",
                    &lc::$lc_sig::new(sig_array),
                )
                .is_ok();
                report.check(LIBCRUX_DSA, op::DSA_VERIFY_OURS, ps, lc_ok, ours_sig);
                let f_ok = f::PublicKey::try_from_bytes(pk_array)
                    .is_ok_and(|k| k.verify(&message, &sig_array, b""));
                report.check(FIPS204, op::DSA_VERIFY_OURS, ps, f_ok, ours_sig);

                // ---------------------- The API verifies the oracles' signatures
                let verifier = key.verifying_key();
                let theirs = |s: &[u8]| {
                    repro_bytes_only(
                        SUITE,
                        case,
                        &format!(
                            "xi {} msg {} their signature {}",
                            hx(xi),
                            hx(&message),
                            hx(s)
                        ),
                    )
                };
                let rnd: [u8; 32] = rng.array();
                if let Ok(s) = first.sign(&mut crate::mldsa::FixedRandom::new(&rnd), &message, b"")
                {
                    report.check(
                        FIRST_PARTY_DSA,
                        op::DSA_VERIFY_THEIRS,
                        ps,
                        verifier.verify(&message, b"", &s).is_ok(),
                        || theirs(&s),
                    );
                }
                if let Ok(s) = rc_sk.expanded_key().sign_deterministic(&message, b"") {
                    let s = s.encode();
                    report.check(
                        RUSTCRYPTO_DSA,
                        op::DSA_VERIFY_THEIRS,
                        ps,
                        verifier.verify(&message, b"", &s).is_ok(),
                        || theirs(&s),
                    );
                }
                let lc_kp = lc::generate_key_pair(xi);
                if let Ok(s) = lc::sign(&lc_kp.signing_key, &message, b"", rnd) {
                    report.check(
                        LIBCRUX_DSA,
                        op::DSA_VERIFY_THEIRS,
                        ps,
                        verifier.verify(&message, b"", s.as_slice()).is_ok(),
                        || theirs(s.as_slice()),
                    );
                }
                if let Ok(s) = f_sk.try_sign_with_seed(&rnd, &message, b"") {
                    report.check(
                        FIPS204,
                        op::DSA_VERIFY_THEIRS,
                        ps,
                        verifier.verify(&message, b"", &s).is_ok(),
                        || theirs(&s),
                    );
                }

                // --------------------------------- A mutated signature fails
                let mut mutated = signature.clone();
                let bit = rng.below(SIG_LEN * 8);
                mutated[bit / 8] ^= 1 << (bit % 8);
                let ours_rejects = verifier.verify(&message, b"", &mutated).is_err();
                let first_rejects = first
                    .verifying_key()
                    .verify(&message, b"", &mutated)
                    .is_err();
                report.check(
                    FIRST_PARTY_DSA,
                    op::DSA_MUTATED,
                    ps,
                    ours_rejects && first_rejects,
                    || theirs(&mutated),
                );
                let f_rejects =
                    mutated
                        .as_slice()
                        .try_into()
                        .ok()
                        .is_none_or(|s: [u8; SIG_LEN]| {
                            f::PublicKey::try_from_bytes(pk_array)
                                .is_ok_and(|k| !k.verify(&message, &s, b""))
                        });
                report.check(
                    FIPS204,
                    op::DSA_MUTATED,
                    ps,
                    ours_rejects && f_rejects,
                    || theirs(&mutated),
                );
            }
        }
    };
}

dsa_suite!(
    run_mldsa44,
    suite: "backend-mldsa44",
    algorithm: MlDsa44,
    ours: mldsa44,
    rustcrypto: MlDsa44,
    libcrux: ml_dsa_44,
    lc_vk: MLDSA44VerificationKey,
    lc_sig: MLDSA44Signature,
    fips204: ml_dsa_44,
);
dsa_suite!(
    run_mldsa65,
    suite: "backend-mldsa65",
    algorithm: MlDsa65,
    ours: mldsa65,
    rustcrypto: MlDsa65,
    libcrux: ml_dsa_65,
    lc_vk: MLDSA65VerificationKey,
    lc_sig: MLDSA65Signature,
    fips204: ml_dsa_65,
);
dsa_suite!(
    run_mldsa87,
    suite: "backend-mldsa87",
    algorithm: MlDsa87,
    ours: mldsa87,
    rustcrypto: MlDsa87,
    libcrux: ml_dsa_87,
    lc_vk: MLDSA87VerificationKey,
    lc_sig: MLDSA87Signature,
    fips204: ml_dsa_87,
);

macro_rules! kem_suite {
    (
        $run:ident,
        suite: $suite:literal,
        algorithm: $algorithm:ident,
        ours: $ours:ident,
        rustcrypto: $rc:ident,
        libcrux: $lc:ident,
        fips203: $fips:ident,
        k: $k:literal $(,)?
    ) => {
        /// The ML-KEM rows of the API under test for one parameter set.
        #[allow(clippy::too_many_lines)]
        pub fn $run(report: &mut Report, cases: &Cases) {
            use fips203::$fips as f;
            use fips203::traits::{Decaps as _, Encaps as _, SerDes as _};
            use latticegate_mlkem::$ours as ours;
            use libcrux_ml_kem::$lc as lc;
            use libcrux_ml_kem::{MlKemCiphertext, MlKemPublicKey};
            use ml_kem::array::Array;
            use ml_kem::{Decapsulate as _, KeyExport as _};

            type RcDk = ml_kem::DecapsulationKey<ml_kem::$rc>;
            const SUITE: &str = $suite;
            const K: usize = $k;
            const CT_LEN: usize = ours::CIPHERTEXT_LEN;
            let algorithm = latticegate::KemAlgorithm::$algorithm;
            let ps = algorithm.name();
            let aws_lc = backend_name() == "aws-lc";

            for case in cases.indices() {
                let mut rng = CaseRng::new(SUITE, case);
                let seed: [u8; 64] = rng.edge_or_random(case);
                let by_seed = || repro_bytes_only(SUITE, case, &format!("seed {}", hx(seed)));
                let first = ours::DecapsulationKey::from_seed(&seed);
                let ek = first.encapsulation_key().to_bytes();
                let dkx = first.to_expanded_bytes();

                // ------------------------------------- The key under test
                let key = if aws_lc {
                    report.unsupported(
                        FIRST_PARTY_KEM,
                        op::KEM_KEYGEN,
                        ps,
                        "the aws-lc backend refuses ML-KEM keys from seeds (aws-lc-rs 1.19 has no seed import); the first-party expanded key is imported instead",
                    );
                    latticegate::DecapsulationKey::from_expanded_bytes(algorithm, &dkx[..])
                } else {
                    latticegate::DecapsulationKey::from_seed(algorithm, &seed)
                };
                let Ok(key) = key else {
                    report.check(FIRST_PARTY_KEM, op::KEM_IMPORT, ps, false, by_seed);
                    continue;
                };
                let same_ek = key.encapsulation_key().to_bytes()[..] == ek[..];
                if aws_lc {
                    report.check(FIRST_PARTY_KEM, op::KEM_IMPORT, ps, same_ek, by_seed);
                } else {
                    report.check(FIRST_PARTY_KEM, op::KEM_KEYGEN, ps, same_ek, by_seed);
                    let rc = RcDk::from_seed(Array::from(seed));
                    report.check(
                        RUSTCRYPTO_KEM,
                        op::KEM_KEYGEN,
                        ps,
                        rc.encapsulation_key().to_bytes().as_slice() == ek,
                        by_seed,
                    );
                }

                // ------------------- The oracles decapsulate the API's ciphertext
                let public = latticegate::EncapsulationKey::from_bytes(algorithm, &ek);
                let Ok((ciphertext, secret)) = public.and_then(|p| p.encapsulate()) else {
                    report.check(FIRST_PARTY_KEM, op::KEM_DECAPS_OURS, ps, false, by_seed);
                    continue;
                };
                let ct: [u8; CT_LEN] = ciphertext.as_slice().try_into().unwrap_or([0; CT_LEN]);
                let ours_ct = || {
                    repro_bytes_only(
                        SUITE,
                        case,
                        &format!("seed {} API ct {} API K {}", hx(seed), hx(ct), hx(secret.as_bytes())),
                    )
                };
                report.check(
                    FIRST_PARTY_KEM,
                    op::KEM_DECAPS_OURS,
                    ps,
                    first.decapsulate(&ct).as_bytes() == secret.as_bytes(),
                    ours_ct,
                );
                let rc_dk = RcDk::from_seed(Array::from(seed));
                let rc_ok = Array::try_from(&ct[..])
                    .is_ok_and(|c| rc_dk.decapsulate(&c).as_slice() == secret.as_bytes());
                report.check(RUSTCRYPTO_KEM, op::KEM_DECAPS_OURS, ps, rc_ok, ours_ct);
                let lc_kp = lc::generate_key_pair(seed);
                let lc_ss = lc::decapsulate(lc_kp.private_key(), &MlKemCiphertext::from(ct));
                report.check(LIBCRUX_KEM, op::KEM_DECAPS_OURS, ps, lc_ss[..] == secret.as_bytes()[..], ours_ct);
                let mut d = [0u8; 32];
                let mut z = [0u8; 32];
                d.copy_from_slice(&seed[..32]);
                z.copy_from_slice(&seed[32..]);
                let (f_ek, f_dk) = <f::KG as fips203::traits::KeyGen>::keygen_from_seed(d, z);
                let f_ok = f::CipherText::try_from_bytes(ct)
                    .and_then(|c| f_dk.try_decaps(&c))
                    .is_ok_and(|s| s.into_bytes()[..] == secret.as_bytes()[..]);
                report.check(FIPS203, op::KEM_DECAPS_OURS, ps, f_ok, ours_ct);

                // ------------------- The API decapsulates the oracles' ciphertexts
                let m: [u8; 32] = rng.array();
                let theirs = |c: &[u8]| {
                    repro_bytes_only(SUITE, case, &format!("seed {} their ct {}", hx(seed), hx(c)))
                };
                let (first_ct, first_ss) = first.encapsulation_key().encapsulate_deterministic(&m);
                let api = key.decapsulate(&first_ct).map(|s| s.as_bytes().to_vec());
                report.check(
                    FIRST_PARTY_KEM,
                    op::KEM_DECAPS_THEIRS,
                    ps,
                    api.as_deref() == Ok(&first_ss.as_bytes()[..]),
                    || theirs(&first_ct),
                );
                let (lc_ct, lc_ss) = lc::encapsulate(&MlKemPublicKey::from(first.encapsulation_key().to_bytes()), m);
                let api = key.decapsulate(lc_ct.as_slice()).map(|s| s.as_bytes().to_vec());
                report.check(
                    LIBCRUX_KEM,
                    op::KEM_DECAPS_THEIRS,
                    ps,
                    api.as_deref() == Ok(&lc_ss[..]),
                    || theirs(lc_ct.as_slice()),
                );
                let (f_ss, f_ct) = f_ek.encaps_from_seed(&m);
                let c = f_ct.into_bytes();
                let api = key.decapsulate(&c).map(|s| s.as_bytes().to_vec());
                report.check(
                    FIPS203,
                    op::KEM_DECAPS_THEIRS,
                    ps,
                    api.as_deref() == Ok(&f_ss.into_bytes()[..]),
                    || theirs(&c),
                );

                // --------------------------------------- Implicit rejection
                let mut modified = first_ct;
                let bit = rng.below(CT_LEN * 8);
                modified[bit / 8] ^= 1 << (bit % 8);
                let api = key.decapsulate(&modified).map(|s| s.as_bytes().to_vec());
                report.check(
                    FIRST_PARTY_KEM,
                    op::KEM_REJECTION,
                    ps,
                    api.as_deref() == Ok(&first.decapsulate(&modified).as_bytes()[..]),
                    || theirs(&modified),
                );
                let lc_rejection = lc::decapsulate(lc_kp.private_key(), &MlKemCiphertext::from(modified));
                report.check(
                    LIBCRUX_KEM,
                    op::KEM_REJECTION,
                    ps,
                    api.as_deref() == Ok(&lc_rejection[..]),
                    || theirs(&modified),
                );

                // ------------------------------------ Encapsulation-key check
                let mut mutated = ek;
                let index = rng.below(256 * K);
                let value = 3329 + u16::try_from(rng.below(767)).unwrap_or(0);
                set_coefficient(&mut mutated[..384 * K], index, value);
                let verdict = latticegate::EncapsulationKey::from_bytes(algorithm, &mutated).is_ok();
                report.check(
                    KEM_SPEC,
                    op::KEM_EK_CHECK,
                    ps,
                    verdict == modulus_check(&mutated[..384 * K]),
                    || {
                        repro_bytes_only(
                            SUITE,
                            case,
                            &format!("mutated ek {} (coefficient {index} := {value})", hx(mutated)),
                        )
                    },
                );
            }
        }
    };
}

kem_suite!(
    run_mlkem512,
    suite: "backend-mlkem512",
    algorithm: MlKem512,
    ours: mlkem512,
    rustcrypto: MlKem512,
    libcrux: mlkem512,
    fips203: ml_kem_512,
    k: 2,
);
kem_suite!(
    run_mlkem768,
    suite: "backend-mlkem768",
    algorithm: MlKem768,
    ours: mlkem768,
    rustcrypto: MlKem768,
    libcrux: mlkem768,
    fips203: ml_kem_768,
    k: 3,
);
kem_suite!(
    run_mlkem1024,
    suite: "backend-mlkem1024",
    algorithm: MlKem1024,
    ours: mlkem1024,
    rustcrypto: MlKem1024,
    libcrux: mlkem1024,
    fips203: ml_kem_1024,
    k: 4,
);
