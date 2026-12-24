//! The self-test of the AWS-LC backend (decision record 0016).
//!
//! The import checks this crate documents under the `aws-lc` feature rely on
//! how AWS-LC behaves: the FIPS 203, Section 7.2 check happens only inside
//! an encapsulation, the Section 7.3 hash check only inside a
//! decapsulation, and the consistency checks of an expanded ML-DSA key
//! inside `pk_from_sk`. That behaviour was established for `aws-lc-sys`
//! 0.47.0 (AWS-LC 5.12.0), and this crate's tests run with 0.48.0 (AWS-LC
//! 5.16.0); another AWS-LC can be linked without this crate knowing: a later aws-lc-rs 1.x, or the AWS-LC-FIPS build that the `fips`
//! feature of aws-lc-rs selects when any crate of the build enables it.
//!
//! So, once per process and family, before the first key of that family,
//! this module runs through the backend:
//!
//! - ML-DSA, per parameter set: a known answer (NIST ACVP keyGen: seed to
//!   public key, compared by SHA3-256), a signature that must verify and the
//!   same with one bit changed that must not, the expanded private key that
//!   must import to the same key, and three expanded keys that must be
//!   refused: `tr` changed, a coefficient of `s1` out of range, `t0`
//!   changed.
//! - ML-KEM, per parameter set: a known answer (C2SP Wycheproof, the first
//!   FIPS 203 case: seed, ciphertext, shared secret; the expanded key is
//!   made from the seed by `latticegate-mlkem`, since AWS-LC takes no seed),
//!   implicit rejection of a modified ciphertext (the secret
//!   J(z‖c), FIPS 203, Algorithm 18, computed here with SHAKE256), and three
//!   keys that must be refused: an encapsulation key with a coefficient
//!   equal to q (Section 7.2), and an expanded key that embeds it, and an
//!   expanded key with a changed H(ek) (Section 7.3).
//!
//! Any other outcome refuses every operation of that family, naming the
//! check (`backend::Backend::self_test_failures`). The known answers are
//! copied from the vendored vector files; a unit test compares them.

use latticegate_keccak::{Sha3_256, Shake256};
use latticegate_mlkem::{mlkem512, mlkem768, mlkem1024};

use super::{DecapsulationInner, EncapsulationInner, PCT_MESSAGE, SigningInner};
use crate::secret::{SecretBytes, ct_eq};
use crate::{KemAlgorithm, SignatureAlgorithm};

/// One ML-DSA known answer: a seed and the SHA3-256 of its public key.
struct MlDsaKat {
    algorithm: SignatureAlgorithm,
    #[allow(dead_code)] // read by the unit test that checks the copy
    source: &'static str,
    seed: &'static str,
    public_key_sha3_256: &'static str,
}

/// One ML-KEM known answer: a seed, a ciphertext and its shared secret.
struct MlKemKat {
    algorithm: KemAlgorithm,
    #[allow(dead_code)] // read by the unit test that checks the copy
    source: &'static str,
    seed: &'static str,
    ciphertext: &'static str,
    shared_secret: &'static str,
}

const ML_DSA: [MlDsaKat; 3] = [
    MlDsaKat {
        algorithm: SignatureAlgorithm::MlDsa44,
        source: "NIST ACVP-Server c719d09ba78c, ML-DSA-keyGen-FIPS204, tcId 1",
        seed: "0b12fa1c4d28bc2ee27d7973ae400991b26c7d97497b4f4eef66d2d945bdd22b",
        public_key_sha3_256: "4452b9fcddbaabd86e515527daab8fc61f328c61320c45f3d1d0f795c66b9ba9",
    },
    MlDsaKat {
        algorithm: SignatureAlgorithm::MlDsa65,
        source: "NIST ACVP-Server c719d09ba78c, ML-DSA-keyGen-FIPS204, tcId 26",
        seed: "89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7",
        public_key_sha3_256: "d353e49a2d72452586aa17f6fb6d1679ba77baf1d8dd7664f619725674f97bb2",
    },
    MlDsaKat {
        algorithm: SignatureAlgorithm::MlDsa87,
        source: "NIST ACVP-Server c719d09ba78c, ML-DSA-keyGen-FIPS204, tcId 51",
        seed: "8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8",
        public_key_sha3_256: "f85fd04b0e65c0c21f8e4806e9c95580f28f9f4b8cf97b6a2ed8481dc391226f",
    },
];

const ML_KEM: [MlKemKat; 3] = [
    MlKemKat {
        algorithm: KemAlgorithm::MlKem512,
        source: "C2SP Wycheproof c0cfeee06548, mlkem_512_test.json, tcId 2",
        seed: concat!(
            "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d8626ed79d451140800e03b59b956f821",
            "0e556067407d13dc90fa9e8b872bfb8f",
        ),
        ciphertext: concat!(
            "113db2dd06871235e7bc36c9dcaa528fc26ce5db9ecc1dc32e957d7ffb3c7429d50c3c3577a515d3183a1b9d267b936b",
            "7eb8f543a3afb77765ca7938f78aa6438ce80a06a6966d0d06af75ba3e0d4f37bac73369f5a729f73e85729edd97c8c2",
            "a8cc2619e4cf7b6091869e909fd47d9709149204b0837d8d6f25d267972be63bad34b544523c01c09de3b1fa1d6b7b05",
            "9eee9e652062fe870f68c68005339ea181e1d0767c152aeb38faf0f9245ae59d5cb0d2b7f201229ed97020d0623a4610",
            "0d097b0ce1154e028ae6194de05de97dd9ae2e85ffd25d95eb22effe5ba19cd807c530ebaa9fe9f642ccacff47ed15c2",
            "2bfe3036ebf8ad9c8ed23240aeebaa24d135755100b85ecee3174906e46312062ceecac75de5275256c2c1a653fd6915",
            "b1b30c8ecbb6fd4280437453173a96238bc7d108892343e033bcd98e437e789fc5bebaa12b2634b51ed0d589f11143a0",
            "21d8ecce594fdd48dae84c8063ef3581bc378a48da4e51bb175b0db47f9dcf99318c30225ca7fa79c879bf1c9397b5cc",
            "c5efad94c500ed7f9f385d088e34932221fc0fc9afe51f6875548131697695478abdc8736f10095a6b92ec679fe0e2ae",
            "5d8b335355d58dae4d4f0b17aa5d1e52f1d45584a892c34ce4b04fcd00981d51caa16064bad92d019dc3aded91968411",
            "2b29daa28b9dae09b86b21a93310d5fbc6527b224b9ce87d2782bb294673f0ec06f26b087652a18d6ad7b1c93303ef05",
            "61c0fc9cd4f678f606f192cf5df92b1548f5dd2687edbeccfc6d4e9de4bd50d3c74fb275abd9b3e90277db4a0069c0a2",
            "a7136f50cead4b2f1995faaf168040e9e4beb7c5722049d6da6402992fcea45097df7c1c20fb068222000576935a0806",
            "773451921f54c55fbf593a4f147c1fef3acaf0cfa907ae48c8c06312cfdf5186904bec7fed4ed933c9256ab04cbfa03a",
            "967c1f7ead4ab40df116be660e27ca2b543526d4b9684c31e1e42383b969f896299d71390cc85b703202acadecfa8c40",
            "965c08c53b5671e0d59455bc5a8586c655db8c2ade4ba8877f19b6000e18f8feadda7ede8fe80aa662d694c6d8c33b52",
        ),
        shared_secret: "319839e82ab6b222de7b619e80da8391522bbb37677018494a4742c53f9abfdf",
    },
    MlKemKat {
        algorithm: KemAlgorithm::MlKem768,
        source: "C2SP Wycheproof c0cfeee06548, mlkem_768_test.json, tcId 2",
        seed: concat!(
            "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d8626ed79d451140800e03b59b956f821",
            "0e556067407d13dc90fa9e8b872bfb8f",
        ),
        ciphertext: concat!(
            "c8391085b8d3ea9794212541b2914f08964d33521d3f67ad66096ebfb1f706424b49558f755b5625bae236f2e0079601",
            "c766f7d960808f7e2bb0c7a5e066ed346de628f8c57eebabbb0c22d911548463693ef3ce52a53f7ff415f00e657ae1c5",
            "a48fa5ec6e4be5cf462daffc84d2f6d5ff55dc9bbe8bb0d725ec64fd4cd4bd8dba0a844e8b5ce4b6a28934d7f7a05099",
            "1fe185b506b451dabfad52d52cb2114ca7d9a5cf986c8fdc1bc10ec0c1869e50c03c55a76192a1049aca636ba9020bda",
            "a8d0f58c763b0b89845ca06d4c4ddc21433e16b9c62e44871fdbc05ba218af871fdd7dcfa464e60faa5265264ce1391b",
            "d9a8c5faa7626d5f159b9805b975710a3503a0b858a11c6a647cc0e19ac88b1be9056c95b4d2087d0951d1d2f4992491",
            "117e6347794ba54571ec49bba71af3413d38a30bf5872248d1f6d07c86baf782e73d2637f043d341a00921857d8b21dd",
            "f3e1d6310036ed27af49e5de1b900fe4de79808ff29f9570859612b15adc01fbb265b305b1e3a12ae419da5b74261fa2",
            "84c101da3d8dca8b2e4521aca571ef44a058e844ff32b16d5aaea05f7f3af8e2ab16222e347662eddfb891d0ecc2a55c",
            "5638f9dde92d9a3d544a5f901ac501acd1ea6a010201fcb10ad702c425a94bdf5890d500a2a147eee1d1fcba8c3abe7c",
            "2dfe70f346f033d816a0b2791b4f0b2d956d9ee5971715399a5688302495e2e07c1c8c01527184bcd0c208bc159f2e13",
            "318c0bb3dd24a6a7fc849f83385ed4dba07fe1d7bd5640cc9ed5ccfdd68763cb0d0edf61b292177fc1d2d3c11dd04950",
            "56bcb12558aebcfddef9feb4aebc57afd9023c65cfe65a24e33f1b00111e92e63e011eaf0b212cf95743cd07f5189ece",
            "1f205b7f6fcb2e6b1961b5404cebe47c8cd13b8599d5b49e6d87eeda36e9b8fc4c00635896aa2b75896e336d1b612ee1",
            "3db811e1f07e61748d920f4865f3f11741399dc6162c91ca168a02329dff821d58198712dd558abb099b3a0baf9da1b7",
            "30b2aa73bcf58d74f357b06f7211c804b6c8af16ff3509fad1d35b14bfdced7db8a6a25c48e5956480724daa057cd660",
            "b67ee3e472574182679d485838a6476eac02141075c812af7967ba7c9185cc2abd2a4545b80f3d3104d58d654a57792d",
            "cfabbe9c0715e8de2ef81ef404c8168fd7a43efab3d448e686a088efd26a26159948926723d7eccc39e3c1b719cf8bec",
            "b7be7e964f22cd8cb1b7e25e800ea97d60a64cc0bbd9cb407a3ab9f88f5e29169eeafd4e0322fde6590ae093ce8feeae",
            "98b622caa7556ff426c9e7a404ce69355830a7a67767a76c7d9a97b84bfcf50a02f75c235d2f9c671138049ffc7c8055",
            "926c03eb3fb87f9695185a42eca9a41655873d30a6b3bf428b246223484a8ff61ee3eeafff10e99c2c13a76284d063e5",
            "6ab711a35a85b5383df81da23490f66e8ea3fcba067f5530c6541c2b8f74717c35023e7b9b3956c3ee2ff84ba03ccf4b",
            "4b5321b9240895481bc6d63c1693c1847852f8e97f50a133532ac3ee1e52d464",
        ),
        shared_secret: "e7184a0975ee3470878d2d159ec83129c8aec253d4ee17b4810311d198cd0368",
    },
    MlKemKat {
        algorithm: KemAlgorithm::MlKem1024,
        source: "C2SP Wycheproof c0cfeee06548, mlkem_1024_test.json, tcId 2",
        seed: concat!(
            "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d8626ed79d451140800e03b59b956f821",
            "0e556067407d13dc90fa9e8b872bfb8f",
        ),
        ciphertext: concat!(
            "c9bead6b0c1114389bd4761c73ab9095b5809daac9f659bb564af226173052a4a3e7f2e5fd47d2b02aaeb5189e06b9f4",
            "ae98b619cb63efbdf3989a94b36e8ea0d700633b950a0ae2a78ed92e85c85c70e13e626fb263fac9681521c3ab22fdab",
            "29173c9616a2b037083ff7b2e019b5bcde068fac257ef8f12798411693c1bdcc65420997a513a8a69502620be8e4ce73",
            "62e412a76cf51c1f2433f1ab64ce0e5d2f56d7c9ade994d0e35d0aeef3ac515b482437664d8c1d25e5a5507cf80f970d",
            "3ea7226aacdc457cbf88a0560aa35bb2c5c455867e2159910a35810befe3aa10eb04d8d57147cb8f66d2b070bac43d1f",
            "1ffdd57a9399951f64965727bcb9f66ad42309dafc799c1c540af1af93eff68a86d61f5115db662dee7ac9a362677762",
            "b6a164a0fa0a4d859e4b8c8dbdb4e183f5e6808fc52229650caf7cf3e16de3d895d148c35448ab8c2753c9831b24bd49",
            "21497eaa192565cabfd83c0c68dfe7d392abf5e5e6f84bb9f5af4b7118c0b558105f9c10c9b6d70682e1de6e0689d710",
            "6a6374bd34aed7229e6cb356f2ea65e680ce7b1e2c3704e116a38542826e8a001141baf2e34de37a03040986d4c0cd5d",
            "57f0701ce930986fd9525b58e2e59f45b8dd04c0f35b0f47970cc67079618eb9e6d91e9b0f8c6d2e165cf448a2c1ebf7",
            "1b6537e0f375185dfafef698b6239bb35580b315bcb5ed408c357f192def89bc1b75cdd6aae8b5faf0c3e13803f6bdfa",
            "76fb407fcbda790c329b3ee42fd3d3b03bd5003f0bc432f7ba39631112452dfd12140433ff8980eb6a526ba85ef99477",
            "378b4dc76635a5cd5040e43b8c1fe4ee5e158e423bfc0c893c1d5613bed08da719c9073184eeb36fd357380fb1873d8c",
            "bd36e2255e985b1b76819743a6584a9b3a580996c9c2eed9bbbfff78a6204b5e5eeae5f4efd2660078b37f0754ab5da8",
            "62e666b145b5f23f3d0977799929dfa2aedda53d152eda1d0d0e4ea43f6ed889bb965eefe0a7c685bb36770eaa874242",
            "c0e229cf6ce56defa5aeae64d0c40dda8aa26eaeb31458f070a3bc72e1619ee9b5f642291c56df5b7e43db6c802fc74f",
            "4f3f9b5c0d355c3aae520aa31229d12f3e7cc5d48e691191a36b283765f4133f0ff1fe2f01c6648b2798a74eb5d842a2",
            "48f524a7e7f8974211297b44f0dd19f386e86be6ba782de77fde887226f37a1c77bc5eddeee5bf46b67fb7478d559865",
            "f262caa84d64a8ce59e4df0818e14861526acd3483600f3dae7959d35d8181ca6a81ce791be00752da7759446a2cfbe0",
            "0b8248b93491debd520220b755416d2fc6b7c8af2ff75e5bcbb8e7537380a5721c77484957a69271d8bafce0f166735f",
            "f869232de5d381afbf0e44d69172b79a35191949de09703b94222b13c385c6081e6d2ede1e57fe184ef8f60196b9a3a7",
            "b7eff7497191ca8741b5a01e79cb69a61142e6f5d080fbb3e566f79e146f75c8a1097860841b4747df604dba954e4a8d",
            "9e0dccc1f609d05cf8d31219ecd60c312de684552f09227cb829291c645732c5f5d4d711639f42a23080aa34fe1420f2",
            "19bd6bcf4e3b29b9d02293b2da81383e0a51d2bb186c7b0a211a0cd63acbfc0210401e985d436b3803d5601c24136afd",
            "1562522e45b457cb439178be4a87cce40346d34ae0f3c39103c8a3ebc9c86c8db8fc5561eb0f3a143d4e9fe93a5cba6f",
            "6fcae5650d3f43d2668a5956c922893b816647ded0afc052a6c3d9d01a3d3af0f1ba807ff10491e131dc15e165cfd065",
            "0a1f2c313d7956141edcc61cb90e9e7abf2fe35fc9dc1bde88939fa11f7bbe3eb4d8ffa643b074d74f45113586e9bb12",
            "060003d71941f2da098dc0e96cad3255cf328ea2d3308c1f4585e89c613c426b7e798e1ec4e98fe6c71e7491f5eca0cd",
            "05115861bd160e3fe73a58a026ba538e0e256b92f1d7a2497570594856860ffd06b601ac575592f4ac612b5de7866042",
            "123ebc60c55768e3a7600a3260551f2bea22bbf6b6c8246e80f9125c4bb9db354dd64ae695c15f5071f4abb9639207ca",
            "c7331b310f69a05f54b995de529a023f033b055db95287a14ba30a7cc526bb724c417fba290636a996f286e3e9e939e4",
            "fe1c398b5c6599959d0b4445a327ec469a1653cfaea7552cecec085ccaa68938ae4ac3c424f7e480439ebd2c992b5f6f",
            "95ec244b657dbdeaa9ae110aaf4d68bf4e27410d43ceef3e88e9c717dd44c9ee",
        ),
        shared_secret: "489dd1e9c2be4af3482bdb35bb26ce760e6e414da6ecbe489985748a825f1cd6",
    },
];

/// The refusal for an ML-DSA check that failed.
macro_rules! dsa_failure {
    ($what:literal) => {
        concat!(
            "ML-DSA, because the linked AWS-LC does not behave as latticegate requires: its \
             self-test found ",
            $what,
            " (latticegate is tested with aws-lc-sys 0.48.0, AWS-LC 5.16.0)"
        )
    };
}

/// The refusal for an ML-KEM check that failed.
macro_rules! kem_failure {
    ($what:literal) => {
        concat!(
            "ML-KEM, because the linked AWS-LC does not behave as latticegate requires: its \
             self-test found ",
            $what,
            " (latticegate is tested with aws-lc-sys 0.48.0, AWS-LC 5.16.0)"
        )
    };
}

const DSA_KEYGEN: &str = dsa_failure!("that a key could not be made from a seed");
const DSA_KNOWN_ANSWER: &str =
    dsa_failure!("a public key that differs from NIST's ACVP known answer");
const DSA_SIGN: &str = dsa_failure!("that a key could not sign");
const DSA_VERIFY: &str = dsa_failure!("a signature that does not verify under its own key");
const DSA_TAMPERED: &str = dsa_failure!("that a signature with one bit changed verifies");
const DSA_EXPANDED: &str =
    dsa_failure!("that a valid expanded private key does not import as the same key");
const DSA_TR: &str = dsa_failure!("that an expanded private key with a wrong tr is accepted");
const DSA_S1: &str =
    dsa_failure!("that an expanded private key with an s1 coefficient out of range is accepted");
const DSA_T0: &str = dsa_failure!("that an expanded private key with a wrong t0 is accepted");

const KEM_IMPORT: &str = kem_failure!("that a valid expanded key does not import");
const KEM_DECAPSULATE: &str = kem_failure!("that a valid ciphertext does not decapsulate");
const KEM_KNOWN_ANSWER: &str =
    kem_failure!("a shared secret that differs from Wycheproof's known answer");
const KEM_REJECTION: &str =
    kem_failure!("a modified ciphertext whose secret is not the implicit-rejection secret");
const KEM_MODULUS: &str = kem_failure!(
    "that an encapsulation key with a coefficient equal to q is accepted (FIPS 203, Section 7.2)"
);
const KEM_MODULUS_EXPANDED: &str = kem_failure!(
    "that an expanded key embedding an encapsulation key with a coefficient equal to q is accepted"
);
const KEM_HASH: &str =
    kem_failure!("that an expanded key with a wrong H(ek) is accepted (FIPS 203, Section 7.3)");

/// Decodes a hex constant of this module (lowercase, even length).
fn hex(text: &str) -> Vec<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    };
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
        .collect()
}

/// The ML-DSA self-test; `Err` names the first check that failed.
pub(super) fn ml_dsa() -> Result<(), &'static str> {
    for kat in &ML_DSA {
        let key =
            SigningInner::from_seed_unchecked(kat.algorithm, SecretBytes::from_vec(hex(kat.seed)))
                .map_err(|_| DSA_KEYGEN)?;
        let public = key.public.to_bytes();
        if Sha3_256::digest(&public)[..] != hex(kat.public_key_sha3_256)[..] {
            return Err(DSA_KNOWN_ANSWER);
        }
        let mut signature = key.sign(PCT_MESSAGE, b"").map_err(|_| DSA_SIGN)?;
        key.public
            .verify(PCT_MESSAGE, b"", &signature)
            .map_err(|_| DSA_VERIFY)?;
        signature[0] ^= 1;
        if key.public.verify(PCT_MESSAGE, b"", &signature).is_ok() {
            return Err(DSA_TAMPERED);
        }
        let expanded = key.to_expanded_bytes().map_err(|_| DSA_EXPANDED)?;
        let imported =
            SigningInner::from_expanded_bytes_unchecked(kat.algorithm, expanded.as_bytes())
                .map_err(|_| DSA_EXPANDED)?;
        if imported.public.to_bytes() != public {
            return Err(DSA_EXPANDED);
        }
        // skEncode (FIPS 204, Algorithm 24): ρ (32 bytes), K (32), tr (64),
        // then s1, s2 and t0. A byte 0xff puts the first coefficient of s1
        // out of range for η = 2 (3-bit values 0 to 4) and η = 4 (4-bit
        // values 0 to 8).
        let last = expanded.len() - 1;
        for (offset, mutate, failure) in [
            (64, 0x01_u8, DSA_TR),
            (128, 0xff, DSA_S1),
            (last, 0x01, DSA_T0),
        ] {
            let mut bad = SecretBytes::copy_from(expanded.as_bytes());
            if mutate == 0xff {
                bad.as_mut_bytes()[offset] = 0xff;
            } else {
                bad.as_mut_bytes()[offset] ^= mutate;
            }
            if SigningInner::from_expanded_bytes_unchecked(kat.algorithm, bad.as_bytes()).is_ok() {
                return Err(failure);
            }
        }
    }
    Ok(())
}

/// The expanded key (FIPS 203, Algorithm 16) of a 64-byte seed, made by
/// the first-party primitive: AWS-LC takes no seed.
fn expand(algorithm: KemAlgorithm, seed: &[u8]) -> Option<SecretBytes> {
    let bytes = match algorithm {
        KemAlgorithm::MlKem512 => SecretBytes::copy_from(
            &mlkem512::DecapsulationKey::from_seed_slice(seed)
                .ok()?
                .to_expanded_bytes()[..],
        ),
        KemAlgorithm::MlKem768 => SecretBytes::copy_from(
            &mlkem768::DecapsulationKey::from_seed_slice(seed)
                .ok()?
                .to_expanded_bytes()[..],
        ),
        KemAlgorithm::MlKem1024 => SecretBytes::copy_from(
            &mlkem1024::DecapsulationKey::from_seed_slice(seed)
                .ok()?
                .to_expanded_bytes()[..],
        ),
        #[cfg(feature = "hybrid")]
        _ => return None,
    };
    Some(bytes)
}

/// The ML-KEM self-test; `Err` names the first check that failed.
pub(super) fn ml_kem() -> Result<(), &'static str> {
    for kat in &ML_KEM {
        let algorithm = kat.algorithm;
        let expanded = expand(algorithm, &hex(kat.seed)).ok_or(KEM_IMPORT)?;
        let key = DecapsulationInner::from_expanded_bytes_unchecked(algorithm, expanded.as_bytes())
            .map_err(|_| KEM_IMPORT)?;
        let ciphertext = hex(kat.ciphertext);
        let secret = key.decapsulate(&ciphertext).map_err(|_| KEM_DECAPSULATE)?;
        if !ct_eq(secret.as_bytes(), &hex(kat.shared_secret)) {
            return Err(KEM_KNOWN_ANSWER);
        }
        // Implicit rejection: K = J(z ‖ c) = SHAKE256(z ‖ c, 32) for a
        // ciphertext that does not re-encrypt (FIPS 203, Algorithm 18).
        let mut modified = ciphertext;
        if let Some(last) = modified.last_mut() {
            *last ^= 1;
        }
        let z = &expanded.as_bytes()[expanded.len() - 32..];
        let mut expected = [0u8; 32];
        Shake256::digest(&[z, &modified[..]].concat(), &mut expected);
        let rejected = key.decapsulate(&modified).map_err(|_| KEM_DECAPSULATE)?;
        if !ct_eq(rejected.as_bytes(), &expected) {
            return Err(KEM_REJECTION);
        }
        // dk = dk_PKE ‖ ek ‖ H(ek) ‖ z. A first coefficient of 3329 = q:
        // ByteEncode12 puts its low 8 bits in byte 0 and its high 4 bits in
        // the low half of byte 1.
        let ek_len = algorithm.encapsulation_key_len();
        let ek_start = expanded.len() - ek_len - 64;
        let mut bad_ek = expanded.as_bytes()[ek_start..ek_start + ek_len].to_vec();
        bad_ek[0] = 0x01;
        bad_ek[1] = (bad_ek[1] & 0xf0) | 0x0d;
        if EncapsulationInner::from_bytes_unchecked(algorithm, &bad_ek).is_ok() {
            return Err(KEM_MODULUS);
        }
        let mut bad = SecretBytes::copy_from(expanded.as_bytes());
        bad.as_mut_bytes()[ek_start..ek_start + ek_len].copy_from_slice(&bad_ek);
        if DecapsulationInner::from_expanded_bytes_unchecked(algorithm, bad.as_bytes()).is_ok() {
            return Err(KEM_MODULUS_EXPANDED);
        }
        let mut bad = SecretBytes::copy_from(expanded.as_bytes());
        bad.as_mut_bytes()[ek_start + ek_len] ^= 1;
        if DecapsulationInner::from_expanded_bytes_unchecked(algorithm, bad.as_bytes()).is_ok() {
            return Err(KEM_HASH);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors(path: &str) -> serde_json::Value {
        let path = format!("{}/../../vectors/{path}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn text(value: &serde_json::Value, name: &str) -> String {
        value[name].as_str().unwrap().to_ascii_lowercase()
    }

    /// The known answers are the vendored vectors they name.
    #[test]
    fn known_answers_are_copies_of_the_vendored_vectors() {
        let key_gen = vectors("acvp/ML-DSA-keyGen-FIPS204/internalProjection.json");
        for kat in &ML_DSA {
            let id: u64 = kat.source.rsplit(' ').next().unwrap().parse().unwrap();
            let case = key_gen["testGroups"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|group| group["tests"].as_array().unwrap())
                .find(|case| case["tcId"].as_u64() == Some(id))
                .unwrap();
            assert_eq!(text(case, "seed"), kat.seed, "{}", kat.source);
            let public = hex(&text(case, "pk"));
            assert_eq!(public.len(), kat.algorithm.verifying_key_len());
            assert_eq!(
                Sha3_256::digest(&public)[..],
                hex(kat.public_key_sha3_256)[..],
                "{}",
                kat.source
            );
        }
        for kat in &ML_KEM {
            let bits = match kat.algorithm {
                KemAlgorithm::MlKem512 => 512,
                KemAlgorithm::MlKem768 => 768,
                _ => 1024,
            };
            assert!(kat.source.contains(&format!("mlkem_{bits}_test.json")));
            let id: u64 = kat.source.rsplit(' ').next().unwrap().parse().unwrap();
            let file = vectors(&format!("wycheproof/mlkem_{bits}_test.json"));
            let case = file["testGroups"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|group| group["tests"].as_array().unwrap())
                .find(|case| case["tcId"].as_u64() == Some(id))
                .unwrap();
            assert_eq!(text(case, "seed"), kat.seed, "{}", kat.source);
            assert_eq!(text(case, "c"), kat.ciphertext, "{}", kat.source);
            assert_eq!(text(case, "K"), kat.shared_secret, "{}", kat.source);
            assert_eq!(case["result"], "valid");
        }
    }

    /// The AWS-LC linked into this build passes, and every known-bad input
    /// above is one that the first-party backend refuses too.
    #[test]
    fn the_linked_aws_lc_passes() {
        assert_eq!(ml_dsa(), Ok(()));
        assert_eq!(ml_kem(), Ok(()));
        assert_eq!(super::super::ml_dsa_self_test(), Ok(()));
        assert_eq!(super::super::ml_kem_self_test(), Ok(()));
    }

    /// The refusal names the family, the check and the tested version.
    #[test]
    fn a_failure_names_what_was_found() {
        assert!(DSA_TR.starts_with("ML-DSA, because the linked AWS-LC"));
        assert!(DSA_TR.contains("wrong tr"));
        assert!(KEM_HASH.contains("aws-lc-sys 0.48.0"));
        let error = super::super::refuse::<()>(KEM_HASH)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("ML-KEM, because the linked AWS-LC"),
            "{error}"
        );
    }
}
