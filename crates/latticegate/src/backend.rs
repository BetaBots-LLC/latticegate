//! What is running: which implementation provides the algorithms, how
//! mature it is, and what this build supports.
//!
//! ```
//! let backend = latticegate::backend::active();
//! # #[cfg(not(feature = "aws-lc"))]
//! assert_eq!(backend.name(), "native");
//! assert!(!backend.maturity().is_validated());
//! println!("{backend}");
//! ```
//!
//! Two backends exist, and a build has exactly one (decision records 0002
//! and 0016):
//!
//! - `native`, the default: the first-party `latticegate-mlkem` and
//!   `latticegate-mldsa` crates (and, with the `slh-dsa` feature,
//!   `latticegate-slhdsa`), the first-party crates they run on
//!   (`latticegate-keccak`, `latticegate-ct`, `latticegate-rng`), the
//!   third-party `getrandom`, `zeroize` and `base64ct`, and, with the
//!   `hybrid` feature, the third-party `x25519-dalek` and `curve25519-dalek`
//!   for X25519.
//! - `aws-lc`, with the `aws-lc` feature: ML-DSA and ML-KEM in AWS-LC,
//!   through the third-party `aws-lc-rs`. What AWS-LC cannot do exactly as
//!   this crate's API defines it is refused with
//!   [`crate::Error::NotSupportedByBackend`] ([`Backend::refused`] lists
//!   it), never done by the first-party code instead. One check runs in
//!   first-party code under this backend as well: an expanded ML-KEM key
//!   must pass the validating import of `latticegate-mlkem` before AWS-LC
//!   receives it, so that both backends refuse the same keys (decision
//!   record 0021; [`Backend::components`] says so).
//!
//! [`Backend::components`] lists the libraries of the running build. The
//! key types of this crate hold the backend's keys in private types, so the
//! public API is the same under either backend; [`active`] reports which
//! one is in use.

use core::fmt;

use crate::{KemAlgorithm, SignatureAlgorithm};

/// Identifies a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendId {
    /// The first-party implementations in this repository.
    Native,
    /// AWS-LC through `aws-lc-rs`: the `aws-lc` feature.
    AwsLc,
}

/// How far a backend has been independently checked (ADR 0002, decision 3).
/// Only the stages that apply today exist; later stages (`audited` with
/// a public report, `validated` with a certificate number) will be added
/// when one of them becomes true.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Maturity {
    /// Implemented and tested — against official test vectors where they
    /// exist (ML-KEM, ML-DSA, the X-Wing draft, the RFC 9881 and RFC 9935
    /// example keys) and by independent recomputation where they do not
    /// (X25519MLKEM768) — but not independently audited and not FIPS 140-3
    /// validated. Must not be relied on to protect production secrets.
    Experimental,
    /// Another project's implementation (AWS-LC, for the `aws-lc` backend),
    /// with that project's own review history, which this project has not
    /// reviewed. This project tests it through its own API (NIST ACVP
    /// vectors, cross-checks with the first-party backend) and makes no
    /// audit or validation claim for it in any build: what the other
    /// project says about itself is quoted, attributed, in
    /// `docs/compliance.md`.
    ThirdParty,
}

impl Maturity {
    /// A short label: `"experimental — unaudited"`, or `"third-party — not
    /// reviewed by this project"`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Experimental => "experimental — unaudited",
            Self::ThirdParty => "third-party — not reviewed by this project",
        }
    }

    /// Whether this project states that an independent audit report has
    /// been published. Always `false` today; for a third-party backend it
    /// means that this project makes no such statement.
    #[must_use]
    pub const fn is_audited(self) -> bool {
        match self {
            Self::Experimental | Self::ThirdParty => false,
        }
    }

    /// Whether this project states that the backend, in this build, is a
    /// FIPS 140-3 validated module. Always `false`: a certificate covers
    /// one exact build on listed platforms, and this project makes no
    /// validation claim for any build.
    #[must_use]
    pub const fn is_validated(self) -> bool {
        match self {
            Self::Experimental | Self::ThirdParty => false,
        }
    }
}

impl fmt::Display for Maturity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Whether operations on secret data run with the AArch64 `DIT` bit
/// (data-independent timing) set: the `dit` feature, decision record 0007.
///
/// The bit makes the architecture's promise about instruction timing hold
/// for the instructions it lists. It is one hardening measure among several
/// and not a claim that the code is constant-time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DataIndependentTiming {
    /// Built with the `dit` feature, on a processor that has the bit: it is
    /// set around every operation on secret data.
    Enabled,
    /// Built with the `dit` feature, but there is no such bit here: another
    /// architecture, or an AArch64 processor without `FEAT_DIT`.
    Unavailable,
    /// Built without the `dit` feature. Nothing is set.
    NotBuilt,
}

impl DataIndependentTiming {
    /// A short machine-readable label: `"enabled"`, `"unavailable"` or
    /// `"not-built"`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Unavailable => "unavailable",
            Self::NotBuilt => "not-built",
        }
    }

    /// One sentence for a report.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Enabled => {
                "AArch64 data-independent timing (DIT) is on during operations on secret data"
            }
            Self::Unavailable => {
                "this processor has no AArch64 data-independent timing (DIT) bit; nothing is set"
            }
            Self::NotBuilt => {
                "AArch64 data-independent timing (DIT) is not built in (the `dit` feature)"
            }
        }
    }
}

impl fmt::Display for DataIndependentTiming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A component library a backend is built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Component {
    /// The crate name.
    pub name: &'static str,
    /// What it provides.
    pub provides: &'static str,
    /// Whether it is developed in this repository.
    pub first_party: bool,
}

/// A description of a backend and of this build.
#[derive(Debug)]
pub struct Backend {
    id: BackendId,
    name: &'static str,
    maturity: Maturity,
    components: &'static [Component],
}

/// Declares the native backend's component list for one feature set. The
/// list names every crate whose code runs in an operation: this crate's
/// non-dev dependencies and the crates the primitives themselves run on
/// (`tests/backend.rs` checks it against `Cargo.toml`).
#[cfg(not(feature = "aws-lc"))]
macro_rules! native_components {
    ($keccak_use:expr $(, $extra:expr)* $(,)?) => {
        &[
            Component {
                name: "latticegate-mldsa",
                provides: "ML-DSA (FIPS 204)",
                first_party: true,
            },
            #[cfg(feature = "slh-dsa")]
            Component {
                name: "latticegate-slhdsa",
                provides: "SLH-DSA (FIPS 205), the six SHAKE parameter sets",
                first_party: true,
            },
            Component {
                name: "latticegate-mlkem",
                provides: "ML-KEM (FIPS 203)",
                first_party: true,
            },
            Component {
                name: "latticegate-keccak",
                provides: $keccak_use,
                first_party: true,
            },
            Component {
                name: "latticegate-ct",
                provides: "constant-time selection and comparison inside ML-KEM and ML-DSA",
                first_party: true,
            },
            Component {
                name: "latticegate-rng",
                provides: "the SecureRandom interface and SystemRandom, the source of every \
                           key and of hedged-signing randomness",
                first_party: true,
            },
            Component {
                name: "getrandom",
                provides: "the operating-system random source behind SystemRandom",
                first_party: false,
            },
            Component {
                name: "zeroize",
                provides: "wiping of secret values on drop",
                first_party: false,
            },
            Component {
                name: "base64ct",
                provides: "constant-time Base64 for PEM key files",
                first_party: false,
            },
            #[cfg(feature = "dit")]
            Component {
                name: "latticegate-dit",
                provides: "the AArch64 DIT bit (data-independent timing) around operations \
                           on secret data",
                first_party: true,
            },
            $($extra,)*
        ]
    };
}

/// What Keccak does in this build.
#[cfg(all(feature = "hybrid", feature = "slh-dsa", not(feature = "aws-lc")))]
const KECCAK_USE: &str = "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA, every hash of \
                          SLH-DSA, and the X-Wing seed expansion and combiner";
/// What Keccak does in this build.
#[cfg(all(feature = "hybrid", not(feature = "slh-dsa"), not(feature = "aws-lc")))]
const KECCAK_USE: &str = "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA, and the X-Wing \
                          seed expansion and combiner";
/// What Keccak does in this build.
#[cfg(all(not(feature = "hybrid"), feature = "slh-dsa", not(feature = "aws-lc")))]
const KECCAK_USE: &str =
    "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA, and every hash of SLH-DSA";
/// What Keccak does in this build.
#[cfg(all(
    not(feature = "hybrid"),
    not(feature = "slh-dsa"),
    not(feature = "aws-lc")
))]
const KECCAK_USE: &str = "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA";

/// The components of the native backend in this build.
#[cfg(all(feature = "hybrid", not(feature = "aws-lc")))]
const NATIVE_COMPONENTS: &[Component] = native_components!(
    KECCAK_USE,
    Component {
        name: "x25519-dalek",
        provides: "X25519 (RFC 7748) for the hybrids",
        first_party: false,
    },
    Component {
        name: "curve25519-dalek",
        provides: "the Curve25519 arithmetic under x25519-dalek",
        first_party: false,
    },
);
/// The components of the native backend in this build.
#[cfg(all(not(feature = "hybrid"), not(feature = "aws-lc")))]
const NATIVE_COMPONENTS: &[Component] = native_components!(KECCAK_USE);

#[cfg(not(feature = "aws-lc"))]
static NATIVE: Backend = Backend {
    id: BackendId::Native,
    name: "native",
    maturity: Maturity::Experimental,
    components: NATIVE_COMPONENTS,
};

/// Declares the AWS-LC backend's component list, with `$library`, the
/// crate that provides AWS-LC itself: AWS-LC for ML-DSA and ML-KEM, and
/// every first-party or third-party crate still linked, with what (if
/// anything) it does here.
#[cfg(feature = "aws-lc")]
macro_rules! aws_lc_components {
    ($library:expr) => {
        &[
            Component {
                name: "aws-lc-rs",
                provides: "ML-DSA (FIPS 204) and ML-KEM (FIPS 203): the Rust interface to AWS-LC, \
                           which derives keys from seeds, signs, verifies, encapsulates, decapsulates \
                           and checks keys",
                first_party: false,
            },
            $library,
            Component {
                name: "latticegate-mldsa",
                provides: "the external-μ hash of public values (`VerifyingKey::mu_hasher`) and the \
                           ML-DSA sizes; no key generation, signing or verification",
                first_party: true,
            },
            #[cfg(feature = "slh-dsa")]
            Component {
                name: "latticegate-slhdsa",
                provides: "linked by the `slh-dsa` feature; SLH-DSA is refused by this backend",
                first_party: true,
            },
            Component {
                name: "latticegate-mlkem",
                provides: "the ML-KEM sizes, the expanded keys of the self-test's known answers \
                           (AWS-LC takes no seed), and the checks of every expanded ML-KEM key \
                           before AWS-LC receives it (FIPS 203 Section 7.3, and that the secret \
                           part belongs to the public part), the same as under the native \
                           backend; no key generation, encapsulation or decapsulation for the \
                           caller",
                first_party: true,
            },
            Component {
                name: "latticegate-keccak",
                provides: "SHAKE256 for the external-μ hash, SHA-3 for the self-test's known answers, \
                           and SHA3-256 and SHAKE128 in the checks of an expanded ML-KEM key; AWS-LC \
                           has its own SHA-3 for ML-DSA and ML-KEM",
                first_party: true,
            },
            Component {
                name: "latticegate-ct",
                provides: "constant-time comparison in the checks of an expanded ML-KEM key (through \
                           latticegate-mlkem); no other operation of this backend uses it",
                first_party: true,
            },
            Component {
                name: "latticegate-rng",
                provides: "the SecureRandom interface and SystemRandom: the seed of every ML-DSA key \
                           (`generate` draws it from the operating system, `generate_with_rng` from \
                           the caller); AWS-LC draws every other random value itself",
                first_party: true,
            },
            Component {
                name: "getrandom",
                provides: "the operating-system random source behind SystemRandom: the seed of every \
                           ML-DSA key `generate` makes",
                first_party: false,
            },
            Component {
                name: "zeroize",
                provides: "wiping of secret values on drop (AWS-LC wipes its own keys when it frees them)",
                first_party: false,
            },
            Component {
                name: "base64ct",
                provides: "constant-time Base64 for PEM key files",
                first_party: false,
            },
            #[cfg(feature = "dit")]
            Component {
                name: "latticegate-dit",
                provides: "the AArch64 DIT bit (data-independent timing) around every AWS-LC operation \
                           on secret data",
                first_party: true,
            },
            #[cfg(feature = "hybrid")]
            Component {
                name: "x25519-dalek",
                provides: "linked by the `hybrid` feature; the hybrids are refused by this backend",
                first_party: false,
            },
            #[cfg(feature = "hybrid")]
            Component {
                name: "curve25519-dalek",
                provides: "linked under x25519-dalek; the hybrids are refused by this backend",
                first_party: false,
            },
        ]
    };
}

/// The components of the AWS-LC backend with the non-FIPS AWS-LC
/// (`aws-lc-sys`), the one this crate selects and was tested with.
#[cfg(feature = "aws-lc")]
const AWS_LC_COMPONENTS: &[Component] = aws_lc_components!(Component {
    name: "aws-lc-sys",
    provides: "AWS-LC itself, its non-FIPS build (C and assembly, compiled from source by the \
               crate; its ML-KEM is mlkem-native and its ML-DSA mldsa-native), and AWS-LC's \
               random generator; not an AWS-LC-FIPS module",
    first_party: false,
});

/// The components of the AWS-LC backend when the linked AWS-LC reports FIPS
/// mode: another crate of the build enabled the `fips` feature of
/// aws-lc-rs, which then uses `aws-lc-fips-sys` instead.
#[cfg(feature = "aws-lc")]
const AWS_LC_FIPS_COMPONENTS: &[Component] = aws_lc_components!(Component {
    name: "aws-lc-fips-sys",
    provides: "AWS-LC itself, the AWS-LC-FIPS build in FIPS mode, selected because a crate of \
               this build enabled the `fips` feature of aws-lc-rs (latticegate selects the \
               non-FIPS aws-lc-sys and was tested only with that); this project makes no \
               validation claim for it",
    first_party: false,
});

#[cfg(feature = "aws-lc")]
static AWS_LC: Backend = Backend {
    id: BackendId::AwsLc,
    name: crate::aws_lc::NAME,
    maturity: Maturity::ThirdParty,
    components: AWS_LC_COMPONENTS,
};

/// The backend this build uses for every operation: `native`, or `aws-lc`
/// with the `aws-lc` feature. One build has one backend.
#[must_use]
pub fn active() -> &'static Backend {
    #[cfg(feature = "aws-lc")]
    {
        &AWS_LC
    }
    #[cfg(not(feature = "aws-lc"))]
    {
        &NATIVE
    }
}

impl Backend {
    /// The backend's identifier.
    #[must_use]
    pub fn id(&self) -> BackendId {
        self.id
    }

    /// The backend's name: `"native"` or `"aws-lc"`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The version of the code that implements the algorithms: for
    /// `native`, this crate's version (the primitives share it); for
    /// `aws-lc`, the version of the AWS-LC library linked into this build,
    /// as aws-lc-rs reports it (`aws_lc_rs::awslc_version`, for example
    /// `"5.12.0"`). It identifies the code; it says nothing about
    /// validation.
    #[must_use]
    pub fn version(&self) -> &'static str {
        #[cfg(feature = "aws-lc")]
        if self.id == BackendId::AwsLc {
            return crate::aws_lc::awslc_version();
        }
        env!("CARGO_PKG_VERSION")
    }

    /// What this backend refuses with
    /// [`crate::Error::NotSupportedByBackend`], one line per capability,
    /// each saying why: empty for `native`; for `aws-lc`, the rows of the
    /// table in decision record 0016 marked "refused".
    #[must_use]
    pub fn refused(&self) -> &'static [&'static str] {
        #[cfg(feature = "aws-lc")]
        if self.id == BackendId::AwsLc {
            return crate::aws_lc::REFUSED;
        }
        &[]
    }

    /// The backend's maturity.
    #[must_use]
    pub fn maturity(&self) -> Maturity {
        self.maturity
    }

    /// The libraries the backend is built from. Under `aws-lc`, the AWS-LC
    /// entry is the library actually linked: `aws-lc-sys`, or
    /// `aws-lc-fips-sys` when another crate of the build enabled the `fips`
    /// feature of aws-lc-rs (see [`Backend::fips_mode`]).
    #[must_use]
    pub fn components(&self) -> &'static [Component] {
        #[cfg(feature = "aws-lc")]
        if self.id == BackendId::AwsLc && crate::aws_lc::fips_mode() {
            return AWS_LC_FIPS_COMPONENTS;
        }
        self.components
    }

    /// Whether the AWS-LC linked into this build reports FIPS mode
    /// (`aws_lc_rs::try_fips_mode`): true only when a crate of the build
    /// enabled the `fips` feature of aws-lc-rs, which swaps in the
    /// AWS-LC-FIPS build (`aws-lc-fips-sys`) for every user of aws-lc-rs,
    /// this crate included. False for `native` and for the non-FIPS
    /// `aws-lc-sys` this crate selects. A mode of the library, not a
    /// validation: this project makes no FIPS 140-3 validation claim for
    /// any build, and tested the `aws-lc` backend only with `aws-lc-sys`
    /// 0.47.0 and 0.48.0 (the self-test, [`Backend::self_test_failures`],
    /// checks the behaviour this crate relies on in whichever AWS-LC is
    /// linked).
    #[must_use]
    pub fn fips_mode(&self) -> bool {
        #[cfg(feature = "aws-lc")]
        if self.id == BackendId::AwsLc {
            return crate::aws_lc::fips_mode();
        }
        false
    }

    /// The checks of the backend's self-test that the linked library
    /// failed, each with the family it disables: empty for `native` (whose
    /// code is this project's own and is tested against the vectors at
    /// build time) and for an AWS-LC that behaves as this crate requires.
    /// Under `aws-lc` this runs the self-test of each family if it has not
    /// run in this process (known answers from the NIST ACVP and Wycheproof
    /// vectors, and known-bad keys that must be refused; under a
    /// millisecond). A family that fails is refused with
    /// [`crate::Error::NotSupportedByBackend`] naming the check.
    #[must_use]
    pub fn self_test_failures(&self) -> Vec<&'static str> {
        #[cfg(feature = "aws-lc")]
        if self.id == BackendId::AwsLc {
            return [
                crate::aws_lc::ml_dsa_self_test(),
                crate::aws_lc::ml_kem_self_test(),
            ]
            .into_iter()
            .filter_map(Result::err)
            .collect();
        }
        Vec::new()
    }

    /// Whether this backend signs and verifies ML-DSA with `context`, the
    /// check [`crate::SigningKey::sign`] and [`crate::VerifyingKey::verify`]
    /// make before any work: [`crate::Error::ContextTooLong`] for more than
    /// 255 bytes (FIPS 204, Algorithm 2), and under `aws-lc`
    /// [`crate::Error::NotSupportedByBackend`] for any non-empty context.
    /// For a caller that wants to refuse before reading a message or
    /// loading a key.
    ///
    /// # Errors
    ///
    /// As above.
    pub fn check_context(&self, context: &[u8]) -> Result<(), crate::Error> {
        #[cfg(feature = "aws-lc")]
        if self.id == BackendId::AwsLc {
            return crate::aws_lc::signing_context(context);
        }
        if context.len() > 255 {
            return Err(crate::Error::ContextTooLong);
        }
        Ok(())
    }

    /// The version of this crate.
    #[must_use]
    pub fn crate_version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// The Cargo features of this crate enabled in this build.
    #[must_use]
    pub fn enabled_features(&self) -> &'static [&'static str] {
        &[
            #[cfg(feature = "aws-lc")]
            "aws-lc",
            #[cfg(feature = "dit")]
            "dit",
            #[cfg(feature = "hybrid")]
            "hybrid",
            #[cfg(feature = "slh-dsa")]
            "slh-dsa",
        ]
    }

    /// Whether SLH-DSA (FIPS 205) is available: the `slh-dsa` feature, with
    /// a backend that has it (`native`; the `aws-lc` backend refuses it).
    /// When it is, [`Backend::signature_algorithms`] lists its six
    /// parameter sets after ML-DSA.
    #[must_use]
    pub fn slh_dsa_built_in(&self) -> bool {
        cfg!(feature = "slh-dsa") && self.id == BackendId::Native
    }

    /// Whether operations on secret data run with the AArch64 `DIT` bit set
    /// in this build on this processor.
    #[must_use]
    pub fn data_independent_timing(&self) -> DataIndependentTiming {
        #[cfg(feature = "dit")]
        {
            if latticegate_dit::is_supported() {
                DataIndependentTiming::Enabled
            } else {
                DataIndependentTiming::Unavailable
            }
        }
        #[cfg(not(feature = "dit"))]
        {
            DataIndependentTiming::NotBuilt
        }
    }

    /// The signature algorithms available: ML-DSA, and SLH-DSA with the
    /// `slh-dsa` feature under the `native` backend.
    #[must_use]
    pub fn signature_algorithms(&self) -> &'static [SignatureAlgorithm] {
        match self.id {
            BackendId::Native => SignatureAlgorithm::ALL,
            _ => &[
                SignatureAlgorithm::MlDsa44,
                SignatureAlgorithm::MlDsa65,
                SignatureAlgorithm::MlDsa87,
            ],
        }
    }

    /// The key-encapsulation algorithms available: ML-KEM, and the hybrids
    /// with the `hybrid` feature under the `native` backend. Under `aws-lc`
    /// ML-KEM keys can be imported in expanded form but not generated or
    /// made from a seed (see [`Backend::refused`]).
    #[must_use]
    pub fn kem_algorithms(&self) -> &'static [KemAlgorithm] {
        match self.id {
            BackendId::Native => KemAlgorithm::ALL,
            _ => &[
                KemAlgorithm::MlKem512,
                KemAlgorithm::MlKem768,
                KemAlgorithm::MlKem1024,
            ],
        }
    }
}

impl fmt::Display for Backend {
    /// A plain-text report, suitable for logs and `--version` output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "latticegate {}", self.crate_version())?;
        writeln!(f, "backend: {} ({})", self.name, self.maturity)?;
        match self.maturity {
            Maturity::Experimental => {
                writeln!(f, "FIPS 140-3 validated: no; independently audited: no")?;
            }
            Maturity::ThirdParty => {
                if self.fips_mode() {
                    writeln!(
                        f,
                        "backend library: AWS-LC-FIPS {} (aws-lc-fips-sys, in FIPS mode), \
                         through aws-lc-rs: a crate of this build enabled the `fips` feature \
                         of aws-lc-rs; latticegate selects the non-FIPS aws-lc-sys and was \
                         tested only with that",
                        self.version()
                    )?;
                } else {
                    writeln!(
                        f,
                        "backend library: AWS-LC {}, the non-FIPS build (aws-lc-sys), through \
                         aws-lc-rs; not an AWS-LC-FIPS module",
                        self.version()
                    )?;
                }
                writeln!(
                    f,
                    "claims: this project makes no FIPS 140-3 validation claim and no audit \
                     claim for any build, whichever library it links"
                )?;
                let failures = self.self_test_failures();
                if failures.is_empty() {
                    writeln!(f, "self-test: passed (ML-DSA, ML-KEM)")?;
                } else {
                    for failure in failures {
                        writeln!(f, "self-test FAILED, refusing {failure}")?;
                    }
                }
            }
        }
        let features = self.enabled_features();
        if features.is_empty() {
            writeln!(f, "features: (none)")?;
        } else {
            writeln!(f, "features: {}", features.join(", "))?;
        }
        writeln!(
            f,
            "timing: {}",
            self.data_independent_timing().description()
        )?;
        f.write_str("signature algorithms:")?;
        for algorithm in self.signature_algorithms() {
            write!(f, " {algorithm}")?;
        }
        if !self.slh_dsa_built_in() {
            if cfg!(feature = "slh-dsa") {
                write!(f, " (SLH-DSA is refused by the {} backend)", self.name)?;
            } else {
                f.write_str(" (SLH-DSA is not built in: the `slh-dsa` feature)")?;
            }
        }
        f.write_str("\nkey-encapsulation algorithms:")?;
        for algorithm in self.kem_algorithms() {
            write!(f, " {algorithm}")?;
            if let Some(draft) = algorithm.draft() {
                write!(f, " [draft-pinned: {draft}]")?;
            }
        }
        if !self.refused().is_empty() {
            write!(f, "\nrefused by the {} backend:", self.name)?;
            for capability in self.refused() {
                write!(f, "\n  {capability}")?;
            }
        }
        f.write_str("\ncomponents:")?;
        for component in self.components() {
            let origin = if component.first_party {
                "first-party"
            } else {
                "third-party"
            };
            write!(
                f,
                "\n  {} ({origin}): {}",
                component.name, component.provides
            )?;
        }
        Ok(())
    }
}
