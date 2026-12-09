//! What is running: which implementation provides the algorithms, how
//! mature it is, and what this build supports.
//!
//! ```
//! let backend = latticegate::backend::active();
//! assert_eq!(backend.name(), "native");
//! assert!(!backend.maturity().is_validated());
//! println!("{backend}");
//! ```
//!
//! Today there is one backend, `native`: the first-party
//! `latticegate-mlkem` and `latticegate-mldsa` crates (and, with the
//! `slh-dsa` feature, `latticegate-slhdsa`), the first-party crates they run
//! on (`latticegate-keccak`, `latticegate-ct`, `latticegate-rng`), the
//! third-party `getrandom`, `zeroize` and `base64ct`, and, with the
//! `hybrid` feature, the third-party `x25519-dalek` and `curve25519-dalek`
//! for X25519.
//! [`Backend::components`] lists them for the running build. The key
//! types of this crate hold the backend's keys in private enums, so a
//! second backend (for example a FIPS 140-3 validated module, see ADR 0002)
//! can be added later as further variants without changing the public API;
//! [`active`] will then report whichever one is in use.

use core::fmt;

use crate::{KemAlgorithm, SignatureAlgorithm};

/// Identifies a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendId {
    /// The first-party implementations in this repository.
    Native,
}

/// How far a backend has been independently checked (ADR 0002, decision 3).
/// Only the stage that applies today exists; later stages (`audited` with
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
}

impl Maturity {
    /// A short label: `"experimental — unaudited"`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Experimental => "experimental — unaudited",
        }
    }

    /// Whether an independent audit report has been published.
    #[must_use]
    pub const fn is_audited(self) -> bool {
        match self {
            Self::Experimental => false,
        }
    }

    /// Whether the backend is a FIPS 140-3 validated module.
    #[must_use]
    pub const fn is_validated(self) -> bool {
        match self {
            Self::Experimental => false,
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
#[cfg(all(feature = "hybrid", feature = "slh-dsa"))]
const KECCAK_USE: &str = "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA, every hash of \
                          SLH-DSA, and the X-Wing seed expansion and combiner";
/// What Keccak does in this build.
#[cfg(all(feature = "hybrid", not(feature = "slh-dsa")))]
const KECCAK_USE: &str = "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA, and the X-Wing \
                          seed expansion and combiner";
/// What Keccak does in this build.
#[cfg(all(not(feature = "hybrid"), feature = "slh-dsa"))]
const KECCAK_USE: &str =
    "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA, and every hash of SLH-DSA";
/// What Keccak does in this build.
#[cfg(all(not(feature = "hybrid"), not(feature = "slh-dsa")))]
const KECCAK_USE: &str = "SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA";

/// The components of the native backend in this build.
#[cfg(feature = "hybrid")]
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
#[cfg(not(feature = "hybrid"))]
const NATIVE_COMPONENTS: &[Component] = native_components!(KECCAK_USE);

static NATIVE: Backend = Backend {
    id: BackendId::Native,
    name: "native",
    maturity: Maturity::Experimental,
    components: NATIVE_COMPONENTS,
};

/// The backend this build uses for every operation.
#[must_use]
pub fn active() -> &'static Backend {
    &NATIVE
}

impl Backend {
    /// The backend's identifier.
    #[must_use]
    pub fn id(&self) -> BackendId {
        self.id
    }

    /// The backend's name: `"native"`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The backend's maturity.
    #[must_use]
    pub fn maturity(&self) -> Maturity {
        self.maturity
    }

    /// The libraries the backend is built from.
    #[must_use]
    pub fn components(&self) -> &'static [Component] {
        self.components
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
            #[cfg(feature = "dit")]
            "dit",
            #[cfg(feature = "hybrid")]
            "hybrid",
            #[cfg(feature = "slh-dsa")]
            "slh-dsa",
        ]
    }

    /// Whether SLH-DSA (FIPS 205) is built in: the `slh-dsa` feature. When
    /// it is, [`Backend::signature_algorithms`] lists its six parameter
    /// sets after ML-DSA.
    #[must_use]
    pub fn slh_dsa_built_in(&self) -> bool {
        cfg!(feature = "slh-dsa")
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
    /// `slh-dsa` feature.
    #[must_use]
    pub fn signature_algorithms(&self) -> &'static [SignatureAlgorithm] {
        SignatureAlgorithm::ALL
    }

    /// The key-encapsulation algorithms available.
    #[must_use]
    pub fn kem_algorithms(&self) -> &'static [KemAlgorithm] {
        KemAlgorithm::ALL
    }
}

impl fmt::Display for Backend {
    /// A plain-text report, suitable for logs and `--version` output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "latticegate {}", self.crate_version())?;
        writeln!(f, "backend: {} ({})", self.name, self.maturity)?;
        writeln!(f, "FIPS 140-3 validated: no; independently audited: no")?;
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
            f.write_str(" (SLH-DSA is not built in: the `slh-dsa` feature)")?;
        }
        f.write_str("\nkey-encapsulation algorithms:")?;
        for algorithm in self.kem_algorithms() {
            write!(f, " {algorithm}")?;
            if let Some(draft) = algorithm.draft() {
                write!(f, " [draft-pinned: {draft}]")?;
            }
        }
        f.write_str("\ncomponents:")?;
        for component in self.components {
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
