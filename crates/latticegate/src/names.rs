//! Parsing of algorithm names, shared by [`crate::SignatureAlgorithm`] and
//! [`crate::KemAlgorithm`].

use crate::Error;

/// Every algorithm name this crate knows, in any build, with what it is.
#[derive(Clone, Copy)]
pub(crate) enum Known {
    /// A signature algorithm available in this build.
    Signature(crate::SignatureAlgorithm),
    /// A signature algorithm whose feature is off in this build.
    #[cfg_attr(feature = "slh-dsa", allow(dead_code))]
    SignatureDisabled {
        /// Canonical name.
        name: &'static str,
        /// The Cargo feature that enables it.
        feature: &'static str,
    },
    /// A key-encapsulation algorithm available in this build.
    Kem(crate::KemAlgorithm),
    /// A key-encapsulation algorithm whose feature is off in this build.
    #[cfg_attr(feature = "hybrid", allow(dead_code))]
    KemDisabled {
        /// Canonical name.
        name: &'static str,
        /// The Cargo feature that enables it.
        feature: &'static str,
    },
}

impl Known {
    fn name(self) -> &'static str {
        match self {
            Self::Signature(algorithm) => algorithm.name(),
            Self::Kem(algorithm) => algorithm.name(),
            Self::KemDisabled { name, .. } | Self::SignatureDisabled { name, .. } => name,
        }
    }
}

/// Every known name, followed by documented aliases (`(alias, canonical)`).
fn known() -> Vec<Known> {
    let mut all: Vec<Known> = crate::SignatureAlgorithm::ALL
        .iter()
        .map(|&a| Known::Signature(a))
        .collect();
    #[cfg(not(feature = "slh-dsa"))]
    all.extend(
        crate::sig::SLH_DSA_NAMES
            .iter()
            .map(|&name| Known::SignatureDisabled {
                name,
                feature: "slh-dsa",
            }),
    );
    all.extend(crate::KemAlgorithm::ALL.iter().map(|&a| Known::Kem(a)));
    #[cfg(not(feature = "hybrid"))]
    {
        all.push(Known::KemDisabled {
            name: "X25519MLKEM768",
            feature: "hybrid",
        });
        all.push(Known::KemDisabled {
            name: "X-Wing",
            feature: "hybrid",
        });
    }
    all
}

/// Aliases accepted for exact compatibility with other registries: the
/// latticegate policy registry lists "XWing" and the CFRG instance name
/// "MLKEM768-X25519" (draft-irtf-cfrg-concrete-hybrid-kems-04) for X-Wing.
const ALIASES: &[(&str, &str)] = &[("XWing", "X-Wing"), ("MLKEM768-X25519", "X-Wing")];

/// Letters and digits only, upper-cased: the key used to suggest a
/// canonical name for a near miss such as `"mldsa65"`.
fn fold(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Looks `name` up exactly (canonical names and [`ALIASES`]).
pub(crate) fn lookup(name: &str, expected: &'static str) -> Result<Known, Error> {
    let all = known();
    let canonical = ALIASES
        .iter()
        .find(|(alias, _)| *alias == name)
        .map_or(name, |&(_, canonical)| canonical);
    if let Some(found) = all.iter().find(|k| k.name() == canonical) {
        return Ok(*found);
    }
    let folded = fold(name);
    let did_you_mean = all
        .iter()
        .map(|k| k.name())
        .chain(ALIASES.iter().map(|&(alias, _)| alias))
        .find(|candidate| !folded.is_empty() && fold(candidate) == folded);
    Err(Error::UnknownAlgorithm {
        name: name.chars().take(64).collect(),
        did_you_mean,
        expected,
    })
}
