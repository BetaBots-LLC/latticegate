//! A finding of `scan code`: a classical algorithm bound to a use, where it
//! was found, how it was recognised and how sure the scan is.

use latticegate_policy::{CivilDate, Profile, Role};
use serde_json::{Value, json};

use super::algorithms::{Classical, Purpose};
use super::judge::{Judgement, judge};

/// How the algorithm was bound to a use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// An argument of a call of a known library (jsonwebtoken, jose,
    /// PyJWT, golang-jwt, the Rust jsonwebtoken crate).
    LibraryCall,
    /// The `alg` of a JWK, or the key type of a JWK without one.
    Jwk,
    /// An algorithm setting in a configuration file (JSON, YAML, TOML, env,
    /// INI and properties).
    Config,
    /// An algorithm setting in source code (a property, a keyword argument,
    /// a variable or a constant whose name says it is an algorithm, or its
    /// default value) outside any known library call.
    SourceSetting,
    /// A known verification call that names no algorithm, and so accepts
    /// whatever the key allows (`jwt.verify(token, key)`).
    Unpinned,
}

impl Kind {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::LibraryCall => "library-call",
            Self::Jwk => "jwk",
            Self::Config => "config",
            Self::SourceSetting => "source-setting",
            Self::Unpinned => "unpinned",
        }
    }
}

/// How sure the scan is that the algorithm is in use. There is no "low":
/// what the scan cannot bind to a use, it does not report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Confidence {
    /// The name is an argument of a known library call, the `alg` or key
    /// type of a JWK, or the value of a setting named `alg`, `algorithm`
    /// or `algorithms` in configuration.
    High,
    /// The value of a setting whose name only ends in `alg` or
    /// `algorithm(s)` (`jwtAlgorithm`, `JWT_ALG`), or an algorithm setting
    /// in source code outside a known library call.
    Medium,
}

impl Confidence {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
        }
    }
}

/// What the found use does with the algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Use {
    /// Makes signatures (a signing call, a private JWK).
    Sign,
    /// Accepts signatures (a verification call, an allow-list, a public JWK).
    Verify,
    /// JWE key management: encryption to a key, or decryption.
    KeyEstablishment,
    /// Not known: judged as signing, the stricter of the two.
    Unknown,
}

impl Use {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::KeyEstablishment => "key-establishment",
            Self::Unknown => "unknown",
        }
    }

    const fn role(self) -> Role {
        match self {
            Self::Verify => Role::Verify,
            Self::KeyEstablishment => Role::KeyEstablishment,
            Self::Sign | Self::Unknown => Role::Sign,
        }
    }
}

/// The algorithm of a finding.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Alg {
    /// A JOSE `alg` value.
    Named(&'static Classical),
    /// The key type of a JWK that names no algorithm (or names one that is
    /// not a JOSE name).
    KeyType {
        label: &'static str,
        family: &'static str,
        curve: Option<&'static str>,
    },
    /// A verification call that names no algorithm.
    Unpinned,
}

impl Alg {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Named(a) => a.name,
            Self::KeyType { label, .. } => label,
            Self::Unpinned => "(not pinned)",
        }
    }

    pub(crate) fn purpose(self) -> Purpose {
        match self {
            Self::Named(a) => a.purpose,
            Self::KeyType { family: "ECDH", .. } => Purpose::KeyEstablishment,
            Self::KeyType { .. } | Self::Unpinned => Purpose::Signature,
        }
    }
}

/// One finding, before it is judged.
#[derive(Clone, Debug)]
pub(crate) struct Finding {
    /// The path relative to the scanned directory, with `/`.
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) alg: Alg,
    pub(crate) kind: Kind,
    pub(crate) confidence: Confidence,
    /// The library whose call it is an argument of.
    pub(crate) library: Option<&'static str>,
    /// The call, the member or the setting it was found in.
    pub(crate) symbol: String,
    pub(crate) usage: Use,
}

impl Finding {
    /// The profile's decision on this use.
    pub(crate) fn judge(&self, profile: &Profile, date: CivilDate) -> Judgement {
        match self.alg {
            Alg::KeyType { .. } => Judgement::unknown(
                "the JWK names no JOSE algorithm, so the profile cannot be applied; give it an \
                 `alg` member",
            ),
            Alg::Unpinned => Judgement::unknown(
                "the call names no algorithm, so it accepts whatever the key allows (RS256, \
                 ES256 ... for a classical key); name the algorithms it may accept",
            ),
            Alg::Named(a) => match a.judged_as {
                Some(name) => {
                    let usage = if a.purpose == Purpose::KeyEstablishment {
                        Use::KeyEstablishment
                    } else {
                        self.usage
                    };
                    judge(profile, name, usage.role(), date)
                }
                None => judge(profile, a.name, self.usage.role(), date),
            },
        }
    }

    /// The JSON form of the finding with its judgement.
    pub(crate) fn to_json(&self, judgement: &Judgement) -> Value {
        json!({
            "file": self.file,
            "line": self.line,
            "algorithm": self.alg.name(),
            "kind": self.kind.name(),
            "confidence": self.confidence.name(),
            "library": self.library,
            "symbol": self.symbol,
            "use": self.usage.name(),
            "purpose": self.alg.purpose().name(),
            "quantum": if matches!(self.alg, Alg::Unpinned) { "unknown" } else { "vulnerable" },
            "judgement": judgement.to_json(),
        })
    }

    /// The order findings are reported in.
    pub(crate) fn sort_key(&self) -> (String, usize, &'static str) {
        (self.file.clone(), self.line, self.alg.name())
    }
}
