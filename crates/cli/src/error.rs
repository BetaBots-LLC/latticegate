//! Exit codes and the one error type of the tool.
//!
//! Every error says what went wrong and, in `hint`, what to do next. No error
//! carries secret material: messages are built from file names, algorithm
//! names and the (secret-free) messages of the latticegate crates.

use serde_json::{Map, Value};

/// The documented exit codes (see the crate documentation and the README).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    /// 0: success.
    Success,
    /// 1: a negative answer (invalid signature, rejected token, denied
    /// algorithm, exceeded limit).
    Negative,
    /// 2: the command line is wrong.
    Usage,
    /// 3: an input could not be read or is malformed.
    Input,
    /// 4: refused for safety.
    Refused,
    /// 5: the operating system failed (random source, writing output).
    System,
}

impl Exit {
    /// The numeric exit status.
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Negative => 1,
            Self::Usage => 2,
            Self::Input => 3,
            Self::Refused => 4,
            Self::System => 5,
        }
    }
}

/// An error, with a stable machine-readable code and a hint.
#[derive(Debug)]
pub(crate) struct CliError {
    pub(crate) exit: Exit,
    /// Stable identifier, for example `invalid-signature`.
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) hint: Option<String>,
    /// Extra fields for `--json` output.
    pub(crate) details: Map<String, Value>,
}

impl CliError {
    pub(crate) fn new(exit: Exit, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            exit,
            code,
            message: message.into(),
            hint: None,
            details: Map::new(),
        }
    }

    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::new(Exit::Usage, "usage", message)
    }

    pub(crate) fn input(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Exit::Input, code, message)
    }

    pub(crate) fn refused(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Exit::Refused, code, message)
    }

    pub(crate) fn system(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Exit::System, code, message)
    }

    pub(crate) fn negative(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Exit::Negative, code, message)
    }

    #[must_use]
    pub(crate) fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub(crate) fn detail(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.details.insert(name.to_owned(), value.into());
        self
    }
}

/// Maps an error of the core crate. Its messages contain no secrets.
pub(crate) fn from_core(error: &latticegate::Error, what: &str) -> CliError {
    use latticegate::Error as E;
    match error {
        E::RandomSource | E::PairwiseConsistency => {
            CliError::system("random-source", format!("{what}: {error}"))
        }
        E::InvalidSignature => CliError::negative("invalid-signature", error.to_string()),
        E::AlgorithmNotEnabled { algorithm, feature } => CliError::new(
            Exit::Usage,
            "algorithm-not-enabled",
            format!("{what}: {algorithm} is not built into this latticegate tool"),
        )
        .hint(format!(
            "rebuild the tool with the `{feature}` Cargo feature: cargo build --release -p \
             latticegate-cli --features {feature}"
        )),
        E::NotSupportedByBackend { backend, .. } => CliError::new(
            Exit::Usage,
            "not-supported-by-backend",
            format!("{what}: {error}"),
        )
        .hint(format!(
            "rebuild the tool without the `{backend}` Cargo feature (the first-party backend): \
             cargo build --release -p latticegate-cli"
        )),
        _ => CliError::input("invalid-input", format!("{what}: {error}")),
    }
}

/// An algorithm name the policy registry does not know: the registry's
/// message (with its did-you-mean), the suggestion as `did_you_mean` in
/// `--json` output, and `hint` when there is no suggestion.
pub(crate) fn unknown_algorithm(
    error: &latticegate_policy::UnknownAlgorithm,
    hint: &str,
) -> CliError {
    let usage = CliError::usage(error.to_string());
    match error.suggestion {
        Some(suggestion) => usage
            .hint(format!("run the command again with {suggestion:?}"))
            .detail("did_you_mean", suggestion),
        None => usage.hint(hint),
    }
}
