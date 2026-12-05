//! The error returned when a configuration does not build.

use core::fmt;

/// A configuration that contradicts itself, misses something required, or
/// is refused by [`latticegate_jose::VerifierBuilder`]. Returned by
/// [`AuthLayerBuilder::build`](crate::AuthLayerBuilder::build) and
/// [`RemoteJwksBuilder::build`](crate::RemoteJwksBuilder::build), never
/// while serving requests. The message says what to change.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// This crate refused the configuration; the text says what to change.
    Invalid(String),
    /// `latticegate-jose` refused the verifier configuration (for example
    /// an audience together with `any_audience`, or a leeway above 600
    /// seconds); its message says what to change.
    Verifier(latticegate_jose::Error),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "configuration error: {message}"),
            Self::Verifier(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(_) => None,
            Self::Verifier(error) => Some(error),
        }
    }
}

impl From<latticegate_jose::Error> for ConfigError {
    fn from(error: latticegate_jose::Error) -> Self {
        Self::Verifier(error)
    }
}

pub(crate) fn invalid<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(message.into()))
}

/// Copies an untrusted string for logs and error messages: at most 128
/// characters, control and non-ASCII characters replaced by `?`.
pub(crate) fn sanitize(value: &str) -> String {
    value
        .chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}
