//! `latticegate scan`: find classical (quantum-vulnerable) signatures and
//! key exchange in a codebase and on a TLS endpoint, judge them against a
//! policy profile, and write a CycloneDX cryptographic bill of materials
//! (decision record 0020).

pub(crate) mod algorithms;
pub(crate) mod cbom;
pub(crate) mod finding;
mod jsonpos;
pub(crate) mod judge;
pub(crate) mod lex;
pub(crate) mod rules;
pub(crate) mod suppress;
pub(crate) mod text;
#[cfg(feature = "scan-tls")]
pub(crate) mod tls;
pub(crate) mod walk;

/// What a clean code scan does not prove, in every report.
pub(crate) const CODE_NOTE: &str = "A scan that finds nothing is not evidence that nothing is \
there: exit status 0 means nothing classical was found in what was read. This scan reads \
JavaScript, TypeScript, Rust, Python and Go source for the libraries docs/scan.md lists, and \
JSON, JWK, YAML, TOML, env, INI and properties files for algorithm settings. It does not see \
other languages and libraries, algorithms chosen at run time or by a condition, options passed \
in a variable, keys held in a vault or a hardware module, dependencies, binaries, or the files \
it lists as not read.";

/// What a TLS scan does not prove, in every report.
#[cfg(feature = "scan-tls")]
pub(crate) const TLS_NOTE: &str = "A scan that finds nothing is not evidence that nothing is \
there. One handshake shows what this endpoint negotiated with this client, now: other clients, \
other names on the same address, other ports, the servers behind a load balancer and the \
connections this endpoint makes itself can differ. The certificate check is reported, not \
required: this scan does not decide whether to trust the endpoint.";
