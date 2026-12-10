//! The commands.

pub(crate) mod doctor;
mod info;
mod jwk;
pub(crate) mod jwt;
mod kem;
mod keygen;
mod policy;
pub(crate) mod scan;
mod sign;

use crate::cli::{Command, JwkCommand, JwtCommand, KemCommand, PolicyCommand, ScanCommand};
use crate::error::CliError;
use crate::output::Report;

/// The command's name in `--json` output.
pub(crate) const fn name(command: &Command) -> &'static str {
    match command {
        Command::Info => "info",
        Command::Keygen(_) => "keygen",
        Command::Sign(_) => "sign",
        Command::Verify(_) => "verify",
        Command::Kem(KemCommand::Encapsulate(_)) => "kem encapsulate",
        Command::Kem(KemCommand::Decapsulate(_)) => "kem decapsulate",
        Command::Jwt(JwtCommand::Sign(_)) => "jwt sign",
        Command::Jwt(JwtCommand::Verify(_)) => "jwt verify",
        Command::Jwt(JwtCommand::Inspect(_)) => "jwt inspect",
        Command::Jwk(JwkCommand::Thumbprint(_)) => "jwk thumbprint",
        Command::Jwk(JwkCommand::Public(_)) => "jwk public",
        Command::Policy(PolicyCommand::List) => "policy list",
        Command::Policy(PolicyCommand::Show(_)) => "policy show",
        Command::Policy(PolicyCommand::Check(_)) => "policy check",
        Command::Doctor(_) => "doctor",
        Command::Scan(ScanCommand::Code(_)) => "scan code",
        Command::Scan(ScanCommand::Tls(_)) => "scan tls",
    }
}

/// Runs a command.
pub(crate) fn run(command: Command, json: bool) -> Result<Report, CliError> {
    match command {
        Command::Info => info::run(),
        Command::Keygen(args) => keygen::run(&args, json),
        Command::Sign(args) => sign::sign(&args, json),
        Command::Verify(args) => sign::verify(&args),
        Command::Kem(KemCommand::Encapsulate(args)) => kem::encapsulate(&args, json),
        Command::Kem(KemCommand::Decapsulate(args)) => kem::decapsulate(&args, json),
        Command::Jwt(JwtCommand::Sign(args)) => jwt::sign(&args, json),
        Command::Jwt(JwtCommand::Verify(args)) => jwt::verify(&args),
        Command::Jwt(JwtCommand::Inspect(args)) => jwt::inspect(&args),
        Command::Jwk(JwkCommand::Thumbprint(args)) => jwk::thumbprint(&args),
        Command::Jwk(JwkCommand::Public(args)) => jwk::public(&args, json),
        Command::Policy(PolicyCommand::List) => policy::list(),
        Command::Policy(PolicyCommand::Show(args)) => policy::show(&args),
        Command::Policy(PolicyCommand::Check(args)) => policy::check(&args),
        Command::Doctor(args) => doctor::run(&args),
        Command::Scan(ScanCommand::Code(args)) => scan::code(&args, json),
        Command::Scan(ScanCommand::Tls(args)) => scan::tls(&args, json),
    }
}

/// Loads a built-in profile, or a usage error that lists the names.
pub(crate) fn profile(name: &str) -> Result<latticegate_policy::Profile, CliError> {
    latticegate_policy::builtin(name).map_err(|_| {
        CliError::usage(format!("there is no built-in profile named {name:?}")).hint(format!(
            "the built-in profiles are {}; `latticegate policy list` describes them",
            latticegate_policy::BUILTIN_NAMES.join(", ")
        ))
    })
}
