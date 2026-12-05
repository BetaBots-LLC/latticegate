//! `latticegate`: post-quantum keys, signatures, JSON Web Tokens, policy
//! profiles and token size checks from the command line.
//!
//! Run `latticegate --help` for the commands, and `latticegate <command>
//! --help` for the full description of each. The crate's README has a
//! five-minute tour.
//!
//! > **Status: experimental — unaudited.** The cryptography underneath
//! > (`latticegate-mldsa`, `latticegate-mlkem`) implements FIPS 204 and
//! > FIPS 203 and is tested against the NIST ACVP, Wycheproof and C2SP CCTV
//! > vectors. It has not been independently audited and is not a FIPS 140-3
//! > validated module.
//!
//! # Exit status
//!
//! | Code | Meaning |
//! | --- | --- |
//! | 0 | Success: the key was written, the signature or token is valid, the algorithm is allowed, the token fits. |
//! | 1 | A negative answer: the signature or token is invalid, the policy denies the algorithm, or the token exceeds a limit. |
//! | 2 | The command line is wrong. |
//! | 3 | An input could not be read or is malformed (missing file, corrupt key, invalid JSON, key of the wrong algorithm). |
//! | 4 | Refused for safety: secret output to a terminal, or overwriting an existing file, without the flag that allows it. |
//! | 5 | The operating system failed us: the random source, or writing an output file. |

mod cli;
mod cmd;
mod encoding;
mod error;
mod files;
#[cfg(test)]
mod fuzz;
mod json;
mod keys;
mod output;
mod time;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let code = output::run(&args);
    ExitCode::from(code)
}
