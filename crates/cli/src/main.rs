//! `latticegate`: post-quantum keys, signatures, JSON Web Tokens, policy
//! profiles, token size checks and scans for classical cryptography from
//! the command line.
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
//! | 1 | A negative answer: the signature or token is invalid, the policy denies the algorithm, the token exceeds a limit, or `scan` found a classical algorithm in use. |
//! | 2 | The command line is wrong. |
//! | 3 | An input could not be read or is malformed (missing file, corrupt key, invalid JSON, key of the wrong algorithm), or `scan` could not scan. |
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
mod scan;
mod terminal;
mod time;

use std::process::ExitCode;

/// Stack of the thread that runs the command: 8 MiB, what the main thread
/// gets on Linux and macOS. Windows gives the main thread only 1 MiB, and
/// ML-DSA-87 key generation through this tool peaks at about 560 KiB in a
/// release build and above 1 MiB in an unoptimised one (measured on
/// aarch64-apple-darwin with Rust 1.96), so the command does not run on the
/// main thread. The size is a reservation: memory is committed as it is used.
const STACK_SIZE: usize = 8 << 20;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let worker = std::thread::Builder::new()
        .name("latticegate".to_owned())
        .stack_size(STACK_SIZE)
        .spawn({
            let args = args.clone();
            move || output::run(&args)
        });
    let code = match worker {
        // A panic has already been reported by the panic hook; continuing it
        // here ends the process as a panic on the main thread would.
        Ok(handle) => handle
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        // The operating system would not create a thread: run here, on the
        // main thread's stack, rather than not at all.
        Err(_) => output::run(&args),
    };
    ExitCode::from(code)
}
