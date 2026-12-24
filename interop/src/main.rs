//! `latticegate-interop`: runs the differential tests and prints the matrix.
//!
//! ```text
//! latticegate-interop rust [--only SUITE] [--case N] [--out FILE]
//! latticegate-interop emit --out FILE
//! latticegate-interop check --input FILE --out FILE
//! latticegate-interop matrix FILE...
//! latticegate-interop backend [--out FILE]
//! latticegate-interop tokens emit FILE [N] | tokens check FILE RESULTS
//! latticegate-interop versions
//! ```
//!
//! Exit status: 0 when every comparison agreed, 1 on any disagreement, 2 on
//! a usage or I/O error. `scripts/interop.sh` runs all of it.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

use latticegate_interop::report::Report;
use latticegate_interop::stream::{Cases, scale};
use latticegate_interop::{
    accumulated, backend, exchange, mldsa, mlkem, slhdsa, tokens, wycheproof,
};

/// Default ML-KEM cases per parameter set (times `LATTICEGATE_INTEROP_SCALE`).
const KEM_CASES: u64 = 5000;
/// Default ML-DSA cases per parameter set (times `LATTICEGATE_INTEROP_SCALE`).
const DSA_CASES: u64 = 1000;
/// Default ML-KEM cases per parameter set in the file exchange.
const EXCHANGE_KEM_CASES: u64 = 200;
/// Default ML-DSA cases per parameter set in the file exchange.
const EXCHANGE_DSA_CASES: u64 = 100;
/// Default SLH-DSA cases per "f" (fast) parameter set (times
/// `LATTICEGATE_INTEROP_SCALE`). Every case signs 18 times (latticegate 5,
/// RustCrypto 7, fips205 6).
const SLH_F_CASES: u64 = 40;
/// Default SLH-DSA cases per "s" (small, slow) parameter set: a signature
/// takes about a second there, so a case takes 15 to 25 seconds.
const SLH_S_CASES: u64 = 4;
/// Default SLH-DSA cases per "f" parameter set in the file exchange.
const EXCHANGE_SLH_F_CASES: u64 = 8;
/// Default SLH-DSA cases per "s" parameter set in the file exchange.
const EXCHANGE_SLH_S_CASES: u64 = 2;
/// Default cases per parameter set of the `backend` step (times
/// `LATTICEGATE_INTEROP_SCALE`): the `latticegate` API with its backend.
const BACKEND_CASES: u64 = 200;
/// Stack of the thread that coordinates the SLH-DSA suites (it runs them
/// itself if no worker thread can be started).
const SLH_STACK: usize = 32 << 20;

const VERSIONS: &str = "\
Implementations compared with latticegate-mlkem, latticegate-mldsa and latticegate-slhdsa (exact versions, Cargo.lock):
  RustCrypto ml-kem 0.3.5, RustCrypto ml-dsa 0.1.3, RustCrypto slh-dsa 0.2.0
  libcrux-ml-kem 0.0.12, libcrux-ml-dsa 0.0.12 (Cryspen; portable code, no SIMD features)
  fips203 0.5.0, fips204 0.5.2, fips205 0.5.0 (integritychain)
  aws-lc-rs 1.20.0 with aws-lc-sys 0.48.0 (AWS-LC; ML-KEM from mlkem-native, ML-DSA from mldsa-native)
  Go standard library crypto/mlkem and Cloudflare circl sign/slhdsa (versions printed by interop/go; circl pinned in interop/go/go.mod)
  Node.js node:crypto (versions of Node and OpenSSL printed by interop/node)
Input streams: SHAKE256 from RustCrypto shake 0.1.0.
HashML-DSA and HashSLH-DSA pre-hash table of the harness: RustCrypto sha2 0.11.0, sha3 0.12.0 and shake 0.1.0.
Wycheproof ML-DSA verify vectors: vectors/wycheproof (commit pinned in vectors/README.md).
The `backend` step: the public API of the latticegate crate, with the backend this binary was built with (feature backend-aws-lc: AWS-LC through aws-lc-rs).";

type Suite = (&'static str, fn(&mut Report, &Cases), u64);

fn suites() -> [Suite; 6] {
    [
        ("mlkem512", mlkem::run_mlkem512, KEM_CASES),
        ("mlkem768", mlkem::run_mlkem768, KEM_CASES),
        ("mlkem1024", mlkem::run_mlkem1024, KEM_CASES),
        ("mldsa44", mldsa::run_mldsa44, DSA_CASES),
        ("mldsa65", mldsa::run_mldsa65, DSA_CASES),
        ("mldsa87", mldsa::run_mldsa87, DSA_CASES),
    ]
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("latticegate-interop: {error}");
            eprintln!(
                "usage: latticegate-interop rust [--only SUITE] [--case N] [--out FILE] | emit --out FILE | check --input FILE --out FILE | matrix FILE... | backend [--out FILE] | tokens emit FILE [N] | tokens check FILE RESULTS | versions"
            );
            ExitCode::from(2)
        }
    }
}

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn write(path: Option<&str>, text: &str) -> Result<(), String> {
    if let Some(path) = path {
        std::fs::write(path, text).map_err(|error| format!("cannot write {path}: {error}"))?;
    }
    Ok(())
}

fn finish(report: &Report) -> ExitCode {
    print!("{}", report.render_matrix());
    if report.disagreements() > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// `tokens emit FILE [N]` and `tokens check FILE OUT`: latticegate-jose's
/// side of the token interop with the Go module and the npm package
/// (`src/tokens.rs`).
fn tokens_command(args: &[String]) -> Result<ExitCode, String> {
    match args {
        [command, out, rest @ ..] if command == "emit" && rest.len() <= 1 => {
            let n = match rest.first() {
                Some(n) => n
                    .parse::<usize>()
                    .map_err(|_| format!("tokens emit: {n} is not a number"))?,
                None => 4,
            };
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
                .to_le_bytes();
            let json = tokens::emit(n, &nonce)?;
            write(Some(out), &json)?;
            Ok(ExitCode::SUCCESS)
        }
        [command, input, out] if command == "check" => {
            let text = std::fs::read_to_string(input)
                .map_err(|error| format!("cannot read {input}: {error}"))?;
            let checked = tokens::check(&text).map_err(|error| format!("{input}: {error}"))?;
            write(Some(out), &checked.json)?;
            for line in &checked.lines {
                println!("{line}");
            }
            Ok(if checked.agreed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        _ => Err("usage: tokens emit FILE [N] | tokens check FILE RESULTS".to_owned()),
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let command = args.first().map(String::as_str).unwrap_or("");
    let rest = args.get(1..).unwrap_or(&[]);
    match command {
        "rust" => {
            let only = option(rest, "--only");
            let single = match option(rest, "--case") {
                Some(n) => Some(
                    n.parse::<u64>()
                        .map_err(|_| format!("--case {n}: not a number"))?,
                ),
                None => None,
            };
            let slh_jobs: Vec<(&'static slhdsa::ParameterSet, Cases)> = slhdsa::PARAMETER_SETS
                .iter()
                .filter(|set| only.is_none_or(|only| set.suite.contains(only)))
                .map(|set| {
                    let base = if set.slow { SLH_S_CASES } else { SLH_F_CASES };
                    let cases = match single {
                        Some(i) => Cases::Single(i),
                        None => Cases::Count(base * scale()),
                    };
                    (set, cases)
                })
                .collect();
            let run_slh = || {
                let started = std::time::Instant::now();
                let mut slh_report = Report::new();
                slhdsa::run(&mut slh_report, &slh_jobs);
                let names: Vec<String> = slh_jobs
                    .iter()
                    .map(|(set, cases)| format!("{} {cases:?}", set.suite))
                    .collect();
                eprintln!(
                    "{} in {:.1?} (on a thread pool)",
                    names.join(", "),
                    started.elapsed()
                );
                slh_report
            };
            let mut report = Report::new();
            // The SLH-DSA suites run on their own threads while the ML-KEM
            // and ML-DSA suites run here, one after the other.
            std::thread::scope(|scope| -> Result<(), String> {
                let slh = if slh_jobs.is_empty() {
                    None
                } else {
                    Some(
                        std::thread::Builder::new()
                            .stack_size(SLH_STACK)
                            .spawn_scoped(scope, run_slh),
                    )
                };
                for (name, suite, base) in suites() {
                    if only.is_some_and(|only| !name.contains(only)) {
                        continue;
                    }
                    let cases = match single {
                        Some(i) => Cases::Single(i),
                        None => Cases::Count(base * scale()),
                    };
                    let started = std::time::Instant::now();
                    suite(&mut report, &cases);
                    eprintln!("{name}: {cases:?} in {:.1?}", started.elapsed());
                }
                if single.is_none() && only.is_none_or(|only| "wycheproof".contains(only)) {
                    let started = std::time::Instant::now();
                    wycheproof::run(&mut report)?;
                    eprintln!("wycheproof: in {:.1?}", started.elapsed());
                }
                if single.is_none() && only.is_none_or(|only| "accumulated".contains(only)) {
                    let mut counts = vec![100, 10_000];
                    if std::env::var("LATTICEGATE_INTEROP_ACCUMULATED_MILLION")
                        .is_ok_and(|v| v == "1")
                    {
                        counts.push(1_000_000);
                    }
                    let started = std::time::Instant::now();
                    accumulated::run(&mut report, &counts);
                    eprintln!("accumulated: {counts:?} in {:.1?}", started.elapsed());
                }
                match slh {
                    None => {}
                    Some(Ok(handle)) => match handle.join() {
                        Ok(slh_report) => report.merge(slh_report),
                        Err(panic) => std::panic::resume_unwind(panic),
                    },
                    // No thread could be started: run the suites here.
                    Some(Err(_)) => report.merge(run_slh()),
                }
                Ok(())
            })?;
            let json = report.to_json().map_err(|error| error.to_string())?;
            write(option(rest, "--out"), &json)?;
            Ok(finish(&report))
        }
        "emit" => {
            let out = option(rest, "--out").ok_or("emit needs --out FILE")?;
            let mut cases =
                exchange::emit(EXCHANGE_KEM_CASES * scale(), EXCHANGE_DSA_CASES * scale());
            cases.slhdsa = exchange::emit_slhdsa(
                EXCHANGE_SLH_F_CASES * scale(),
                EXCHANGE_SLH_S_CASES * scale(),
            );
            let json = cases.to_json().map_err(|error| error.to_string())?;
            write(Some(out), &json)?;
            Ok(ExitCode::SUCCESS)
        }
        "check" => {
            let input = option(rest, "--input").ok_or("check needs --input FILE")?;
            let text = std::fs::read_to_string(input)
                .map_err(|error| format!("cannot read {input}: {error}"))?;
            let cases = exchange::CaseFile::from_json(&text)
                .map_err(|error| format!("{input}: {error}"))?;
            let report = exchange::check(&cases, input);
            let json = report.to_json().map_err(|error| error.to_string())?;
            write(option(rest, "--out"), &json)?;
            Ok(finish(&report))
        }
        "matrix" => {
            if rest.is_empty() {
                return Err("matrix needs at least one results file".to_owned());
            }
            let mut report = Report::new();
            for path in rest {
                let text = std::fs::read_to_string(path)
                    .map_err(|error| format!("cannot read {path}: {error}"))?;
                report.merge(Report::from_json(&text).map_err(|error| format!("{path}: {error}"))?);
            }
            Ok(finish(&report))
        }
        "tokens" => tokens_command(rest),
        "backend" => {
            // The public API of `latticegate` with the backend of this build.
            let mut report = Report::new();
            let cases = Cases::Count(BACKEND_CASES * scale());
            let started = std::time::Instant::now();
            for run in [
                backend::run_mldsa44,
                backend::run_mldsa65,
                backend::run_mldsa87,
                backend::run_mlkem512,
                backend::run_mlkem768,
                backend::run_mlkem1024,
            ] {
                run(&mut report, &cases);
            }
            eprintln!(
                "backend ({}): {cases:?} per parameter set in {:.1?}",
                backend::backend_name(),
                started.elapsed()
            );
            let json = report.to_json().map_err(|error| error.to_string())?;
            write(option(rest, "--out"), &json)?;
            Ok(finish(&report))
        }
        "versions" => {
            println!("{VERSIONS}");
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command {other:?}")),
    }
}
