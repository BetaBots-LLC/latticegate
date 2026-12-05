//! `latticegate-interop`: runs the differential tests and prints the matrix.
//!
//! ```text
//! latticegate-interop rust [--only SUITE] [--case N] [--out FILE]
//! latticegate-interop emit --out FILE
//! latticegate-interop check --input FILE --out FILE
//! latticegate-interop matrix FILE...
//! latticegate-interop versions
//! ```
//!
//! Exit status: 0 when every comparison agreed, 1 on any disagreement, 2 on
//! a usage or I/O error. `scripts/interop.sh` runs all of it.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

use latticegate_interop::report::Report;
use latticegate_interop::stream::{Cases, scale};
use latticegate_interop::{accumulated, exchange, mldsa, mlkem, wycheproof};

/// Default ML-KEM cases per parameter set (times `LATTICEGATE_INTEROP_SCALE`).
const KEM_CASES: u64 = 5000;
/// Default ML-DSA cases per parameter set (times `LATTICEGATE_INTEROP_SCALE`).
const DSA_CASES: u64 = 1000;
/// Default ML-KEM cases per parameter set in the file exchange.
const EXCHANGE_KEM_CASES: u64 = 200;
/// Default ML-DSA cases per parameter set in the file exchange.
const EXCHANGE_DSA_CASES: u64 = 100;

const VERSIONS: &str = "\
Implementations compared with latticegate-mlkem and latticegate-mldsa (exact versions, Cargo.lock):
  RustCrypto ml-kem 0.3.4, RustCrypto ml-dsa 0.1.2
  libcrux-ml-kem 0.0.12, libcrux-ml-dsa 0.0.12 (Cryspen; portable code, no SIMD features)
  fips203 0.5.0, fips204 0.5.0 (integritychain)
  aws-lc-rs 1.19.0 with aws-lc-sys 0.47.0 (AWS-LC; ML-KEM from mlkem-native, ML-DSA from mldsa-native)
  Go standard library crypto/mlkem (version printed by interop/go)
  Node.js node:crypto (versions of Node and OpenSSL printed by interop/node)
Input streams: SHAKE256 from RustCrypto sha3 0.10.9.
HashML-DSA pre-hash table of the harness: RustCrypto sha2 0.10.9 and sha3 0.10.9.
Wycheproof ML-DSA verify vectors: vectors/wycheproof (commit pinned in vectors/README.md).";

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
                "usage: latticegate-interop rust [--only SUITE] [--case N] [--out FILE] | emit --out FILE | check --input FILE --out FILE | matrix FILE... | versions"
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
            let mut report = Report::new();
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
                if std::env::var("LATTICEGATE_INTEROP_ACCUMULATED_MILLION").is_ok_and(|v| v == "1")
                {
                    counts.push(1_000_000);
                }
                let started = std::time::Instant::now();
                accumulated::run(&mut report, &counts);
                eprintln!("accumulated: {counts:?} in {:.1?}", started.elapsed());
            }
            let json = report.to_json().map_err(|error| error.to_string())?;
            write(option(rest, "--out"), &json)?;
            Ok(finish(&report))
        }
        "emit" => {
            let out = option(rest, "--out").ok_or("emit needs --out FILE")?;
            let cases = exchange::emit(EXCHANGE_KEM_CASES * scale(), EXCHANGE_DSA_CASES * scale());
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
        "versions" => {
            println!("{VERSIONS}");
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command {other:?}")),
    }
}
