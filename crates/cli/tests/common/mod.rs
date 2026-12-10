//! Runs the built `latticegate` binary end to end.

#![allow(dead_code, unreachable_pub)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

/// The outcome of one run.
#[derive(Debug)]
pub struct Run {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl Run {
    pub fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Parses standard output as the one JSON object `--json` promises.
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "stdout is not one JSON value ({e}):\n{}\nstderr:\n{}",
                self.out(),
                self.stderr
            )
        })
    }

    #[track_caller]
    pub fn expect(&self, code: i32) -> &Self {
        assert_eq!(
            self.code,
            code,
            "expected exit {code}, got {}\nstdout:\n{}\nstderr:\n{}",
            self.code,
            self.out(),
            self.stderr
        );
        assert!(!self.stderr.contains("panicked"), "panic: {}", self.stderr);
        self
    }
}

/// A scratch directory with helpers to run the tool inside it.
pub struct Dir {
    pub temp: tempfile::TempDir,
}

impl Dir {
    pub fn new() -> Self {
        Self {
            temp: tempfile::tempdir().expect("temporary directory"),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    pub fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, contents).expect("write test file");
        path
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path(name)).expect("read test file")
    }

    pub fn read_string(&self, name: &str) -> String {
        String::from_utf8(self.read(name)).expect("utf-8")
    }

    pub fn run(&self, args: &[&str]) -> Run {
        self.run_with(args, None, &[])
    }

    pub fn run_stdin(&self, args: &[&str], stdin: &[u8]) -> Run {
        self.run_with(args, Some(stdin), &[])
    }

    pub fn run_with(&self, args: &[&str], stdin: Option<&[u8]>, env: &[(&str, &str)]) -> Run {
        run_in(self.temp.path(), args, stdin, env)
    }
}

pub fn run_in(dir: &Path, args: &[&str], stdin: Option<&[u8]>, env: &[(&str, &str)]) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_latticegate"));
    command
        .args(args)
        .current_dir(dir)
        .env_remove("LATTICEGATE_ASSUME_TTY")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("run latticegate");
    if let Some(input) = stdin {
        let mut pipe = child.stdin.take().expect("stdin");
        // The tool may exit before reading everything (for example on a
        // usage error); a broken pipe is fine.
        let _ = pipe.write_all(input);
    }
    let output = child.wait_with_output().expect("wait for latticegate");
    Run {
        code: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The workspace's `crates/` directory, for test data of sibling crates.
pub fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .to_path_buf()
}

/// A small deterministic generator for randomized tests (xorshift64*).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

/// Whether the tool under test is built with the AWS-LC backend (the
/// `aws-lc` feature, decision record 0016).
pub const AWS_LC: bool = cfg!(feature = "aws-lc");

/// Writes an ML-KEM private key `name` (PEM) and its public key
/// (`<stem>.pub.pem`) into `dir`: with `keygen` under the first-party
/// backend. Under `aws-lc`, which cannot generate ML-KEM keys, it checks
/// that `keygen` refuses with `not-supported-by-backend`, and writes the
/// RFC 9935 (Appendix C) example key of `alg` in expanded form instead,
/// which the AWS-LC backend imports.
pub fn kem_keygen(dir: &Dir, alg: &str, name: &str) {
    if !AWS_LC {
        dir.run(&["keygen", "--alg", alg, "--out", name]).expect(0);
        return;
    }
    let run = dir.run(&["--json", "keygen", "--alg", alg, "--out", name]);
    run.expect(2);
    assert_eq!(run.json()["error"]["code"], "not-supported-by-backend");
    let index = match alg {
        "ML-KEM-512" => 1,
        "ML-KEM-768" => 2,
        "ML-KEM-1024" => 3,
        other => panic!("{other}"),
    };
    let data = crates_dir().join("latticegate/tests/data/rfc9935");
    let private =
        std::fs::read(data.join(format!("rfc9935-C_1_{index}_2-1-private-key.pem"))).unwrap();
    let public = std::fs::read(data.join(format!("rfc9935-C_2-{index}-public-key.pem"))).unwrap();
    dir.write(name, private);
    let stem = name.strip_suffix(".pem").expect("a .pem name");
    dir.write(&format!("{stem}.pub.pem"), public);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
