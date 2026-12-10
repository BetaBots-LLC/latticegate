//! `latticegate scan tls` against TLS servers on loopback (decision record
//! 0020). The servers are tools/tls-test-servers: rustls with AWS-LC, in a
//! package of its own so that AWS-LC never reaches the tested binary, which
//! is the tool as it ships. Every handshake is also an interoperability
//! test of the tool's provider and of the first-party ML-KEM in its hybrid
//! groups. Certificates and keys are made at run time; none is stored in
//! the repository. No test touches the network.

#![cfg(feature = "scan-tls")]

mod common;
#[path = "common/cyclonedx.rs"]
mod cyclonedx;

use std::io::{BufRead as _, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use common::Dir;
use serde_json::Value;

/// Builds tools/tls-test-servers once (its own lockfile, its own target
/// directory) and returns the binary.
fn servers_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let manifest =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/tls-test-servers/Cargo.toml");
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tls-test-servers");
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--locked", "--manifest-path"])
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target)
            .env_remove("CARGO_TARGET_DIR")
            .status()
            .expect("run cargo for tools/tls-test-servers");
        assert!(status.success(), "tools/tls-test-servers did not build");
        target
            .join("debug")
            .join(format!("tls-test-servers{}", std::env::consts::EXE_SUFFIX))
    })
}

/// A running scenario: its address and its CA file; stopped when dropped.
struct Server {
    child: Child,
    address: String,
    ca: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn serve(dir: &Dir, scenario: &str) -> Server {
    let mut child = Command::new(servers_binary())
        .args(["serve", scenario, "--dir"])
        .arg(dir.temp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start a test server");
    let stdout = child.stdout.take().expect("stdout");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("listening line");
    let address = line
        .trim()
        .strip_prefix("listening ")
        .unwrap_or_else(|| panic!("unexpected {line:?}"))
        .to_owned();
    Server {
        child,
        address,
        ca: dir.path("ca.pem"),
    }
}

fn scan(dir: &Dir, server: &Server, extra: &[&str]) -> (i32, Value) {
    let mut args = vec![
        "scan",
        "tls",
        server.address.as_str(),
        "--json",
        "--timeout",
        "5",
    ];
    args.extend_from_slice(extra);
    let run = dir.run(&args);
    assert!(!run.stderr.contains("panicked"), "{}", run.stderr);
    (run.code, run.json())
}

fn trusted_scan(dir: &Dir, server: &Server, extra: &[&str]) -> (i32, Value) {
    let ca = server.ca.to_str().unwrap().to_owned();
    let mut args = vec!["--ca", ca.as_str(), "--server-name", "localhost"];
    args.extend_from_slice(extra);
    scan(dir, server, &args)
}

fn kinds(report: &Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["kind"].as_str().unwrap().to_owned())
        .collect()
}

/// The documented members of `scan tls` (README, "JSON output").
const MEMBERS: [&str; 20] = [
    "schema",
    "command",
    "ok",
    "exit_code",
    "warnings",
    "target",
    "addresses",
    "address",
    "server_name",
    "profile",
    "date",
    "handshakes",
    "protocol",
    "key_exchange",
    "signature",
    "certificate",
    "chain",
    "findings",
    "cbom",
    "note",
];

#[test]
fn classical_group_only() {
    let dir = Dir::new();
    let server = serve(&dir, "classical");
    let (code, report) = scan(&dir, &server, &[]);
    assert_eq!(code, 1, "{report:#}");
    let keys: std::collections::BTreeSet<&str> = report
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, MEMBERS.into_iter().collect(), "members of scan tls");
    let kx = &report["key_exchange"];
    assert_eq!(kx["group"], "x25519");
    assert_eq!(kx["post_quantum_chosen"], false);
    // The post-quantum groups alone get a handshake_failure alert.
    assert_eq!(kx["post_quantum_supported"], false);
    assert_eq!(kx["hello_retry_request"], false);
    let handshakes = report["handshakes"].as_array().unwrap();
    assert_eq!(handshakes.len(), 2);
    assert_eq!(handshakes[1]["error"]["alert"], "HandshakeFailure");
    assert_eq!(report["signature"]["scheme"], "ecdsa_secp256r1_sha256");
    assert_eq!(report["signature"]["verified"], true);
    let cert = &report["certificate"];
    assert_eq!(cert["public_key"], "EC P-256");
    assert_eq!(cert["subject"], "CN=localhost");
    assert_eq!(cert["trusted"], false);
    // Both presented certificates are judged.
    assert_eq!(report["chain"].as_array().unwrap().len(), 2);
    assert_eq!(report["chain"][0]["signature_verified"], true);
    assert_eq!(
        report["chain"][1]["signature_verification"],
        "self-signed: verified with its own key"
    );
    assert_eq!(
        kinds(&report),
        ["key-exchange", "signature", "certificate", "certificate"]
    );
    let (_, trusted) = trusted_scan(&dir, &server, &[]);
    assert_eq!(trusted["certificate"]["trusted"], true, "{trusted:#}");
    let ca = server.ca.to_str().unwrap();
    let (code, wrong) = scan(&dir, &server, &["--ca", ca, "--server-name", "other.test"]);
    assert_eq!(code, 1);
    assert_eq!(wrong["certificate"]["trusted"], false);
    assert!(
        wrong["certificate"]["trust"]
            .as_str()
            .unwrap()
            .contains("not valid for the name other.test")
    );
    let run = dir.run(&["scan", "tls", &server.address, "--timeout", "5"]);
    let text = run.out();
    assert!(
        text.contains("key exchange:  x25519 (classical, quantum-vulnerable)"),
        "{text}"
    );
    assert!(text.contains("the endpoint negotiates none"), "{text}");
    assert!(
        text.contains("not evidence that nothing is there"),
        "{text}"
    );
}

#[test]
fn hybrid_offered_and_chosen() {
    let dir = Dir::new();
    let server = serve(&dir, "hybrid");
    let (code, report) = scan(&dir, &server, &["--cbom", "tls.cdx.json"]);
    assert_eq!(code, 1, "{report:#}");
    let kx = &report["key_exchange"];
    assert_eq!(kx["group"], "X25519MLKEM768");
    assert_eq!(kx["quantum"], "hybrid");
    assert_eq!(kx["post_quantum_chosen"], true);
    assert_eq!(report["handshakes"].as_array().unwrap().len(), 1);
    assert_eq!(kinds(&report), ["signature", "certificate", "certificate"]);
    let document: Value = serde_json::from_slice(&dir.read("tls.cdx.json")).unwrap();
    cyclonedx::assert_valid(&document);
    let protocol = document["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .expect("a protocol component");
    let suite = &protocol["cryptoProperties"]["protocolProperties"]["cipherSuites"][0];
    assert_eq!(suite["tlsGroups"][0], "X25519MLKEM768");
    assert_eq!(suite["tlsSignatureSchemes"][0], "ecdsa_secp256r1_sha256");
}

#[test]
fn hybrid_offered_but_classical_chosen() {
    let dir = Dir::new();
    let server = serve(&dir, "prefer-classical");
    let (code, report) = scan(&dir, &server, &[]);
    assert_eq!(code, 1, "{report:#}");
    let kx = &report["key_exchange"];
    assert_eq!(kx["group"], "x25519");
    assert_eq!(kx["post_quantum_supported"], true);
    assert_eq!(report["handshakes"][1]["group"], "X25519MLKEM768");
    // The second handshake went to the address the first one used.
    assert_eq!(report["address"], server.address);
    let run = dir.run(&["scan", "tls", &server.address, "--timeout", "5"]);
    assert!(run.out().contains("the endpoint prefers a classical group"));
}

#[test]
fn rsa_certificate() {
    let dir = Dir::new();
    let server = serve(&dir, "rsa");
    let (code, report) = trusted_scan(&dir, &server, &[]);
    assert_eq!(code, 1, "{report:#}");
    assert_eq!(report["signature"]["scheme"], "rsa_pss_rsae_sha512");
    assert_eq!(report["signature"]["judged_as"], "PS512");
    assert_eq!(report["signature"]["verified"], true);
    assert_eq!(report["certificate"]["public_key"], "RSA 2048");
    assert_eq!(
        report["certificate"]["signature_algorithm"],
        "sha256WithRSAEncryption"
    );
    assert_eq!(report["certificate"]["trusted"], true);
}

#[test]
fn ecdsa_p384_certificate_and_secp384r1_hybrid() {
    let dir = Dir::new();
    let server = serve(&dir, "p384-secp384r1mlkem1024");
    let (code, report) = trusted_scan(&dir, &server, &[]);
    assert_eq!(code, 1, "{report:#}");
    assert_eq!(report["key_exchange"]["group"], "SecP384r1MLKEM1024");
    assert_eq!(report["key_exchange"]["hello_retry_request"], true);
    assert_eq!(report["signature"]["scheme"], "ecdsa_secp384r1_sha384");
    assert_eq!(report["signature"]["verified"], true);
    assert_eq!(report["certificate"]["public_key"], "EC P-384");
    assert_eq!(report["certificate"]["trusted"], true);
}

#[test]
fn other_post_quantum_groups_interoperate() {
    for (scenario, name) in [
        ("secp256r1mlkem768", "SecP256r1MLKEM768"),
        ("mlkem768", "MLKEM768"),
        ("mlkem1024", "MLKEM1024"),
    ] {
        let dir = Dir::new();
        let server = serve(&dir, scenario);
        let (code, report) = scan(&dir, &server, &[]);
        assert_eq!(code, 1, "{report:#}");
        assert_eq!(report["key_exchange"]["group"], name, "{report:#}");
        assert_eq!(report["signature"]["scheme"], "ed25519");
        assert_eq!(report["signature"]["verified"], true);
    }
}

#[test]
fn post_quantum_endpoint_has_no_findings() {
    let dir = Dir::new();
    let server = serve(&dir, "mldsa");
    let (code, report) = trusted_scan(&dir, &server, &["--cbom", "pq.cdx.json"]);
    assert_eq!(code, 0, "{report:#}");
    assert_eq!(report["signature"]["scheme"], "mldsa65");
    assert_eq!(report["signature"]["verified"], true);
    assert_eq!(report["certificate"]["public_key"], "ML-DSA-65");
    assert_eq!(report["certificate"]["trusted"], true);
    assert_eq!(report["chain"][0]["signature_verified"], true);
    assert!(report["findings"].as_array().unwrap().is_empty());
    cyclonedx::assert_valid(&serde_json::from_slice(&dir.read("pq.cdx.json")).unwrap());
}

#[test]
fn every_certificate_of_the_chain_is_judged() {
    // An ML-DSA leaf under an ML-DSA intermediate that an RSA root signed:
    // the intermediate's signature is classical.
    let dir = Dir::new();
    let server = serve(&dir, "rsa-root-mldsa-leaf");
    let (code, report) = trusted_scan(&dir, &server, &[]);
    assert_eq!(code, 1, "{report:#}");
    assert_eq!(report["chain"][0]["quantum"], "post-quantum");
    assert_eq!(
        report["chain"][1]["signature_algorithm"],
        "sha256WithRSAEncryption"
    );
    assert_eq!(
        report["chain"][1]["signature_verification"],
        "verified through a trust anchor"
    );
    assert_eq!(kinds(&report), ["certificate"]);
}

#[test]
fn an_unverified_handshake_signature_is_never_clean() {
    let dir = Dir::new();
    let server = serve(&dir, "bad-signature");
    let (code, report) = trusted_scan(&dir, &server, &[]);
    assert_eq!(code, 3, "{report:#}");
    assert_eq!(report["signature"]["verified"], false);
    // No trust statement for a key the endpoint did not prove it holds.
    assert!(report["certificate"]["trusted"].is_null());
    assert!(
        report["certificate"]["trust"]
            .as_str()
            .unwrap()
            .starts_with("not evaluated")
    );
    let run = dir.run(&[
        "scan",
        "tls",
        &server.address,
        "--timeout",
        "5",
        "--ca",
        server.ca.to_str().unwrap(),
        "--server-name",
        "localhost",
    ]);
    assert_eq!(run.code, 3);
    assert!(run.out().contains("COULD NOT VERIFY"), "{}", run.out());
    assert!(
        !run.out().contains("trusted for localhost"),
        "{}",
        run.out()
    );
    assert!(
        !run.out().contains("No classical algorithm"),
        "{}",
        run.out()
    );
}

#[test]
fn tls12_only_server() {
    for (scenario, key) in [("tls12-ecdsa", "EC P-256"), ("tls12-rsa", "RSA 2048")] {
        let dir = Dir::new();
        let server = serve(&dir, scenario);
        let (code, report) = trusted_scan(&dir, &server, &["--cbom", "t.cdx.json"]);
        assert_eq!(code, 1, "{report:#}");
        assert_eq!(report["protocol"]["version"], "TLS 1.2");
        assert_eq!(report["protocol"]["judgement"]["decision"], "denied");
        assert_eq!(report["handshakes"].as_array().unwrap().len(), 1);
        assert!(report["key_exchange"]["post_quantum_supported"].is_null());
        assert_eq!(report["signature"]["verified"], true, "{report:#}");
        assert_eq!(report["certificate"]["public_key"], key);
        cyclonedx::assert_valid(&serde_json::from_slice(&dir.read("t.cdx.json")).unwrap());
    }
    let dir = Dir::new();
    let server = serve(&dir, "both-versions");
    let (_, report) = scan(
        &dir,
        &server,
        &["--profile", "compat", "--date", "2026-12-09"],
    );
    assert_eq!(report["protocol"]["version"], "TLS 1.3");
    assert_eq!(
        report["key_exchange"]["judgement"]["deprecated_after"],
        "2030-12-31"
    );
}

#[test]
fn hostile_names_are_escaped() {
    let dir = Dir::new();
    let server = serve(&dir, "control-names");
    let (_, report) = scan(&dir, &server, &[]);
    // RFC 4514: the comma is escaped, so the name stays one attribute; the
    // control and bidirectional characters are hex pairs.
    let subject = report["certificate"]["subject"].as_str().unwrap();
    assert_eq!(
        subject,
        "CN=\\1B[2K\\E2\\80\\AEevil\\, O\\=Google Trust Services"
    );
    let run = dir.run(&["scan", "tls", &server.address, "--timeout", "5"]);
    assert!(
        !run.stdout.contains(&0x1b),
        "an escape character reached the terminal"
    );
    assert!(!run.out().contains('\u{202E}'));
}

#[test]
fn could_not_scan() {
    for (scenario, code, timeout) in [
        ("stall", "timeout", "1"),
        ("close", "connection-closed", "5"),
        ("http", "not-tls", "5"),
        ("drip", "timeout", "2"),
        ("oversized-chain", "tls-handshake-failed", "5"),
    ] {
        let dir = Dir::new();
        let server = serve(&dir, scenario);
        let started = Instant::now();
        let run = dir.run(&[
            "scan",
            "tls",
            &server.address,
            "--json",
            "--timeout",
            timeout,
        ]);
        run.expect(3);
        let json = run.json();
        assert_eq!(json["error"]["code"], code, "{scenario}: {json:#}");
        // The deadline bounds the whole handshake, a slow drip included.
        assert!(started.elapsed() < Duration::from_secs(10), "{scenario}");
    }
    let dir = Dir::new();
    let server = serve(&dir, "http");
    let run = dir.run(&["scan", "tls", &server.address, "--timeout", "2"]);
    assert!(run.stderr.contains("HTTP/1.1 400"), "{}", run.stderr);
    // Nothing listening. Windows retries a refused loopback connection for
    // about two seconds before it reports it: the timeout leaves room.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let run = dir.run(&[
        "scan",
        "tls",
        &closed.to_string(),
        "--json",
        "--timeout",
        "10",
    ]);
    run.expect(3);
    assert_eq!(run.json()["error"]["code"], "connection-failed");
    for bad in ["https://example.com/", "localhost:0", "[::1"] {
        dir.run(&["scan", "tls", bad, "--json"]).expect(2);
    }
}

#[test]
fn cbom_is_not_overwritten() {
    let dir = Dir::new();
    dir.write("existing.json", b"{}");
    let run = dir.run(&[
        "scan",
        "tls",
        "127.0.0.1:9",
        "--cbom",
        "existing.json",
        "--json",
    ]);
    run.expect(4);
    assert_eq!(run.json()["error"]["code"], "file-exists");
    assert_eq!(dir.read("existing.json"), b"{}");
}
