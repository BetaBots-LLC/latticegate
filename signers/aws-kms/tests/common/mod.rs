//! The local stand-in for AWS KMS (tools/kms-stand-in/kms-stand-in.mjs), run
//! with Node.js, and KMS clients of the real AWS SDK configured for it: an
//! endpoint override and dummy static credentials. Nothing leaves the machine.

#![allow(dead_code, unreachable_pub)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use aws_sdk_kms::config::{BehaviorVersion, Credentials, Region};

/// Runs a test's body with a limit of its own: a signature, a request or a
/// process that never ends fails the test after 120 seconds instead of
/// hanging the run.
pub async fn bounded<T>(body: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), body)
        .await
        .expect("the test did not finish within 120 s: something it awaited never ended")
}

/// The repository's root.
pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// A running stand-in; stopped when dropped.
pub struct StandIn {
    child: Child,
    pub endpoint: String,
    pub region: String,
    pub account: String,
}

impl StandIn {
    /// Starts the stand-in. Needs Node.js 20 or later and the built npm
    /// package (pnpm install && pnpm --filter latticegate build).
    pub fn start() -> Self {
        let script = root()
            .join("tools")
            .join("kms-stand-in")
            .join("kms-stand-in.mjs");
        let mut child = Command::new("node")
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("the KMS stand-in needs Node.js 20 or later on PATH");
        let stdout = child.stdout.take().expect("piped");
        // The first line, read on a thread of its own so that a stand-in that
        // never prints fails the test after 30 seconds instead of hanging it.
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let read = BufReader::new(stdout).read_line(&mut line).map(|_| line);
            let _ = sender.send(read);
        });
        let line = match receiver.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(line)) => line,
            failed => {
                let _ = child.kill();
                panic!("the KMS stand-in did not print its ready line within 30 s ({failed:?})");
            }
        };
        let ready: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|_| {
            panic!(
                "the KMS stand-in did not start ({line:?}); build the npm package first: \
                 pnpm install && pnpm --filter latticegate build"
            )
        });
        let field = |name: &str| ready[name].as_str().expect("a string").to_owned();
        Self {
            endpoint: field("endpoint"),
            region: field("region"),
            account: field("account"),
            child,
        }
    }

    /// A KMS client of the AWS SDK for the stand-in.
    pub fn client(&self) -> aws_sdk_kms::Client {
        self.client_with(3)
    }

    /// As [`client`](Self::client), with at most `attempts` attempts per call.
    pub fn client_with(&self, attempts: u32) -> aws_sdk_kms::Client {
        let config = aws_sdk_kms::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(self.region.clone()))
            .endpoint_url(&self.endpoint)
            .credentials_provider(Credentials::new(
                "AKIDSTANDIN",
                "stand-in-secret-not-a-credential",
                None,
                None,
                "kms-stand-in",
            ))
            .retry_config(
                aws_sdk_kms::config::retry::RetryConfig::standard().with_max_attempts(attempts),
            )
            .build();
        aws_sdk_kms::Client::from_conf(config)
    }

    /// The requests the stand-in has seen (operation, KeyId, MessageType,
    /// SigningAlgorithm and message length; never the messages).
    pub fn requests(&self) -> Vec<serde_json::Value> {
        let address = self.endpoint.trim_start_matches("http://");
        let mut stream = TcpStream::connect(address).expect("the stand-in answers");
        write!(
            stream,
            "GET /requests HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
        )
        .expect("a request");
        let mut text = String::new();
        stream.read_to_string(&mut text).expect("an answer");
        let (_, body) = text.split_once("\r\n\r\n").expect("headers and a body");
        serde_json::from_str(body).expect("JSON")
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
