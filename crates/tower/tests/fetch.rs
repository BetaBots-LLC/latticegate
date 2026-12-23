//! The built-in HTTPS client against in-process servers on 127.0.0.1:
//! plain HTTP on loopback, and TLS servers with a test-only certificate
//! authority (`tests/fixtures`, valid until 2126; `fixtures/regenerate.sh`
//! makes new ones) to see which key exchange is actually negotiated and
//! that certificates are checked against the host name.

#![cfg(feature = "fetch")]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Calls, Rejections, assert_status, bearer, issuer_key, jwks_json, send, valid_token};
use http::StatusCode;
use latticegate_tower::{
    AuthLayer, HttpsFetcher, JwksFetcher as _, KeySetError, Rejection, RemoteJwks,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const CA: &[u8] = include_bytes!("fixtures/test-ca.pem");
const CERT: &[u8] = include_bytes!("fixtures/test-localhost.pem");
const KEY: &[u8] = include_bytes!("fixtures/test-localhost.key");
/// Valid for the name `localhost` only, not for the address 127.0.0.1.
const NAME_ONLY_CERT: &[u8] = include_bytes!("fixtures/test-localhost-name-only.pem");
const NAME_ONLY_KEY: &[u8] = include_bytes!("fixtures/test-localhost-name-only.key");

/// What a test server does with each connection.
#[derive(Clone)]
enum Answer {
    /// Writes these bytes after reading the request head, then closes.
    Bytes(Vec<u8>),
    /// Reads the request and never answers.
    Hang,
    /// Sends a 200 head without a length, then body bytes in 64 KiB chunks
    /// for as long as the client reads, up to 8 MiB, then hangs.
    Endless,
}

fn http_ok(body: &str) -> Answer {
    Answer::Bytes(
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    body_bytes: AtomicUsize,
    requests: Mutex<Vec<String>>,
    groups: Mutex<Vec<String>>,
}

async fn serve_connection<S>(mut stream: S, answer: &Answer, seen: &Seen)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buffer[..n]),
        }
    }
    seen.requests
        .lock()
        .expect("lock")
        .push(String::from_utf8_lossy(&head).into_owned());
    match answer {
        Answer::Bytes(bytes) => {
            let _ = stream.write_all(bytes).await;
            let _ = stream.shutdown().await;
        }
        Answer::Hang => std::future::pending::<()>().await,
        Answer::Endless => {
            let head = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n";
            if stream.write_all(head).await.is_err() {
                return;
            }
            let chunk = vec![b' '; 64 * 1024];
            for _ in 0..128 {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
                seen.body_bytes.fetch_add(chunk.len(), Ordering::SeqCst);
            }
            std::future::pending::<()>().await;
        }
    }
}

/// A server on 127.0.0.1; with `tls`, it terminates TLS first and records
/// the negotiated key exchange group.
async fn server(answer: Answer, tls: Option<Arc<ServerConfig>>) -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let seen = Arc::new(Seen::default());
    let state = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            state.connections.fetch_add(1, Ordering::SeqCst);
            let (answer, state, tls) = (answer.clone(), state.clone(), tls.clone());
            tokio::spawn(async move {
                match tls {
                    None => serve_connection(tcp, &answer, &state).await,
                    Some(config) => {
                        let Ok(stream) = TlsAcceptor::from(config).accept(tcp).await else {
                            return;
                        };
                        let group = stream
                            .get_ref()
                            .1
                            .negotiated_key_exchange_group()
                            .map(|group| format!("{:?}", group.name()))
                            .unwrap_or_default();
                        state.groups.lock().expect("lock").push(group);
                        serve_connection(stream, &answer, &state).await;
                    }
                }
            });
        }
    });
    (address, seen)
}

fn tls_config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    tls_config_with((CERT, KEY), groups, versions)
}

fn tls_config_with(
    (cert, key): (&[u8], &[u8]),
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<_, _>>()
        .expect("certificate");
    let key = PrivateKeyDer::from_pem_slice(key).expect("key");
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server config"),
    )
}

fn layer_for(jwks: RemoteJwks, rejections: &Rejections) -> AuthLayer {
    common::remote_layer(jwks, rejections)
}

fn trusting_test_ca() -> HttpsFetcher {
    HttpsFetcher::with_root_certificates_pem(CA).expect("test CA")
}

fn unavailable(rejections: &Rejections) -> KeySetError {
    match rejections.last() {
        Rejection::KeysUnavailable { error, .. } => error,
        other => panic!("expected KeysUnavailable, got {other:?}"),
    }
}

#[test]
fn the_hybrid_is_offered_first() {
    let groups = trusting_test_ca().key_exchange_groups();
    assert_eq!(groups.first().map(String::as_str), Some("X25519MLKEM768"));
    assert_eq!(
        groups,
        ["X25519MLKEM768", "secp384r1", "X25519", "secp256r1"]
    );
}

#[tokio::test]
async fn a_loopback_http_jwk_set_is_fetched_and_used() {
    let (address, seen) = server(http_ok(&jwks_json(&[&issuer_key()])), None).await;
    let jwks = RemoteJwks::new(&format!("http://{address}/.well-known/jwks.json")).expect("build");
    let rejections = Rejections::default();
    let layer = layer_for(jwks, &rejections);
    let calls = Calls::default();
    for _ in 0..3 {
        assert_status(
            &send(&layer, &calls, bearer(&valid_token())).await,
            StatusCode::OK,
        );
    }
    assert_eq!(
        seen.connections.load(Ordering::SeqCst),
        1,
        "cached after one fetch"
    );
    let request = seen.requests.lock().expect("lock")[0].to_ascii_lowercase();
    assert!(
        request.starts_with("get /.well-known/jwks.json http/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains(&format!("host: {address}\r\n")),
        "{request}"
    );
    assert!(
        request.contains("accept: application/jwk-set+json"),
        "{request}"
    );
}

#[tokio::test]
async fn the_body_limit_holds_on_the_wire() {
    let big = "x".repeat(200_000);
    for answer in [
        http_ok(&big),
        // No content-length: the body runs until the server closes.
        Answer::Bytes(format!("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n{big}").into_bytes()),
    ] {
        let (address, _) = server(answer, None).await;
        let jwks = RemoteJwks::new(&format!("http://{address}/jwks")).expect("build");
        let rejections = Rejections::default();
        let response = send(
            &layer_for(jwks, &rejections),
            &Calls::default(),
            bearer(&valid_token()),
        )
        .await;
        assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
        assert!(matches!(
            unavailable(&rejections),
            KeySetError::BodyTooLarge { .. }
        ));
    }
}

#[tokio::test]
async fn a_redirect_from_the_server_is_not_followed() {
    let answer = Answer::Bytes(
        b"HTTP/1.1 302 Found\r\nlocation: http://evil.example/jwks\r\ncontent-length: 0\r\n\r\n"
            .to_vec(),
    );
    let (address, seen) = server(answer, None).await;
    let jwks = RemoteJwks::new(&format!("http://{address}/jwks")).expect("build");
    let rejections = Rejections::default();
    let response = send(
        &layer_for(jwks, &rejections),
        &Calls::default(),
        bearer(&valid_token()),
    )
    .await;
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(
        unavailable(&rejections),
        KeySetError::Redirect { .. }
    ));
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_server_that_never_answers_times_out() {
    let (address, _) = server(Answer::Hang, None).await;
    let jwks = RemoteJwks::builder(&format!("http://{address}/jwks"))
        .timeout(Duration::from_millis(300))
        .cooldown(Duration::from_secs(1))
        .build()
        .expect("build");
    let rejections = Rejections::default();
    let started = std::time::Instant::now();
    let response = send(
        &layer_for(jwks, &rejections),
        &Calls::default(),
        bearer(&valid_token()),
    )
    .await;
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(matches!(
        unavailable(&rejections),
        KeySetError::TimedOut { .. }
    ));
}

async fn https_fetch(
    config: Arc<ServerConfig>,
    fetcher: HttpsFetcher,
    host: &str,
) -> (StatusCode, Rejections, Arc<Seen>) {
    let (address, seen) = server(http_ok(&jwks_json(&[&issuer_key()])), Some(config)).await;
    let jwks = RemoteJwks::builder(&format!("https://{host}:{}/jwks", address.port()))
        .fetcher(fetcher)
        .build()
        .expect("build");
    let rejections = Rejections::default();
    let response = send(
        &layer_for(jwks, &rejections),
        &Calls::default(),
        bearer(&valid_token()),
    )
    .await;
    (response.status(), rejections, seen)
}

fn negotiated(seen: &Seen) -> Vec<String> {
    seen.groups.lock().expect("lock").clone()
}

/// The groups of one extension of a TLS 1.3 ClientHello record: the
/// `supported_groups` list (extension 10), or the groups of the `key_share`
/// entries (extension 51). RFC 8446, Sections 4.1.2, 4.2.7 and 4.2.8.
fn client_hello_groups(record: &[u8], extension: u16) -> Vec<u16> {
    fn take<'a>(input: &mut &'a [u8], n: usize) -> &'a [u8] {
        let (head, rest) = input.split_at(n);
        *input = rest;
        head
    }
    fn u16_of(input: &mut &[u8]) -> u16 {
        let bytes = take(input, 2);
        u16::from_be_bytes([bytes[0], bytes[1]])
    }
    let mut input = record;
    // Record header: handshake (22), version, length.
    assert_eq!(take(&mut input, 5)[0], 22, "a handshake record");
    // Handshake header: ClientHello (1) and a 24-bit length.
    assert_eq!(take(&mut input, 4)[0], 1, "a ClientHello");
    // legacy_version and random.
    take(&mut input, 2 + 32);
    let session_id = usize::from(take(&mut input, 1)[0]);
    take(&mut input, session_id);
    let cipher_suites = usize::from(u16_of(&mut input));
    take(&mut input, cipher_suites);
    let compression = usize::from(take(&mut input, 1)[0]);
    take(&mut input, compression);
    let extensions = usize::from(u16_of(&mut input));
    let mut extensions = take(&mut input, extensions);
    let mut groups = Vec::new();
    while !extensions.is_empty() {
        let kind = u16_of(&mut extensions);
        let length = usize::from(u16_of(&mut extensions));
        let mut body = take(&mut extensions, length);
        if kind != extension {
            continue;
        }
        let list = usize::from(u16_of(&mut body));
        let mut list = take(&mut body, list);
        while !list.is_empty() {
            groups.push(u16_of(&mut list));
            if extension == 51 {
                let share = usize::from(u16_of(&mut list));
                take(&mut list, share);
            }
        }
    }
    groups
}

/// What the README says of the ClientHello, read off the wire: the groups
/// offered, in order, and the two key shares. rustls chose the shares by
/// itself until 0.23.48; from 0.23.49 its default is the hybrid and the
/// first classical group, which is P-384 here, so the fetcher says which.
#[tokio::test]
async fn the_client_hello_carries_the_hybrid_and_its_x25519_half() {
    const X25519MLKEM768: u16 = 0x11EC;
    const SECP384R1: u16 = 0x0018;
    const X25519: u16 = 0x001D;
    const SECP256R1: u16 = 0x0017;
    for _ in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let record = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut header = [0_u8; 5];
            stream.read_exact(&mut header).await.expect("record header");
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut record = header.to_vec();
            record.resize(5 + length, 0);
            stream
                .read_exact(&mut record[5..])
                .await
                .expect("record body");
            record
        });
        let uri = format!("https://localhost:{port}/").parse().expect("uri");
        // The server closes without an answer: the fetch fails, as it must.
        assert!(trusting_test_ca().fetch(&uri, 1 << 20).await.is_err());
        let record = record.await.expect("server task");
        assert_eq!(
            client_hello_groups(&record, 10),
            [X25519MLKEM768, SECP384R1, X25519, SECP256R1]
        );
        assert_eq!(client_hello_groups(&record, 51), [X25519MLKEM768, X25519]);
    }
}

#[tokio::test]
async fn https_negotiates_x25519mlkem768_with_a_server_that_supports_it() {
    let default = tls_config(
        aws_lc_rs::default_provider().kx_groups,
        &[&rustls::version::TLS13],
    );
    for host in ["localhost", "127.0.0.1"] {
        let (status, rejections, seen) =
            https_fetch(default.clone(), trusting_test_ca(), host).await;
        assert_eq!(status, StatusCode::OK, "{host}: {:?}", rejections.all());
        assert_eq!(negotiated(&seen), ["X25519MLKEM768"]);
    }
    // A server that accepts nothing but the hybrid.
    let hybrid_only = tls_config(
        vec![aws_lc_rs::kx_group::X25519MLKEM768],
        &[&rustls::version::TLS13],
    );
    let (status, _, seen) = https_fetch(hybrid_only, trusting_test_ca(), "localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(negotiated(&seen), ["X25519MLKEM768"]);
}

#[tokio::test]
async fn https_falls_back_to_a_classical_group_when_the_server_has_no_hybrid() {
    let classical = tls_config(
        vec![aws_lc_rs::kx_group::X25519],
        &[&rustls::version::TLS13],
    );
    let (status, _, seen) = https_fetch(classical, trusting_test_ca(), "localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(negotiated(&seen), ["X25519"]);
    let p256 = tls_config(
        vec![aws_lc_rs::kx_group::SECP256R1],
        &[&rustls::version::TLS13],
    );
    let (status, _, seen) = https_fetch(p256, trusting_test_ca(), "localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(negotiated(&seen), ["secp256r1"]);
}

#[tokio::test]
async fn tls_1_2_is_not_offered() {
    let tls12 = tls_config(
        aws_lc_rs::default_provider().kx_groups,
        &[&rustls::version::TLS12],
    );
    let (status, rejections, seen) = https_fetch(tls12, trusting_test_ca(), "localhost").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(unavailable(&rejections), KeySetError::Fetch(_)));
    assert!(negotiated(&seen).is_empty());
}

#[tokio::test]
async fn certificates_are_verified() {
    let default = tls_config(
        aws_lc_rs::default_provider().kx_groups,
        &[&rustls::version::TLS13],
    );
    // Trusting only the leaf as a root: the chain does not lead to it.
    let wrong_root = HttpsFetcher::with_root_certificates_pem(CERT).expect("pem");
    let (status, rejections, seen) = https_fetch(default.clone(), wrong_root, "localhost").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let message = unavailable(&rejections).to_string();
    assert!(message.contains("certificate"), "{message}");
    assert!(
        seen.requests.lock().expect("lock").is_empty(),
        "no request sent"
    );
    // The system roots do not include the test CA.
    if let Ok(system) = HttpsFetcher::new() {
        let (status, _, _) = https_fetch(default, system, "localhost").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[test]
fn root_certificates_must_be_usable() {
    for pem in [
        &b""[..],
        b"not a certificate",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    ] {
        assert!(HttpsFetcher::with_root_certificates_pem(pem).is_err());
    }
}

#[tokio::test]
async fn the_fetcher_alone_reports_status_and_headers() {
    let answer = Answer::Bytes(
        b"HTTP/1.1 404 Not Found\r\ncontent-length: 9\r\nconnection: close\r\n\r\nnot found"
            .to_vec(),
    );
    let (address, _) = server(answer, None).await;
    let uri = format!("http://{address}/missing").parse().expect("uri");
    let response = trusting_test_ca().fetch(&uri, 1024).await.expect("fetch");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.body(), b"not found");
    // A closed port is a fetch error, not a panic.
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = closed.local_addr().expect("address").port();
    drop(closed);
    let uri = format!("http://127.0.0.1:{port}/jwks")
        .parse()
        .expect("uri");
    assert!(trusting_test_ca().fetch(&uri, 1024).await.is_err());
}

#[tokio::test]
async fn an_endless_body_is_cut_off_at_the_limit_while_it_streams() {
    let (address, seen) = server(Answer::Endless, None).await;
    let uri = format!("http://{address}/jwks").parse().expect("uri");
    let started = std::time::Instant::now();
    // The fetcher alone: it must stop at the limit, not when the server
    // stops (8 MiB later) or never.
    let outcome =
        tokio::time::timeout(Duration::from_secs(3), trusting_test_ca().fetch(&uri, 1024))
            .await
            .expect("stopped while the server was still sending");
    assert!(outcome.expect_err("too large").is_body_too_large());
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(seen.body_bytes.load(Ordering::SeqCst) < 8 * 1024 * 1024);
    // Through RemoteJwks, with its default limit.
    let jwks = RemoteJwks::builder(&format!("http://{address}/jwks"))
        .timeout(Duration::from_secs(3))
        .build()
        .expect("build");
    let rejections = Rejections::default();
    let started = std::time::Instant::now();
    let response = send(
        &layer_for(jwks, &rejections),
        &Calls::default(),
        bearer(&valid_token()),
    )
    .await;
    assert_status(&response, StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(
        unavailable(&rejections),
        KeySetError::BodyTooLarge { .. }
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn an_oversized_response_head_is_refused() {
    let padding = "x".repeat(100 * 1024);
    let answer = Answer::Bytes(
        format!("HTTP/1.1 200 OK\r\nx-padding: {padding}\r\ncontent-length: 0\r\n\r\n")
            .into_bytes(),
    );
    let (address, _) = server(answer, None).await;
    let uri = format!("http://{address}/jwks").parse().expect("uri");
    let outcome =
        tokio::time::timeout(Duration::from_secs(3), trusting_test_ca().fetch(&uri, 1024))
            .await
            .expect("refused at once");
    let error = outcome.expect_err("head too large");
    assert!(!error.is_body_too_large(), "{error}");
}

#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let config = tls_config_with(
        (NAME_ONLY_CERT, NAME_ONLY_KEY),
        aws_lc_rs::default_provider().kx_groups,
        &[&rustls::version::TLS13],
    );
    // Valid for the name it was issued to...
    let (status, rejections, _) =
        https_fetch(config.clone(), trusting_test_ca(), "localhost").await;
    assert_eq!(status, StatusCode::OK, "{:?}", rejections.all());
    // ...and refused for the address, which it does not name, although the
    // chain is trusted and the server is the same.
    let (status, rejections, seen) = https_fetch(config, trusting_test_ca(), "127.0.0.1").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let message = unavailable(&rejections).to_string();
    assert!(message.contains("certificate"), "{message}");
    assert!(
        seen.requests.lock().expect("lock").is_empty(),
        "no request sent"
    );
}

/// Re-runs the README's OpenSSL observation: `openssl s_server` (OpenSSL
/// 3.5 or later) offering only X25519MLKEM768 accepts the fetcher, and its
/// trace shows the key share the fetcher offered and the one negotiated.
/// Needs `openssl` on the PATH; run with
/// `cargo test -p latticegate-tower --features fetch --test fetch -- --ignored openssl`.
#[tokio::test]
#[ignore = "needs OpenSSL 3.5 or later on the PATH"]
async fn openssl_s_server_negotiates_x25519mlkem768_with_the_fetcher() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind")
        .local_addr()
        .expect("address")
        .port();
    let mut server = std::process::Command::new("openssl")
        .args(["s_server", "-accept"])
        .arg(format!("127.0.0.1:{port}"))
        .args([
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
            "-www",
            "-trace",
            "-naccept",
            "1",
        ])
        .arg("-cert")
        .arg(dir.join("test-localhost.pem"))
        .arg("-key")
        .arg(dir.join("test-localhost.key"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("openssl on the PATH");
    let uri = format!("https://localhost:{port}/").parse().expect("uri");
    let mut outcome = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(response) = trusting_test_ca().fetch(&uri, 1 << 20).await {
            outcome = Some(response.status());
            break;
        }
    }
    if outcome.is_none() {
        let _ = server.kill();
    }
    // With -naccept 1 the server exits, flushing its trace, after the one
    // connection.
    let output = server.wait_with_output().expect("output");
    // The trace goes to stderr (unbuffered) or stdout depending on the build.
    let trace = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(outcome, Some(StatusCode::OK), "no handshake");
    let offered = trace
        .find("ClientHello")
        .expect("trace has the ClientHello");
    let selected = trace
        .find("ServerHello")
        .expect("trace has the ServerHello");
    assert!(
        trace[offered..selected].contains("X25519MLKEM768"),
        "{trace}"
    );
    assert!(
        trace[selected..].contains("NamedGroup: X25519MLKEM768"),
        "{trace}"
    );
}
