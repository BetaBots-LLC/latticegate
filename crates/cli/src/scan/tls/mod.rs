//! `latticegate scan tls` (decision record 0020, "The TLS client").
//!
//! What it sends: a TCP connection, a ClientHello, the client's side of the
//! handshake (in TLS 1.3 its Finished message), then close_notify. No
//! application data, no session resumption, no early data, no client
//! certificate. It reports what the endpoint presented and checks the
//! certificate without requiring it to pass.

mod der;
mod provider;

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latticegate_policy::{QuantumStatus, Role, TlsVersion};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{KeyShareSelection, KeyShareSelector, Resumption, WebPkiServerVerifier};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind,
    ProtocolVersion, RootCertStore, SignatureScheme,
};
use serde_json::{Value, json};

use self::der::CertificateInfo;
use self::provider::{ALL_GROUPS, Group, POST_QUANTUM_GROUPS, classical_half};
use super::TLS_NOTE;
use super::cbom;
use super::judge::{Judgement, judge};
use super::text::clean;
use crate::cli::ScanTlsArgs;
use crate::cmd::scan::Common;
use crate::error::{CliError, Exit};
use crate::files::{self, Location};
use crate::output::Report;

/// The most the endpoint may send during one handshake.
const MAX_HANDSHAKE_BYTES: usize = 1 << 20;

/// What the certificate verifier saw.
#[derive(Debug, Default)]
struct Observed {
    chain: Vec<Vec<u8>>,
    /// `Ok` if the chain is trusted for the name, or why not.
    trust: Option<Result<(), String>>,
    scheme: Option<SignatureScheme>,
    /// Whether the handshake signature verified, or why not.
    signature: Option<Result<(), String>>,
}

/// A verifier that records and never refuses: the scan reports, it does
/// not decide whether to trust the endpoint (decision record 0020).
#[derive(Debug)]
struct Recorder {
    webpki: Result<Arc<WebPkiServerVerifier>, String>,
    observed: Mutex<Observed>,
}

fn certificate_error(error: &rustls::Error, name: &str) -> String {
    match error {
        rustls::Error::InvalidCertificate(e) => match e {
            CertificateError::UnknownIssuer => {
                "not issued by a certificate authority in the trust store".to_owned()
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                format!("not valid for the name {}", clean(name))
            }
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                "expired".to_owned()
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "not valid yet".to_owned()
            }
            CertificateError::BadSignature => "a signature in the chain does not verify".to_owned(),
            other => format!("{other:?}"),
        },
        other => other.to_string(),
    }
}

impl Recorder {
    fn lock(&self) -> std::sync::MutexGuard<'_, Observed> {
        self.observed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn signature(
        &self,
        tls13: bool,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) {
        let result = if tls13 {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &provider::VERIFICATION)
        } else {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &provider::VERIFICATION)
        };
        let outcome = result.map(|_| ()).map_err(|e| match e {
            rustls::Error::PeerMisbehaved(_) => format!(
                "not checked: this scanner has no implementation of {}",
                scheme_name(dss.scheme)
            ),
            other => format!("does not verify ({other})"),
        });
        let mut observed = self.lock();
        observed.scheme = Some(dss.scheme);
        observed.signature = Some(outcome);
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let name = server_name.to_str();
        let trust = match &self.webpki {
            Ok(verifier) => verifier
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .map(|_| ())
                .map_err(|e| certificate_error(&e, &name)),
            Err(why) => Err(format!("not checked: {why}")),
        };
        let mut observed = self.lock();
        observed.chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| c.as_ref().to_vec())
            .collect();
        observed.trust = Some(trust);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signature(false, message, cert, dss);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signature(true, message, cert, dss);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider::offered_schemes()
    }
}

/// The key shares of the scan's ClientHello: one for the first group offered
/// and, when that group is a hybrid whose classical half is offered too, one
/// for the half. rustls takes the half's share from the hybrid's, so it costs
/// no second key exchange.
///
/// The choice is made here, not left to rustls's default, because the
/// documentation says which shares a scan sends (decision record 0020).
#[derive(Debug)]
struct FirstGroupAndItsHalf;

impl KeyShareSelector for FirstGroupAndItsHalf {
    fn select_key_shares(
        &self,
        // The scan keeps no sessions, so there is no earlier group to repeat.
        _hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let Some(first) = supported.first() else {
            return KeyShareSelection::new();
        };
        let selection = KeyShareSelection::new().with(0);
        classical_half(first.name())
            .and_then(|half| supported.iter().position(|g| g.name() == half))
            .map_or(selection, |index| selection.with(index))
    }
}

/// The socket, with the handshake's deadline and byte budget, and the first
/// bytes the endpoint sent (to say what a non-TLS endpoint answered).
struct Wire {
    stream: TcpStream,
    deadline: Instant,
    received: usize,
    first: Vec<u8>,
}

impl Wire {
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline"));
        }
        Ok(left)
    }
}

/// A socket that no longer takes a timeout is a socket whose peer is gone:
/// macOS answers `EINVAL` to the option once the endpoint has reset the
/// connection. The duration is never zero here (`remaining` saw to that), so
/// nothing else makes the call fail. Reported as a closed connection, which
/// is what happened, not as the option's own error.
fn gone(error: io::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_read_timeout(Some(left)).map_err(gone)?;
        let n = self.stream.read(buf)?;
        if self.first.len() < 16 {
            let take = (16 - self.first.len()).min(n);
            self.first.extend_from_slice(&buf[..take]);
        }
        self.received += n;
        if self.received > MAX_HANDSHAKE_BYTES {
            return Err(io::Error::other("more than 1 MiB during the handshake"));
        }
        Ok(n)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_write_timeout(Some(left)).map_err(gone)?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// What one handshake negotiated.
#[derive(Debug)]
struct Negotiated {
    version: ProtocolVersion,
    suite: String,
    suite_code: u16,
    group: u16,
    hello_retry: bool,
    observed: Observed,
}

/// Why one handshake did not complete.
#[derive(Debug)]
struct Failure {
    code: &'static str,
    message: String,
    /// The alert the endpoint sent, if it sent one.
    alert: Option<rustls::AlertDescription>,
}

struct Handshake {
    offered: Vec<&'static str>,
    outcome: Result<Negotiated, Failure>,
}

impl Handshake {
    fn to_json(&self) -> Value {
        match &self.outcome {
            Ok(n) => json!({
                "offered_groups": self.offered,
                "completed": true,
                "version": version_name(n.version),
                "cipher_suite": n.suite,
                "group": provider::group_name(n.group),
                "hello_retry_request": n.hello_retry,
                "signature_scheme": n.observed.scheme.map(scheme_name),
                "error": null,
            }),
            Err(f) => json!({
                "offered_groups": self.offered,
                "completed": false,
                "version": null,
                "cipher_suite": null,
                "group": null,
                "hello_retry_request": null,
                "signature_scheme": null,
                "error": {"code": f.code, "message": f.message, "alert": f.alert.map(|a| format!("{a:?}"))},
            }),
        }
    }
}

fn version_name(version: ProtocolVersion) -> &'static str {
    match version {
        ProtocolVersion::TLSv1_3 => "TLS 1.3",
        ProtocolVersion::TLSv1_2 => "TLS 1.2",
        _ => "other",
    }
}

/// The IANA name of a signature scheme (TLS SignatureScheme registry).
fn scheme_name(scheme: SignatureScheme) -> String {
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA1 => "rsa_pkcs1_sha1".to_owned(),
        SignatureScheme::ECDSA_SHA1_Legacy => "ecdsa_sha1".to_owned(),
        SignatureScheme::RSA_PKCS1_SHA256 => "rsa_pkcs1_sha256".to_owned(),
        SignatureScheme::RSA_PKCS1_SHA384 => "rsa_pkcs1_sha384".to_owned(),
        SignatureScheme::RSA_PKCS1_SHA512 => "rsa_pkcs1_sha512".to_owned(),
        SignatureScheme::ECDSA_NISTP256_SHA256 => "ecdsa_secp256r1_sha256".to_owned(),
        SignatureScheme::ECDSA_NISTP384_SHA384 => "ecdsa_secp384r1_sha384".to_owned(),
        SignatureScheme::ECDSA_NISTP521_SHA512 => "ecdsa_secp521r1_sha512".to_owned(),
        SignatureScheme::RSA_PSS_SHA256 => "rsa_pss_rsae_sha256".to_owned(),
        SignatureScheme::RSA_PSS_SHA384 => "rsa_pss_rsae_sha384".to_owned(),
        SignatureScheme::RSA_PSS_SHA512 => "rsa_pss_rsae_sha512".to_owned(),
        SignatureScheme::ED25519 => "ed25519".to_owned(),
        SignatureScheme::ED448 => "ed448".to_owned(),
        SignatureScheme::ML_DSA_44 => "mldsa44".to_owned(),
        SignatureScheme::ML_DSA_65 => "mldsa65".to_owned(),
        SignatureScheme::ML_DSA_87 => "mldsa87".to_owned(),
        other => format!("0x{:04x}", u16::from(other)),
    }
}

/// The registry algorithm a signature scheme is judged as: the JOSE
/// algorithm with the same primitive, curve and hash.
fn scheme_algorithm(scheme: SignatureScheme) -> Option<&'static str> {
    Some(match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => "RS256",
        SignatureScheme::RSA_PKCS1_SHA384 => "RS384",
        SignatureScheme::RSA_PKCS1_SHA512 => "RS512",
        SignatureScheme::ECDSA_NISTP256_SHA256 => "ES256",
        SignatureScheme::ECDSA_NISTP384_SHA384 => "ES384",
        SignatureScheme::ECDSA_NISTP521_SHA512 => "ES512",
        SignatureScheme::RSA_PSS_SHA256 => "PS256",
        SignatureScheme::RSA_PSS_SHA384 => "PS384",
        SignatureScheme::RSA_PSS_SHA512 => "PS512",
        SignatureScheme::ED25519 => "Ed25519",
        SignatureScheme::ED448 => "Ed448",
        SignatureScheme::ML_DSA_44 => "ML-DSA-44",
        SignatureScheme::ML_DSA_65 => "ML-DSA-65",
        SignatureScheme::ML_DSA_87 => "ML-DSA-87",
        _ => return None,
    })
}

fn quantum_name(name: Option<&str>) -> &'static str {
    match name.and_then(|n| latticegate_policy::lookup(n).ok()) {
        Some(a) => match a.quantum {
            QuantumStatus::Vulnerable => "vulnerable",
            QuantumStatus::Resistant => "post-quantum",
            QuantumStatus::Hybrid => "hybrid",
        },
        None => "unknown",
    }
}

/// The quantum status of a certificate's signature algorithm: what it is
/// judged as, or, for SHA-1 and RSASSA-PSS with other parameters, classical.
fn certificate_quantum(info: &CertificateInfo) -> &'static str {
    match info.judged_as {
        Some(name) => quantum_name(Some(name)),
        None if matches!(
            info.signature_oid.as_str(),
            "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.2.840.113549.1.1.10"
        ) =>
        {
            "vulnerable"
        }
        None => "unknown",
    }
}

fn failure(error: &io::Error, wire_first: &[u8], timeout: u64) -> Failure {
    if let Some(inner) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        let looks_like_tls = wire_first.first().is_some_and(|b| matches!(b, 0x14..=0x17));
        return match inner {
            rustls::Error::AlertReceived(alert) => Failure {
                code: "tls-refused",
                message: format!(
                    "the endpoint refused the handshake with a {alert:?} alert: it accepts \
                     nothing this scanner offers (TLS 1.3 or 1.2; ECDHE, ML-KEM or a hybrid; \
                     AES-GCM or ChaCha20-Poly1305). An endpoint that speaks only TLS 1.1 or \
                     older, RSA key transport or CBC cipher suites is refused this way, and is \
                     classical"
                ),
                alert: Some(*alert),
            },
            _ if !looks_like_tls && !wire_first.is_empty() => Failure {
                code: "not-tls",
                message: format!(
                    "the endpoint does not speak TLS: it answered \"{}\"",
                    printable(wire_first)
                ),
                alert: None,
            },
            other => Failure {
                code: "tls-handshake-failed",
                message: format!("the TLS handshake failed: {other}"),
                alert: None,
            },
        };
    }
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Failure {
            code: "timeout",
            message: format!(
                "the endpoint did not complete the handshake within {timeout} seconds"
            ),
            alert: None,
        },
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => Failure {
            code: "connection-closed",
            message: if wire_first.is_empty() {
                "the endpoint closed the connection without answering the ClientHello".to_owned()
            } else {
                format!(
                    "the endpoint closed the connection during the handshake (it had sent \"{}\")",
                    printable(wire_first)
                )
            },
            alert: None,
        },
        _ => Failure {
            code: "connection-failed",
            message: format!("the connection failed during the handshake: {error}"),
            alert: None,
        },
    }
}

/// The first bytes an endpoint sent, as text a terminal shows safely.
fn printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                char::from(*b).to_string()
            } else {
                format!("\\x{b:02x}")
            }
        })
        .collect()
}

struct Target {
    host: String,
    port: u16,
}

fn parse_target(text: &str) -> Result<Target, CliError> {
    let usage = |why: &str| {
        CliError::usage(format!("\"{}\" is not an endpoint: {why}", clean(text))).hint(
            "write HOST, HOST:PORT or [IPv6]:PORT, without a scheme or a path, for example \
             example.com:443",
        )
    };
    if text.contains("://") || text.contains('/') {
        return Err(usage("a URL was given"));
    }
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| usage("unclosed '['"))?;
        match after.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if after.is_empty() => (host, None),
            None => return Err(usage("text after ']'")),
        }
    } else if text.matches(':').count() > 1 {
        // A bare IPv6 address.
        (text, None)
    } else {
        match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    if host.is_empty() {
        return Err(usage("no host"));
    }
    let port = match port {
        None => 443,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| usage("the port is not a number from 1 to 65535"))?,
    };
    Ok(Target {
        host: host.to_owned(),
        port,
    })
}

/// The trust anchors the certificate is checked against, and which.
fn roots(args: &ScanTlsArgs) -> Result<(RootCertStore, String), CliError> {
    let mut store = RootCertStore::empty();
    if let Some(path) = &args.ca {
        let location = Location::parse(path);
        let pem = files::read_public("CA file", &location, files::MAX_KEY_FILE)?;
        let shown = clean(&location.describe("standard input")).into_owned();
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| {
                CliError::input("invalid-input", format!("CA file {shown}: {e}"))
                    .hint("give a PEM file of CA certificates (-----BEGIN CERTIFICATE-----)")
            })?;
            store.add(cert).map_err(|e| {
                CliError::input("invalid-input", format!("CA file {shown}: {e}"))
                    .hint("give a PEM file of CA certificates (-----BEGIN CERTIFICATE-----)")
            })?;
        }
        if store.is_empty() {
            return Err(CliError::input(
                "invalid-input",
                format!("CA file {shown} holds no certificate"),
            )
            .hint("give a PEM file of CA certificates (-----BEGIN CERTIFICATE-----)"));
        }
        return Ok((store, format!("the CA file {shown}")));
    }
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = store.add(cert);
    }
    Ok((store, "the operating system's trust store".to_owned()))
}

/// Resolves the host under the timeout: a resolver that does not answer is
/// left behind, never waited for beyond it. Every address, in the order the
/// resolver gives them.
fn resolve(host: &str, port: u16, timeout: u64, shown: &str) -> Result<Vec<SocketAddr>, CliError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    let name = host.to_owned();
    let spawned = std::thread::Builder::new()
        .name("resolve".to_owned())
        .spawn(move || {
            let addresses = (name.as_str(), port)
                .to_socket_addrs()
                .map(|a| a.collect::<Vec<_>>());
            let _ = sender.send(addresses);
        });
    let failed = |why: String| {
        CliError::input(
            "resolve-failed",
            format!("could not scan {}: {why}", clean(shown)),
        )
        .hint("check the host name, or give an IP address and the name with --server-name NAME")
    };
    if spawned.is_err() {
        return Err(failed(
            "the operating system would not start a resolver thread".to_owned(),
        ));
    }
    match receiver.recv_timeout(Duration::from_secs(timeout)) {
        Ok(Ok(addresses)) if !addresses.is_empty() => Ok(addresses),
        Ok(_) => Err(failed(format!("the name {} did not resolve", clean(host)))),
        Err(_) => Err(failed(format!(
            "the name {} did not resolve within {timeout} seconds",
            clean(host)
        ))),
    }
}

/// A TCP connection to the first address that accepts one.
fn connect(addresses: &[SocketAddr], timeout: u64) -> Result<(SocketAddr, TcpStream), Failure> {
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(address, Duration::from_secs(timeout)) {
            Ok(stream) => return Ok((*address, stream)),
            Err(e) => last = Some((*address, e)),
        }
    }
    let (address, e) = last.ok_or_else(|| Failure {
        code: "connection-failed",
        message: "no address to connect to".to_owned(),
        alert: None,
    })?;
    Err(Failure {
        code: if e.kind() == io::ErrorKind::TimedOut {
            "timeout"
        } else {
            "connection-failed"
        },
        message: format!(
            "could not connect to {address}{}: {e}",
            if addresses.len() > 1 {
                format!(" (nor to the {} other addresses)", addresses.len() - 1)
            } else {
                String::new()
            }
        ),
        alert: None,
    })
}

fn handshake(
    addresses: &[SocketAddr],
    server_name: &ServerName<'static>,
    groups: &'static [&'static Group],
    roots: &Arc<RootCertStore>,
    timeout: u64,
) -> (Option<SocketAddr>, Handshake) {
    let offered = groups.iter().map(|g| g.label()).collect();
    match connect(addresses, timeout) {
        Ok((address, stream)) => {
            let outcome = handshake_on(stream, server_name, groups, roots, timeout);
            (Some(address), Handshake { offered, outcome })
        }
        Err(failure) => (
            None,
            Handshake {
                offered,
                outcome: Err(failure),
            },
        ),
    }
}

fn handshake_on(
    stream: TcpStream,
    server_name: &ServerName<'static>,
    groups: &'static [&'static Group],
    roots: &Arc<RootCertStore>,
    timeout: u64,
) -> Result<Negotiated, Failure> {
    let provider = Arc::new(provider::provider(groups));
    let webpki = if roots.is_empty() {
        Err("no trust anchors (the trust store is empty or could not be read)".to_owned())
    } else {
        WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|e| e.to_string())
    };
    let recorder = Arc::new(Recorder {
        webpki,
        observed: Mutex::new(Observed::default()),
    });
    let internal = |e: rustls::Error| Failure {
        code: "tls-handshake-failed",
        message: format!("the TLS client could not be set up: {e}"),
        alert: None,
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(internal)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.kx_selector = &FirstGroupAndItsHalf;
    let mut conn =
        ClientConnection::new(Arc::new(config), server_name.clone()).map_err(internal)?;
    let duration = Duration::from_secs(timeout);
    let _ = stream.set_nodelay(true);
    let mut wire = Wire {
        stream,
        deadline: Instant::now() + duration,
        received: 0,
        first: Vec::new(),
    };
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut wire) {
            return Err(failure(&e, &wire.first, timeout));
        }
    }
    while conn.wants_write() {
        if conn.write_tls(&mut wire).is_err() {
            break;
        }
    }
    let version = conn
        .protocol_version()
        .unwrap_or(ProtocolVersion::Unknown(0));
    let suite = conn.negotiated_cipher_suite();
    let group = conn
        .negotiated_key_exchange_group()
        .map_or(0, |g| u16::from(g.name()));
    let hello_retry = conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
    conn.send_close_notify();
    let _ = conn.write_tls(&mut wire);
    let _ = wire.stream.shutdown(std::net::Shutdown::Both);
    let observed = std::mem::take(&mut *recorder.lock());
    Ok(Negotiated {
        version,
        suite: suite.map_or_else(
            || "unknown".to_owned(),
            |s| s.suite().as_str().unwrap_or("unknown").to_owned(),
        ),
        suite_code: suite.map_or(0, |s| u16::from(s.suite())),
        group,
        hello_retry,
        observed,
    })
}

/// Whether `issuer`'s key verifies `certificate`'s signature, with the
/// provider's verification algorithms.
fn verify_with(issuer: &CertificateInfo, certificate: &CertificateInfo) -> Result<(), String> {
    let algorithm = provider::VERIFICATION.all.iter().find(|a| {
        a.signature_alg_id().as_ref() == certificate.signature_algorithm_id.as_slice()
            && a.public_key_alg_id().as_ref() == issuer.spki_algorithm_id.as_slice()
    });
    match algorithm {
        None => Err(format!(
            "not checked: this scanner cannot verify {} with a {} key",
            certificate.signature_algorithm, issuer.public_key
        )),
        Some(a) => a
            .verify_signature(&issuer.spki_key, &certificate.tbs, &certificate.signature)
            .map_err(|_| "does not verify".to_owned()),
    }
}

/// One certificate the endpoint presented, with how its signature was
/// checked: with the next certificate presented, as self-signed, through
/// the trust anchor webpki found, or not at all.
struct ChainEntry {
    info: CertificateInfo,
    signature: Result<&'static str, String>,
    quantum: &'static str,
    judgement: Judgement,
}

fn chain(
    observed: &Observed,
    trusted: bool,
    profile: &latticegate_policy::Profile,
    date: latticegate_policy::CivilDate,
) -> Vec<ChainEntry> {
    let infos: Vec<Option<CertificateInfo>> = observed
        .chain
        .iter()
        .map(|der| der::certificate(der))
        .collect();
    let mut entries = Vec::new();
    for (index, info) in infos.iter().enumerate() {
        let Some(info) = info.clone() else { continue };
        let signature = match infos.get(index + 1) {
            Some(Some(issuer)) => {
                verify_with(issuer, &info).map(|()| "verified with the next certificate's key")
            }
            Some(None) => Err("not checked: the next certificate could not be read".to_owned()),
            None if info.subject == info.issuer && verify_with(&info, &info).is_ok() => {
                Ok("self-signed: verified with its own key")
            }
            None if trusted => Ok("verified through a trust anchor"),
            None => Err(
                "not checked: its issuer was not presented and the chain is not trusted".to_owned(),
            ),
        };
        let quantum = certificate_quantum(&info);
        let judgement = info.judged_as.map_or_else(
            || Judgement::unknown("a signature algorithm latticegate's registry does not judge"),
            |a| judge(profile, a, Role::Verify, date),
        );
        entries.push(ChainEntry {
            info,
            signature,
            quantum,
            judgement,
        });
    }
    entries
}

/// One finding of a TLS scan.
struct TlsFinding {
    kind: &'static str,
    algorithm: String,
    quantum: &'static str,
    judgement: Judgement,
}

fn cleaned(value: &str) -> String {
    clean(value).into_owned()
}

pub(crate) fn run(args: &ScanTlsArgs, common: &Common) -> Result<Report, CliError> {
    let target = parse_target(&args.target)?;
    let name_text = args
        .server_name
        .clone()
        .unwrap_or_else(|| target.host.clone());
    let server_name = ServerName::try_from(name_text.clone()).map_err(|_| {
        CliError::usage(format!(
            "\"{}\" is not a DNS name or an IP address",
            cleaned(&name_text)
        ))
        .hint("pass the name the certificate is for with --server-name NAME")
    })?;
    let (roots, trust_store) = roots(args)?;
    let roots = Arc::new(roots);
    let shown = format!(
        "{}:{}",
        if target.host.contains(':') {
            format!("[{}]", target.host)
        } else {
            target.host.clone()
        },
        target.port
    );
    let addresses = resolve(&target.host, target.port, args.timeout, &shown)?;

    let (scanned, first) = handshake(&addresses, &server_name, &ALL_GROUPS, &roots, args.timeout);
    let negotiated = match (&first.outcome, scanned) {
        (Ok(n), Some(_)) => n,
        (Err(f), _) => {
            return Err(CliError::input(
                f.code,
                format!(
                    "could not scan {}: {}",
                    cleaned(&shown),
                    cleaned(&f.message)
                ),
            )
            .hint(match f.code {
                "timeout" => "check that the endpoint is up and reachable, or raise --timeout",
                "connection-failed" => {
                    "check the host and the port, and that nothing blocks the connection"
                }
                "not-tls" => "check the port: it is not a TLS port",
                _ => {
                    "the endpoint and this scanner have nothing in common; check the endpoint \
                     with its own tools (openssl s_client) to see what it speaks"
                }
            })
            .detail("handshakes", json!([first.to_json()])));
        }
        (Ok(_), None) => unreachable!("a completed handshake has an address"),
    };
    let address = scanned.unwrap_or(addresses[0]);
    let group_label = provider::group_name(negotiated.group);
    let group_quantum = quantum_name(Some(&group_label));
    let post_quantum_chosen = matches!(group_quantum, "hybrid" | "post-quantum");
    // The second handshake goes to the address the first one used.
    let second =
        (!post_quantum_chosen && negotiated.version == ProtocolVersion::TLSv1_3).then(|| {
            handshake(
                &[address],
                &server_name,
                &POST_QUANTUM_GROUPS,
                &roots,
                args.timeout,
            )
            .1
        });
    // Supported: chosen, or accepted when offered alone. Not supported: a
    // handshake_failure or insufficient_security alert to the post-quantum
    // groups alone. Anything else (another alert, a timeout) leaves it
    // unknown.
    let pq_supported: Option<bool> = if post_quantum_chosen {
        Some(true)
    } else {
        second.as_ref().and_then(|h| match &h.outcome {
            Ok(_) => Some(true),
            Err(Failure {
                alert:
                    Some(
                        rustls::AlertDescription::HandshakeFailure
                        | rustls::AlertDescription::InsufficientSecurity,
                    ),
                ..
            }) => Some(false),
            Err(_) => None,
        })
    };
    let profile = &common.profile;
    let date = common.date;

    // Judgements.
    let version_judgement = {
        let version = if negotiated.version == ProtocolVersion::TLSv1_3 {
            TlsVersion::Tls13
        } else {
            TlsVersion::Tls12
        };
        let decision = profile.check_tls_version(version, date);
        Judgement {
            label: decision.label(),
            reason: decision.reason().map(|r| r.to_string()),
            until: match &decision {
                latticegate_policy::Decision::AllowedDeprecated { until, .. } => Some(*until),
                _ => None,
            },
            schedule: None,
            basis: decision.basis().iter().map(|b| b.id.clone()).collect(),
        }
    };
    let kx_judgement = judge(profile, &group_label, Role::KeyEstablishment, date);
    let scheme = negotiated.observed.scheme;
    let scheme_alg = scheme.and_then(scheme_algorithm);
    let scheme_quantum = quantum_name(scheme_alg);
    let signature_judgement = scheme_alg.map_or_else(
        || Judgement::unknown("a signature scheme latticegate's registry does not judge"),
        |a| judge(profile, a, Role::Verify, date),
    );
    // Proof of possession: the handshake signature verified with the key of
    // the certificate presented. Without it nothing about the certificate is
    // reported as trusted, and the scan is never clean.
    let signature_verified = matches!(negotiated.observed.signature, Some(Ok(())));
    let trusted = signature_verified && matches!(negotiated.observed.trust, Some(Ok(())));
    let entries = chain(&negotiated.observed, trusted, profile, date);

    let mut findings: Vec<TlsFinding> = Vec::new();
    if group_quantum != "hybrid" && group_quantum != "post-quantum" {
        findings.push(TlsFinding {
            kind: "key-exchange",
            algorithm: group_label.clone(),
            quantum: group_quantum,
            judgement: kx_judgement.clone(),
        });
    }
    if let Some(scheme) = scheme {
        if scheme_quantum != "post-quantum" {
            findings.push(TlsFinding {
                kind: "signature",
                algorithm: scheme_name(scheme),
                quantum: scheme_quantum,
                judgement: signature_judgement.clone(),
            });
        }
    }
    for (position, entry) in entries.iter().enumerate() {
        if entry.quantum != "post-quantum" {
            findings.push(TlsFinding {
                kind: "certificate",
                algorithm: format!(
                    "{} (certificate {} of {})",
                    entry.info.signature_algorithm,
                    position + 1,
                    entries.len()
                ),
                quantum: entry.quantum,
                judgement: entry.judgement.clone(),
            });
        }
    }

    let trust_text = if !signature_verified {
        "not evaluated: the endpoint did not prove it holds the certificate's key".to_owned()
    } else {
        match &negotiated.observed.trust {
            Some(Ok(())) => format!("trusted for {} by {trust_store}", cleaned(&name_text)),
            Some(Err(why)) => format!("not trusted by {trust_store}: {}", cleaned(why)),
            None => "not checked".to_owned(),
        }
    };
    let signature_check = match &negotiated.observed.signature {
        Some(Ok(())) => "verified".to_owned(),
        Some(Err(why)) => why.clone(),
        None => "not seen".to_owned(),
    };
    let profile_name = profile.name().to_owned();
    let date_text = date.to_string();
    let hybrid_note = if post_quantum_chosen {
        "a post-quantum group was offered first and chosen".to_owned()
    } else if negotiated.version != ProtocolVersion::TLSv1_3 {
        "TLS 1.2 was negotiated, which has no post-quantum group".to_owned()
    } else {
        match (pq_supported, second.as_ref().map(|h| &h.outcome)) {
            (Some(true), _) => {
                "post-quantum groups were offered first and not chosen; offered alone, one was \
                 accepted: the endpoint prefers a classical group"
                    .to_owned()
            }
            (Some(false), _) => "post-quantum groups were offered first and not chosen; offered \
                 alone, they were refused (handshake_failure): the endpoint negotiates none"
                .to_owned(),
            (None, Some(Err(f))) => format!(
                "post-quantum groups were offered first and not chosen; a second handshake \
                 offering them alone did not complete ({}), so whether the endpoint supports \
                 one is not known",
                cleaned(&f.message)
            ),
            (None, _) => "post-quantum groups were offered and not chosen".to_owned(),
        }
    };

    // The CBOM.
    let document = if common.cbom.is_some() {
        let components = tls_components(
            &shown,
            negotiated,
            &group_label,
            scheme,
            &entries,
            &kx_judgement,
            &signature_judgement,
        );
        Some(cbom::document(
            "tls",
            &profile_name,
            &date_text,
            TLS_NOTE,
            components,
            None,
        )?)
    } else {
        None
    };
    let cbom_written = common.write_cbom(document)?;

    // The report for people.
    let mut h = String::new();
    let _ = writeln!(
        h,
        "latticegate scan tls {} (address {address}, name {}; profile {profile_name}, {date_text})",
        cleaned(&shown),
        cleaned(&name_text)
    );
    if addresses.len() > 1 {
        let all: Vec<String> = addresses.iter().map(ToString::to_string).collect();
        let _ = writeln!(h, "resolved to {}; scanned {address}", all.join(", "));
    }
    let _ = writeln!(h);
    let _ = writeln!(
        h,
        "protocol:      {}, {}",
        version_name(negotiated.version),
        negotiated.suite
    );
    let _ = writeln!(
        h,
        "               {profile_name}: {}",
        version_judgement.describe()
    );
    let _ = writeln!(
        h,
        "key exchange:  {group_label} ({}){}",
        if group_quantum == "vulnerable" {
            "classical, quantum-vulnerable"
        } else {
            group_quantum
        },
        if negotiated.hello_retry {
            ", after a HelloRetryRequest"
        } else {
            ""
        }
    );
    let _ = writeln!(h, "               {hybrid_note}");
    let _ = writeln!(
        h,
        "               {profile_name}: {}",
        kx_judgement.describe()
    );
    if let Some(scheme) = scheme {
        let _ = writeln!(
            h,
            "signature:     {}{} ({}), {}",
            scheme_name(scheme),
            scheme_alg
                .map(|a| format!(", judged as {a}"))
                .unwrap_or_default(),
            match scheme_quantum {
                "vulnerable" => "classical, quantum-vulnerable",
                other => other,
            },
            cleaned(&signature_check)
        );
        let _ = writeln!(
            h,
            "               {profile_name}: {}",
            signature_judgement.describe()
        );
    }
    for (position, entry) in entries.iter().enumerate() {
        let info = &entry.info;
        let label = if position == 0 {
            "certificate:  ".to_owned()
        } else {
            format!("  chain {}:   ", position + 1)
        };
        let _ = writeln!(
            h,
            "{label} {} ({})",
            cleaned(&info.subject),
            cleaned(&info.public_key)
        );
        let _ = writeln!(
            h,
            "               issued by {}, signed with {} ({}); signature {}",
            cleaned(&info.issuer),
            info.signature_algorithm,
            match entry.quantum {
                "vulnerable" => "classical",
                other => other,
            },
            match &entry.signature {
                Ok(how) => (*how).to_owned(),
                Err(why) => cleaned(why),
            }
        );
        if position == 0 {
            let _ = writeln!(
                h,
                "               valid {} to {}; {trust_text}",
                info.not_before, info.not_after
            );
        }
        let _ = writeln!(
            h,
            "               {profile_name}: {}",
            entry.judgement.describe()
        );
    }
    if !signature_verified {
        let _ = writeln!(
            h,
            "\nCOULD NOT VERIFY: the endpoint's handshake signature {}. Nothing it presented is \
             authenticated, so this is not a clean result (exit status 3).",
            cleaned(&signature_check)
        );
    }
    if findings.is_empty() && signature_verified {
        let _ = writeln!(
            h,
            "\nNo classical algorithm found in what this handshake negotiated."
        );
    } else if !findings.is_empty() {
        let names: Vec<String> = findings
            .iter()
            .map(|f| format!("{} ({})", f.algorithm, f.kind))
            .collect();
        let _ = writeln!(
            h,
            "\n{} {}: {}.",
            findings.len(),
            if findings.len() == 1 {
                "finding"
            } else {
                "findings"
            },
            names.join(", ")
        );
    }
    let _ = writeln!(h, "\nhandshakes:");
    for (index, hs) in std::iter::once(&first).chain(second.iter()).enumerate() {
        let what = match &hs.outcome {
            Ok(n) => format!(
                "{}, {}{}",
                version_name(n.version),
                provider::group_name(n.group),
                if n.hello_retry {
                    ", after a HelloRetryRequest"
                } else {
                    ""
                }
            ),
            Err(f) => format!("not completed: {}", cleaned(&f.message)),
        };
        let _ = writeln!(
            h,
            "  {}. offered {}: {what}",
            index + 1,
            hs.offered.join(", ")
        );
    }
    if let Some(written) = &cbom_written {
        let _ = writeln!(
            h,
            "\nCBOM (CycloneDX {}) written to {}.",
            cbom::SPEC_VERSION,
            cleaned(written)
        );
    }
    let _ = writeln!(h, "\n{TLS_NOTE}");

    let chain_json: Vec<Value> = entries
        .iter()
        .enumerate()
        .map(|(position, entry)| {
            json!({
                "position": position + 1,
                "subject": entry.info.subject,
                "issuer": entry.info.issuer,
                "public_key": entry.info.public_key,
                "signature_algorithm": entry.info.signature_algorithm,
                "judged_as": entry.info.judged_as,
                "quantum": entry.quantum,
                "signature_verified": entry.signature.is_ok(),
                "signature_verification": match &entry.signature {
                    Ok(how) => (*how).to_owned(),
                    Err(why) => why.clone(),
                },
                "judgement": entry.judgement.to_json(),
            })
        })
        .collect();
    let leaf = entries.first();
    let json = json!({
        "target": shown,
        "addresses": addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "address": address.to_string(),
        "server_name": name_text,
        "profile": profile_name,
        "date": date_text,
        "handshakes": std::iter::once(&first).chain(second.iter()).map(Handshake::to_json).collect::<Vec<_>>(),
        "protocol": {
            "version": version_name(negotiated.version),
            "cipher_suite": negotiated.suite,
            "judgement": version_judgement.to_json(),
        },
        "key_exchange": {
            "group": group_label,
            "quantum": group_quantum,
            "hello_retry_request": negotiated.hello_retry,
            "post_quantum_offered": true,
            "post_quantum_chosen": post_quantum_chosen,
            "post_quantum_supported": pq_supported,
            "judgement": kx_judgement.to_json(),
        },
        "signature": scheme.map(|s| json!({
            "scheme": scheme_name(s),
            "judged_as": scheme_alg,
            "quantum": scheme_quantum,
            "verified": signature_verified,
            "verification": signature_check,
            "judgement": signature_judgement.to_json(),
        })),
        "certificate": leaf.map(|entry| json!({
            "subject": entry.info.subject,
            "issuer": entry.info.issuer,
            "serial": entry.info.serial,
            "not_before": entry.info.not_before,
            "not_after": entry.info.not_after,
            "public_key": entry.info.public_key,
            "signature_algorithm": entry.info.signature_algorithm,
            "judged_as": entry.info.judged_as,
            "quantum": entry.quantum,
            "chain_length": negotiated.observed.chain.len(),
            "trusted": if signature_verified { negotiated.observed.trust.as_ref().map(Result::is_ok) } else { None },
            "trust": trust_text,
            "judgement": entry.judgement.to_json(),
        })),
        "chain": chain_json,
        "findings": findings.iter().map(|f| json!({
            "kind": f.kind,
            "algorithm": f.algorithm,
            "quantum": f.quantum,
            "judgement": f.judgement.to_json(),
        })).collect::<Vec<_>>(),
        "cbom": cbom_written,
        "note": TLS_NOTE,
    });
    // Unverified: never clean, whatever else was found. Then findings.
    let exit = if !signature_verified {
        Exit::Input
    } else if !findings.is_empty() {
        Exit::Negative
    } else {
        Exit::Success
    };
    let mut report = Report::new(h, json).exit(exit);
    report.human_to_stderr = common.cbom_on_stdout();
    Ok(report)
}

fn family_of(judged: Option<&str>) -> Option<&'static str> {
    Some(match judged? {
        a if a.starts_with("RS") => "RSASSA-PKCS1",
        a if a.starts_with("PS") => "RSASSA-PSS",
        a if a.starts_with("ES") => "ECDSA",
        a if a.starts_with("Ed") => "EdDSA",
        _ => "ML-DSA",
    })
}

/// The CycloneDX components of a TLS scan: the protocol, its group, its
/// handshake signature, its record protection, and every certificate
/// presented with its signature algorithm and public key.
fn tls_components(
    target: &str,
    negotiated: &Negotiated,
    group: &str,
    scheme: Option<SignatureScheme>,
    entries: &[ChainEntry],
    kx: &Judgement,
    signature: &Judgement,
) -> Vec<Value> {
    let occurrence = json!([{"location": target, "additionalContext": "negotiated in a TLS handshake by latticegate scan tls"}]);
    let algorithm = |name: &str,
                     primitive: &str,
                     family: Option<&str>,
                     functions: &[&str],
                     quantum: &str,
                     judgement: &Judgement,
                     extra: Value| {
        let mut props = json!({
            "primitive": primitive,
            "executionEnvironment": "unknown",
            "implementationPlatform": "unknown",
            "certificationLevel": ["none"],
            "cryptoFunctions": functions,
        });
        if let Some(family) = family {
            props["algorithmFamily"] = json!(family);
        }
        if quantum == "vulnerable" {
            props["nistQuantumSecurityLevel"] = json!(0);
        }
        if let Value::Object(extra) = extra {
            for (k, v) in extra {
                props[k] = v;
            }
        }
        json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/algorithm/{name}"),
            "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "evidence": {"occurrences": occurrence},
            "properties": [
                cbom::property("quantum", quantum),
                cbom::property("judgement", judgement.describe()),
            ],
        })
    };
    let mut components = Vec::new();
    let mut refs = Vec::new();
    let group_quantum = quantum_name(Some(group));
    let (kx_primitive, kx_family, kx_extra) = match group {
        "x25519" => (
            "key-agree",
            Some("ECDH"),
            json!({"ellipticCurve": "other/Curve25519"}),
        ),
        "secp256r1" => (
            "key-agree",
            Some("ECDH"),
            json!({"ellipticCurve": "secg/secp256r1"}),
        ),
        "secp384r1" => (
            "key-agree",
            Some("ECDH"),
            json!({"ellipticCurve": "secg/secp384r1"}),
        ),
        "MLKEM512" => (
            "kem",
            Some("ML-KEM"),
            json!({"parameterSetIdentifier": "512", "nistQuantumSecurityLevel": 1}),
        ),
        "MLKEM768" => (
            "kem",
            Some("ML-KEM"),
            json!({"parameterSetIdentifier": "768", "nistQuantumSecurityLevel": 3}),
        ),
        "MLKEM1024" => (
            "kem",
            Some("ML-KEM"),
            json!({"parameterSetIdentifier": "1024", "nistQuantumSecurityLevel": 5}),
        ),
        // The hybrids: an ML-KEM and an ECDH share, combined (RFC 10024).
        _ => ("combiner", None, json!({})),
    };
    let kx_functions: &[&str] = if kx_primitive == "kem" || kx_primitive == "combiner" {
        &["keygen", "decapsulate"]
    } else {
        &["keygen", "keyderive"]
    };
    components.push(algorithm(
        group,
        kx_primitive,
        kx_family,
        kx_functions,
        group_quantum,
        kx,
        kx_extra,
    ));
    refs.push(format!("crypto/algorithm/{group}"));
    let mut schemes = Vec::new();
    if let Some(scheme) = scheme {
        let name = scheme_name(scheme);
        let alg = scheme_algorithm(scheme);
        components.push(algorithm(
            &name,
            "signature",
            family_of(alg),
            &["verify"],
            quantum_name(alg),
            signature,
            json!({}),
        ));
        refs.push(format!("crypto/algorithm/{name}"));
        schemes.push(name);
    }
    let suite = negotiated.suite.as_str();
    let aead = if suite.contains("AES_128_GCM") {
        Some(("AES-128-GCM", "AES", "128", "gcm"))
    } else if suite.contains("AES_256_GCM") {
        Some(("AES-256-GCM", "AES", "256", "gcm"))
    } else if suite.contains("CHACHA20") {
        Some(("ChaCha20-Poly1305", "ChaCha20", "256", "other"))
    } else {
        None
    };
    if let Some((name, family, size, mode)) = aead {
        let mut props = json!({
            "primitive": "ae",
            "algorithmFamily": family,
            "parameterSetIdentifier": size,
            "mode": mode,
            "executionEnvironment": "unknown",
            "implementationPlatform": "unknown",
            "certificationLevel": ["none"],
            "cryptoFunctions": ["encrypt", "decrypt"],
        });
        if mode == "other" {
            if let Value::Object(map) = &mut props {
                map.remove("mode");
            }
        }
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/algorithm/{name}"),
            "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "evidence": {"occurrences": occurrence},
        }));
        refs.push(format!("crypto/algorithm/{name}"));
    }
    for (index, entry) in entries.iter().enumerate() {
        let info = &entry.info;
        let position = index + 1;
        let cert_alg_ref = format!("crypto/algorithm/{}", info.signature_algorithm);
        let mut cert_alg = algorithm(
            &info.signature_algorithm,
            "signature",
            family_of(info.judged_as),
            &["verify"],
            entry.quantum,
            &entry.judgement,
            json!({}),
        );
        cert_alg["cryptoProperties"]["oid"] = json!(info.signature_oid);
        if !components
            .iter()
            .any(|c| c["bom-ref"] == cert_alg_ref.as_str())
        {
            components.push(cert_alg);
        }
        let key_ref = format!("crypto/key/certificate-{position}");
        let mut key_props = json!({"type": "public-key", "format": "X.509 SubjectPublicKeyInfo"});
        if let Some(bits) = info.public_key_bits {
            key_props["size"] = json!(bits);
        }
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": key_ref,
            "name": info.public_key,
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": key_props},
            "evidence": {"occurrences": occurrence},
        }));
        let cert_ref = format!("crypto/certificate/{position}");
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": cert_ref,
            "name": info.subject,
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "serialNumber": info.serial,
                    "subjectName": info.subject,
                    "issuerName": info.issuer,
                    "notValidBefore": info.not_before,
                    "notValidAfter": info.not_after,
                    "signatureAlgorithmRef": cert_alg_ref,
                    "subjectPublicKeyRef": key_ref,
                    "certificateFormat": "X.509",
                },
            },
            "evidence": {"occurrences": occurrence},
            "properties": [
                cbom::property("chain-position", position.to_string()),
                cbom::property("signature-verified", entry.signature.is_ok().to_string()),
            ],
        }));
        refs.push(cert_ref);
    }
    components.insert(
        0,
        json!({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/protocol/tls",
            "name": format!("{} at {target}", version_name(negotiated.version)),
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": match negotiated.version {
                        ProtocolVersion::TLSv1_3 => "1.3",
                        _ => "1.2",
                    },
                    "cipherSuites": [{
                        "name": negotiated.suite,
                        "identifiers": [format!("0x{:04X}", negotiated.suite_code)],
                        "algorithms": refs.iter().filter(|r| r.starts_with("crypto/algorithm/")).collect::<Vec<_>>(),
                        "tlsGroups": [group],
                        "tlsSignatureSchemes": schemes,
                    }],
                    "cryptoRefArray": refs,
                },
            },
            "evidence": {"occurrences": occurrence},
        }),
    );
    components
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    use super::provider::{SECP384R1, SECP384R1MLKEM1024, X25519, X25519MLKEM768};
    use super::*;

    fn selected(groups: &[&'static Group], hint: Option<usize>) -> KeyShareSelection {
        let supported = provider::provider(groups).kx_groups;
        FirstGroupAndItsHalf.select_key_shares(hint, &supported)
    }

    #[test]
    fn key_shares_of_the_first_group_and_its_half() {
        let none = KeyShareSelection::new;
        assert_eq!(selected(&ALL_GROUPS, None), none().with(0).with(6));
        assert_eq!(selected(&POST_QUANTUM_GROUPS, None), none().with(0));
        assert_eq!(
            selected(&[&SECP384R1MLKEM1024, &X25519, &SECP384R1], None),
            none().with(0).with(2)
        );
        assert_eq!(selected(&[&X25519, &X25519MLKEM768], None), none().with(0));
        assert_eq!(selected(&[], None), none());
        // A hint changes nothing.
        assert_eq!(selected(&ALL_GROUPS, Some(3)), none().with(0).with(6));
    }

    #[test]
    fn classical_halves() {
        let halves: Vec<Option<NamedGroup>> = ALL_GROUPS
            .iter()
            .map(|g| classical_half(NamedGroup::from(g.code())))
            .collect();
        assert_eq!(
            halves,
            [
                Some(NamedGroup::X25519),
                Some(NamedGroup::secp256r1),
                Some(NamedGroup::secp384r1),
                None,
                None,
                None,
                None,
                None,
                None,
            ]
        );
        // A group that is not in the table.
        assert_eq!(classical_half(NamedGroup::secp521r1), None);
    }

    #[test]
    fn targets() {
        let t = parse_target("example.com").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("example.com", 443));
        let t = parse_target("127.0.0.1:8443").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("127.0.0.1", 8443));
        let t = parse_target("[::1]:4433").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 4433));
        let t = parse_target("::1").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 443));
        for bad in [
            "https://example.com",
            "example.com:0",
            "example.com:x",
            ":443",
            "[::1",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }

    /// Once the peer has reset the connection, macOS answers `EINVAL` to a
    /// socket option. That is a closed connection, not a failed one.
    #[test]
    fn a_reset_connection_reads_as_closed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || drop(listener.accept()));
        let stream = TcpStream::connect(address).expect("connect");
        server.join().expect("server");
        let mut wire = Wire {
            stream,
            deadline: Instant::now() + Duration::from_secs(5),
            received: 0,
            first: Vec::new(),
        };
        // The peer has closed, so it answers this write with a reset.
        let _ = wire.write(&[0u8; 600]);
        std::thread::sleep(Duration::from_millis(300));
        let mut buf = [0u8; 16];
        match wire.read(&mut buf) {
            // End of stream: rustls turns it into `UnexpectedEof`.
            Ok(0) => {}
            Ok(n) => panic!("read {n} bytes from a closed connection"),
            Err(e) => {
                let closed = matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                );
                assert!(closed, "{e:?}");
                assert_eq!(failure(&e, &[], 5).code, "connection-closed");
            }
        }
    }
}
