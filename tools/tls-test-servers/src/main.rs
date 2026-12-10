//! TLS servers on loopback for the tests of `latticegate scan tls`
//! (decision record 0020), and a smoke test of a built tool.
//!
//! `serve SCENARIO --dir DIR` writes the scenario's CA certificate to
//! `DIR/ca.pem`, listens on 127.0.0.1, prints `listening ADDRESS` and serves
//! until its standard input closes. `smoke --bin PATH` runs PATH's `scan
//! tls` against the `hybrid` scenario and checks the result.

use std::io::{BufRead as _, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    NamedGroup, ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme,
    SupportedProtocolVersion,
};

/// A certificate chain for `localhost` and 127.0.0.1, its key, and the CA.
struct Pki {
    ca_pem: String,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn key(alg: &'static rcgen::SignatureAlgorithm) -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(alg).expect("key generation")
}

fn ca_params(name: &str) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params
}

fn leaf_params(common_name: rcgen::DnValue) -> rcgen::CertificateParams {
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params
}

/// A CA and a leaf, both with keys of `alg`.
fn pki(alg: &'static rcgen::SignatureAlgorithm) -> Pki {
    pki_with(alg, leaf_params("localhost".into()))
}

fn pki_with(alg: &'static rcgen::SignatureAlgorithm, leaf: rcgen::CertificateParams) -> Pki {
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params("latticegate scan test CA"), key(alg))
        .expect("CA");
    let leaf_key = key(alg);
    let cert = leaf.signed_by(&leaf_key, &ca).expect("leaf");
    Pki {
        ca_pem: ca.pem(),
        chain: vec![cert.der().clone(), ca.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

/// An RSA root, an ML-DSA-65 intermediate it signs, and an ML-DSA-65 leaf
/// the intermediate signs: the leaf alone looks post-quantum.
fn rsa_root_mldsa_chain() -> Pki {
    let root = rcgen::CertifiedIssuer::self_signed(
        ca_params("latticegate scan RSA root"),
        key(&rcgen::PKCS_RSA_SHA256),
    )
    .expect("root");
    let intermediate = rcgen::CertifiedIssuer::signed_by(
        ca_params("latticegate scan ML-DSA intermediate"),
        key(&rcgen::PKCS_ML_DSA_65),
        &root,
    )
    .expect("intermediate");
    let leaf_key = key(&rcgen::PKCS_ML_DSA_65);
    let leaf = leaf_params("localhost".into())
        .signed_by(&leaf_key, &intermediate)
        .expect("leaf");
    Pki {
        ca_pem: root.pem(),
        chain: vec![leaf.der().clone(), intermediate.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

/// A chain of a leaf and 200 copies of its CA (about 90 KiB): a
/// Certificate message larger than a TLS handshake message may be.
fn oversized_pki() -> Pki {
    let mut pki = pki(&rcgen::PKCS_ECDSA_P256_SHA256);
    let ca = pki.chain[1].clone();
    pki.chain.extend(std::iter::repeat_n(ca, 200));
    pki
}

fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = default_provider();
    provider.kx_groups = groups;
    Arc::new(provider)
}

fn config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
    pki: &Pki,
) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider(groups))
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(pki.chain.clone(), pki.key.clone_key())
            .expect("certificate"),
    )
}

/// A signing key whose handshake signatures do not verify: the scanner must
/// not take the certificate on trust.
#[derive(Debug)]
struct BadKey(Arc<dyn SigningKey>);

#[derive(Debug)]
struct BadSigner(Box<dyn Signer>);

impl SigningKey for BadKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.0
            .choose_scheme(offered)
            .map(|s| Box::new(BadSigner(s)) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

impl Signer for BadSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut signature = self.0.sign(message)?;
        let last = signature.len() - 1;
        signature[last] ^= 0x55;
        signature[10] ^= 0x55;
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        self.0.scheme()
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn bad_signature_config(pki: &Pki) -> Arc<ServerConfig> {
    let provider = provider(vec![kx_group::X25519MLKEM768, kx_group::X25519]);
    let key = provider
        .key_provider
        .load_private_key(pki.key.clone_key())
        .expect("key");
    let certified = CertifiedKey::new(pki.chain.clone(), Arc::new(BadKey(key)));
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(TLS13)
            .expect("versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(certified)))),
    )
}

const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
const BOTH: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

/// What the server does with each connection.
enum Behaviour {
    Tls(Arc<ServerConfig>),
    /// Chooses the group in its own order among those the client offers.
    Preference(Vec<(NamedGroup, Arc<ServerConfig>)>),
    Stall,
    Close,
    Http,
    /// Sends a record header, then one byte every 300 ms.
    Drip,
}

fn handshake(mut conn: ServerConnection, stream: &mut TcpStream) {
    while conn.is_handshaking() {
        if conn.complete_io(stream).is_err() {
            return;
        }
    }
    let _ = conn.complete_io(stream);
}

fn serve_one(behaviour: &Behaviour, mut stream: TcpStream, held: &mut Vec<TcpStream>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    match behaviour {
        Behaviour::Tls(config) => {
            let conn = ServerConnection::new(config.clone()).expect("connection");
            handshake(conn, &mut stream);
        }
        Behaviour::Preference(configs) => {
            let mut acceptor = Acceptor::default();
            let accepted = loop {
                if acceptor.read_tls(&mut stream).unwrap_or(0) == 0 {
                    break None;
                }
                match acceptor.accept() {
                    Ok(Some(accepted)) => break Some(accepted),
                    Ok(None) => {}
                    Err(_) => break None,
                }
            };
            let Some(accepted) = accepted else { return };
            let offered: Vec<NamedGroup> = accepted
                .client_hello()
                .named_groups()
                .map(<[NamedGroup]>::to_vec)
                .unwrap_or_default();
            let config = configs
                .iter()
                .find(|(group, _)| offered.contains(group))
                .map_or_else(|| configs[0].1.clone(), |(_, c)| c.clone());
            if let Ok(conn) = accepted.into_connection(config) {
                handshake(conn, &mut stream);
            }
        }
        Behaviour::Stall => held.push(stream),
        Behaviour::Close => drop(stream),
        Behaviour::Http => {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        }
        Behaviour::Drip => {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            for _ in 0..200 {
                if stream.write_all(&[0x02]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(300));
            }
        }
    }
}

/// The scenarios: (behaviour, CA certificate).
fn scenario(name: &str) -> Option<(Behaviour, String)> {
    let p256 = || pki(&rcgen::PKCS_ECDSA_P256_SHA256);
    Some(match name {
        "classical" => {
            let pki = p256();
            let c = config(vec![kx_group::X25519, kx_group::SECP256R1], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "hybrid" => {
            let pki = p256();
            let c = config(
                vec![kx_group::X25519MLKEM768, kx_group::X25519],
                TLS13,
                &pki,
            );
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "prefer-classical" => {
            let pki = p256();
            let behaviour = Behaviour::Preference(vec![
                (
                    NamedGroup::X25519,
                    config(vec![kx_group::X25519], TLS13, &pki),
                ),
                (
                    NamedGroup::X25519MLKEM768,
                    config(vec![kx_group::X25519MLKEM768], TLS13, &pki),
                ),
            ]);
            (behaviour, pki.ca_pem)
        }
        "rsa" => {
            let pki = pki(&rcgen::PKCS_RSA_SHA256);
            let c = config(vec![kx_group::X25519MLKEM768], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "p384-secp384r1mlkem1024" => {
            let pki = pki(&rcgen::PKCS_ECDSA_P384_SHA384);
            let c = config(vec![&SECP384R1_MLKEM1024], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "secp256r1mlkem768" | "mlkem768" | "mlkem1024" => {
            let pki = pki(&rcgen::PKCS_ED25519);
            let group = match name {
                "secp256r1mlkem768" => kx_group::SECP256R1MLKEM768,
                "mlkem768" => kx_group::MLKEM768,
                _ => kx_group::MLKEM1024,
            };
            let c = config(vec![group], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "mldsa" => {
            let pki = pki(&rcgen::PKCS_ML_DSA_65);
            let c = config(vec![kx_group::X25519MLKEM768], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "rsa-root-mldsa-leaf" => {
            let pki = rsa_root_mldsa_chain();
            let c = config(vec![kx_group::X25519MLKEM768], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "tls12-ecdsa" | "tls12-rsa" => {
            let pki = if name == "tls12-rsa" {
                pki(&rcgen::PKCS_RSA_SHA256)
            } else {
                p256()
            };
            let c = config(vec![kx_group::X25519, kx_group::SECP256R1], TLS12, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "both-versions" => {
            let pki = p256();
            let c = config(vec![kx_group::X25519], BOTH, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "bad-signature" => {
            let pki = p256();
            (Behaviour::Tls(bad_signature_config(&pki)), pki.ca_pem)
        }
        "oversized-chain" => {
            let pki = oversized_pki();
            let c = config(vec![kx_group::X25519MLKEM768], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "control-names" => {
            let name = "\u{1b}[2K\u{202E}evil, O=Google Trust Services";
            let pki = pki_with(
                &rcgen::PKCS_ECDSA_P256_SHA256,
                leaf_params(rcgen::DnValue::Utf8String(name.to_owned())),
            );
            let c = config(vec![kx_group::X25519MLKEM768], TLS13, &pki);
            (Behaviour::Tls(c), pki.ca_pem)
        }
        "stall" => (Behaviour::Stall, String::new()),
        "close" => (Behaviour::Close, String::new()),
        "http" => (Behaviour::Http, String::new()),
        "drip" => (Behaviour::Drip, String::new()),
        _ => return None,
    })
}

/// Starts `name` in this process; its address.
fn start(name: &str, dir: &Path) -> Option<SocketAddr> {
    let (behaviour, ca) = scenario(name)?;
    std::fs::write(dir.join("ca.pem"), ca).expect("write ca.pem");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let address = listener.local_addr().expect("address");
    thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            serve_one(&behaviour, stream, &mut held);
        }
    });
    Some(address)
}

fn usage() -> ExitCode {
    eprintln!("usage: tls-test-servers serve SCENARIO --dir DIR | smoke --bin PATH");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["serve", name, "--dir", dir] => {
            let Some(address) = start(name, Path::new(dir)) else {
                eprintln!("unknown scenario {name}");
                return ExitCode::from(2);
            };
            println!("listening {address}");
            let _ = std::io::stdout().flush();
            // Serve until standard input closes (the test ends).
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                if line.is_err() {
                    break;
                }
            }
            ExitCode::SUCCESS
        }
        ["smoke", "--bin", bin] => smoke(&PathBuf::from(bin)),
        _ => usage(),
    }
}

/// The tool at `bin` scans the `hybrid` scenario: X25519MLKEM768 chosen,
/// the ECDSA signature verified, the certificate trusted through `--ca`,
/// and exit status 1 for the classical signature.
fn smoke(bin: &Path) -> ExitCode {
    let dir = std::env::temp_dir().join(format!("tls-test-servers-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let address = start("hybrid", &dir).expect("scenario");
    let output = Command::new(bin)
        .args([
            "scan",
            "tls",
            &address.to_string(),
            "--json",
            "--timeout",
            "10",
        ])
        .arg("--ca")
        .arg(dir.join("ca.pem"))
        .args(["--server-name", "localhost"])
        .output()
        .expect("run the tool");
    let _ = std::fs::remove_dir_all(&dir);
    let report: serde_json::Value = match serde_json::from_slice(&output.stdout) {
        Ok(report) => report,
        Err(e) => {
            eprintln!(
                "not JSON ({e}):\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return ExitCode::FAILURE;
        }
    };
    let ok = output.status.code() == Some(1)
        && report["key_exchange"]["group"] == "X25519MLKEM768"
        && report["signature"]["verified"] == true
        && report["certificate"]["trusted"] == true;
    if ok {
        println!("smoke: scan tls chose X25519MLKEM768 and verified the endpoint");
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "smoke failed (exit {:?}):\n{report:#}",
            output.status.code()
        );
        ExitCode::FAILURE
    }
}

// --------------------------------------------- SecP384r1MLKEM1024 (server)

/// SecP384r1MLKEM1024 (RFC 10024) for the server side, from AWS-LC's P-384
/// and ML-KEM-1024: the client share is the P-384 point (97 bytes) then the
/// ML-KEM-1024 encapsulation key; the server share is its point then the
/// ciphertext; the secret is the ECDH secret then the ML-KEM secret.
#[derive(Debug)]
struct Secp384r1MlKem1024;

static SECP384R1_MLKEM1024: Secp384r1MlKem1024 = Secp384r1MlKem1024;

impl SupportedKxGroup for Secp384r1MlKem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Err(rustls::Error::General("server side only".to_owned()))
    }

    fn start_and_complete(&self, client: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
        use aws_lc_rs::agreement;
        let bad = || rustls::Error::General("bad SecP384r1MLKEM1024 share".to_owned());
        if client.len() != 97 + 1568 {
            return Err(bad());
        }
        let (point, ek) = client.split_at(97);
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let private = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P384, &rng)
            .map_err(|_| bad())?;
        let public = private.compute_public_key().map_err(|_| bad())?;
        let ecdh = agreement::agree_ephemeral(
            private,
            agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, point),
            bad(),
            |secret| Ok(secret.to_vec()),
        )?;
        let ek = aws_lc_rs::kem::EncapsulationKey::new(&aws_lc_rs::kem::ML_KEM_1024, ek)
            .map_err(|_| bad())?;
        let (ciphertext, mlkem) = ek.encapsulate().map_err(|_| bad())?;
        let mut share = public.as_ref().to_vec();
        share.extend_from_slice(ciphertext.as_ref());
        let mut secret = ecdh;
        secret.extend_from_slice(mlkem.as_ref());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: share,
            secret: rustls::crypto::SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::Unknown(0x11ED)
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}
