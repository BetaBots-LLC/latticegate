//! The built-in HTTPS client for [`RemoteJwks`](crate::RemoteJwks)
//! (feature `fetch`).

use core::fmt;
use std::sync::Arc;

use futures_util::future::{Either, select};
use http::header::{ACCEPT, CONNECTION, HOST, USER_AGENT};
use http::{Request, Response, Uri};
use http_body_util::{BodyExt as _, Empty, LengthLimitError, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{BoxFuture, FetchError, JwksFetcher};

/// The largest response head (status line and headers) [`HttpsFetcher`]
/// reads: 16 KiB. A JWK Set response needs a few hundred bytes.
pub const MAX_RESPONSE_HEAD_LEN: usize = 16 * 1024;

/// The default [`JwksFetcher`]: one HTTP/1.1 `GET` with hyper, over TLS
/// with rustls and its aws-lc-rs provider.
///
/// * TLS 1.3 only. The key exchange groups are the aws-lc-rs provider's
///   defaults (rustls 0.23.48): X25519MLKEM768, the post-quantum hybrid,
///   first, then P-384, X25519 and P-256. The first ClientHello carries a
///   key share for X25519MLKEM768 and one for its X25519 component, so a
///   server that supports the hybrid negotiates it and one that does not
///   falls back to a classical group; see
///   [`key_exchange_groups`](Self::key_exchange_groups).
/// * Server certificates are verified against the operating system's root
///   certificates (`rustls-native-certs`), or only against the roots you
///   give to [`with_root_certificates_pem`](Self::with_root_certificates_pem).
/// * No redirects are followed here, no cookies, no proxy, no compression;
///   the body is read up to the limit [`RemoteJwks`](crate::RemoteJwks)
///   passes and no further, while it streams in. The response head (status
///   line and headers) may be at most [`MAX_RESPONSE_HEAD_LEN`].
#[derive(Clone)]
pub struct HttpsFetcher {
    tls: TlsConnector,
}

impl HttpsFetcher {
    /// A fetcher that trusts the operating system's root certificates.
    ///
    /// # Errors
    ///
    /// When no root certificate can be loaded.
    pub fn new() -> Result<Self, FetchError> {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            let detail = loaded
                .errors
                .first()
                .map_or_else(|| "none found".to_owned(), ToString::to_string);
            return Err(FetchError::new(format!(
                "no usable root certificate in the system store ({detail})"
            )));
        }
        Self::with_roots(roots)
    }

    /// A fetcher that trusts only the certificates in `pem` (one or more
    /// `-----BEGIN CERTIFICATE-----` blocks): for an issuer behind a
    /// private certificate authority, and for tests.
    ///
    /// # Errors
    ///
    /// When `pem` holds no certificate or one that cannot be parsed.
    pub fn with_root_certificates_pem(pem: &[u8]) -> Result<Self, FetchError> {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|error| {
                FetchError::new(format!("the PEM root certificates cannot be read: {error}"))
            })?;
            roots.add(certificate).map_err(|error| {
                FetchError::new(format!("a PEM root certificate is not usable: {error}"))
            })?;
        }
        if roots.is_empty() {
            return Err(FetchError::new(
                "the PEM text holds no -----BEGIN CERTIFICATE----- block",
            ));
        }
        Self::with_roots(roots)
    }

    fn with_roots(roots: RootCertStore) -> Result<Self, FetchError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(FetchError::new)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    /// The key exchange groups this fetcher offers, most preferred first
    /// (their IANA names, for example `X25519MLKEM768`).
    #[must_use]
    pub fn key_exchange_groups(&self) -> Vec<String> {
        self.tls
            .config()
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect()
    }
}

impl fmt::Debug for HttpsFetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsFetcher")
            .field("key_exchange_groups", &self.key_exchange_groups())
            .finish_non_exhaustive()
    }
}

impl JwksFetcher for HttpsFetcher {
    fn fetch(
        &self,
        uri: &Uri,
        max_body_len: usize,
    ) -> BoxFuture<Result<Response<Vec<u8>>, FetchError>> {
        Box::pin(get(self.tls.clone(), uri.clone(), max_body_len))
    }
}

async fn get(
    tls: TlsConnector,
    uri: Uri,
    max_body_len: usize,
) -> Result<Response<Vec<u8>>, FetchError> {
    let authority = uri
        .authority()
        .ok_or_else(|| FetchError::new("the URL has no host"))?
        .clone();
    let host = authority.host();
    let bare_host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let https = uri.scheme_str() == Some("https");
    let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
    let request = Request::get(uri.path_and_query().map_or("/", |path| path.as_str()))
        .header(HOST, authority.as_str())
        .header(ACCEPT, "application/jwk-set+json, application/json")
        .header(
            USER_AGENT,
            concat!("latticegate-tower/", env!("CARGO_PKG_VERSION")),
        )
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(FetchError::new)?;
    let tcp = TcpStream::connect((bare_host, port))
        .await
        .map_err(FetchError::new)?;
    tcp.set_nodelay(true).map_err(FetchError::new)?;
    if https {
        let name = ServerName::try_from(bare_host.to_owned()).map_err(FetchError::new)?;
        let stream = tls.connect(name, tcp).await.map_err(FetchError::new)?;
        exchange(TokioIo::new(stream), request, max_body_len).await
    } else {
        exchange(TokioIo::new(tcp), request, max_body_len).await
    }
}

/// Sends the request and reads the response on one connection, driving
/// the connection in the same future: dropping it (on timeout) closes the
/// socket, and no task is left behind.
async fn exchange<T>(
    io: T,
    request: Request<Empty<Bytes>>,
    max_body_len: usize,
) -> Result<Response<Vec<u8>>, FetchError>
where
    T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        // Caps the read buffer, and so the response head, which the body
        // limit does not cover (hyper's default is about 400 KiB).
        .max_buf_size(MAX_RESPONSE_HEAD_LEN)
        .handshake(io)
        .await
        .map_err(FetchError::new)?;
    let exchange = Box::pin(async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(FetchError::new)?;
        let (parts, body) = response.into_parts();
        let body = Limited::new(body, max_body_len)
            .collect()
            .await
            .map_err(|error| {
                if error.is::<LengthLimitError>() {
                    FetchError::body_too_large(max_body_len)
                } else {
                    FetchError::new(error)
                }
            })?
            .to_bytes();
        Ok(Response::from_parts(parts, body.to_vec()))
    });
    match select(exchange, Box::pin(connection)).await {
        Either::Left((outcome, _connection)) => outcome,
        // The connection ended first (the server closed it after the
        // response, or it failed): whatever was received is in the body.
        Either::Right((_closed, exchange)) => exchange.await,
    }
}
