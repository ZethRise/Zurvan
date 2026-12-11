use std::collections::HashMap;
use std::io::{self, BufReader};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use arc_swap::ArcSwap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{EchConfig, EchMode};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs as aws_lc;
use rustls::pki_types::{CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};
use zurvan_common::{BoxFuture, BoxedStream, ProxyStream, Result, Transport, ZurvanError};

pub fn pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc::default_provider();
    provider.kx_groups = vec![
        aws_lc::kx_group::X25519MLKEM768,
        aws_lc::kx_group::X25519,
        aws_lc::kx_group::SECP256R1,
        aws_lc::kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

pub fn compact_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc::default_provider();
    provider.kx_groups = vec![
        aws_lc::kx_group::X25519,
        aws_lc::kx_group::SECP256R1,
        aws_lc::kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

pub fn load_certified_key_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<CertifiedKey>> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| ZurvanError::Protocol(format!("invalid PEM certificate: {err}")))?;
    if certs.is_empty() {
        return Err(ZurvanError::Protocol(
            "PEM certificate file contains no certificates".to_owned(),
        ));
    }

    let mut key_reader = BufReader::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|err| ZurvanError::Protocol(format!("invalid PEM private key: {err}")))?
        .ok_or_else(|| {
            ZurvanError::Protocol("PEM private key file contains no private key".to_owned())
        })?;

    let signing_key = aws_lc::sign::any_supported_type(&key)
        .map_err(|err| ZurvanError::Protocol(format!("unsupported private key type: {err}")))?;

    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

pub fn load_certified_key_from_files(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<Arc<CertifiedKey>> {
    let cert_pem = std::fs::read(cert_path)?;
    let key_pem = std::fs::read(key_path)?;
    load_certified_key_from_pem(&cert_pem, &key_pem)
}

pub fn generate_self_signed_pem(sans: Vec<String>) -> Result<(Vec<u8>, Vec<u8>)> {
    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|err| ZurvanError::Protocol(format!("rcgen failed: {err}")))?;
    Ok((
        certified.cert.pem().into_bytes(),
        certified.key_pair.serialize_pem().into_bytes(),
    ))
}

pub fn extract_ech_config_from_svcb_params(params: &[(u16, &[u8])]) -> Option<Vec<u8>> {
    const SVC_PARAM_ECH: u16 = 5;
    params
        .iter()
        .find(|&&(key, _)| key == SVC_PARAM_ECH)
        .map(|&(_, val)| val.to_vec())
}

#[derive(Debug, Default)]
struct CertTable {
    default_cert: Option<Arc<CertifiedKey>>,
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: HashMap<String, Arc<CertifiedKey>>,
}

#[derive(Debug)]
pub struct SniCertResolver {
    table: ArcSwap<CertTable>,
}

impl SniCertResolver {
    pub fn new(
        default_cert: Option<Arc<CertifiedKey>>,
        sni_certs: HashMap<String, Arc<CertifiedKey>>,
    ) -> Arc<Self> {
        let table = Self::build_table(default_cert, sni_certs);
        Arc::new(Self {
            table: ArcSwap::from_pointee(table),
        })
    }

    pub fn hot_reload(
        &self,
        default_cert: Option<Arc<CertifiedKey>>,
        sni_certs: HashMap<String, Arc<CertifiedKey>>,
    ) {
        let table = Self::build_table(default_cert, sni_certs);
        self.table.store(Arc::new(table));
    }

    fn build_table(
        default_cert: Option<Arc<CertifiedKey>>,
        sni_certs: HashMap<String, Arc<CertifiedKey>>,
    ) -> CertTable {
        let mut exact = HashMap::new();
        let mut wildcards = HashMap::new();
        for (domain, cert) in sni_certs {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = lower.strip_prefix("*.") {
                wildcards.insert(suffix.to_owned(), cert);
            } else {
                exact.insert(lower, cert);
            }
        }
        CertTable {
            default_cert,
            exact,
            wildcards,
        }
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let table = self.table.load();
        if let Some(sni) = client_hello.server_name() {
            let lower = sni.to_ascii_lowercase();
            if let Some(cert) = table.exact.get(&lower) {
                return Some(Arc::clone(cert));
            }
            if let Some((_, parent)) = lower.split_once('.')
                && let Some(cert) = table.wildcards.get(parent)
            {
                return Some(Arc::clone(cert));
            }
        }
        table.default_cert.clone()
    }
}

#[derive(Debug, Clone)]
pub struct TlsServerOptions {
    pub alpn: Vec<Vec<u8>>,

    pub client_ca_pem: Option<Vec<u8>>,
}

impl Default for TlsServerOptions {
    fn default() -> Self {
        Self {
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            client_ca_pem: None,
        }
    }
}

pub struct TlsServer {
    acceptor: TlsAcceptor,
    resolver: Arc<SniCertResolver>,
}

impl std::fmt::Debug for TlsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServer").finish_non_exhaustive()
    }
}

impl TlsServer {
    pub fn new(resolver: Arc<SniCertResolver>, options: TlsServerOptions) -> Result<Self> {
        let builder = ServerConfig::builder_with_provider(pq_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| ZurvanError::Protocol(format!("rustls server versions: {err}")))?;

        let mut config = if let Some(ca_pem) = options.client_ca_pem {
            let roots = build_root_store_from_pem(&ca_pem)?;
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), pq_crypto_provider())
                    .build()
                    .map_err(|err| ZurvanError::Protocol(format!("mTLS verifier build: {err}")))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>)
        } else {
            builder
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>)
        };

        config.alpn_protocols = options.alpn;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            resolver,
        })
    }

    pub fn cert_resolver(&self) -> &Arc<SniCertResolver> {
        &self.resolver
    }

    pub async fn accept<S: ProxyStream>(&self, stream: S) -> Result<TlsServerStream<S>> {
        let tls = self.acceptor.accept(stream).await?;
        Ok(TlsServerStream(tls))
    }
}

#[derive(Debug)]
struct NoCertVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug, Clone)]
pub struct TlsClientOptions {
    pub alpn: Vec<Vec<u8>>,
    pub custom_ca_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,

    pub ech_config_list: Option<Vec<u8>>,

    pub prefer_pq_kx: bool,
    pub insecure: bool,
}

impl Default for TlsClientOptions {
    fn default() -> Self {
        Self {
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            custom_ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            ech_config_list: None,
            prefer_pq_kx: true,
            insecure: false,
        }
    }
}

#[derive(Clone)]
pub struct TlsClient {
    connector: TlsConnector,
}

impl std::fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsClient").finish_non_exhaustive()
    }
}

impl TlsClient {
    pub fn new(options: TlsClientOptions) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca_pem) = &options.custom_ca_pem {
            let extra = build_root_store_from_pem(ca_pem)?;
            for anchor in extra.roots {
                roots.roots.push(anchor);
            }
        }

        let provider = if options.prefer_pq_kx {
            pq_crypto_provider()
        } else {
            compact_crypto_provider()
        };
        let provider_for_verifier = Arc::clone(&provider);
        let builder = if let Some(ech_bytes) = options.ech_config_list {
            let ech_cfg = EchConfig::new(
                EchConfigListBytes::from(ech_bytes),
                aws_lc::hpke::ALL_SUPPORTED_SUITES,
            )
            .map_err(|err| ZurvanError::Protocol(format!("invalid ECHConfigList: {err}")))?;
            ClientConfig::builder_with_provider(provider)
                .with_ech(EchMode::Enable(ech_cfg))
                .map_err(|err| ZurvanError::Protocol(format!("rustls ECH init: {err}")))?
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| ZurvanError::Protocol(format!("rustls client versions: {err}")))?
        };

        let mut config = if options.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerifier(provider_for_verifier)))
                .with_no_client_auth()
        } else if let (Some(cert_pem), Some(key_pem)) =
            (&options.client_cert_pem, &options.client_key_pem)
        {
            let mut cert_reader = BufReader::new(cert_pem.as_slice());
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| ZurvanError::Protocol(format!("invalid client PEM cert: {err}")))?;
            let mut key_reader = BufReader::new(key_pem.as_slice());
            let key = rustls_pemfile::private_key(&mut key_reader)
                .map_err(|err| ZurvanError::Protocol(format!("invalid client PEM key: {err}")))?
                .ok_or_else(|| ZurvanError::Protocol("missing client PEM key".to_owned()))?;
            builder
                .with_root_certificates(roots)
                .with_client_auth_cert(certs, key)
                .map_err(|err| ZurvanError::Protocol(format!("mTLS client auth: {err}")))?
        } else {
            builder.with_root_certificates(roots).with_no_client_auth()
        };

        config.alpn_protocols = options.alpn;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    pub async fn connect<S: ProxyStream>(
        &self,
        stream: S,
        server_name: &str,
    ) -> Result<TlsClientStream<S>> {
        let sni = ServerName::try_from(server_name.to_owned()).map_err(|err| {
            ZurvanError::InvalidAddress(format!("invalid SNI '{server_name}': {err}"))
        })?;
        let tls = self.connector.connect(sni, stream).await?;
        Ok(TlsClientStream(tls))
    }
}

impl Transport for TlsClient {
    fn wrap<'a>(
        &'a self,
        stream: BoxedStream,
        server_name: Option<&'a str>,
    ) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let sni = server_name.ok_or_else(|| {
                ZurvanError::InvalidAddress("TLS transport requires server_name".to_owned())
            })?;
            let wrapped = self.connect(stream, sni).await?;
            Ok(Box::new(wrapped) as BoxedStream)
        })
    }
}

#[derive(Debug)]
pub struct TlsClientStream<S>(pub client::TlsStream<S>);

impl<S> TlsClientStream<S> {
    pub fn negotiated_kx_group(&self) -> Option<rustls::NamedGroup> {
        self.0
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name)
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.0.get_ref().1.alpn_protocol()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for TlsClientStream<S> {}

#[derive(Debug)]
pub struct TlsServerStream<S>(pub server::TlsStream<S>);

impl<S> TlsServerStream<S> {
    pub fn negotiated_kx_group(&self) -> Option<rustls::NamedGroup> {
        self.0
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name)
    }

    pub fn server_name(&self) -> Option<&str> {
        self.0.get_ref().1.server_name()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsServerStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsServerStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for TlsServerStream<S> {}

fn build_root_store_from_pem(ca_pem: &[u8]) -> Result<RootCertStore> {
    let mut reader = BufReader::new(ca_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| ZurvanError::Protocol(format!("invalid CA PEM: {err}")))?;
    let mut store = RootCertStore::empty();
    for cert in certs {
        store
            .add(cert)
            .map_err(|err| ZurvanError::Protocol(format!("failed to add CA cert: {err}")))?;
    }
    Ok(store)
}
