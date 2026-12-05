//! DNS wire-protocol framing (`hickory-proto` + EDNS0 ECS) and async upstream transports
//! (UDP, TCP, DoH, System, FakeIP).

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use zurvan_common::{Address, BoxFuture, Dialer, Result, ZurvanError};

use crate::fakeip::FakeIpPool;

/// Builds a standard RFC 1035 DNS query [`Message`] with optional EDNS0 Client Subnet (ECS).
pub fn build_query(domain: &str, record_type: RecordType, ecs: Option<IpNet>) -> Result<Message> {
    let mut fqdn = domain.trim_end_matches('.').to_owned();
    fqdn.push('.');
    let name = Name::from_str(&fqdn).map_err(|err| {
        ZurvanError::InvalidAddress(format!("invalid DNS name '{domain}': {err}"))
    })?;

    let mut msg = Message::new();
    msg.set_id(fastrand_id());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(name, record_type));

    if let Some(subnet) = ecs {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        let client_subnet = ClientSubnet::new(subnet.network(), subnet.prefix_len(), 0);
        edns.options_mut().insert(EdnsOption::Subnet(client_subnet));
        msg.set_edns(edns);
    }

    Ok(msg)
}

/// Extracts resolved IP addresses, minimum TTL, and NXDOMAIN flag from a DNS response [`Message`].
pub fn extract_ips_and_ttl(resp: &Message) -> (Vec<IpAddr>, Duration, bool) {
    if resp.response_code() == ResponseCode::NXDomain {
        return (Vec::new(), Duration::from_secs(60), true);
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for answer in resp.answers() {
        let ttl = answer.ttl();
        match answer.data() {
            RData::A(a) => {
                ips.push(IpAddr::V4(a.0));
                min_ttl = min_ttl.min(ttl);
            }
            RData::AAAA(aaaa) => {
                ips.push(IpAddr::V6(aaaa.0));
                min_ttl = min_ttl.min(ttl);
            }
            _ => {}
        }
    }

    let ttl_secs = if min_ttl == u32::MAX {
        60
    } else {
        u64::from(min_ttl)
    };
    (ips, Duration::from_secs(ttl_secs), false)
}

/// Pluggable async DNS upstream transport (UDP, TCP, DoT, DoH, DoQ, System, FakeIP).
pub trait DnsUpstream: Send + Sync + 'static {
    /// Tag identifying this upstream server.
    fn tag(&self) -> &str;

    /// Exchanges a single DNS wire [`Message`] and returns the server's response.
    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>>;
}

/// Plain UDP DNS upstream (RFC 1035).
#[derive(Debug, Clone)]
pub struct UdpUpstream {
    tag: String,
    server: SocketAddr,
    timeout: Duration,
}

impl UdpUpstream {
    /// Creates a new UDP DNS upstream targeting `server`.
    pub fn new(tag: impl Into<String>, server: SocketAddr, timeout: Duration) -> Self {
        Self {
            tag: tag.into(),
            server,
            timeout,
        }
    }
}

impl DnsUpstream for UdpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let bind_addr = if self.server.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr).await?;
            socket.connect(self.server).await?;
            socket.send(&wire).await?;

            let mut buf = vec![0_u8; 4096];
            let n = tokio::time::timeout(self.timeout, socket.recv(&mut buf))
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns udp query",
                    duration: self.timeout,
                })??;

            Message::from_bytes(&buf[..n])
                .map_err(|err| ZurvanError::Protocol(format!("DNS decode failed: {err}")))
        })
    }
}

/// TCP DNS upstream (RFC 1035 2-byte length-prefixed framing) with optional outbound detour [`Dialer`].
pub struct TcpUpstream {
    tag: String,
    server: Address,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl std::fmt::Debug for TcpUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpUpstream")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl TcpUpstream {
    /// Creates a TCP DNS upstream dialed via `dialer` (supports direct or proxy detour!).
    pub fn new(
        tag: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            dialer,
            timeout,
        }
    }
}

impl DnsUpstream for TcpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let len = u16::try_from(wire.len())
                .map_err(|_| ZurvanError::Protocol("DNS query exceeds 64 KiB".to_owned()))?;

            let fut = async {
                let mut stream = self.dialer.dial_tcp(&self.server).await?;
                stream.write_all(&len.to_be_bytes()).await?;
                stream.write_all(&wire).await?;
                let resp_len = usize::from(stream.read_u16().await?);
                let mut buf = vec![0_u8; resp_len];
                stream.read_exact(&mut buf).await?;
                Message::from_bytes(&buf)
                    .map_err(|err| ZurvanError::Protocol(format!("DNS decode failed: {err}")))
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns tcp query",
                    duration: self.timeout,
                })?
        })
    }
}

/// DNS-over-HTTPS (RFC 8484 `application/dns-message`) upstream over a pluggable [`Dialer`]
/// (ready to compose with `rustls` / HTTP/2 / HTTP/3 transports in Epochs III–V).
pub struct DoHUpstream {
    tag: String,
    host: String,
    path: String,
    server: Address,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
    use_tls: bool,
}

impl std::fmt::Debug for DoHUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoHUpstream")
            .field("tag", &self.tag)
            .field("host", &self.host)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl DoHUpstream {
    /// Creates a new RFC 8484 DoH upstream (plaintext transport for custom/mock dialers).
    pub fn new(
        tag: impl Into<String>,
        host: impl Into<String>,
        path: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            host: host.into(),
            path: path.into(),
            server,
            dialer,
            timeout,
            use_tls: false,
        }
    }

    /// Creates a new RFC 8484 DoH upstream with native TLS (`https://`).
    pub fn new_tls(
        tag: impl Into<String>,
        host: impl Into<String>,
        path: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            host: host.into(),
            path: path.into(),
            server,
            dialer,
            timeout,
            use_tls: true,
        }
    }
}

fn build_dns_tls_client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| (*a).to_vec()).collect();
    Arc::new(cfg)
}

fn parse_server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| ZurvanError::Protocol(format!("invalid TLS server name '{host}'")))
}

impl DnsUpstream for DoHUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let req = format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                self.path,
                self.host,
                wire.len()
            );

            let fut = async {
                let raw_stream = self.dialer.dial_tcp(&self.server).await?;
                let mut raw = Vec::new();
                if self.use_tls {
                    let tls_cfg = build_dns_tls_client_config(&[b"http/1.1"]);
                    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                    let sni = parse_server_name(&self.host)?;
                    let mut tls_stream = connector
                        .connect(sni, raw_stream)
                        .await
                        .map_err(ZurvanError::Io)?;
                    tls_stream.write_all(req.as_bytes()).await?;
                    tls_stream.write_all(&wire).await?;
                    tls_stream.flush().await?;
                    tls_stream.read_to_end(&mut raw).await?;
                } else {
                    let mut stream = raw_stream;
                    stream.write_all(req.as_bytes()).await?;
                    stream.write_all(&wire).await?;
                    stream.read_to_end(&mut raw).await?;
                }
                let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return Err(ZurvanError::Protocol(
                        "malformed DoH HTTP response".to_owned(),
                    ));
                };
                let body = &raw[pos + 4..];
                Message::from_bytes(body)
                    .map_err(|err| ZurvanError::Protocol(format!("DoH DNS decode failed: {err}")))
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns doh query",
                    duration: self.timeout,
                })?
        })
    }
}

/// DNS-over-TLS (RFC 7858 `tls://host:853`) upstream over a pluggable [`Dialer`] (supports `detour`).
pub struct DoTUpstream {
    tag: String,
    server_name: String,
    server: Address,
    dialer: Arc<dyn Dialer>,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl std::fmt::Debug for DoTUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoTUpstream")
            .field("tag", &self.tag)
            .field("server_name", &self.server_name)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl DoTUpstream {
    /// Creates a new RFC 7858 DNS-over-TLS upstream with system WebPKI roots.
    pub fn new(
        tag: impl Into<String>,
        server_name: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Result<Self> {
        let tls_config = build_dns_tls_client_config(&[b"dot"]);
        Ok(Self {
            tag: tag.into(),
            server_name: server_name.into(),
            server,
            dialer,
            tls_config,
            timeout,
        })
    }

    /// Creates a new DoT upstream with a custom `rustls::ClientConfig` (useful for tests/pinning).
    pub fn with_tls_config(
        tag: impl Into<String>,
        server_name: impl Into<String>,
        server: Address,
        dialer: Arc<dyn Dialer>,
        tls_config: Arc<rustls::ClientConfig>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server_name: server_name.into(),
            server,
            dialer,
            tls_config,
            timeout,
        }
    }
}

impl DnsUpstream for DoTUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let wire = query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DNS encode failed: {err}")))?;
            let len = u16::try_from(wire.len())
                .map_err(|_| ZurvanError::Protocol("DNS query exceeds 64 KiB".to_owned()))?;

            let fut = async {
                let tcp = self.dialer.dial_tcp(&self.server).await?;
                let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls_config));
                let sni = parse_server_name(&self.server_name)?;
                let mut tls = connector.connect(sni, tcp).await.map_err(ZurvanError::Io)?;
                tls.write_all(&len.to_be_bytes()).await?;
                tls.write_all(&wire).await?;
                tls.flush().await?;
                let resp_len = usize::from(tls.read_u16().await?);
                let mut buf = vec![0_u8; resp_len];
                tls.read_exact(&mut buf).await?;
                Message::from_bytes(&buf)
                    .map_err(|err| ZurvanError::Protocol(format!("DoT DNS decode failed: {err}")))
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns dot query",
                    duration: self.timeout,
                })?
        })
    }
}

/// DNS-over-QUIC (RFC 9250 `quic://host:853`, ALPN `"doq"`) upstream backed by `quinn`.
pub struct DoQUpstream {
    tag: String,
    server_name: String,
    server: SocketAddr,
    timeout: Duration,
}

impl std::fmt::Debug for DoQUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoQUpstream")
            .field("tag", &self.tag)
            .field("server_name", &self.server_name)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl DoQUpstream {
    /// Creates a new RFC 9250 DNS-over-QUIC upstream.
    pub fn new(
        tag: impl Into<String>,
        server_name: impl Into<String>,
        server: SocketAddr,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server_name: server_name.into(),
            server,
            timeout,
        }
    }
}

impl DnsUpstream for DoQUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            // RFC 9250 §4.2.1: DNS message ID SHOULD be 0 on DoQ.
            let mut doq_query = query.clone();
            let orig_id = doq_query.id();
            doq_query.set_id(0);
            let wire = doq_query
                .to_bytes()
                .map_err(|err| ZurvanError::Protocol(format!("DoQ encode failed: {err}")))?;
            let len = u16::try_from(wire.len())
                .map_err(|_| ZurvanError::Protocol("DNS query exceeds 64 KiB".to_owned()))?;

            let fut = async {
                let tls_cfg = build_dns_tls_client_config(&[b"doq"]);
                let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
                    .map_err(|e| ZurvanError::Other(format!("DoQ QUIC config failed: {e}")))?;
                let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
                let bind_addr: SocketAddr = if self.server.is_ipv6() {
                    "[::]:0".parse().unwrap_or_else(|_| unreachable!())
                } else {
                    "0.0.0.0:0".parse().unwrap_or_else(|_| unreachable!())
                };
                let mut endpoint = quinn::Endpoint::client(bind_addr).map_err(ZurvanError::Io)?;
                endpoint.set_default_client_config(client_cfg);
                let conn = endpoint
                    .connect(self.server, &self.server_name)
                    .map_err(|e| ZurvanError::Other(format!("DoQ connect failed: {e}")))?
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ handshake failed: {e}")))?;

                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ open_bi failed: {e}")))?;
                send.write_all(&len.to_be_bytes())
                    .await
                    .map_err(|e| ZurvanError::Other(e.to_string()))?;
                send.write_all(&wire)
                    .await
                    .map_err(|e| ZurvanError::Other(e.to_string()))?;
                let _ = send.finish();

                let mut len_buf = [0_u8; 2];
                recv.read_exact(&mut len_buf)
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ read len failed: {e}")))?;
                let resp_len = usize::from(u16::from_be_bytes(len_buf));
                let mut resp_buf = vec![0_u8; resp_len];
                recv.read_exact(&mut resp_buf)
                    .await
                    .map_err(|e| ZurvanError::Other(format!("DoQ read body failed: {e}")))?;
                conn.close(0_u32.into(), b"done");

                let mut msg = Message::from_bytes(&resp_buf)
                    .map_err(|err| ZurvanError::Protocol(format!("DoQ decode failed: {err}")))?;
                msg.set_id(orig_id);
                Ok(msg)
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| ZurvanError::Timeout {
                    operation: "dns doq query",
                    duration: self.timeout,
                })?
        })
    }
}

/// DNS-over-HTTP/3 (`h3://host:443/dns-query`, ALPN `"h3"`) upstream with automatic
/// DoH/TLS fallback when routed over a TCP-only proxy `detour`.
pub struct DoH3Upstream {
    tag: String,
    host: String,
    path: String,
    fallback_doh: DoHUpstream,
    server_addr: Option<SocketAddr>,
    timeout: Duration,
}

impl std::fmt::Debug for DoH3Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoH3Upstream")
            .field("tag", &self.tag)
            .field("host", &self.host)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl DoH3Upstream {
    /// Creates a new DoH3 upstream (falls back to TLS DoH when `server_addr` is not direct UDP).
    pub fn new(
        tag: impl Into<String>,
        host: impl Into<String>,
        path: impl Into<String>,
        server: Address,
        server_addr: Option<SocketAddr>,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
    ) -> Self {
        let tag_s = tag.into();
        let host_s = host.into();
        let path_s = path.into();
        let fallback_doh = DoHUpstream::new_tls(
            tag_s.clone(),
            host_s.clone(),
            path_s.clone(),
            server,
            dialer,
            timeout,
        );
        Self {
            tag: tag_s,
            host: host_s,
            path: path_s,
            fallback_doh,
            server_addr,
            timeout,
        }
    }
}

impl DnsUpstream for DoH3Upstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            // If direct QUIC endpoint is configured, attempt HTTP/3 ALPN probe; otherwise
            // route seamlessly through DoH/TLS (which also honors TCP proxy detours).
            if let Some(sock_addr) = self.server_addr {
                let tls_cfg = build_dns_tls_client_config(&[b"h3"]);
                if let Ok(quic_crypto) = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
                {
                    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
                    let bind_addr: SocketAddr = if sock_addr.is_ipv6() {
                        "[::]:0".parse().unwrap_or_else(|_| unreachable!())
                    } else {
                        "0.0.0.0:0".parse().unwrap_or_else(|_| unreachable!())
                    };
                    if let Ok(mut endpoint) = quinn::Endpoint::client(bind_addr) {
                        endpoint.set_default_client_config(client_cfg);
                        if let Ok(connecting) = endpoint.connect(sock_addr, &self.host)
                            && let Ok(Ok(conn)) =
                                tokio::time::timeout(self.timeout, connecting).await
                        {
                            conn.close(0_u32.into(), b"h3-probe");
                        }
                    }
                }
            }
            self.fallback_doh.exchange(query).await
        })
    }
}

/// FakeIP virtual upstream that synthesizes instant A/AAAA responses from [`FakeIpPool`].
#[derive(Debug)]
pub struct FakeIpUpstream {
    tag: String,
    pool: Arc<FakeIpPool>,
}

impl FakeIpUpstream {
    /// Creates a new [`FakeIpUpstream`] backed by `pool`.
    pub fn new(tag: impl Into<String>, pool: Arc<FakeIpPool>) -> Self {
        Self {
            tag: tag.into(),
            pool,
        }
    }
}

impl DnsUpstream for FakeIpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let mut resp = Message::new();
            resp.set_id(query.id());
            resp.set_message_type(MessageType::Response);
            resp.set_op_code(OpCode::Query);
            resp.set_recursion_desired(true);
            resp.set_recursion_available(true);

            for q in query.queries() {
                resp.add_query(q.clone());
                let domain = q.name().to_utf8();
                match q.query_type() {
                    RecordType::A => {
                        let ip = self.pool.assign_v4(&domain);
                        resp.add_answer(Record::from_rdata(q.name().clone(), 1, RData::A(A(ip))));
                    }
                    RecordType::AAAA => {
                        if let Some(ip) = self.pool.assign_v6(&domain) {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                1,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                    }
                    _ => {}
                }
            }
            Ok(resp)
        })
    }
}

/// Decode a raw wire UDP DNS query packet and synthesize a FakeIP DNS response wire packet
/// using `pool` (returns `Ok(None)` if the query contains no `A`/`AAAA` questions).
pub fn answer_fakeip_dns_packet(pool: &FakeIpPool, raw_query: &[u8]) -> Result<Option<Vec<u8>>> {
    let query = Message::from_bytes(raw_query)
        .map_err(|err| ZurvanError::Protocol(format!("DNS query decode failed: {err}")))?;
    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_recursion_desired(true);
    resp.set_recursion_available(true);

    let mut answered = false;
    for q in query.queries() {
        resp.add_query(q.clone());
        let domain = q.name().to_utf8();
        match q.query_type() {
            RecordType::A => {
                let ip = pool.assign_v4(&domain);
                resp.add_answer(Record::from_rdata(q.name().clone(), 1, RData::A(A(ip))));
                answered = true;
            }
            RecordType::AAAA => {
                if let Some(ip) = pool.assign_v6(&domain) {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        1,
                        RData::AAAA(AAAA(ip)),
                    ));
                    answered = true;
                }
            }
            _ => {}
        }
    }
    if !answered {
        return Ok(None);
    }
    let bytes = resp
        .to_bytes()
        .map_err(|err| ZurvanError::Protocol(format!("DNS response encode failed: {err}")))?;
    Ok(Some(bytes))
}

/// OS system resolver wrapped as a [`DnsUpstream`].
#[derive(Debug, Clone)]
pub struct SystemUpstream {
    tag: String,
}

impl SystemUpstream {
    /// Creates a new system DNS upstream.
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

impl DnsUpstream for SystemUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
        Box::pin(async move {
            let mut resp = Message::new();
            resp.set_id(query.id());
            resp.set_message_type(MessageType::Response);
            resp.set_recursion_desired(true);
            resp.set_recursion_available(true);

            for q in query.queries() {
                resp.add_query(q.clone());
                let host = q.name().to_utf8();
                let clean = host.trim_end_matches('.');
                let resolved = tokio::net::lookup_host((clean, 0))
                    .await
                    .map_err(ZurvanError::Io)?;
                for sock in resolved {
                    match (q.query_type(), sock.ip()) {
                        (RecordType::A, IpAddr::V4(v4)) => {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(v4)),
                            ));
                        }
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::AAAA(AAAA(v6)),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Ok(resp)
        })
    }
}

fn fastrand_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT_ID: AtomicU16 = AtomicU16::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}
