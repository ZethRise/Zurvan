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
    /// Creates a new RFC 8484 DoH upstream.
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
        }
    }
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
                let mut stream = self.dialer.dial_tcp(&self.server).await?;
                stream.write_all(req.as_bytes()).await?;
                stream.write_all(&wire).await?;
                let mut raw = Vec::new();
                stream.read_to_end(&mut raw).await?;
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
