use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use zurvan_common::{Result, ZurvanError};
use zurvan_net::{TcpDialer, TcpDialerOptions, UdpSocketFactory, UdpSocketOptions};
use zurvan_tls::{TlsClient, TlsClientOptions};

use crate::dns_tunnel::codec::{
    DnsRecordType, build_dns_query, encode_query_name, extract_dns_response_payload,
};

pub trait DnsPacketExchange: Send + Sync + std::fmt::Debug {
    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
}

#[derive(Clone)]
pub enum DnsResolverEndpoint {
    Udp(SocketAddr),
    Doh {
        url: String,
        host: String,
        port: u16,
        path: String,
    },
    Dot {
        addr: SocketAddr,
        sni: String,
    },
    Doq {
        addr: SocketAddr,
        sni: String,
    },
    Doh3 {
        url: String,
        host: String,
        port: u16,
        path: String,
    },
    Custom {
        label: String,
        exchange: Arc<dyn DnsPacketExchange>,
    },
}

impl std::fmt::Debug for DnsResolverEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp(a) => write!(f, "udp://{a}"),
            Self::Doh { url, .. } | Self::Doh3 { url, .. } => write!(f, "{url}"),
            Self::Dot { addr, sni } => write!(f, "tls://{sni}@{addr}"),
            Self::Doq { addr, sni } => write!(f, "quic://{sni}@{addr}"),
            Self::Custom { label, .. } => write!(f, "custom://{label}"),
        }
    }
}

impl DnsResolverEndpoint {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if let Some(rest) = s.strip_prefix("udp://") {
            let addr = parse_host_port(rest, 53)?;
            return Ok(Self::Udp(addr));
        }
        if let Some(rest) = s.strip_prefix("https://") {
            let (host, port, path) = parse_https_url(rest, 443)?;
            return Ok(Self::Doh {
                url: s.to_owned(),
                host,
                port,
                path,
            });
        }
        if let Some(rest) = s.strip_prefix("h3://") {
            let (host, port, path) = parse_https_url(rest, 443)?;
            return Ok(Self::Doh3 {
                url: s.to_owned(),
                host,
                port,
                path,
            });
        }
        if let Some(rest) = s.strip_prefix("tls://") {
            let (sni, addr) = parse_tls_target(rest, 853)?;
            return Ok(Self::Dot { addr, sni });
        }
        if let Some(rest) = s.strip_prefix("quic://") {
            let (sni, addr) = parse_tls_target(rest, 853)?;
            return Ok(Self::Doq { addr, sni });
        }
        let addr = parse_host_port(s, 53)?;
        Ok(Self::Udp(addr))
    }

    pub async fn exchange(&self, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        match self {
            Self::Udp(addr) => exchange_udp(*addr, query, timeout).await,
            Self::Doh {
                host, port, path, ..
            }
            | Self::Doh3 {
                host, port, path, ..
            } => exchange_doh(host, *port, path, query, timeout).await,
            Self::Dot { addr, sni } => exchange_dot(*addr, sni, query, timeout).await,
            Self::Doq { addr, sni } => exchange_doq(*addr, sni, query, timeout).await,
            Self::Custom { exchange, .. } => {
                tokio::time::timeout(timeout, exchange.exchange(query))
                    .await
                    .map_err(|_| ZurvanError::Timeout {
                        operation: "dns_tunnel_exchange",
                        duration: timeout,
                    })?
            }
        }
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    let with_port = if raw.contains(':') {
        raw.to_owned()
    } else {
        format!("{raw}:{default_port}")
    };
    with_port
        .parse::<SocketAddr>()
        .map_err(|e| ZurvanError::InvalidAddress(format!("invalid resolver '{raw}': {e}")))
}

fn parse_tls_target(raw: &str, default_port: u16) -> Result<(String, SocketAddr)> {
    let trimmed = raw.trim_end_matches('/');
    if let Some((sni, addr_str)) = trimmed.split_once('@') {
        let addr = parse_host_port(addr_str, default_port)?;
        return Ok((sni.to_owned(), addr));
    }
    let addr = parse_host_port(trimmed, default_port)?;
    Ok((addr.ip().to_string(), addr))
}

fn parse_https_url(rest: &str, default_port: u16) -> Result<(String, u16, String)> {
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/dns-query".to_owned()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h.trim_matches(['[', ']']).to_owned(), port_num)
        } else {
            (authority.trim_matches(['[', ']']).to_owned(), default_port)
        }
    } else {
        (authority.trim_matches(['[', ']']).to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(ZurvanError::InvalidAddress(
            "empty DoH resolver host".into(),
        ));
    }
    Ok((host, port, path))
}

async fn exchange_udp(addr: SocketAddr, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let bind_addr = if addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocketFactory::new(UdpSocketOptions::default()).bind_tokio(bind_addr)?;
    sock.send_to(query, addr).await?;
    let mut buf = vec![0_u8; 4096];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_udp_exchange",
            duration: timeout,
        })??;
    buf.truncate(n);
    Ok(buf)
}

async fn exchange_dot(
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let fut = async {
        let tcp = TcpDialer::new(TcpDialerOptions::default())
            .connect(addr)
            .await?;
        let tls_client = TlsClient::new(TlsClientOptions {
            alpn: vec![b"dot".to_vec()],
            ..TlsClientOptions::default()
        })?;
        let mut tls = tls_client.connect(tcp, sni).await?;
        let len = (query.len() as u16).to_be_bytes();
        tls.write_all(&len).await?;
        tls.write_all(query).await?;
        tls.flush().await?;
        let mut rlen = [0_u8; 2];
        tls.read_exact(&mut rlen).await?;
        let resp_len = u16::from_be_bytes(rlen) as usize;
        if resp_len > 65535 {
            return Err(ZurvanError::Protocol("DoT response too large".into()));
        }
        let mut resp = vec![0_u8; resp_len];
        tls.read_exact(&mut resp).await?;
        Ok(resp)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_dot_exchange",
            duration: timeout,
        })?
}

async fn exchange_doh(
    host: &str,
    port: u16,
    path: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let fut = async {
        let addr = tokio::net::lookup_host((host, port))
            .await?
            .next()
            .ok_or_else(|| ZurvanError::InvalidAddress(format!("cannot resolve DoH '{host}'")))?;
        let tcp = TcpDialer::new(TcpDialerOptions::default())
            .connect(addr)
            .await?;
        let tls_client = TlsClient::new(TlsClientOptions {
            alpn: vec![b"http/1.1".to_vec()],
            ..TlsClientOptions::default()
        })?;
        let mut tls = tls_client.connect(tcp, host).await?;
        let b64 = URL_SAFE_NO_PAD.encode(query);
        let sep = if path.contains('?') { '&' } else { '?' };
        let req = format!(
            "GET {path}{sep}dns={b64} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut raw = Vec::with_capacity(2048);
        tls.take(128 * 1024).read_to_end(&mut raw).await?;
        let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(ZurvanError::Protocol("malformed DoH HTTP response".into()));
        };
        Ok(raw[hdr_end + 4..].to_vec())
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_doh_exchange",
            duration: timeout,
        })?
}

async fn exchange_doq(
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let fut = async {
        let bind_addr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let opts = crate::quic::QuicOptions {
            alpn: vec![b"doq".to_vec()],
            ..crate::quic::QuicOptions::default()
        };
        let ep = crate::quic::bind_quic_client(bind_addr, None, &opts)?;
        let conn = ep
            .connect(addr, sni)
            .map_err(|e| ZurvanError::Protocol(format!("DoQ connect error: {e}")))?
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ handshake error: {e}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ open_bi error: {e}")))?;
        send.write_all(&(query.len() as u16).to_be_bytes())
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ write len error: {e}")))?;
        send.write_all(query)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ write query error: {e}")))?;
        let _ = send.finish();
        let mut rlen = [0_u8; 2];
        recv.read_exact(&mut rlen)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ read len error: {e}")))?;
        let len = u16::from_be_bytes(rlen) as usize;
        let mut resp = vec![0_u8; len];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("DoQ read resp error: {e}")))?;
        Ok(resp)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "dns_doq_exchange",
            duration: timeout,
        })?
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResolverSchedule {
    #[default]
    LowestRtt,
    RoundRobin,
    Multipath,
    Duplicate,
}

#[derive(Debug)]
struct ResolverHealth {
    endpoint: DnsResolverEndpoint,
    ewma_rtt_us: AtomicU64,
    consecutive_failures: AtomicUsize,
    blacklisted_until: Mutex<Option<Instant>>,
}

impl ResolverHealth {
    fn new(endpoint: DnsResolverEndpoint) -> Self {
        Self {
            endpoint,
            ewma_rtt_us: AtomicU64::new(50_000),
            consecutive_failures: AtomicUsize::new(0),
            blacklisted_until: Mutex::new(None),
        }
    }

    async fn is_available(&self) -> bool {
        let guard = self.blacklisted_until.lock().await;
        match *guard {
            Some(until) => Instant::now() >= until,
            None => true,
        }
    }

    fn record_success(&self, rtt: Duration) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        let sample = rtt.as_micros().min(u128::from(u64::MAX)) as u64;
        let prev = self.ewma_rtt_us.load(Ordering::Relaxed);
        let next = (prev * 7 + sample) / 8;
        self.ewma_rtt_us.store(next.max(100), Ordering::Relaxed);
    }

    async fn record_failure(&self) {
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= 3 {
            let backoff_secs = (1_u64 << (fails - 3).min(4)).min(16);
            *self.blacklisted_until.lock().await =
                Some(Instant::now() + Duration::from_secs(backoff_secs));
        }
    }
}

#[derive(Debug)]
pub struct ResolverPool {
    resolvers: Vec<Arc<ResolverHealth>>,
    schedule: ResolverSchedule,
    timeout: Duration,
    rr_cursor: AtomicUsize,
}

impl ResolverPool {
    pub fn new(
        endpoints: Vec<DnsResolverEndpoint>,
        schedule: ResolverSchedule,
        timeout: Duration,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(ZurvanError::Other(
                "DNS tunnel resolver pool cannot be empty".into(),
            ));
        }
        Ok(Self {
            resolvers: endpoints
                .into_iter()
                .map(|e| Arc::new(ResolverHealth::new(e)))
                .collect(),
            schedule,
            timeout,
            rr_cursor: AtomicUsize::new(0),
        })
    }

    pub fn len(&self) -> usize {
        self.resolvers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.resolvers.is_empty()
    }

    async fn pick_one(&self) -> Arc<ResolverHealth> {
        let mut available = Vec::with_capacity(self.resolvers.len());
        for r in &self.resolvers {
            if r.is_available().await {
                available.push(Arc::clone(r));
            }
        }
        let candidates = if available.is_empty() {
            self.resolvers.clone()
        } else {
            available
        };
        match self.schedule {
            ResolverSchedule::LowestRtt => candidates
                .into_iter()
                .min_by_key(|r| r.ewma_rtt_us.load(Ordering::Relaxed))
                .unwrap_or_else(|| Arc::clone(&self.resolvers[0])),
            ResolverSchedule::RoundRobin
            | ResolverSchedule::Multipath
            | ResolverSchedule::Duplicate => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
                Arc::clone(&candidates[idx])
            }
        }
    }

    pub async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
        if self.schedule == ResolverSchedule::Duplicate && self.resolvers.len() >= 2 {
            return self.exchange_duplicate(query).await;
        }
        let attempts = self.resolvers.len().min(3);
        let mut last_err = None;
        for _ in 0..attempts {
            let target = self.pick_one().await;
            let start = Instant::now();
            match target.endpoint.exchange(query, self.timeout).await {
                Ok(resp) => {
                    target.record_success(start.elapsed());
                    return Ok(resp);
                }
                Err(err) => {
                    target.record_failure().await;
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ZurvanError::Other("all DNS resolvers failed".into())))
    }

    async fn exchange_duplicate(&self, query: &[u8]) -> Result<Vec<u8>> {
        let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let r1 = Arc::clone(&self.resolvers[idx % self.resolvers.len()]);
        let r2 = Arc::clone(&self.resolvers[(idx + 1) % self.resolvers.len()]);
        let q1 = Bytes::copy_from_slice(query);
        let q2 = q1.clone();
        let timeout = self.timeout;
        let start = Instant::now();
        let f1 = async move {
            let res = r1.endpoint.exchange(&q1, timeout).await;
            if res.is_ok() {
                r1.record_success(start.elapsed());
            } else {
                r1.record_failure().await;
            }
            res
        };
        let f2 = async move {
            let res = r2.endpoint.exchange(&q2, timeout).await;
            if res.is_ok() {
                r2.record_success(start.elapsed());
            } else {
                r2.record_failure().await;
            }
            res
        };
        tokio::pin!(f1);
        tokio::pin!(f2);
        tokio::select! {
            res1 = &mut f1 => {
                if res1.is_ok() {
                    res1
                } else {
                    f2.await
                }
            }
            res2 = &mut f2 => {
                if res2.is_ok() {
                    res2
                } else {
                    f1.await
                }
            }
        }
    }

    pub async fn probe_resolver_capabilities(
        endpoint: &DnsResolverEndpoint,
        domain: &str,
        timeout: Duration,
    ) -> ResolverProbeReport {
        let mut supported_rr = Vec::new();
        let mut best_rtt = None;
        for rr in [
            DnsRecordType::Txt,
            DnsRecordType::Cname,
            DnsRecordType::A,
            DnsRecordType::Aaaa,
            DnsRecordType::Null,
        ] {
            let Ok(qname) = encode_query_name(b"zurvan-probe", domain, 253, false) else {
                continue;
            };
            let Ok(q) = build_dns_query(0x1337, &qname, rr, 1232) else {
                continue;
            };
            let start = Instant::now();
            if let Ok(resp) = endpoint.exchange(&q, timeout).await
                && extract_dns_response_payload(&resp, rr, domain).is_ok()
            {
                let elapsed = start.elapsed();
                best_rtt = Some(best_rtt.map_or(elapsed, |prev: Duration| prev.min(elapsed)));
                supported_rr.push(rr);
            }
        }
        let mut max_qname = 63_usize;
        for candidate in [101_usize, 180, 253] {
            let payload_len =
                crate::dns_tunnel::codec::max_upstream_payload_bytes(domain, candidate).min(120);
            if payload_len == 0 {
                continue;
            }
            let probe = vec![0x5a_u8; payload_len];
            if let Ok(qname) = encode_query_name(&probe, domain, candidate, false)
                && let Ok(q) = build_dns_query(0x1338, &qname, DnsRecordType::Txt, 1232)
                && endpoint.exchange(&q, timeout).await.is_ok()
            {
                max_qname = candidate;
            }
        }
        ResolverProbeReport {
            endpoint: format!("{endpoint:?}"),
            supported_rr,
            max_qname_len: max_qname,
            rtt_ms: best_rtt.map(|d| d.as_secs_f64() * 1000.0),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolverProbeReport {
    pub endpoint: String,
    pub supported_rr: Vec<DnsRecordType>,
    pub max_qname_len: usize,
    pub rtt_ms: Option<f64>,
}
