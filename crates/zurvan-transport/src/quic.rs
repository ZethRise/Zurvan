//! High-throughput QUIC transport layer (`quinn` + `rustls`/`aws-lc-rs`), UDP GSO/GRO,
//! pluggable congestion control (CUBIC, BBR, and loss-tolerant Hysteria 2 **Brutal** CC),
//! and live connection migration.

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory, CubicConfig};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream, ServerConfig, TransportConfig,
    VarInt,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};
use zurvan_net::{UdpSocketFactory, UdpSocketOptions};
use zurvan_tls::{SniCertResolver, pq_crypto_provider};

/// Congestion control algorithm selection for QUIC endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuicCongestionControl {
    #[default]
    Bbr,
    Cubic,
    /// Loss-tolerant Brutal pacing controller targeting `target_bps` bytes/sec.
    Brutal {
        target_bps: u64,
    },
}

/// Configuration for [`QuicTransportConfig`] (UDP buffers, GSO/GRO, MTU discovery, CC, idle timeout).
#[derive(Debug, Clone)]
pub struct QuicOptions {
    pub congestion: QuicCongestionControl,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,
    /// UDP socket receive/send buffer sizes (up to 8–16 MiB for high-BDP links).
    pub udp_recv_buffer: usize,
    pub udp_send_buffer: usize,
    /// Enable QUIC unreliable datagrams (required for Hysteria 2 & TUIC v5 native UDP).
    pub enable_datagrams: bool,
    pub alpn: Vec<Vec<u8>>,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            congestion: QuicCongestionControl::Bbr,
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: Some(Duration::from_secs(10)),
            udp_recv_buffer: 4 * 1024 * 1024,
            udp_send_buffer: 4 * 1024 * 1024,
            enable_datagrams: true,
            alpn: vec![b"h3".to_vec()],
        }
    }
}

/// Loss-tolerant **Brutal** congestion controller factory for `quinn` (used by Hysteria 2).
#[derive(Debug, Clone, Copy)]
pub struct BrutalConfig {
    /// Target sending rate in bytes per second.
    pub target_bps: u64,
    /// Minimum ACK ratio floor (prevents runaway amplification above 5x under extreme loss).
    pub min_ack_rate: f64,
}

impl BrutalConfig {
    /// Creates a new [`BrutalConfig`] targeting `mbps` megabits per second.
    pub const fn from_mbps(mbps: u64) -> Self {
        Self {
            target_bps: (mbps.saturating_mul(1_000_000)) / 8,
            min_ack_rate: 0.20,
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(
            self.target_bps,
            self.min_ack_rate,
            current_mtu,
        ))
    }
}

/// Active per-connection Hysteria 2 **Brutal** congestion controller.
///
/// Maintains a sliding ACK/loss ratio over recent packets and computes `cwnd = (target_bps / ack_rate) * rtt * 1.5`,
/// keeping throughput near target bitrate even under 5–10% packet loss.
#[derive(Debug, Clone)]
pub struct BrutalController {
    target_bps: u64,
    min_ack_rate: f64,
    mtu: u64,
    acked_pkts: u64,
    lost_pkts: u64,
    rtt: Duration,
    window: u64,
}

impl BrutalController {
    /// Creates a new [`BrutalController`].
    pub fn new(target_bps: u64, min_ack_rate: f64, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu.max(1200));
        let initial_window = (mtu * 32).max(target_bps / 10);
        Self {
            target_bps: target_bps.max(64 * 1024),
            min_ack_rate: min_ack_rate.clamp(0.1, 1.0),
            mtu,
            acked_pkts: 100,
            lost_pkts: 0,
            rtt: Duration::from_millis(50),
            window: initial_window,
        }
    }

    fn recompute_window(&mut self) {
        let total = self.acked_pkts.saturating_add(self.lost_pkts).max(1);
        let ack_rate = (self.acked_pkts as f64 / total as f64).clamp(self.min_ack_rate, 1.0);
        let effective_bps = (self.target_bps as f64) / ack_rate;
        let rtt_secs = self.rtt.as_secs_f64().max(0.005);
        // 1.5x BDP window ensures pacing never starves while bounding queue bloat.
        let computed = (effective_bps * rtt_secs * 1.5) as u64;
        self.window = computed.max(self.mtu * 10);

        // Decay counters periodically to adapt smoothly to changing link loss.
        if total > 2000 {
            self.acked_pkts /= 2;
            self.lost_pkts /= 2;
        }
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.acked_pkts = self.acked_pkts.saturating_add(1);
        self.rtt = rtt.get();
        self.recompute_window();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        self.lost_pkts = self.lost_pkts.saturating_add(1);
        self.recompute_window();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu.max(1200));
        self.recompute_window();
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Builds a tuned `quinn::TransportConfig` with congestion control, PMTU discovery, and datagrams.
pub fn build_transport_config(options: &QuicOptions) -> Result<Arc<TransportConfig>> {
    let mut cfg = TransportConfig::default();
    let idle = quinn::IdleTimeout::try_from(options.max_idle_timeout)
        .map_err(|_| ZurvanError::Protocol("QUIC idle timeout out of range".to_owned()))?;
    cfg.max_idle_timeout(Some(idle));
    cfg.keep_alive_interval(options.keep_alive_interval);
    cfg.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));

    if options.enable_datagrams {
        cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        cfg.datagram_send_buffer_size(2 * 1024 * 1024);
    }

    cfg.max_concurrent_bidi_streams(VarInt::from_u32(1024));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(1024));

    match options.congestion {
        QuicCongestionControl::Bbr => {
            cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        QuicCongestionControl::Cubic => {
            cfg.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        QuicCongestionControl::Brutal { target_bps } => {
            cfg.congestion_controller_factory(Arc::new(BrutalConfig {
                target_bps,
                min_ack_rate: 0.20,
            }));
        }
    }

    Ok(Arc::new(cfg))
}

/// Creates a tuned QUIC server [`Endpoint`] backed by `socket2` large UDP buffers and `aws-lc-rs`.
pub fn bind_quic_server(
    bind_addr: SocketAddr,
    cert_resolver: Arc<SniCertResolver>,
    options: &QuicOptions,
) -> Result<Endpoint> {
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| ZurvanError::Protocol(format!("QUIC TLS1.3 server config: {err}")))?
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);
    tls_cfg.alpn_protocols.clone_from(&options.alpn);
    tls_cfg.max_early_data_size = u32::MAX;

    let quic_crypto = QuicServerConfig::try_from(tls_cfg)
        .map_err(|err| ZurvanError::Protocol(format!("QuicServerConfig error: {err}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(build_transport_config(options)?);

    let std_udp = UdpSocketFactory::new(UdpSocketOptions {
        reuse_addr: true,
        recv_buffer_size: Some(options.udp_recv_buffer),
        send_buffer_size: Some(options.udp_send_buffer),
        ..UdpSocketOptions::default()
    })
    .bind_std(bind_addr)?;

    let runtime = quinn::default_runtime()
        .ok_or_else(|| ZurvanError::Other("no async runtime available for quinn".to_owned()))?;
    Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        std_udp,
        runtime,
    )
    .map_err(ZurvanError::Io)
}

/// Creates a tuned QUIC client [`Endpoint`] supporting custom roots, 0-RTT, and live `rebind()` migration.
pub fn bind_quic_client(
    bind_addr: SocketAddr,
    custom_ca_pem: Option<&[u8]>,
    options: &QuicOptions,
) -> Result<Endpoint> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = custom_ca_pem {
        let mut reader = io::BufReader::new(pem);
        for cert in rustls_pemfile::certs(&mut reader) {
            let der = cert.map_err(|e| ZurvanError::Protocol(format!("bad CA PEM: {e}")))?;
            roots
                .add(der)
                .map_err(|e| ZurvanError::Protocol(format!("add CA cert: {e}")))?;
        }
    }

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| ZurvanError::Protocol(format!("QUIC TLS1.3 client config: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols.clone_from(&options.alpn);
    tls_cfg.enable_early_data = true;

    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|err| ZurvanError::Protocol(format!("QuicClientConfig error: {err}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(build_transport_config(options)?);

    let std_udp = UdpSocketFactory::new(UdpSocketOptions {
        reuse_addr: false,
        recv_buffer_size: Some(options.udp_recv_buffer),
        send_buffer_size: Some(options.udp_send_buffer),
        ..UdpSocketOptions::default()
    })
    .bind_std(bind_addr)?;

    let runtime = quinn::default_runtime()
        .ok_or_else(|| ZurvanError::Other("no async runtime available for quinn".to_owned()))?;
    let mut endpoint = Endpoint::new(EndpointConfig::default(), None, std_udp, runtime)
        .map_err(ZurvanError::Io)?;
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}

/// Migrates a live QUIC [`Endpoint`] to a fresh local UDP socket (Wi-Fi ↔ 5G handoff without
/// dropping active streams).
pub fn migrate_quic_endpoint(endpoint: &Endpoint, new_bind: SocketAddr) -> Result<()> {
    let std_udp = UdpSocketFactory::default().bind_std(new_bind)?;
    endpoint.rebind(std_udp).map_err(ZurvanError::Io)
}

/// Bidirectional [`ProxyStream`] adapter wrapping a `quinn` `(SendStream, RecvStream)` pair.
#[derive(Debug)]
pub struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
}

impl QuicBiStream {
    /// Wraps a `quinn` bidirectional stream pair.
    pub const fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl ProxyStream for QuicBiStream {}
