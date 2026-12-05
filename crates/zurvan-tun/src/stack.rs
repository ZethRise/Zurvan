//! Userspace L3→L4 packet-to-stream translation engine with bounded flow tables
//! and aggressive stale TCP/UDP state pruning.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use zurvan_common::{ProxyStream, Result, ZurvanError};

use crate::packet::{
    ParsedPacket, TcpPacketView, UdpPacketView, build_tcp_packet, build_udp_packet,
    parse_ip_packet, tcp_flags,
};

/// 4-tuple identifying a TCP or UDP flow inside the TUN stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// Tuning parameters for [`TunNetStack`].
#[derive(Debug, Clone, Copy)]
pub struct TunStackConfig {
    /// Maximum concurrent TCP flows (protects against SYN floods / port scans).
    pub max_tcp_flows: usize,
    /// Maximum concurrent UDP sessions.
    pub max_udp_flows: usize,
    /// Idle timeout before a TCP flow is pruned.
    pub tcp_idle_timeout: Duration,
    /// Idle timeout before a UDP flow is pruned.
    pub udp_idle_timeout: Duration,
    /// Maximum TCP segment payload size (MSS).
    pub tcp_mss: usize,
}

impl Default for TunStackConfig {
    fn default() -> Self {
        Self {
            max_tcp_flows: 16_384,
            max_udp_flows: 16_384,
            tcp_idle_timeout: Duration::from_secs(120),
            udp_idle_timeout: Duration::from_secs(60),
            tcp_mss: 1440,
        }
    }
}

#[derive(Debug)]
struct TcpFlowState {
    to_app_tx: mpsc::Sender<Bytes>,
    server_seq: Arc<AtomicU32>,
    client_ack: Arc<AtomicU32>,
    last_active: Instant,
}

#[derive(Debug)]
struct UdpFlowState {
    to_app_tx: mpsc::Sender<Bytes>,
    last_active: Instant,
}

/// Async bidirectional TCP stream synthesized from L3 TUN packets.
#[derive(Debug)]
pub struct TunTcpStream {
    key: FlowKey,
    rx: mpsc::Receiver<Bytes>,
    pending_read: BytesMut,
    egress_tx: mpsc::Sender<Bytes>,
    server_seq: Arc<AtomicU32>,
    client_ack: Arc<AtomicU32>,
    tcp_mss: usize,
    flows: Arc<DashMap<FlowKey, TcpFlowState>>,
    fin_sent: bool,
}

impl TunTcpStream {
    /// Original client source socket address.
    pub const fn peer_addr(&self) -> SocketAddr {
        self.key.src
    }

    /// Original destination socket address requested by the client.
    pub const fn target_addr(&self) -> SocketAddr {
        self.key.dst
    }
}

impl Drop for TunTcpStream {
    fn drop(&mut self) {
        self.flows.remove(&self.key);
    }
}

impl AsyncRead for TunTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.pending_read.is_empty() {
            let take = self.pending_read.len().min(buf.remaining());
            let chunk = self.pending_read.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => {
                if bytes.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.pending_read.extend_from_slice(&bytes[take..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(self.tcp_mss);
        let seq = self
            .server_seq
            .fetch_add(chunk_len as u32, Ordering::AcqRel);
        let ack = self.client_ack.load(Ordering::Acquire);
        let pkt = match build_tcp_packet(
            self.key.dst,
            self.key.src,
            seq,
            ack,
            tcp_flags::ACK | tcp_flags::PSH,
            65_535,
            &buf[..chunk_len],
        ) {
            Ok(p) => p.freeze(),
            Err(err) => return Poll::Ready(Err(std::io::Error::other(err.to_string()))),
        };

        match self.egress_tx.try_send(pkt) {
            Ok(()) => Poll::Ready(Ok(chunk_len)),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TUN egress channel closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.fin_sent {
            self.fin_sent = true;
            let seq = self.server_seq.fetch_add(1, Ordering::AcqRel);
            let ack = self.client_ack.load(Ordering::Acquire);
            if let Ok(pkt) = build_tcp_packet(
                self.key.dst,
                self.key.src,
                seq,
                ack,
                tcp_flags::FIN | tcp_flags::ACK,
                65_535,
                &[],
            ) {
                let _ = self.egress_tx.try_send(pkt.freeze());
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for TunTcpStream {}

/// Async UDP session synthesized from L3 TUN datagrams.
#[derive(Debug)]
pub struct TunUdpSession {
    key: FlowKey,
    rx: mpsc::Receiver<Bytes>,
    egress_tx: mpsc::Sender<Bytes>,
    flows: Arc<DashMap<FlowKey, UdpFlowState>>,
}

impl TunUdpSession {
    /// Original client source socket address.
    pub const fn peer_addr(&self) -> SocketAddr {
        self.key.src
    }

    /// Original destination socket address.
    pub const fn target_addr(&self) -> SocketAddr {
        self.key.dst
    }

    /// Receive the next UDP payload from the client.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }

    /// Send a UDP payload back to the client (synthesizing the reverse IP+UDP packet).
    pub async fn send_reply(&self, payload: &[u8]) -> Result<()> {
        let pkt = build_udp_packet(self.key.dst, self.key.src, payload)?;
        self.egress_tx
            .send(pkt.freeze())
            .await
            .map_err(|_| ZurvanError::Closed("TUN egress closed"))
    }
}

impl Drop for TunUdpSession {
    fn drop(&mut self) {
        self.flows.remove(&self.key);
    }
}

/// Userspace L3→L4 TUN network stack with bounded flow tables and stale-flow reaping.
#[derive(Debug)]
pub struct TunNetStack {
    config: TunStackConfig,
    tcp_flows: Arc<DashMap<FlowKey, TcpFlowState>>,
    udp_flows: Arc<DashMap<FlowKey, UdpFlowState>>,
    new_tcp_tx: mpsc::Sender<TunTcpStream>,
    new_udp_tx: mpsc::Sender<TunUdpSession>,
    egress_tx: mpsc::Sender<Bytes>,
}

/// Channels owned by the consumer/router side of [`TunNetStack`].
#[derive(Debug)]
pub struct TunStackChannels {
    pub tcp_accept: mpsc::Receiver<TunTcpStream>,
    pub udp_accept: mpsc::Receiver<TunUdpSession>,
    pub egress_packets: mpsc::Receiver<Bytes>,
}

impl TunNetStack {
    /// Create a new userspace TUN stack and its consumer channels.
    pub fn new(config: TunStackConfig) -> (Self, TunStackChannels) {
        let (new_tcp_tx, tcp_accept) = mpsc::channel(1024);
        let (new_udp_tx, udp_accept) = mpsc::channel(1024);
        let (egress_tx, egress_packets) = mpsc::channel(4096);
        (
            Self {
                config,
                tcp_flows: Arc::new(DashMap::new()),
                udp_flows: Arc::new(DashMap::new()),
                new_tcp_tx,
                new_udp_tx,
                egress_tx,
            },
            TunStackChannels {
                tcp_accept,
                udp_accept,
                egress_packets,
            },
        )
    }

    /// Number of currently tracked TCP flows.
    pub fn active_tcp_flows(&self) -> usize {
        self.tcp_flows.len()
    }

    /// Number of currently tracked UDP flows.
    pub fn active_udp_flows(&self) -> usize {
        self.udp_flows.len()
    }

    /// Ingest a raw L3 packet from the TUN device.
    pub fn ingest_packet(&self, raw: &[u8]) -> Result<()> {
        match parse_ip_packet(raw)? {
            ParsedPacket::Tcp(seg) => self.handle_tcp(seg),
            ParsedPacket::Udp(dgram) => self.handle_udp(dgram),
        }
    }

    fn handle_tcp(&self, seg: TcpPacketView<'_>) -> Result<()> {
        let key = FlowKey {
            src: seg.src,
            dst: seg.dst,
        };
        let now = Instant::now();

        if (seg.flags & tcp_flags::RST) != 0 {
            self.tcp_flows.remove(&key);
            return Ok(());
        }

        if (seg.flags & tcp_flags::SYN) != 0 && (seg.flags & tcp_flags::ACK) == 0 {
            if self.tcp_flows.len() >= self.config.max_tcp_flows {
                self.prune_stale_flows(now);
                if self.tcp_flows.len() >= self.config.max_tcp_flows {
                    return Err(ZurvanError::LimitExceeded(
                        "TUN TCP flow table capacity reached".into(),
                    ));
                }
            }
            let (to_app_tx, to_app_rx) = mpsc::channel(256);
            let initial_server_seq = 0x1000_0000_u32;
            let client_ack_num = seg.seq.wrapping_add(1);
            let server_seq = Arc::new(AtomicU32::new(initial_server_seq.wrapping_add(1)));
            let client_ack = Arc::new(AtomicU32::new(client_ack_num));

            let syn_ack = build_tcp_packet(
                key.dst,
                key.src,
                initial_server_seq,
                client_ack_num,
                tcp_flags::SYN | tcp_flags::ACK,
                65_535,
                &[],
            )?;
            let _ = self.egress_tx.try_send(syn_ack.freeze());

            self.tcp_flows.insert(
                key,
                TcpFlowState {
                    to_app_tx,
                    server_seq: Arc::clone(&server_seq),
                    client_ack: Arc::clone(&client_ack),
                    last_active: now,
                },
            );

            let stream = TunTcpStream {
                key,
                rx: to_app_rx,
                pending_read: BytesMut::new(),
                egress_tx: self.egress_tx.clone(),
                server_seq,
                client_ack,
                tcp_mss: self.config.tcp_mss,
                flows: Arc::clone(&self.tcp_flows),
                fin_sent: false,
            };
            let _ = self.new_tcp_tx.try_send(stream);
            return Ok(());
        }

        if let Some(mut entry) = self.tcp_flows.get_mut(&key) {
            entry.last_active = now;
            if !seg.payload.is_empty() {
                let next_ack = seg.seq.wrapping_add(seg.payload.len() as u32);
                entry.client_ack.store(next_ack, Ordering::Release);
                let _ = entry
                    .to_app_tx
                    .try_send(Bytes::copy_from_slice(seg.payload));
                let ack_pkt = build_tcp_packet(
                    key.dst,
                    key.src,
                    entry.server_seq.load(Ordering::Acquire),
                    next_ack,
                    tcp_flags::ACK,
                    65_535,
                    &[],
                )?;
                let _ = self.egress_tx.try_send(ack_pkt.freeze());
            }
            if (seg.flags & tcp_flags::FIN) != 0 {
                let next_ack = seg
                    .seq
                    .wrapping_add(seg.payload.len() as u32)
                    .wrapping_add(1);
                entry.client_ack.store(next_ack, Ordering::Release);
                let ack_pkt = build_tcp_packet(
                    key.dst,
                    key.src,
                    entry.server_seq.load(Ordering::Acquire),
                    next_ack,
                    tcp_flags::ACK,
                    65_535,
                    &[],
                )?;
                let _ = self.egress_tx.try_send(ack_pkt.freeze());
                drop(entry);
                self.tcp_flows.remove(&key);
            }
        }
        Ok(())
    }

    fn handle_udp(&self, dgram: UdpPacketView<'_>) -> Result<()> {
        let key = FlowKey {
            src: dgram.src,
            dst: dgram.dst,
        };
        let now = Instant::now();

        if let Some(mut existing) = self.udp_flows.get_mut(&key) {
            existing.last_active = now;
            let _ = existing
                .to_app_tx
                .try_send(Bytes::copy_from_slice(dgram.payload));
            return Ok(());
        }

        if self.udp_flows.len() >= self.config.max_udp_flows {
            self.prune_stale_flows(now);
            if self.udp_flows.len() >= self.config.max_udp_flows {
                return Err(ZurvanError::LimitExceeded(
                    "TUN UDP flow table capacity reached".into(),
                ));
            }
        }

        let (to_app_tx, to_app_rx) = mpsc::channel(128);
        let _ = to_app_tx.try_send(Bytes::copy_from_slice(dgram.payload));
        self.udp_flows.insert(
            key,
            UdpFlowState {
                to_app_tx,
                last_active: now,
            },
        );
        let session = TunUdpSession {
            key,
            rx: to_app_rx,
            egress_tx: self.egress_tx.clone(),
            flows: Arc::clone(&self.udp_flows),
        };
        let _ = self.new_udp_tx.try_send(session);
        Ok(())
    }

    /// Prune all TCP and UDP flows that have been idle longer than their configured timeouts.
    /// Returns `(pruned_tcp, pruned_udp)`.
    pub fn prune_stale_flows(&self, now: Instant) -> (usize, usize) {
        let tcp_before = self.tcp_flows.len();
        self.tcp_flows.retain(|_, state| {
            now.saturating_duration_since(state.last_active) <= self.config.tcp_idle_timeout
        });
        let tcp_pruned = tcp_before.saturating_sub(self.tcp_flows.len());

        let udp_before = self.udp_flows.len();
        self.udp_flows.retain(|_, state| {
            now.saturating_duration_since(state.last_active) <= self.config.udp_idle_timeout
        });
        let udp_pruned = udp_before.saturating_sub(self.udp_flows.len());

        (tcp_pruned, udp_pruned)
    }
}
