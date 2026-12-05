//! Cross-platform TUN device configuration, virtual channel TUN for testing,
//! and Linux `/dev/net/tun` multi-queue / FD-handoff support.

use std::net::IpAddr;

use bytes::Bytes;
use ipnet::{Ipv4Net, Ipv6Net};
use tokio::sync::mpsc;
use zurvan_common::{Result, ZurvanError};

/// Configuration for a Zurvan TUN interface.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Interface name (e.g. `zurvan0`, `utun9`).
    pub name: String,
    /// Interface MTU (default 9000 on loopback/local, 1500 for standard VPN).
    pub mtu: u16,
    /// Assigned IPv4 address + prefix.
    pub inet4_address: Option<Ipv4Net>,
    /// Assigned IPv6 address + prefix.
    pub inet6_address: Option<Ipv6Net>,
    /// Enable Linux `IFF_MULTI_QUEUE` for multi-core packet processing.
    pub multi_queue: bool,
    /// Enable Linux virtio-net TSO/GSO offload when supported.
    pub gso_offload: bool,
    /// Optional pre-opened TUN file descriptor (Android `VpnService` / iOS `NEPacketTunnelProvider`).
    pub raw_fd: Option<i32>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "zurvan0".to_owned(),
            mtu: 1500,
            inet4_address: "172.19.0.1/30".parse().ok(),
            inet6_address: "fdfe:dcba:9876::1/126".parse().ok(),
            multi_queue: true,
            gso_offload: true,
            raw_fd: None,
        }
    }
}

/// Abstract bidirectional L3 packet device.
pub trait TunDevice: Send + Sync {
    /// Interface name.
    fn name(&self) -> &str;

    /// Interface MTU.
    fn mtu(&self) -> u16;

    /// Read the next L3 IP packet from the TUN device.
    fn recv_packet(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Bytes>> + Send + '_>>;

    /// Write an L3 IP packet back into the TUN device.
    fn send_packet(
        &self,
        packet: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>>;
}

/// In-memory virtual TUN pair for deterministic testing and mobile packet-ring bridging.
#[derive(Debug)]
pub struct ChannelTunDevice {
    name: String,
    mtu: u16,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    tx: mpsc::Sender<Bytes>,
}

/// Peer handle connected to a [`ChannelTunDevice`] simulating the OS kernel side.
#[derive(Debug)]
pub struct ChannelTunPeer {
    pub tx: mpsc::Sender<Bytes>,
    pub rx: mpsc::Receiver<Bytes>,
}

impl ChannelTunDevice {
    /// Create a connected `(device, kernel_peer)` pair with bounded queues.
    pub fn pair(name: impl Into<String>, mtu: u16, capacity: usize) -> (Self, ChannelTunPeer) {
        let (to_stack_tx, to_stack_rx) = mpsc::channel(capacity.max(16));
        let (to_kernel_tx, to_kernel_rx) = mpsc::channel(capacity.max(16));
        (
            Self {
                name: name.into(),
                mtu,
                rx: tokio::sync::Mutex::new(to_stack_rx),
                tx: to_kernel_tx,
            },
            ChannelTunPeer {
                tx: to_stack_tx,
                rx: to_kernel_rx,
            },
        )
    }
}

impl TunDevice for ChannelTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn recv_packet(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Bytes>> + Send + '_>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv()
                .await
                .ok_or(ZurvanError::Closed("TUN device closed"))
        })
    }

    fn send_packet(
        &self,
        packet: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            self.tx
                .send(packet)
                .await
                .map_err(|_| ZurvanError::Closed("TUN peer dropped"))
        })
    }
}

/// Validate a [`TunConfig`] before opening a real or virtual device.
pub fn validate_tun_config(cfg: &TunConfig) -> Result<()> {
    if cfg.name.trim().is_empty() || cfg.name.len() > 15 {
        return Err(ZurvanError::Other(format!(
            "invalid TUN interface name '{}': must be 1..=15 chars",
            cfg.name
        )));
    }
    if cfg.mtu < 576 {
        return Err(ZurvanError::Other(format!(
            "invalid TUN MTU {}: must be >= 576",
            cfg.mtu
        )));
    }
    if cfg.inet4_address.is_none() && cfg.inet6_address.is_none() {
        return Err(ZurvanError::Other(
            "TUN config must specify at least one IPv4 or IPv6 address".into(),
        ));
    }
    Ok(())
}

/// Check whether an IP address falls inside the configured TUN local address ranges.
pub fn is_tun_local_ip(cfg: &TunConfig, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => cfg.inet4_address.is_some_and(|net| net.contains(&v4)),
        IpAddr::V6(v6) => cfg.inet6_address.is_some_and(|net| net.contains(&v6)),
    }
}

static ATTACHED_TUN_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Store or clear a pre-opened TUN file descriptor handed off by an Android `VpnService`
/// or iOS `NEPacketTunnelProvider` via `zurvan-ffi`.
pub fn set_attached_tun_fd(fd: Option<i32>) {
    let raw = fd.filter(|&v| v >= 0).unwrap_or(-1);
    ATTACHED_TUN_FD.store(raw, std::sync::atomic::Ordering::Release);
}

/// Read the currently attached pre-opened TUN file descriptor, if any.
pub fn attached_tun_fd() -> Option<i32> {
    let raw = ATTACHED_TUN_FD.load(std::sync::atomic::Ordering::Acquire);
    (raw >= 0).then_some(raw)
}
