//! Socket tuning options for TCP listeners, TCP dialers, and UDP sockets.

use std::net::SocketAddr;
use std::time::Duration;

/// TCP keepalive parameters applied via `socket2::TcpKeepalive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveOptions {
    /// Idle duration before sending the first keepalive probe.
    pub time: Duration,
    /// Interval between subsequent keepalive probes.
    pub interval: Option<Duration>,
    /// Number of unacknowledged probes before dropping the connection.
    pub retries: Option<u32>,
}

impl Default for KeepaliveOptions {
    fn default() -> Self {
        Self {
            time: Duration::from_secs(60),
            interval: Some(Duration::from_secs(15)),
            retries: Some(4),
        }
    }
}

/// Configuration for creating tuned TCP listeners via [`crate::TcpListenerFactory`].
#[derive(Debug, Clone)]
pub struct TcpListenerOptions {
    /// Listen backlog passed to `listen(2)`.
    pub backlog: i32,
    /// Enable `SO_REUSEADDR`.
    pub reuse_addr: bool,
    /// Enable `SO_REUSEPORT` (Unix) for multi-listener / thread-per-core accept scaling.
    pub reuse_port: bool,
    /// Set `TCP_NODELAY` on accepted sockets (inherited on Linux/Unix).
    pub nodelay: bool,
    /// Enable server-side `TCP_FASTOPEN` with the specified queue length (Linux/macOS).
    pub fast_open_qlen: Option<u32>,
    /// Optional `SO_RCVBUF` size in bytes.
    pub recv_buffer_size: Option<usize>,
    /// Optional `SO_SNDBUF` size in bytes.
    pub send_buffer_size: Option<usize>,
    /// Optional TCP keepalive settings.
    pub keepalive: Option<KeepaliveOptions>,
    /// Controls `IPV6_V6ONLY` for IPv6 sockets (`Some(false)` enables dual-stack).
    pub only_v6: Option<bool>,
    /// Linux `SO_MARK` (fwmark) for policy routing.
    pub fwmark: Option<u32>,
    /// Bind listener to a specific network interface (`SO_BINDTODEVICE` / `IP_BOUND_IF`).
    pub bind_interface: Option<String>,
    /// Enable Linux `IP_TRANSPARENT` / `IPV6_TRANSPARENT` for `TPROXY` listeners.
    pub transparent: bool,
}

impl Default for TcpListenerOptions {
    fn default() -> Self {
        Self {
            backlog: 1024,
            reuse_addr: true,
            reuse_port: false,
            nodelay: true,
            fast_open_qlen: None,
            recv_buffer_size: None,
            send_buffer_size: None,
            keepalive: Some(KeepaliveOptions::default()),
            only_v6: None,
            fwmark: None,
            bind_interface: None,
            transparent: false,
        }
    }
}

/// Configuration for outbound TCP connections created via [`crate::TcpDialer`].
#[derive(Debug, Clone)]
pub struct TcpDialerOptions {
    /// Enable `TCP_NODELAY` (disable Nagle's algorithm).
    pub nodelay: bool,
    /// Enable client-side `TCP_FASTOPEN_CONNECT` (Linux) when supported.
    pub fast_open: bool,
    /// Optional `SO_RCVBUF` size in bytes.
    pub recv_buffer_size: Option<usize>,
    /// Optional `SO_SNDBUF` size in bytes.
    pub send_buffer_size: Option<usize>,
    /// Optional TCP keepalive settings.
    pub keepalive: Option<KeepaliveOptions>,
    /// Optional local bind address before `connect`.
    pub bind_addr: Option<SocketAddr>,
    /// Enable Linux `IP_BIND_ADDRESS_NO_PORT` when binding to an ephemeral source port.
    pub bind_address_no_port: bool,
    /// Linux `SO_MARK` (fwmark) for loop prevention and policy routing.
    pub fwmark: Option<u32>,
    /// Bind socket to a specific network interface (`SO_BINDTODEVICE` / `IP_BOUND_IF`).
    pub bind_interface: Option<String>,
    /// Linux `TCP_CONGESTION` algorithm override (e.g., `"bbr"`, `"cubic"`).
    pub congestion_control: Option<String>,
    /// Connect timeout duration.
    pub connect_timeout: Option<Duration>,
}

impl Default for TcpDialerOptions {
    fn default() -> Self {
        Self {
            nodelay: true,
            fast_open: false,
            recv_buffer_size: None,
            send_buffer_size: None,
            keepalive: Some(KeepaliveOptions::default()),
            bind_addr: None,
            bind_address_no_port: true,
            fwmark: None,
            bind_interface: None,
            congestion_control: None,
            connect_timeout: Some(Duration::from_secs(10)),
        }
    }
}

/// Configuration for UDP sockets created via [`crate::UdpSocketFactory`].
#[derive(Debug, Clone)]
pub struct UdpSocketOptions {
    /// Enable `SO_REUSEADDR`.
    pub reuse_addr: bool,
    /// Enable `SO_REUSEPORT` (Unix) for multi-worker UDP receive scaling.
    pub reuse_port: bool,
    /// Optional `SO_RCVBUF` size in bytes.
    pub recv_buffer_size: Option<usize>,
    /// Optional `SO_SNDBUF` size in bytes.
    pub send_buffer_size: Option<usize>,
    /// Controls `IPV6_V6ONLY` for IPv6 sockets (`Some(false)` enables dual-stack).
    pub only_v6: Option<bool>,
    /// Linux `SO_MARK` (fwmark) for policy routing.
    pub fwmark: Option<u32>,
    /// Bind socket to a specific network interface (`SO_BINDTODEVICE` / `IP_BOUND_IF`).
    pub bind_interface: Option<String>,
    /// Enable Linux `IP_TRANSPARENT` / `IPV6_TRANSPARENT` for UDP `TPROXY`.
    pub transparent: bool,
}

impl Default for UdpSocketOptions {
    fn default() -> Self {
        Self {
            reuse_addr: true,
            reuse_port: false,
            recv_buffer_size: None,
            send_buffer_size: None,
            only_v6: None,
            fwmark: None,
            bind_interface: None,
            transparent: false,
        }
    }
}
