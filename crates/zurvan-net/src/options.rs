use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveOptions {
    pub time: Duration,

    pub interval: Option<Duration>,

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

#[derive(Debug, Clone)]
pub struct TcpListenerOptions {
    pub backlog: i32,

    pub reuse_addr: bool,

    pub reuse_port: bool,

    pub nodelay: bool,

    pub fast_open_qlen: Option<u32>,

    pub recv_buffer_size: Option<usize>,

    pub send_buffer_size: Option<usize>,

    pub keepalive: Option<KeepaliveOptions>,

    pub only_v6: Option<bool>,

    pub fwmark: Option<u32>,

    pub bind_interface: Option<String>,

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

#[derive(Debug, Clone)]
pub struct TcpDialerOptions {
    pub nodelay: bool,

    pub fast_open: bool,

    pub recv_buffer_size: Option<usize>,

    pub send_buffer_size: Option<usize>,

    pub keepalive: Option<KeepaliveOptions>,

    pub bind_addr: Option<SocketAddr>,

    pub bind_address_no_port: bool,

    pub fwmark: Option<u32>,

    pub bind_interface: Option<String>,

    pub congestion_control: Option<String>,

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

#[derive(Debug, Clone)]
pub struct UdpSocketOptions {
    pub reuse_addr: bool,

    pub reuse_port: bool,

    pub recv_buffer_size: Option<usize>,

    pub send_buffer_size: Option<usize>,

    pub only_v6: Option<bool>,

    pub fwmark: Option<u32>,

    pub bind_interface: Option<String>,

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
