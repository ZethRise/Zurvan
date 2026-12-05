//! Low-level `socket2`-backed factories for TCP listeners, TCP dialers, and UDP sockets.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zurvan_common::{Result, ZurvanError};

use crate::options::{KeepaliveOptions, TcpDialerOptions, TcpListenerOptions, UdpSocketOptions};
use crate::platform;

/// Factory creating tuned non-blocking TCP listeners ready for async accept loops.
#[derive(Debug, Clone)]
pub struct TcpListenerFactory {
    options: TcpListenerOptions,
}

impl Default for TcpListenerFactory {
    fn default() -> Self {
        Self::new(TcpListenerOptions::default())
    }
}

impl TcpListenerFactory {
    /// Creates a new factory with the supplied listener options.
    pub const fn new(options: TcpListenerOptions) -> Self {
        Self { options }
    }

    /// Returns a reference to the configured listener options.
    pub const fn options(&self) -> &TcpListenerOptions {
        &self.options
    }

    /// Builds a configured, bound, listening `std::net::TcpListener` (non-blocking).
    pub fn bind_std(&self, addr: SocketAddr) -> io::Result<std::net::TcpListener> {
        let domain = Domain::for_address(addr);
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;

        if self.options.reuse_addr {
            socket.set_reuse_address(true)?;
        }
        if self.options.reuse_port {
            platform::set_reuse_port(&socket, true)?;
        }
        if domain == Domain::IPV6
            && let Some(only_v6) = self.options.only_v6
        {
            socket.set_only_v6(only_v6)?;
        }
        if let Some(rcv) = self.options.recv_buffer_size {
            socket.set_recv_buffer_size(rcv)?;
        }
        if let Some(snd) = self.options.send_buffer_size {
            socket.set_send_buffer_size(snd)?;
        }
        if self.options.nodelay {
            socket.set_tcp_nodelay(true)?;
        }
        if let Some(ka) = self.options.keepalive {
            apply_keepalive(&socket, ka)?;
        }
        if let Some(mark) = self.options.fwmark {
            platform::set_fwmark(&socket, mark)?;
        }
        if let Some(iface) = &self.options.bind_interface {
            platform::bind_interface(&socket, domain, iface)?;
        }
        if self.options.transparent {
            platform::set_transparent(&socket, domain, true)?;
        }
        if let Some(qlen) = self.options.fast_open_qlen {
            platform::set_tcp_fastopen_server(&socket, qlen)?;
        }

        socket.bind(&SockAddr::from(addr))?;
        socket.listen(self.options.backlog)?;

        Ok(socket.into())
    }

    /// Builds and wraps a tuned [`tokio::net::TcpListener`].
    pub fn bind_tokio(&self, addr: SocketAddr) -> Result<TcpListener> {
        let std_listener = self.bind_std(addr)?;
        TcpListener::from_std(std_listener).map_err(ZurvanError::Io)
    }
}

/// Outbound TCP dialer applying low-level socket tuning prior to `connect(2)`.
#[derive(Debug, Clone)]
pub struct TcpDialer {
    options: TcpDialerOptions,
}

impl Default for TcpDialer {
    fn default() -> Self {
        Self::new(TcpDialerOptions::default())
    }
}

impl TcpDialer {
    /// Creates a new TCP dialer with the supplied options.
    pub const fn new(options: TcpDialerOptions) -> Self {
        Self { options }
    }

    /// Returns a reference to the configured dialer options.
    pub const fn options(&self) -> &TcpDialerOptions {
        &self.options
    }

    /// Builds a pre-configured non-blocking `tokio::net::TcpSocket` ready for `connect`.
    pub fn prepare_tokio_socket(&self, target: SocketAddr) -> io::Result<tokio::net::TcpSocket> {
        let domain = Domain::for_address(target);
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;

        if self.options.nodelay {
            socket.set_tcp_nodelay(true)?;
        }
        if self.options.fast_open {
            platform::set_tcp_fastopen_connect(&socket, true)?;
        }
        if let Some(rcv) = self.options.recv_buffer_size {
            socket.set_recv_buffer_size(rcv)?;
        }
        if let Some(snd) = self.options.send_buffer_size {
            socket.set_send_buffer_size(snd)?;
        }
        if let Some(ka) = self.options.keepalive {
            apply_keepalive(&socket, ka)?;
        }
        if let Some(mark) = self.options.fwmark {
            platform::set_fwmark(&socket, mark)?;
        }
        if let Some(iface) = &self.options.bind_interface {
            platform::bind_interface(&socket, domain, iface)?;
        } else if !target.ip().is_loopback()
            && let Some(if_idx) = default_outbound_if_index()
        {
            platform::bind_interface_index(&socket, domain, if_idx)?;
        }
        if let Some(algo) = &self.options.congestion_control {
            platform::set_tcp_congestion(&socket, algo)?;
        }
        #[cfg(unix)]
        if !target.ip().is_loopback() {
            use std::os::unix::io::AsRawFd;
            protect_raw_fd(socket.as_raw_fd())?;
        }

        if let Some(bind_addr) = self.options.bind_addr {
            if self.options.bind_address_no_port && bind_addr.port() == 0 && domain == Domain::IPV4
            {
                let _ = platform::set_bind_address_no_port(&socket, true);
            }
            socket.bind(&SockAddr::from(bind_addr))?;
        }

        let std_stream: std::net::TcpStream = socket.into();
        // Convert owned raw socket into tokio::net::TcpSocket cleanly via std::os::fd / socket2.
        Ok(tokio_tcp_socket_from_std(std_stream))
    }

    /// Connects asynchronously to `target`, honoring `connect_timeout` if set.
    pub async fn connect(&self, target: SocketAddr) -> Result<TcpStream> {
        let tokio_sock = self.prepare_tokio_socket(target)?;
        let connect_fut = tokio_sock.connect(target);

        let stream = if let Some(timeout) = self.options.connect_timeout {
            match tokio::time::timeout(timeout, connect_fut).await {
                Ok(res) => res?,
                Err(_) => {
                    return Err(ZurvanError::Timeout {
                        operation: "tcp connect",
                        duration: timeout,
                    });
                }
            }
        } else {
            connect_fut.await?
        };

        // Re-assert TCP_NODELAY after connect on non-Linux platforms where pre-connect may not persist.
        #[cfg(not(target_os = "linux"))]
        if self.options.nodelay {
            stream.set_nodelay(true)?;
        }

        Ok(stream)
    }
}

/// Factory creating tuned non-blocking UDP sockets.
#[derive(Debug, Clone)]
pub struct UdpSocketFactory {
    options: UdpSocketOptions,
}

impl Default for UdpSocketFactory {
    fn default() -> Self {
        Self::new(UdpSocketOptions::default())
    }
}

impl UdpSocketFactory {
    /// Creates a new UDP socket factory with the supplied options.
    pub const fn new(options: UdpSocketOptions) -> Self {
        Self { options }
    }

    /// Returns a reference to the configured UDP options.
    pub const fn options(&self) -> &UdpSocketOptions {
        &self.options
    }

    /// Builds a configured, bound, non-blocking `std::net::UdpSocket`.
    pub fn bind_std(&self, addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let domain = Domain::for_address(addr);
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;

        if self.options.reuse_addr {
            socket.set_reuse_address(true)?;
        }
        if self.options.reuse_port {
            platform::set_reuse_port(&socket, true)?;
        }
        if domain == Domain::IPV6
            && let Some(only_v6) = self.options.only_v6
        {
            socket.set_only_v6(only_v6)?;
        }
        if let Some(rcv) = self.options.recv_buffer_size {
            socket.set_recv_buffer_size(rcv)?;
        }
        if let Some(snd) = self.options.send_buffer_size {
            socket.set_send_buffer_size(snd)?;
        }
        if let Some(mark) = self.options.fwmark {
            platform::set_fwmark(&socket, mark)?;
        }
        if let Some(iface) = &self.options.bind_interface {
            platform::bind_interface(&socket, domain, iface)?;
        } else if !addr.ip().is_loopback()
            && let Some(if_idx) = default_outbound_if_index()
        {
            platform::bind_interface_index(&socket, domain, if_idx)?;
        }
        if self.options.transparent {
            platform::set_transparent(&socket, domain, true)?;
        }
        #[cfg(unix)]
        if !addr.ip().is_loopback() {
            use std::os::unix::io::AsRawFd;
            protect_raw_fd(socket.as_raw_fd())?;
        }

        socket.bind(&SockAddr::from(addr))?;
        Ok(socket.into())
    }

    /// Builds and wraps a tuned [`tokio::net::UdpSocket`].
    pub fn bind_tokio(&self, addr: SocketAddr) -> Result<UdpSocket> {
        let std_sock = self.bind_std(addr)?;
        UdpSocket::from_std(std_sock).map_err(ZurvanError::Io)
    }
}

fn apply_keepalive(socket: &Socket, ka: KeepaliveOptions) -> io::Result<()> {
    let mut cfg = TcpKeepalive::new().with_time(ka.time);
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "windows"
    ))]
    if let Some(interval) = ka.interval {
        cfg = cfg.with_interval(interval);
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    if let Some(retries) = ka.retries {
        cfg = cfg.with_retries(retries);
    }
    socket.set_tcp_keepalive(&cfg)
}

#[cfg(unix)]
fn tokio_tcp_socket_from_std(stream: std::net::TcpStream) -> tokio::net::TcpSocket {
    use std::os::unix::io::{FromRawFd, IntoRawFd};
    let raw_fd = stream.into_raw_fd();
    // SAFETY: `raw_fd` was just transferred out of an owned, live, non-blocking `std::net::TcpStream`
    // with `into_raw_fd()`, so `tokio::net::TcpSocket` becomes the sole owner of the descriptor.
    #[allow(unsafe_code)]
    unsafe {
        tokio::net::TcpSocket::from_raw_fd(raw_fd)
    }
}

#[cfg(windows)]
fn tokio_tcp_socket_from_std(stream: std::net::TcpStream) -> tokio::net::TcpSocket {
    use std::os::windows::io::{FromRawSocket, IntoRawSocket};
    let raw = stream.into_raw_socket();
    // SAFETY: `raw` was just transferred out of an owned `std::net::TcpStream` via `into_raw_socket()`.
    #[allow(unsafe_code)]
    unsafe {
        tokio::net::TcpSocket::from_raw_socket(raw)
    }
}

static DEFAULT_OUTBOUND_FWMARK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static DEFAULT_OUTBOUND_IF_INDEX: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

type DnsCacheMap = std::collections::HashMap<(String, u16), (Vec<SocketAddr>, std::time::Instant)>;
static DNS_CACHE: std::sync::OnceLock<std::sync::Mutex<DnsCacheMap>> = std::sync::OnceLock::new();
const DNS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Set a process-wide default Linux `SO_MARK` (`fwmark`) applied to outbound TCP connections
/// when TUN or TPROXY is active, preventing routing loops without blocking startup on DNS.
pub fn set_default_outbound_fwmark(mark: Option<u32>) {
    DEFAULT_OUTBOUND_FWMARK.store(mark.unwrap_or(0), std::sync::atomic::Ordering::Release);
}

/// Read the currently configured process-wide default outbound `fwmark`, if any.
pub fn default_outbound_fwmark() -> Option<u32> {
    match DEFAULT_OUTBOUND_FWMARK.load(std::sync::atomic::Ordering::Acquire) {
        0 => None,
        m => Some(m),
    }
}

/// Set a process-wide default outbound interface index (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`)
/// applied to non-loopback outbound TCP/UDP sockets when Windows TUN mode is active,
/// preventing routing loops without blocking startup on DNS.
pub fn set_default_outbound_if_index(if_index: Option<u32>) {
    DEFAULT_OUTBOUND_IF_INDEX.store(if_index.unwrap_or(0), std::sync::atomic::Ordering::Release);
}

/// Read the currently configured process-wide default outbound interface index, if any.
pub fn default_outbound_if_index() -> Option<u32> {
    match DEFAULT_OUTBOUND_IF_INDEX.load(std::sync::atomic::Ordering::Acquire) {
        0 => None,
        idx => Some(idx),
    }
}

/// Callback invoked for every non-loopback outbound socket descriptor before `connect`/`bind`
/// (e.g. Android `VpnService.protect(fd)`).
pub type SocketProtector = std::sync::Arc<dyn Fn(i32) -> io::Result<()> + Send + Sync>;

static SOCKET_PROTECTOR: std::sync::OnceLock<std::sync::RwLock<Option<SocketProtector>>> =
    std::sync::OnceLock::new();

/// Install or clear the process-wide outbound socket protector (e.g. Android `VpnService.protect`).
pub fn set_socket_protector(protector: Option<SocketProtector>) {
    let lock = SOCKET_PROTECTOR.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = protector;
    }
}

/// Convenience helper installing a process-wide [`SocketProtector`] that forwards socket FDs
/// to an Android `VpnService` `protect_path` Unix domain socket via `SCM_RIGHTS`.
pub fn set_protect_socket_path(path: Option<std::path::PathBuf>) {
    match path {
        Some(sock_path) => {
            let protector: SocketProtector = std::sync::Arc::new(move |fd: i32| {
                platform::protect_fd_via_unix_socket(&sock_path, fd)
            });
            set_socket_protector(Some(protector));
        }
        None => set_socket_protector(None),
    }
}

/// Invoke the registered process-wide [`SocketProtector`] (if any) on `fd`.
pub fn protect_raw_fd(fd: i32) -> io::Result<()> {
    let Some(lock) = SOCKET_PROTECTOR.get() else {
        return Ok(());
    };
    let protector = lock.read().ok().and_then(|g| g.clone());
    if let Some(cb) = protector {
        cb(fd)?;
    }
    Ok(())
}

/// Resolve `host:port` with a 60-second in-process cache, sorting IPv4 addresses first.
pub async fn resolve_host_cached(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let cache = DNS_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = (host.to_owned(), port);
    if let Ok(guard) = cache.lock()
        && let Some((addrs, ts)) = guard.get(&key)
        && ts.elapsed() < DNS_CACHE_TTL
        && !addrs.is_empty()
    {
        return Ok(addrs.clone());
    }

    let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "outbound dns lookup",
            duration: timeout,
        })?
        .map_err(ZurvanError::Io)?;

    let mut addrs: Vec<SocketAddr> = resolved.collect();
    // Prefer IPv4 addresses first so broken ISP IPv6 never adds multi-second delays.
    addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
    if addrs.is_empty() {
        return Err(ZurvanError::Other(format!(
            "DNS returned no addresses for '{host}:{port}'"
        )));
    }
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, (addrs.clone(), std::time::Instant::now()));
    }
    Ok(addrs)
}

/// Resolve `host:port` and connect a TCP stream with `TCP_NODELAY` and the active
/// process-wide `default_outbound_fwmark()` (if set), preferring IPv4 first.
pub async fn connect_tcp_host(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> Result<TcpStream> {
    let fwmark = default_outbound_fwmark();
    let dialer = TcpDialer::new(TcpDialerOptions {
        nodelay: true,
        fwmark,
        connect_timeout: Some(timeout),
        ..TcpDialerOptions::default()
    });

    let addrs = resolve_host_cached(host, port, timeout).await?;
    let mut last_err = None;
    for addr in addrs {
        match dialer.connect(addr).await {
            Ok(s) => return Ok(s),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err
        .unwrap_or_else(|| ZurvanError::Other(format!("failed to connect to '{host}:{port}'"))))
}
