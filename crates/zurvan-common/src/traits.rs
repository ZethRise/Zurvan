//! Core async traits for streams, packet connections, dialers, transports, inbounds, and outbounds.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::address::Address;
use crate::error::Result;
use crate::session::SessionMeta;

/// Boxed, `Send` future alias used to keep core proxy traits object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Type-erased async bidirectional proxy byte stream.
pub type BoxedStream = Box<dyn ProxyStream>;

/// Type-erased async bidirectional packet/datagram connection.
pub type BoxedPacketConn = Box<dyn PacketConn>;

/// Trait implemented by all bidirectional TCP/stream transports inside Zurvan.
///
/// Includes an optional `raw_fd` hook so eligible raw TCP streams can transparently
/// upgrade to Linux `splice(2)` or `kTLS` fast-path relays without losing abstraction.
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// Returns the underlying OS file descriptor if this stream is a raw, unencrypted
    /// (or kTLS-offloaded) socket eligible for kernel `splice(2)`.
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        None
    }

    /// Returns a reference to the underlying `tokio::net::TcpStream` when this stream is a raw
    /// TCP socket, allowing zero-syscall `splice(2)` reuse of Tokio's existing epoll registration.
    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        None
    }

    /// Indicates whether this stream is currently eligible for kernel zero-copy `splice(2)`.
    fn is_splice_eligible(&self) -> bool {
        #[cfg(unix)]
        {
            self.splice_raw_fd().is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

impl ProxyStream for tokio::net::TcpStream {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        Some(self.as_raw_fd())
    }

    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        Some(self)
    }
}

impl ProxyStream for tokio::io::DuplexStream {}

impl<T: ProxyStream + ?Sized> ProxyStream for Box<T> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        (**self).splice_raw_fd()
    }

    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        (**self).as_tcp_stream()
    }

    fn is_splice_eligible(&self) -> bool {
        (**self).is_splice_eligible()
    }
}

/// Async datagram / UDP packet connection abstraction.
pub trait PacketConn: Send + Sync + 'static {
    /// Receives a single datagram into `buf`, returning `(bytes_read, source_address)`.
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>>;

    /// Sends a single datagram payload to `target`, returning bytes written.
    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>>;

    /// Returns the local bound socket address, if applicable.
    fn local_addr(&self) -> Result<SocketAddr>;

    /// Gracefully closes the packet connection.
    fn close(&self) -> BoxFuture<'_, Result<()>>;
}

/// Low-level transport dialer producing raw TCP streams and UDP packet connections.
pub trait Dialer: Send + Sync + 'static {
    /// Opens a TCP connection to `addr`.
    fn dial_tcp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedStream>>;

    /// Opens a UDP packet connection targeting `addr`.
    fn dial_udp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedPacketConn>>;
}

/// Stream transport wrapper (TLS, REALITY, XHTTP, WebSocket, HTTPUpgrade, gRPC, FinalMask).
pub trait Transport: Send + Sync + 'static {
    /// Wraps an underlying stream with this transport layer.
    fn wrap<'a>(
        &'a self,
        stream: BoxedStream,
        server_name: Option<&'a str>,
    ) -> BoxFuture<'a, Result<BoxedStream>>;
}

/// Inbound listener accepting client connections and dispatching them to the Zurvan router.
pub trait Inbound: Send + Sync + 'static {
    /// Unique tag identifying this inbound in configuration and routing rules.
    fn tag(&self) -> &str;

    /// Runs the inbound accept loop until `cancel` is triggered or a fatal error occurs.
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>>;
}

/// Outbound handler forwarding routed sessions to their destination or upstream proxy.
pub trait Outbound: Send + Sync + 'static {
    /// Unique tag identifying this outbound in configuration and routing rules.
    fn tag(&self) -> &str;

    /// Establishes an outbound TCP stream for the given session metadata.
    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>>;

    /// Establishes an outbound UDP packet connection for the given session metadata.
    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>>;
}
