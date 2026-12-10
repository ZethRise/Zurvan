use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::address::Address;
use crate::error::Result;
use crate::session::SessionMeta;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub type BoxedStream = Box<dyn ProxyStream>;

pub type BoxedPacketConn = Box<dyn PacketConn>;

pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        None
    }

    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        None
    }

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

#[cfg(unix)]
impl ProxyStream for tokio::net::UnixStream {}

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

pub trait PacketConn: Send + Sync + 'static {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>>;

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>>;

    fn local_addr(&self) -> Result<SocketAddr>;

    fn close(&self) -> BoxFuture<'_, Result<()>>;
}

pub trait Dialer: Send + Sync + 'static {
    fn dial_tcp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedStream>>;

    fn dial_udp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedPacketConn>>;
}

pub trait Transport: Send + Sync + 'static {
    fn wrap<'a>(
        &'a self,
        stream: BoxedStream,
        server_name: Option<&'a str>,
    ) -> BoxFuture<'a, Result<BoxedStream>>;
}

pub trait Inbound: Send + Sync + 'static {
    fn tag(&self) -> &str;

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>>;
}

pub trait Outbound: Send + Sync + 'static {
    fn tag(&self) -> &str;

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>>;

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>>;
}
