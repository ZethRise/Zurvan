use std::net::SocketAddr;

use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, PacketConn, Result, ZurvanError,
};

use crate::factory::{TcpDialer, TcpListenerFactory, UdpSocketFactory};
use crate::options::{TcpDialerOptions, TcpListenerOptions, UdpSocketOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoBackendKind {
    TokioReadiness,

    LinuxIoUring,
}

pub trait AsyncTcpListener: Send + Sync + 'static {
    fn local_addr(&self) -> Result<SocketAddr>;

    fn accept(&self) -> BoxFuture<'_, Result<(BoxedStream, SocketAddr)>>;
}

pub trait IoBackend: Send + Sync + 'static {
    fn kind(&self) -> IoBackendKind;

    fn bind_tcp(
        &self,
        addr: SocketAddr,
        options: TcpListenerOptions,
    ) -> BoxFuture<'_, Result<Box<dyn AsyncTcpListener>>>;

    fn connect_tcp(
        &self,
        target: SocketAddr,
        options: TcpDialerOptions,
    ) -> BoxFuture<'_, Result<BoxedStream>>;

    fn bind_udp(
        &self,
        addr: SocketAddr,
        options: UdpSocketOptions,
    ) -> BoxFuture<'_, Result<BoxedPacketConn>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TokioIoBackend;

impl TokioIoBackend {
    pub const fn new() -> Self {
        Self
    }
}

impl IoBackend for TokioIoBackend {
    fn kind(&self) -> IoBackendKind {
        IoBackendKind::TokioReadiness
    }

    fn bind_tcp(
        &self,
        addr: SocketAddr,
        options: TcpListenerOptions,
    ) -> BoxFuture<'_, Result<Box<dyn AsyncTcpListener>>> {
        Box::pin(async move {
            let listener = TcpListenerFactory::new(options).bind_tokio(addr)?;
            Ok(Box::new(TokioTcpListener { inner: listener }) as Box<dyn AsyncTcpListener>)
        })
    }

    fn connect_tcp(
        &self,
        target: SocketAddr,
        options: TcpDialerOptions,
    ) -> BoxFuture<'_, Result<BoxedStream>> {
        Box::pin(async move {
            let stream = TcpDialer::new(options).connect(target).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn bind_udp(
        &self,
        addr: SocketAddr,
        options: UdpSocketOptions,
    ) -> BoxFuture<'_, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let socket = UdpSocketFactory::new(options).bind_tokio(addr)?;
            Ok(Box::new(TokioUdpPacketConn { inner: socket }) as BoxedPacketConn)
        })
    }
}

#[derive(Debug)]
struct TokioTcpListener {
    inner: tokio::net::TcpListener,
}

impl AsyncTcpListener for TokioTcpListener {
    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr().map_err(ZurvanError::Io)
    }

    fn accept(&self) -> BoxFuture<'_, Result<(BoxedStream, SocketAddr)>> {
        Box::pin(async move {
            let (stream, peer) = self.inner.accept().await?;
            Ok((Box::new(stream) as BoxedStream, peer))
        })
    }
}

#[derive(Debug)]
struct TokioUdpPacketConn {
    inner: tokio::net::UdpSocket,
}

impl PacketConn for TokioUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let (n, peer) = self.inner.recv_from(buf).await?;
            Ok((n, Address::from_socket_addr(peer)))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let Some(sock_addr) = target.as_socket_addr() else {
                return Err(ZurvanError::InvalidAddress(format!(
                    "UDP send_to requires a resolved IP address, got '{target}'"
                )));
            };
            let n = self.inner.send_to(buf, sock_addr).await?;
            Ok(n)
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr().map_err(ZurvanError::Io)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
