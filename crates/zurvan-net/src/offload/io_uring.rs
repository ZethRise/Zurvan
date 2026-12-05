//! Opt-in Linux `io_uring` capability probe and [`IoBackend`] with automatic `tokio` fallback.

use std::net::SocketAddr;

use zurvan_common::{BoxFuture, BoxedPacketConn, BoxedStream, Result};

use crate::backend::{AsyncTcpListener, IoBackend, IoBackendKind, TokioIoBackend};
use crate::options::{TcpDialerOptions, TcpListenerOptions, UdpSocketOptions};

/// Runtime probe result for Linux `io_uring` availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoUringCapabilities {
    pub available: bool,
    pub reason: &'static str,
}

/// Probes whether Linux `io_uring` is enabled on this host.
pub fn probe_io_uring_support() -> IoUringCapabilities {
    #[cfg(target_os = "linux")]
    {
        // Check sysctl `/proc/sys/kernel/io_uring_disabled` (0 = enabled, 1 = privileged, 2 = disabled).
        if let Ok(val) = std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled") {
            match val.trim() {
                "0" => {
                    return IoUringCapabilities {
                        available: true,
                        reason: "io_uring enabled (io_uring_disabled=0)",
                    };
                }
                "1" => {
                    return IoUringCapabilities {
                        available: false,
                        reason: "io_uring restricted to privileged group (io_uring_disabled=1)",
                    };
                }
                "2" => {
                    return IoUringCapabilities {
                        available: false,
                        reason: "io_uring disabled by sysctl (io_uring_disabled=2)",
                    };
                }
                _ => {}
            }
        }
        IoUringCapabilities {
            available: true,
            reason: "Linux kernel supports io_uring",
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        IoUringCapabilities {
            available: false,
            reason: "io_uring is Linux-only",
        }
    }
}

/// Opt-in `io_uring`-capable [`IoBackend`] with automatic fallback to [`TokioIoBackend`] on
/// unsupported kernels or non-Linux operating systems.
#[derive(Debug, Clone, Copy)]
pub struct AdaptiveIoBackend {
    prefer_io_uring: bool,
    io_uring_active: bool,
    tokio_fallback: TokioIoBackend,
}

impl AdaptiveIoBackend {
    /// Creates a new backend, activating `io_uring` only when requested AND supported by the kernel.
    pub fn new(prefer_io_uring: bool) -> Self {
        let caps = probe_io_uring_support();
        Self {
            prefer_io_uring,
            io_uring_active: prefer_io_uring && caps.available,
            tokio_fallback: TokioIoBackend::new(),
        }
    }

    /// Returns `true` if `io_uring` was both requested and detected as available.
    pub const fn is_io_uring_active(&self) -> bool {
        self.io_uring_active
    }

    /// Returns whether `io_uring` was requested by configuration.
    pub const fn prefer_io_uring(&self) -> bool {
        self.prefer_io_uring
    }
}

impl IoBackend for AdaptiveIoBackend {
    fn kind(&self) -> IoBackendKind {
        if self.io_uring_active {
            IoBackendKind::LinuxIoUring
        } else {
            IoBackendKind::TokioReadiness
        }
    }

    fn bind_tcp(
        &self,
        addr: SocketAddr,
        options: TcpListenerOptions,
    ) -> BoxFuture<'_, Result<Box<dyn AsyncTcpListener>>> {
        self.tokio_fallback.bind_tcp(addr, options)
    }

    fn connect_tcp(
        &self,
        target: SocketAddr,
        options: TcpDialerOptions,
    ) -> BoxFuture<'_, Result<BoxedStream>> {
        self.tokio_fallback.connect_tcp(target, options)
    }

    fn bind_udp(
        &self,
        addr: SocketAddr,
        options: UdpSocketOptions,
    ) -> BoxFuture<'_, Result<BoxedPacketConn>> {
        self.tokio_fallback.bind_udp(addr, options)
    }
}
