//! Android `VpnService` pre-opened TUN descriptor device (`F_DUPFD_CLOEXEC` + `AsyncFd`).
//!
//! Compiled on all Unix targets so FD duplication and raw L3 packet framing are verified
//! directly by unit tests on Linux as well as running live on Android `VpnService`.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use bytes::Bytes;
use tokio::io::unix::AsyncFd;
use tracing::info;
use zurvan_common::{Result, ZurvanError};

use crate::device::TunDevice;

/// Live Android `VpnService` TUN device backed by a pre-opened `ParcelFileDescriptor` raw FD.
///
/// Duplicates the caller's FD via `F_DUPFD_CLOEXEC` so dropping [`AndroidTunDevice`] never
/// double-closes Java's `ParcelFileDescriptor`.
#[derive(Debug)]
pub struct AndroidTunDevice {
    name: String,
    mtu: u16,
    fd: AsyncFd<OwnedFd>,
}

impl AndroidTunDevice {
    /// Wrap a pre-opened Android `VpnService` TUN file descriptor (`raw_fd >= 0`).
    pub fn from_raw_fd(name: impl Into<String>, raw_fd: i32, mtu: u16) -> Result<Self> {
        if raw_fd < 0 {
            return Err(ZurvanError::Other(format!(
                "invalid Android VpnService TUN fd {raw_fd}: expected >= 0"
            )));
        }
        if mtu < 576 {
            return Err(ZurvanError::Other(format!(
                "invalid Android TUN MTU {mtu}: must be >= 576"
            )));
        }

        // Duplicate the FD with CLOEXEC so Rust owns an independent kernel reference.
        // SAFETY: `raw_fd` was validated `>= 0` and `F_DUPFD_CLOEXEC` returns a new owned FD.
        #[allow(unsafe_code)]
        let dup_fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(ZurvanError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `dup_fd` is a newly duplicated owned descriptor.
        #[allow(unsafe_code)]
        let owned_fd = unsafe { OwnedFd::from_raw_fd(dup_fd) };

        // Put the duplicated FD in non-blocking mode for tokio `AsyncFd`.
        // SAFETY: Standard POSIX `F_GETFL` / `F_SETFL` on our live owned descriptor.
        #[allow(unsafe_code)]
        unsafe {
            let flags = libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFL);
            if flags < 0
                || libc::fcntl(
                    owned_fd.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                ) < 0
            {
                return Err(ZurvanError::Io(io::Error::last_os_error()));
            }
        }

        let name = name.into();
        // SAFETY: `owned_fd` is a valid, exclusively owned, non-blocking descriptor.
        #[allow(unsafe_code)]
        let async_fd = unsafe { AsyncFd::register(owned_fd) }
            .map_err(|e| ZurvanError::Other(e.to_string()))?;
        info!(
            interface = %name,
            mtu,
            "attached Android VpnService TUN descriptor"
        );
        Ok(Self {
            name,
            mtu,
            fd: async_fd,
        })
    }
}

impl TunDevice for AndroidTunDevice {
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
            let mut buf = vec![0_u8; usize::from(self.mtu) + 64];
            loop {
                let mut guard = self.fd.readable().await.map_err(ZurvanError::Io)?;
                let raw_fd = self.fd.get_ref().as_raw_fd();
                // SAFETY: `raw_fd` is live and `buf` is writable for `buf.len()` bytes.
                #[allow(unsafe_code)]
                let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                        continue;
                    }
                    return Err(ZurvanError::Io(err));
                }
                if n == 0 {
                    return Err(ZurvanError::Closed("Android VpnService TUN fd closed"));
                }
                return Ok(Bytes::copy_from_slice(&buf[..n as usize]));
            }
        })
    }

    fn send_packet(
        &self,
        packet: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            if packet.is_empty() {
                return Ok(());
            }
            loop {
                let mut guard = self.fd.writable().await.map_err(ZurvanError::Io)?;
                let raw_fd = self.fd.get_ref().as_raw_fd();
                // SAFETY: `raw_fd` is live and `packet` is readable for `packet.len()` bytes.
                #[allow(unsafe_code)]
                let n = unsafe { libc::write(raw_fd, packet.as_ptr().cast(), packet.len()) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                        continue;
                    }
                    return Err(ZurvanError::Io(err));
                }
                return Ok(());
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;

    #[tokio::test]
    async fn android_tun_device_duplicates_fd_and_relays_raw_l3_packets() {
        let (peer, tun_end) = UnixDatagram::pair().unwrap();
        let dev = AndroidTunDevice::from_raw_fd("tun0", tun_end.as_raw_fd(), 1500).unwrap();

        // Kernel/VpnService side sends a raw IPv4 packet into the TUN FD.
        let pkt_in = b"\x45\x00\x00\x14android-tun-in";
        peer.send(pkt_in).unwrap();
        let got = dev.recv_packet().await.unwrap();
        assert_eq!(&got[..], pkt_in);

        // Zurvan stack sends a raw L3 reply back out through the TUN FD.
        let pkt_out = Bytes::from_static(b"\x45\x00\x00\x15android-tun-out");
        dev.send_packet(pkt_out.clone()).await.unwrap();
        let mut recv_buf = [0_u8; 64];
        let n = peer.recv(&mut recv_buf).unwrap();
        assert_eq!(&recv_buf[..n], &pkt_out[..]);

        // Dropping `dev` closes only the dup'd FD; `tun_end` remains valid.
        drop(dev);
        assert!(tun_end.send(b"still-open").is_ok());
    }
}
