//! Native Linux `/dev/net/tun` async device implementation (`IFF_TUN | IFF_NO_PI`).
//!
//! Narrowly scoped `unsafe` is isolated to the `/dev/net/tun` `TUNSETIFF` `ioctl`,
//! `read(2)`, and `write(2)` syscalls on an owned non-blocking file descriptor.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::process::Command;

use bytes::Bytes;
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;
use tracing::{debug, info};
use zurvan_common::{Result, ZurvanError};

use crate::device::{TunConfig, TunDevice, validate_tun_config};

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

/// Live Linux `/dev/net/tun` device backed by `tokio::io::unix::AsyncFd`.
pub struct LinuxTunDevice {
    name: String,
    mtu: u16,
    fd: AsyncFd<OwnedFd>,
    rx_scratch: Mutex<Vec<u8>>,
}

impl std::fmt::Debug for LinuxTunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxTunDevice")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .field("fd", &self.fd.get_ref().as_raw_fd())
            .finish_non_exhaustive()
    }
}

impl LinuxTunDevice {
    /// Open (or attach to) a Linux `/dev/net/tun` interface and configure its IP/MTU/UP state.
    #[allow(unsafe_code)]
    pub fn open(cfg: &TunConfig) -> Result<Self> {
        validate_tun_config(cfg)?;

        let (owned_fd, actual_name) = if let Some(raw_fd) = cfg.raw_fd {
            // SAFETY: Caller hands over an already-opened TUN fd (e.g. Android VpnService).
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            set_nonblocking(fd.as_raw_fd())?;
            (fd, cfg.name.clone())
        } else {
            let path = CString::new("/dev/net/tun")
                .map_err(|e| ZurvanError::Other(format!("invalid tun path: {e}")))?;
            // SAFETY: Valid NUL-terminated path and standard open(2) flags.
            let raw = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(ZurvanError::Io(io::Error::last_os_error()));
            }
            // SAFETY: `raw` is a newly opened valid file descriptor owned by this struct.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };

            let mut ifr = IfReq {
                ifr_name: [0; libc::IFNAMSIZ],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0; 22],
            };
            for (dst, &byte) in ifr.ifr_name.iter_mut().zip(cfg.name.as_bytes()) {
                *dst = byte.cast_signed();
            }

            // SAFETY: `fd` is a valid `/dev/net/tun` descriptor and `ifr` is properly initialized.
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &raw mut ifr) };
            if rc < 0 {
                return Err(ZurvanError::Io(io::Error::last_os_error()));
            }

            let name_bytes: Vec<u8> = ifr
                .ifr_name
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c.cast_unsigned())
                .collect();
            let actual_name = String::from_utf8(name_bytes).unwrap_or_else(|_| cfg.name.clone());
            (fd, actual_name)
        };

        if cfg.raw_fd.is_none() {
            configure_linux_interface(&actual_name, cfg)?;
        }

        // SAFETY: `owned_fd` is a valid, non-blocking `/dev/net/tun` file descriptor exclusively
        // owned by `AsyncFd` for its entire lifetime.
        let async_fd = unsafe { AsyncFd::register(owned_fd) }
            .map_err(|e| ZurvanError::Other(format!("failed to register TUN fd: {e}")))?;
        info!(
            interface = %actual_name,
            mtu = cfg.mtu,
            inet4 = ?cfg.inet4_address,
            inet6 = ?cfg.inet6_address,
            "opened live Linux TUN interface"
        );
        let cap = usize::from(cfg.mtu).max(2048) + 64;
        Ok(Self {
            name: actual_name,
            mtu: cfg.mtu,
            fd: async_fd,
            rx_scratch: Mutex::new(vec![0_u8; cap]),
        })
    }
}

#[allow(unsafe_code)]
fn set_nonblocking(fd: libc::c_int) -> Result<()> {
    // SAFETY: `fd` is a valid open file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(ZurvanError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a valid open file descriptor.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(ZurvanError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn configure_linux_interface(name: &str, cfg: &TunConfig) -> Result<()> {
    use std::fmt::Write as _;
    use std::io::Write as _;
    use std::process::Stdio;

    let mut v4_batch = String::new();
    if let Some(v4) = cfg.inet4_address {
        let _ = writeln!(v4_batch, "addr replace {v4} dev {name}");
    }
    let _ = writeln!(v4_batch, "link set dev {name} mtu {} up", cfg.mtu);
    debug!(batch = %v4_batch.trim(), "configuring TUN interface (batch)");

    let mut child = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(ZurvanError::Io)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(v4_batch.as_bytes())
            .map_err(ZurvanError::Io)?;
    }
    let out = child.wait_with_output().map_err(ZurvanError::Io)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(ZurvanError::Other(format!(
            "TUN interface setup failed: {}",
            stderr.trim()
        )));
    }

    if let Some(v6) = cfg.inet6_address {
        let _ = Command::new("ip")
            .args(["-6", "addr", "replace", &v6.to_string(), "dev", name])
            .output();
    }
    Ok(())
}

#[allow(unsafe_code)]
fn read_nonblocking(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `fd` is a valid open descriptor and `buf` is valid for `buf.len()` bytes.
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[allow(unsafe_code)]
fn write_nonblocking(fd: &OwnedFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: `fd` is a valid open descriptor and `buf` is valid for `buf.len()` bytes.
    let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

impl TunDevice for LinuxTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn recv_packet(&self) -> Pin<Box<dyn std::future::Future<Output = Result<Bytes>> + Send + '_>> {
        Box::pin(async move {
            let mut buf = self.rx_scratch.lock().await;
            loop {
                let mut guard = self.fd.readable().await.map_err(ZurvanError::Io)?;
                match guard.try_io(|inner| read_nonblocking(inner.get_ref(), &mut buf)) {
                    Ok(Ok(n)) => {
                        return Ok(Bytes::copy_from_slice(&buf[..n]));
                    }
                    Ok(Err(err)) => return Err(ZurvanError::Io(err)),
                    Err(_would_block) => {}
                }
            }
        })
    }

    fn send_packet(
        &self,
        packet: Bytes,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            loop {
                let mut guard = self.fd.writable().await.map_err(ZurvanError::Io)?;
                match guard.try_io(|inner| write_nonblocking(inner.get_ref(), &packet)) {
                    Ok(Ok(_)) => return Ok(()),
                    Ok(Err(err)) => return Err(ZurvanError::Io(err)),
                    Err(_would_block) => {}
                }
            }
        })
    }
}
