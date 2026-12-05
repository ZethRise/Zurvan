//! Narrowly scoped OS-specific `setsockopt` wrappers not directly exposed by `socket2`.
//!
//! Every `unsafe` call in this module is restricted to validated POSIX/Linux/macOS/Windows socket
//! option and IP Helper syscalls with explicit safety invariants documented inline.

use std::io;

use socket2::{Domain, Socket};
use zurvan_common::{Result, ZurvanError};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(windows)]
use std::os::windows::io::AsRawSocket;

/// Applies `SO_REUSEPORT` on Unix platforms.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn set_reuse_port(socket: &Socket, enabled: bool) -> io::Result<()> {
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    {
        socket.set_reuse_port(enabled)
    }
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    {
        let _ = (socket, enabled);
        Ok(())
    }
}

/// Applies server-side `TCP_FASTOPEN` queue length where supported.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn set_tcp_fastopen_server(socket: &Socket, qlen: u32) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let val = i32::try_from(qlen).unwrap_or(i32::MAX);
        setsockopt_i32(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, val)
    }
    #[cfg(target_os = "macos")]
    {
        let val: libc::c_int = if qlen > 0 { 1 } else { 0 };
        setsockopt_i32(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, val)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (socket, qlen);
        Ok(())
    }
}

/// Applies client-side `TCP_FASTOPEN_CONNECT` on Linux where supported.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn set_tcp_fastopen_connect(socket: &Socket, enabled: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let val: libc::c_int = i32::from(enabled);
        setsockopt_i32(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, val)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, enabled);
        Ok(())
    }
}

/// Applies Linux `IP_BIND_ADDRESS_NO_PORT` before binding a client socket to an ephemeral port.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn set_bind_address_no_port(socket: &Socket, enabled: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let val: libc::c_int = i32::from(enabled);
        setsockopt_i32(socket, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, val)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, enabled);
        Ok(())
    }
}

/// Applies Linux `SO_MARK` (fwmark).
pub(crate) fn set_fwmark(socket: &Socket, mark: u32) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        socket.set_mark(mark)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")))]
    {
        let _ = (socket, mark);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_MARK is only supported on Linux/Android",
        ))
    }
}

/// Binds a socket to a named network interface (`SO_BINDTODEVICE` on Linux, `IP_BOUND_IF` on macOS).
pub(crate) fn bind_interface(socket: &Socket, domain: Domain, iface: &str) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        let _ = domain;
        socket.bind_device(Some(iface.as_bytes()))
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::ffi::CString;
        use std::num::NonZeroU32;

        let c_name = CString::new(iface).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface name contains interior NUL byte",
            )
        })?;
        // SAFETY: `c_name` is a valid NUL-terminated C string passed to POSIX `if_nametoindex`.
        #[allow(unsafe_code)]
        let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        let Some(index) = NonZeroU32::new(idx) else {
            return Err(io::Error::last_os_error());
        };
        if domain == Domain::IPV6 {
            socket.bind_device_by_index_v6(Some(index))
        } else {
            socket.bind_device_by_index_v4(Some(index))
        }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "fuchsia",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = (socket, domain, iface);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface binding by name is not supported on this platform",
        ))
    }
}

/// Binds a socket to a numeric network interface index (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`
/// on Windows, `IP_BOUND_IF` / `IPV6_BOUND_IF` on macOS/iOS).
pub fn bind_interface_index(socket: &Socket, domain: Domain, if_index: u32) -> io::Result<()> {
    if if_index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface index must be non-zero",
        ));
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR,
            WSAGetLastError, setsockopt,
        };

        let (level, optname, raw_val) = if domain == Domain::IPV6 {
            // Windows expects host byte order for IPV6_UNICAST_IF.
            (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
        } else {
            // Windows requires network byte order (big-endian) for IP_UNICAST_IF.
            (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
        };
        let bytes = raw_val.to_ne_bytes();
        // SAFETY: `socket.as_raw_socket()` is a live Winsock handle owned by `socket`,
        // and `bytes` is a valid 4-byte buffer readable for the duration of `setsockopt`.
        #[allow(unsafe_code)]
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                level,
                optname,
                bytes.as_ptr(),
                4,
            )
        };
        if rc == SOCKET_ERROR {
            // SAFETY: `WSAGetLastError` is thread-local and safe to call after a Winsock error.
            #[allow(unsafe_code)]
            let err_code = unsafe { WSAGetLastError() };
            Err(io::Error::from_raw_os_error(err_code))
        } else {
            Ok(())
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let Some(index) = std::num::NonZeroU32::new(if_index) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface index must be non-zero",
            ));
        };
        if domain == Domain::IPV6 {
            socket.bind_device_by_index_v6(Some(index))
        } else {
            socket.bind_device_by_index_v4(Some(index))
        }
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "ios")))]
    {
        let _ = (socket, domain);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface index binding is only supported on Windows and Apple platforms",
        ))
    }
}

/// Discovers the active physical default egress interface `(if_index, alias)` using the
/// Windows IP Helper API (`GetBestInterfaceEx` targeting `1.1.1.1:443`) with zero DNS latency.
pub fn detect_default_egress_interface() -> Result<(u32, String)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::NO_ERROR;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, GetBestInterfaceEx,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
        use windows_sys::Win32::Networking::WinSock::{
            AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR, SOCKADDR_IN,
        };

        // Target 1.1.1.1:443 (in network byte order) so Windows selects the physical WAN NIC.
        let dest = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 443_u16.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([1, 1, 1, 1]),
                },
            },
            sin_zero: [0; 8],
        };
        let mut best_if_index: u32 = 0;

        // SAFETY: `dest` is a fully initialized `SOCKADDR_IN` cast to `*const SOCKADDR`,
        // and `best_if_index` is a valid aligned mutable `u32`.
        #[allow(unsafe_code)]
        let rc = unsafe {
            GetBestInterfaceEx((&raw const dest).cast::<SOCKADDR>(), &raw mut best_if_index)
        };
        if rc != NO_ERROR || best_if_index == 0 {
            return Err(ZurvanError::Other(format!(
                "GetBestInterfaceEx failed with Win32 error {rc}"
            )));
        }

        // Resolve human-readable interface alias (e.g. "Ethernet" or "Wi-Fi").
        let mut luid = NET_LUID_LH { Value: 0 };
        let mut alias_buf = [0_u16; 257];
        // SAFETY: `luid` and `alias_buf` are valid stack-allocated out-buffers.
        #[allow(unsafe_code)]
        let alias = unsafe {
            if ConvertInterfaceIndexToLuid(best_if_index, &raw mut luid) == NO_ERROR
                && ConvertInterfaceLuidToAlias(
                    &raw const luid,
                    alias_buf.as_mut_ptr(),
                    alias_buf.len(),
                ) == NO_ERROR
            {
                let len = alias_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(alias_buf.len());
                String::from_utf16_lossy(&alias_buf[..len])
            } else {
                format!("if-{best_if_index}")
            }
        };

        Ok((best_if_index, alias))
    }

    #[cfg(not(windows))]
    {
        Err(ZurvanError::Other(
            "detect_default_egress_interface is only implemented on Windows".to_owned(),
        ))
    }
}

/// Applies Linux `IP_TRANSPARENT` / `IPV6_TRANSPARENT` for `TPROXY` sockets.
pub(crate) fn set_transparent(socket: &Socket, domain: Domain, enabled: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let val: libc::c_int = i32::from(enabled);
        if domain == Domain::IPV6 {
            setsockopt_i32(socket, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, val)
        } else {
            setsockopt_i32(socket, libc::SOL_IP, libc::IP_TRANSPARENT, val)
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, domain, enabled);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IP_TRANSPARENT is only supported on Linux",
        ))
    }
}

/// Applies Linux `TCP_CONGESTION` algorithm selection (e.g., `"bbr"`, `"cubic"`).
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn set_tcp_congestion(socket: &Socket, algo: &str) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let bytes = algo.as_bytes();
        let len = libc::socklen_t::try_from(bytes.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "congestion algorithm name too long",
            )
        })?;
        // SAFETY: `socket.as_raw_fd()` is a live socket FD owned by `socket`, and `bytes`
        // points to valid readable memory of length `len` for the duration of `setsockopt`.
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                bytes.as_ptr().cast::<libc::c_void>(),
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, algo);
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn setsockopt_i32(
    socket: &Socket,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socklen"))?;
    // SAFETY: `socket.as_raw_fd()` is a live socket FD and `&value` is a valid aligned `c_int`
    // readable for `size_of::<c_int>()` bytes during the synchronous `setsockopt` call.
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast::<libc::c_void>(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
