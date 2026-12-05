//! Narrowly scoped OS-specific `setsockopt` wrappers not directly exposed by `socket2`.
//!
//! Every `unsafe` call in this module is restricted to validated POSIX/Linux/macOS socket
//! option syscalls with explicit safety invariants documented inline.

use std::io;

use socket2::{Domain, Socket};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

/// Applies `SO_REUSEPORT` on Unix platforms.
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
            "interface binding is not supported on this platform",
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
