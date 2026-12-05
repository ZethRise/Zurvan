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

/// Parse the output of macOS `route -n get default` into `(interface_name, optional_gateway_ip)`.
pub fn parse_macos_route_get_default(output: &str) -> Option<(String, Option<std::net::IpAddr>)> {
    let mut iface: Option<String> = None;
    let mut gateway: Option<std::net::IpAddr> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let val = rest.trim();
            if !val.is_empty() {
                iface = Some(val.to_owned());
            }
        } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let val = rest.trim();
            if let Ok(ip) = val.parse::<std::net::IpAddr>() {
                gateway = Some(ip);
            }
        }
    }
    iface.map(|name| (name, gateway))
}

/// Discovers the active physical default egress interface `(if_index, alias, optional_gateway)`
/// on Windows (`GetBestInterfaceEx`) and macOS (`route -n get default` + `if_nametoindex`)
/// with zero DNS latency.
pub fn detect_default_egress_gateway() -> Result<(u32, String, Option<std::net::IpAddr>)> {
    #[cfg(windows)]
    {
        let (idx, alias) = detect_default_egress_interface()?;
        Ok((idx, alias, None))
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;

        let output = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .map_err(ZurvanError::Io)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ZurvanError::Other(format!(
                "route -n get default failed: {}",
                stderr.trim()
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let (iface, gateway) = parse_macos_route_get_default(&stdout).ok_or_else(|| {
            ZurvanError::Other("no default egress interface found in `route -n get default`".into())
        })?;
        let c_name = CString::new(iface.as_str()).map_err(|_| {
            ZurvanError::Other("default interface name contains interior NUL byte".into())
        })?;
        // SAFETY: `c_name` is a valid NUL-terminated C string passed to POSIX `if_nametoindex`.
        #[allow(unsafe_code)]
        let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if idx == 0 {
            return Err(ZurvanError::Io(io::Error::last_os_error()));
        }
        Ok((idx, iface, gateway))
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err(ZurvanError::Other(
            "detect_default_egress_gateway is only implemented on Windows and macOS".to_owned(),
        ))
    }
}

/// Discovers the active physical default egress interface `(if_index, alias)` using the
/// Windows IP Helper API (`GetBestInterfaceEx` targeting `1.1.1.1:443`) or macOS
/// `route -n get default` + `if_nametoindex`, with zero DNS latency.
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

    #[cfg(target_os = "macos")]
    {
        let (idx, iface, _gw) = detect_default_egress_gateway()?;
        Ok((idx, iface))
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err(ZurvanError::Other(
            "detect_default_egress_interface is only implemented on Windows and macOS".to_owned(),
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

/// Send `fd` over a Unix domain socket at `socket_path` using `SCM_RIGHTS` and wait for a
/// 1-byte ack (compatible with Android `VpnService` `protect_path` servers).
pub fn protect_fd_via_unix_socket(socket_path: &std::path::Path, fd: i32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        // Allocate properly aligned ancillary buffer for one `c_int` FD.
        #[repr(C)]
        union CmsgBuf {
            _align: libc::cmsghdr,
            buf: [u8; 64],
        }

        let mut stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;

        let mut dummy: u8 = 0;
        let mut iov = libc::iovec {
            iov_base: (&raw mut dummy).cast::<libc::c_void>(),
            iov_len: 1,
        };
        let mut cmsg_buf = CmsgBuf { buf: [0_u8; 64] };

        // SAFETY: `CMSG_SPACE` / `CMSG_LEN` / `CMSG_FIRSTHDR` / `CMSG_DATA` are standard POSIX
        // macros operating on our properly aligned 64-byte `cmsg_buf` (which exceeds
        // `CMSG_SPACE(sizeof(c_int))` = 24 bytes on 64-bit Unix).
        #[allow(unsafe_code, clippy::useless_conversion)]
        let sent = unsafe {
            let space =
                libc::CMSG_SPACE(u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4))
                    as usize;
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = space.try_into().unwrap_or(0);

            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if cmsg.is_null() {
                return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4))
                    .try_into()
                    .unwrap_or(0);
            std::ptr::copy_nonoverlapping(
                (&raw const fd).cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<libc::c_int>(),
            );

            libc::sendmsg(stream.as_raw_fd(), &raw const msg, 0)
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        // Require an explicit 1-byte status ack from the protect server (0 = protected).
        // Failing closed on EOF or error prevents unprotected sockets from leaking into TUN.
        let mut ack = [0_u8; 1];
        stream.read_exact(&mut ack)?;
        if ack[0] != 0 {
            return Err(io::Error::other(format!(
                "VpnService protect server rejected fd {fd} (status {})",
                ack[0]
            )));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (socket_path, fd);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SCM_RIGHTS socket protection is only supported on Unix/Android",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_route_get_default_output() {
        let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        let (iface, gw) = parse_macos_route_get_default(sample).unwrap();
        assert_eq!(iface, "en0");
        assert_eq!(gw, Some("192.168.1.1".parse().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn scm_rights_protect_fd_roundtrip_over_unix_socket() {
        use std::io::Write;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("zurvan-protect-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("protect.sock");
        let _ = std::fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 1];
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: 1,
            };
            let mut cbuf = [0_u8; 64];
            #[allow(unsafe_code, clippy::useless_conversion)]
            let received_fd = unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &raw mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
                msg.msg_controllen = cbuf.len().try_into().unwrap_or(0);
                let n = libc::recvmsg(conn.as_raw_fd(), &raw mut msg, 0);
                assert!(n >= 0);
                let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                assert!(!cmsg.is_null());
                let mut rfd: libc::c_int = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&raw mut rfd).cast::<u8>(),
                    std::mem::size_of::<libc::c_int>(),
                );
                libc::close(rfd);
                rfd
            };
            assert!(received_fd >= 0);
            conn.write_all(&[0_u8]).unwrap();
        });

        let dummy_sock = Socket::new(Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        protect_fd_via_unix_socket(&sock_path, dummy_sock.as_raw_fd()).unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn scm_rights_protect_fd_fails_closed_on_eof_or_nonzero_ack() {
        use std::io::Write;
        use std::os::unix::net::UnixListener;

        let dir =
            std::env::temp_dir().join(format!("zurvan-protect-failclosed-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("protect.sock");
        let _ = std::fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = std::thread::spawn(move || {
            // 1st connection: close immediately (EOF without ack) -> must fail closed.
            let (conn1, _) = listener.accept().unwrap();
            drop(conn1);
            // 2nd connection: send non-zero rejection status (1) -> must fail closed.
            let (mut conn2, _) = listener.accept().unwrap();
            let _ = conn2.write_all(&[1_u8]);
        });

        let dummy_sock = Socket::new(Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        assert!(protect_fd_via_unix_socket(&sock_path, dummy_sock.as_raw_fd()).is_err());
        assert!(protect_fd_via_unix_socket(&sock_path, dummy_sock.as_raw_fd()).is_err());
        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }
}
