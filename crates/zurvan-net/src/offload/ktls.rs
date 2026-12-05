//! Linux Kernel TLS (`kTLS` / `SOL_TLS`) capability probe and `TCP_ULP` configuration helpers.

use std::io;

/// Detected Linux kTLS kernel support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtlsCapabilities {
    pub supported: bool,
    pub reason: &'static str,
}

/// Cipher suites supported by Linux kTLS (`TLS 1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

/// Direction of kTLS kernel record offload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsDirection {
    Tx,
    Rx,
}

/// Probes whether the running OS kernel supports Linux kTLS (`TCP_ULP = "tls"`).
pub fn probe_ktls_support() -> KtlsCapabilities {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const TCP_ULP: libc::c_int = 31;

        let Ok(sock) = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) else {
            return KtlsCapabilities {
                supported: false,
                reason: "failed to create probe socket",
            };
        };

        let ulp = b"tls\0";
        // SAFETY: `sock` is a valid TCP socket FD and `ulp` is a 4-byte NUL-terminated string.
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_TCP,
                TCP_ULP,
                ulp.as_ptr().cast::<libc::c_void>(),
                4,
            )
        };
        if rc == 0 {
            return KtlsCapabilities {
                supported: true,
                reason: "kernel tls ULP enabled",
            };
        }
        let err = io::Error::last_os_error();
        // On Linux, `TCP_ULP = "tls"` on an unconnected socket returns ENOTCONN when the `tls`
        // kernel module IS available, and ENOENT when the module is not loaded/built.
        match err.raw_os_error() {
            Some(libc::ENOTCONN) => KtlsCapabilities {
                supported: true,
                reason: "kernel tls ULP available (module loaded)",
            },
            Some(libc::ENOENT) => KtlsCapabilities {
                supported: false,
                reason: "kernel tls module not loaded (`modprobe tls`)",
            },
            _ => KtlsCapabilities {
                supported: false,
                reason: "kernel tls ULP unavailable",
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = io::ErrorKind::Unsupported;
        KtlsCapabilities {
            supported: false,
            reason: "kTLS is only supported on Linux",
        }
    }
}

/// Attaches the Linux `"tls"` Upper-Layer Protocol (`TCP_ULP`) to a connected TCP socket FD
/// prior to installing `TLS_TX` / `TLS_RX` crypto keys.
#[cfg(target_os = "linux")]
pub fn enable_ktls_ulp(fd: std::os::unix::io::RawFd) -> io::Result<()> {
    const TCP_ULP: libc::c_int = 31;
    let ulp = b"tls\0";
    // SAFETY: Caller passes a live connected TCP socket FD; `ulp` is valid for 4 bytes.
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            TCP_ULP,
            ulp.as_ptr().cast::<libc::c_void>(),
            4,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
