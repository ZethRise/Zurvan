use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KtlsCapabilities {
    pub supported: bool,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsDirection {
    Tx,
    Rx,
}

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

#[cfg(target_os = "linux")]
pub fn enable_ktls_ulp(fd: std::os::unix::io::RawFd) -> io::Result<()> {
    const TCP_ULP: libc::c_int = 31;
    let ulp = b"tls\0";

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
