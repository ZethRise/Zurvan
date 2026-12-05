//! Linux `splice(2)` zero-copy bidirectional relay implementing [`zurvan_common::FastPathHook`].

use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxFuture, FastPathHook, ProxyStream, Result, TrafficCounters};

/// Zero-copy kernel `splice(2)` fast-path relayer for raw TCP / kTLS-offloaded sockets on Linux.
///
/// Automatically falls back (`Ok(None)`) on non-Linux platforms or when either stream is not
/// splice-eligible.
#[derive(Debug, Clone, Copy)]
pub struct LinuxSpliceFastPath {
    /// Target kernel pipe buffer size in bytes (default 256 KiB).
    pub pipe_capacity: usize,
    /// Maximum bytes moved per `splice(2)` syscall (default 64 KiB).
    pub chunk_size: usize,
}

impl Default for LinuxSpliceFastPath {
    fn default() -> Self {
        Self {
            pipe_capacity: 256 * 1024,
            chunk_size: 256 * 1024,
        }
    }
}

impl FastPathHook for LinuxSpliceFastPath {
    fn try_relay<'a, A, B>(
        &'a self,
        a: &'a mut A,
        b: &'a mut B,
        counters: &'a TrafficCounters,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Option<(u64, u64)>>>
    where
        A: ProxyStream,
        B: ProxyStream,
    {
        #[cfg(target_os = "linux")]
        {
            let pipe_cap = self.pipe_capacity;
            let chunk = self.chunk_size;
            if a.as_tcp_stream().is_some() && b.as_tcp_stream().is_some() {
                return Box::pin(async move {
                    let (Some(a_tcp), Some(b_tcp)) = (a.as_tcp_stream(), b.as_tcp_stream()) else {
                        return Ok(None);
                    };
                    let (up, down) = linux_impl::splice_bidirectional_tcp(
                        a_tcp, b_tcp, pipe_cap, chunk, counters, cancel,
                    )
                    .await?;
                    Ok(Some((up, down)))
                });
            }
            let (Some(a_fd), Some(b_fd)) = (a.splice_raw_fd(), b.splice_raw_fd()) else {
                return Box::pin(async { Ok(None) });
            };
            Box::pin(async move {
                let (up, down) =
                    linux_impl::splice_bidirectional(a_fd, b_fd, pipe_cap, chunk, counters, cancel)
                        .await?;
                Ok(Some((up, down)))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (a, b, counters, cancel);
            Box::pin(async { Ok(None) })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::cell::RefCell;
    use std::io;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;
    use zurvan_common::{Result, TrafficCounters, ZurvanError};

    const SPLICE_FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;

    /// Duplicates `fd` with `F_DUPFD_CLOEXEC` into an I/O-safe `OwnedFd` so we can register it
    /// with `AsyncFd::register` without colliding (`EEXIST`) with Tokio's existing epoll entry.
    fn dup_fd(fd: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: `fd` is a valid open socket file descriptor for the duration of this call,
        // and the newly duplicated FD is exclusively owned by the returned `OwnedFd`.
        #[allow(unsafe_code)]
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `dup` is a freshly created, exclusively owned file descriptor.
            #[allow(unsafe_code)]
            Ok(unsafe { OwnedFd::from_raw_fd(dup) })
        }
    }

    /// RAII kernel pipe pair (`read_fd`, `write_fd`) used as the zero-copy staging buffer.
    struct PipePair {
        read_fd: RawFd,
        write_fd: RawFd,
        capacity: usize,
    }

    const MAX_TLS_PIPES: usize = 4;
    const MAX_POOLED_PIPES: usize = 32;
    static PIPE_POOL: std::sync::OnceLock<std::sync::Mutex<Vec<PipePair>>> =
        std::sync::OnceLock::new();

    thread_local! {
        static LOCAL_PIPES: RefCell<Vec<PipePair>> = const { RefCell::new(Vec::new()) };
    }

    impl PipePair {
        fn acquire(capacity: usize) -> io::Result<Self> {
            let local = LOCAL_PIPES.with(|cell| {
                let mut v = cell.borrow_mut();
                v.iter()
                    .rposition(|p| p.capacity == capacity)
                    .map(|pos| v.swap_remove(pos))
            });
            if let Some(p) = local {
                return Ok(p);
            }
            let pool = PIPE_POOL.get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(64)));
            if let Ok(mut guard) = pool.lock()
                && let Some(pos) = guard.iter().rposition(|p| p.capacity == capacity)
            {
                return Ok(guard.swap_remove(pos));
            }
            Self::new(capacity)
        }

        fn release_clean(self) {
            let overflow = LOCAL_PIPES.with(|cell| {
                let mut v = cell.borrow_mut();
                if v.len() < MAX_TLS_PIPES {
                    v.push(self);
                    None
                } else {
                    Some(self)
                }
            });
            if let Some(pipe) = overflow {
                let pool = PIPE_POOL.get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(64)));
                if let Ok(mut guard) = pool.lock()
                    && guard.len() < MAX_POOLED_PIPES
                {
                    guard.push(pipe);
                }
            }
        }

        fn new(capacity: usize) -> io::Result<Self> {
            let mut fds = [0 as RawFd; 2];
            // SAFETY: `fds` is a valid mutable 2-element `c_int` array passed to `pipe2`.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let pair = Self {
                read_fd: fds[0],
                write_fd: fds[1],
                capacity,
            };
            // Best-effort pipe capacity tuning (may fail if above /proc/sys/fs/pipe-max-size).
            if let Ok(cap_i32) = libc::c_int::try_from(capacity) {
                // SAFETY: `pair.write_fd` is a valid pipe FD owned by `pair`.
                #[allow(unsafe_code)]
                unsafe {
                    let _ = libc::fcntl(pair.write_fd, libc::F_SETPIPE_SZ, cap_i32);
                }
            }
            Ok(pair)
        }
    }

    impl Drop for PipePair {
        fn drop(&mut self) {
            // SAFETY: Both pipe FDs are exclusively owned by `PipePair`.
            #[allow(unsafe_code)]
            unsafe {
                libc::close(self.read_fd);
                libc::close(self.write_fd);
            }
        }
    }

    fn splice_once(in_fd: RawFd, out_fd: RawFd, len: usize) -> io::Result<usize> {
        // SAFETY: Both descriptors are valid open non-blocking FDs (one is a kernel pipe).
        #[allow(unsafe_code)]
        let n = unsafe {
            libc::splice(
                in_fd,
                std::ptr::null_mut(),
                out_fd,
                std::ptr::null_mut(),
                len,
                SPLICE_FLAGS,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn shutdown_wr(fd: RawFd) {
        // SAFETY: `fd` is a valid live socket FD.
        #[allow(unsafe_code)]
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_WR);
        }
    }

    /// Zero-dup, zero-epoll-registration `splice(2)` directly over Tokio's existing `TcpStream`s.
    pub(super) async fn splice_bidirectional_tcp(
        a: &TcpStream,
        b: &TcpStream,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        cancel: &CancellationToken,
    ) -> Result<(u64, u64)> {
        let a_to_b = splice_one_way_tcp(a, b, pipe_cap, chunk_size, counters, true, cancel);
        let b_to_a = splice_one_way_tcp(b, a, pipe_cap, chunk_size, counters, false, cancel);
        tokio::try_join!(a_to_b, b_to_a)
    }

    async fn splice_one_way_tcp(
        src: &TcpStream,
        dst: &TcpStream,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        is_up: bool,
        cancel: &CancellationToken,
    ) -> Result<u64> {
        let pipe = PipePair::acquire(pipe_cap)?;
        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        let mut total = 0_u64;
        let mut in_pipe = 0_usize;

        let res: Result<u64> = 'relay: loop {
            while in_pipe > 0 {
                match dst.try_io(Interest::WRITABLE, || {
                    splice_once(pipe.read_fd, dst_fd, in_pipe)
                }) {
                    Ok(0) => {
                        break 'relay Err(ZurvanError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote 0 bytes to destination socket",
                        )));
                    }
                    Ok(written) => {
                        in_pipe -= written;
                        total = total.saturating_add(written as u64);
                        if is_up {
                            counters.record_up(written as u64);
                        } else {
                            counters.record_down(written as u64);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                            res = dst.writable() => if let Err(e) = res {
                                break 'relay Err(ZurvanError::Io(e));
                            },
                        }
                    }
                    Err(err) => break 'relay Err(ZurvanError::Io(err)),
                }
            }

            match src.try_io(Interest::READABLE, || {
                splice_once(src_fd, pipe.write_fd, chunk_size)
            }) {
                Ok(0) => {
                    shutdown_wr(dst_fd);
                    break 'relay Ok(total);
                }
                Ok(read_n) => {
                    in_pipe = read_n;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                        res = src.readable() => if let Err(e) = res {
                            break 'relay Err(ZurvanError::Io(e));
                        },
                    }
                }
                Err(err) => break 'relay Err(ZurvanError::Io(err)),
            }
        };

        if in_pipe == 0 {
            pipe.release_clean();
        }
        res
    }

    pub(super) async fn splice_bidirectional(
        a_fd: RawFd,
        b_fd: RawFd,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        cancel: &CancellationToken,
    ) -> Result<(u64, u64)> {
        let register_dup = |fd: RawFd| -> Result<AsyncFd<OwnedFd>> {
            let owned = dup_fd(fd)?;
            // SAFETY: `owned` is a freshly duplicated, live, non-blocking socket FD exclusively
            // owned by the returned `AsyncFd` and closed only when `AsyncFd` is dropped.
            #[allow(unsafe_code)]
            unsafe { AsyncFd::register(owned) }
                .map_err(|err| ZurvanError::Other(format!("AsyncFd register failed: {err}")))
        };
        // Only 2 AsyncFds (instead of 4): `readable()` and `writable()` safely share `&AsyncFd`.
        let a_async = register_dup(a_fd)?;
        let b_async = register_dup(b_fd)?;

        let a_to_b = splice_one_way(
            &a_async, &b_async, pipe_cap, chunk_size, counters, true, cancel,
        );
        let b_to_a = splice_one_way(
            &b_async, &a_async, pipe_cap, chunk_size, counters, false, cancel,
        );

        tokio::try_join!(a_to_b, b_to_a)
    }

    async fn splice_one_way(
        src: &AsyncFd<OwnedFd>,
        dst: &AsyncFd<OwnedFd>,
        pipe_cap: usize,
        chunk_size: usize,
        counters: &TrafficCounters,
        is_up: bool,
        cancel: &CancellationToken,
    ) -> Result<u64> {
        let pipe = PipePair::acquire(pipe_cap)?;
        let mut total = 0_u64;
        let mut in_pipe = 0_usize;

        let res: Result<u64> = 'relay: loop {
            // 1. Drain any bytes currently staged in the kernel pipe to `dst`.
            while in_pipe > 0 {
                // Optimistic non-blocking splice before awaiting epoll writability.
                match splice_once(pipe.read_fd, dst.as_raw_fd(), in_pipe) {
                    Ok(0) => {
                        break 'relay Err(ZurvanError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote 0 bytes to destination socket",
                        )));
                    }
                    Ok(written) => {
                        in_pipe -= written;
                        total = total.saturating_add(written as u64);
                        if is_up {
                            counters.record_up(written as u64);
                        } else {
                            counters.record_down(written as u64);
                        }
                        continue;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => break 'relay Err(ZurvanError::Io(err)),
                }

                let mut guard = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                    res = dst.writable() => match res {
                        Ok(g) => g,
                        Err(e) => break 'relay Err(ZurvanError::Io(e)),
                    },
                };
                match splice_once(pipe.read_fd, dst.as_raw_fd(), in_pipe) {
                    Ok(0) => {
                        break 'relay Err(ZurvanError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote 0 bytes to destination socket",
                        )));
                    }
                    Ok(written) => {
                        in_pipe -= written;
                        total = total.saturating_add(written as u64);
                        if is_up {
                            counters.record_up(written as u64);
                        } else {
                            counters.record_down(written as u64);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                    }
                    Err(err) => break 'relay Err(ZurvanError::Io(err)),
                }
            }

            // 2. Pull next chunk from `src` into the kernel pipe without copying to userspace.
            match splice_once(src.as_raw_fd(), pipe.write_fd, chunk_size) {
                Ok(0) => {
                    shutdown_wr(dst.as_raw_fd());
                    break 'relay Ok(total);
                }
                Ok(read_n) => {
                    in_pipe = read_n;
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => break 'relay Err(ZurvanError::Io(err)),
            }

            let mut guard = tokio::select! {
                biased;
                () = cancel.cancelled() => break 'relay Err(ZurvanError::Cancelled),
                res = src.readable() => match res {
                    Ok(g) => g,
                    Err(e) => break 'relay Err(ZurvanError::Io(e)),
                },
            };
            match splice_once(src.as_raw_fd(), pipe.write_fd, chunk_size) {
                Ok(0) => {
                    shutdown_wr(dst.as_raw_fd());
                    break 'relay Ok(total);
                }
                Ok(read_n) => {
                    in_pipe = read_n;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    guard.clear_ready();
                }
                Err(err) => break 'relay Err(ZurvanError::Io(err)),
            }
        };

        // Only recycle the pipe into the pool when it is completely drained (in_pipe == 0).
        if in_pipe == 0 {
            pipe.release_clean();
        }
        res
    }
}
