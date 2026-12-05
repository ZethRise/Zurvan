//! Zero-allocation pooled bidirectional relay with adaptive slab sizing,
//! strict half-close (`SHUT_WR`) propagation, atomic telemetry, and kernel `splice(2)` hooks.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{Result, ZurvanError};
use crate::pool::{PooledBuf, SizeClass};
use crate::session::TrafficCounters;
use crate::traits::{BoxFuture, ProxyStream};

/// Tuning parameters for [`copy_bidirectional_pooled`].
#[derive(Debug, Clone, Copy)]
pub struct RelayConfig {
    /// Starting slab size for newly accepted connections (low idle RAM).
    pub initial_class: SizeClass,
    /// Maximum slab size for high-throughput bulk flows.
    pub max_class: SizeClass,
    /// Number of consecutive near-full reads before stepping up to the next slab class.
    pub scale_up_streak: u8,
    /// Duration of inactivity before shrinking an elevated slab back down to `initial_class`.
    pub idle_shrink_after: Duration,
    /// Hard inactivity timeout closing stalled connections.
    pub idle_timeout: Duration,
    /// Maximum time to wait for the peer direction after one side sends EOF (`SHUT_WR`).
    pub half_close_timeout: Duration,
    /// Enables attempting a fast-path upgrade (such as Linux `splice(2)`) when both streams qualify.
    pub allow_fast_path: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            initial_class: SizeClass::Small,
            max_class: SizeClass::XLarge,
            scale_up_streak: 2,
            idle_shrink_after: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(300),
            half_close_timeout: Duration::from_secs(15),
            allow_fast_path: true,
        }
    }
}

/// Summary statistics returned when a bidirectional relay completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    pub a_to_b: u64,
    pub b_to_a: u64,
    pub used_fast_path: bool,
}

/// Fast-path relay hook allowing eligible raw TCP / kTLS streams to bypass userspace copying
/// (for example via Linux `splice(2)`).
pub trait FastPathHook: Send + Sync {
    /// Attempts to relay between `a` and `b` using a kernel fast path.
    ///
    /// Returning `Ok(Some((a_to_b, b_to_a)))` indicates the fast path ran to completion.
    /// Returning `Ok(None)` falls back transparently to [`copy_bidirectional_pooled`].
    fn try_relay<'a, A, B>(
        &'a self,
        a: &'a mut A,
        b: &'a mut B,
        counters: &'a TrafficCounters,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Option<(u64, u64)>>>
    where
        A: ProxyStream,
        B: ProxyStream;
}

/// Default no-op fast-path hook that always delegates to pooled userspace copying.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopFastPath;

impl FastPathHook for NoopFastPath {
    fn try_relay<'a, A, B>(
        &'a self,
        _a: &'a mut A,
        _b: &'a mut B,
        _counters: &'a TrafficCounters,
        _cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Option<(u64, u64)>>>
    where
        A: ProxyStream,
        B: ProxyStream,
    {
        Box::pin(async { Ok(None) })
    }
}

/// Relays data bidirectionally between `a` and `b` using adaptive pooled `BytesMut` slabs,
/// zero per-iteration heap allocations, strict `SHUT_WR` half-close propagation, and atomic counters.
pub async fn copy_bidirectional_pooled<A, B>(
    a: &mut A,
    b: &mut B,
    counters: &TrafficCounters,
    cancel: &CancellationToken,
    config: RelayConfig,
) -> Result<RelayStats>
where
    A: ProxyStream,
    B: ProxyStream,
{
    copy_bidirectional_with_hook(a, b, counters, cancel, config, &NoopFastPath).await
}

/// Relays data bidirectionally between `a` and `b`, first attempting `fast_path` if both streams
/// advertise splice eligibility and `config.allow_fast_path` is enabled.
pub async fn copy_bidirectional_with_hook<A, B, H>(
    a: &mut A,
    b: &mut B,
    counters: &TrafficCounters,
    cancel: &CancellationToken,
    config: RelayConfig,
    fast_path: &H,
) -> Result<RelayStats>
where
    A: ProxyStream,
    B: ProxyStream,
    H: FastPathHook,
{
    if cancel.is_cancelled() {
        return Err(ZurvanError::Cancelled);
    }

    if config.allow_fast_path
        && a.is_splice_eligible()
        && b.is_splice_eligible()
        && let Some((a_to_b, b_to_a)) = fast_path.try_relay(a, b, counters, cancel).await?
    {
        return Ok(RelayStats {
            a_to_b,
            b_to_a,
            used_fast_path: true,
        });
    }

    let now = Instant::now();
    let mut a_to_b = HalfRelay::new(config, now);
    let mut b_to_a = HalfRelay::new(config, now);

    // Stack-pin both timers so the entire bidirectional relay performs zero heap allocations.
    let idle_sleep = tokio::time::sleep_until(now + config.idle_timeout);
    tokio::pin!(idle_sleep);
    let half_close_sleep = tokio::time::sleep_until(now + config.idle_timeout);
    tokio::pin!(half_close_sleep);
    let mut half_close_armed = false;

    let cancel_fut = cancel.cancelled();
    tokio::pin!(cancel_fut);

    let mut relay_fut = std::future::poll_fn(|cx| {
        if cancel_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(ZurvanError::Cancelled));
        }

        let mut made_progress = false;

        match a_to_b.poll_transfer(cx, a, b, counters, true) {
            Poll::Ready(Ok(progressed)) => made_progress |= progressed,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => {
                made_progress |= a_to_b.take_progress_flag();
            }
        }

        match b_to_a.poll_transfer(cx, b, a, counters, false) {
            Poll::Ready(Ok(progressed)) => made_progress |= progressed,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => {
                made_progress |= b_to_a.take_progress_flag();
            }
        }

        if a_to_b.is_done() && b_to_a.is_done() {
            return Poll::Ready(Ok(RelayStats {
                a_to_b: a_to_b.total_bytes,
                b_to_a: b_to_a.total_bytes,
                used_fast_path: false,
            }));
        }

        // Arm half-close deadline once exactly one direction has sent SHUT_WR.
        if (a_to_b.is_done() ^ b_to_a.is_done()) && !half_close_armed {
            half_close_armed = true;
            half_close_sleep
                .as_mut()
                .reset(Instant::now() + config.half_close_timeout);
        }

        if half_close_armed && half_close_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(ZurvanError::Timeout {
                operation: "half-close",
                duration: config.half_close_timeout,
            }));
        }

        if made_progress {
            let new_deadline = Instant::now() + config.idle_timeout;
            idle_sleep.as_mut().reset(new_deadline);
            // Re-register waker on reset timer.
            let _ = idle_sleep.as_mut().poll(cx);
        } else if idle_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(ZurvanError::Timeout {
                operation: "idle relay",
                duration: config.idle_timeout,
            }));
        }

        Poll::Pending
    });

    (&mut relay_fut).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HalfState {
    Active,
    ShuttingDown,
    Done,
}

struct HalfRelay {
    config: RelayConfig,
    state: HalfState,
    buf: Option<PooledBuf>,
    class: SizeClass,
    pos: usize,
    cap: usize,
    total_bytes: u64,
    saturated_streak: u8,
    last_activity: Instant,
    progressed_since_poll: bool,
}

impl HalfRelay {
    fn new(config: RelayConfig, now: Instant) -> Self {
        Self {
            config,
            state: HalfState::Active,
            buf: None,
            class: config.initial_class,
            pos: 0,
            cap: 0,
            total_bytes: 0,
            saturated_streak: 0,
            last_activity: now,
            progressed_since_poll: false,
        }
    }

    const fn is_done(&self) -> bool {
        matches!(self.state, HalfState::Done)
    }

    const fn take_progress_flag(&mut self) -> bool {
        let progressed = self.progressed_since_poll;
        self.progressed_since_poll = false;
        progressed
    }

    fn ensure_buf(&mut self) -> &mut PooledBuf {
        if self.buf.is_none() {
            self.buf = Some(PooledBuf::acquire(self.class));
        }
        // Safe because we just ensured `self.buf` is `Some`.
        self.buf
            .get_or_insert_with(|| PooledBuf::acquire(self.class))
    }

    fn adapt_after_read(&mut self, bytes_read: usize) {
        let now = Instant::now();
        let slab_size = self.class.bytes();

        if self.class > self.config.initial_class
            && now.duration_since(self.last_activity) >= self.config.idle_shrink_after
        {
            self.class = self.config.initial_class;
            self.saturated_streak = 0;
        } else if bytes_read >= (slab_size * 7) / 8 {
            self.saturated_streak = self.saturated_streak.saturating_add(1);
            if self.saturated_streak >= self.config.scale_up_streak
                && self.class < self.config.max_class
            {
                self.class = self.class.scale_up(self.config.max_class);
                self.saturated_streak = 0;
            }
        } else {
            self.saturated_streak = 0;
        }

        self.last_activity = now;
    }

    fn maybe_resize_slab(&mut self) {
        if self.pos == self.cap
            && let Some(existing) = &self.buf
            && existing.size_class() != self.class
        {
            // Return old slab to its bucket; new class is acquired lazily on next read.
            self.buf = None;
        }
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        counters: &TrafficCounters,
        is_up: bool,
    ) -> Poll<Result<bool>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.progressed_since_poll = false;

        loop {
            match self.state {
                HalfState::Done => return Poll::Ready(Ok(self.progressed_since_poll)),
                HalfState::ShuttingDown => {
                    match Pin::new(&mut *writer).poll_shutdown(cx) {
                        Poll::Ready(Ok(())) => {
                            // Immediately return slab to pool upon half-close.
                            self.buf = None;
                            self.state = HalfState::Done;
                            self.progressed_since_poll = true;
                            return Poll::Ready(Ok(true));
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(ZurvanError::Io(err))),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                HalfState::Active => {
                    // First drain any buffered bytes to the writer.
                    while self.pos < self.cap {
                        let Some(slab) = self.buf.as_ref() else {
                            self.pos = 0;
                            self.cap = 0;
                            break;
                        };
                        match Pin::new(&mut *writer).poll_write(cx, &slab[self.pos..self.cap]) {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(ZurvanError::Io(std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "write zero bytes to peer stream",
                                ))));
                            }
                            Poll::Ready(Ok(written)) => {
                                self.pos += written;
                                self.total_bytes = self.total_bytes.saturating_add(written as u64);
                                self.progressed_since_poll = true;
                                if is_up {
                                    counters.record_up(written as u64);
                                } else {
                                    counters.record_down(written as u64);
                                }
                            }
                            Poll::Ready(Err(err)) => {
                                return Poll::Ready(Err(ZurvanError::Io(err)));
                            }
                            Poll::Pending => return Poll::Pending,
                        }
                    }

                    // Buffer completely drained — swap slab class if adaptive heuristics changed it.
                    self.pos = 0;
                    self.cap = 0;
                    self.maybe_resize_slab();

                    // Read next chunk directly into the pooled slab with zero allocation.
                    let slab = self.ensure_buf();
                    let mut read_buf = ReadBuf::new(slab.as_mut_slice());
                    match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                // EOF reached: flush writer if needed and propagate SHUT_WR.
                                self.state = HalfState::ShuttingDown;
                                self.progressed_since_poll = true;
                            } else {
                                self.pos = 0;
                                self.cap = n;
                                self.progressed_since_poll = true;
                                self.adapt_after_read(n);
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(ZurvanError::Io(err))),
                        Poll::Pending => {
                            // Flush writer once we hit WouldBlock on reader so small interactive
                            // frames are pushed immediately.
                            if self.progressed_since_poll {
                                match Pin::new(&mut *writer).poll_flush(cx) {
                                    Poll::Ready(Ok(())) | Poll::Pending => {}
                                    Poll::Ready(Err(err)) => {
                                        return Poll::Ready(Err(ZurvanError::Io(err)));
                                    }
                                }
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }
}
