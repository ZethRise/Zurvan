//! Verifies zero heap allocations on the steady-state `copy_bidirectional_pooled` relay path.
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    PooledBuf, ProxyStream, RelayConfig, SizeClass, TrafficCounters, copy_bidirectional_pooled,
};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Deterministic zero-allocation synthetic stream for measuring pure relay overhead.
struct SyntheticStream {
    remaining_read: usize,
    written: usize,
}

impl SyntheticStream {
    const fn new(read_bytes: usize) -> Self {
        Self {
            remaining_read: read_bytes,
            written: 0,
        }
    }
}

impl AsyncRead for SyntheticStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.remaining_read == 0 {
            return Poll::Ready(Ok(()));
        }
        let n = self.remaining_read.min(buf.remaining());
        let unfilled = buf.initialize_unfilled_to(n);
        unfilled.fill(0x42);
        buf.advance(n);
        self.remaining_read -= n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SyntheticStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.written += buf.len();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for SyntheticStream {}

#[tokio::test(flavor = "current_thread")]
async fn steady_state_pooled_relay_performs_zero_heap_allocations() {
    const BYTES_PER_DIR: usize = 4 * 1024 * 1024;

    // Prime the thread-local pool with 2 slabs per class (one for each direction).
    for class in SizeClass::ALL {
        let a = PooledBuf::acquire(class);
        let b = PooledBuf::acquire(class);
        drop(a);
        drop(b);
    }

    // Run one warm-up relay so Tokio's timer wheel internal slots are initialized.
    {
        let mut a = SyntheticStream::new(16 * 1024);
        let mut b = SyntheticStream::new(16 * 1024);
        let counters = TrafficCounters::new();
        let cancel = CancellationToken::new();
        let _ =
            copy_bidirectional_pooled(&mut a, &mut b, &counters, &cancel, RelayConfig::default())
                .await
                .unwrap();
    }

    // Now measure heap allocations across a full 4 MiB bidirectional transfer (~128+ loop iterations).
    let mut a = SyntheticStream::new(BYTES_PER_DIR);
    let mut b = SyntheticStream::new(BYTES_PER_DIR);
    let counters = TrafficCounters::new();
    let cancel = CancellationToken::new();

    ALLOC_COUNT.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);

    let stats = copy_bidirectional_pooled(
        &mut a,
        &mut b,
        &counters,
        &cancel,
        RelayConfig {
            initial_class: SizeClass::Small,
            max_class: SizeClass::XLarge,
            ..RelayConfig::default()
        },
    )
    .await
    .unwrap();

    TRACKING.store(false, Ordering::SeqCst);
    let allocs = ALLOC_COUNT.load(Ordering::SeqCst);

    assert_eq!(stats.a_to_b, BYTES_PER_DIR as u64);
    assert_eq!(stats.b_to_a, BYTES_PER_DIR as u64);
    assert_eq!(a.written, BYTES_PER_DIR);
    assert_eq!(b.written, BYTES_PER_DIR);
    assert_eq!(
        allocs, 0,
        "expected ZERO heap allocations during steady-state pooled relay, observed {allocs}"
    );
}
