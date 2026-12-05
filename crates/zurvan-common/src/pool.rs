//! Thread-local bounded `BytesMut` slab pool (4 KiB, 16 KiB, 32 KiB, 64 KiB buckets).
//!
//! Eliminates per-packet heap allocations on the steady-state data plane while strictly
//! bounding retained memory per worker thread.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::BytesMut;

/// Maximum number of slabs cached per size bucket on each worker thread.
pub const DEFAULT_MAX_SLABS_PER_BUCKET: usize = 64;

/// Fixed slab size classes matching Phase 4 specifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum SizeClass {
    /// 4 KiB — low-RAM default for idle or interactive connections.
    Small = 0,
    /// 16 KiB — moderate streaming flows.
    Medium = 1,
    /// 32 KiB — high-throughput flows.
    Large = 2,
    /// 64 KiB — bulk transfers and high-bandwidth relays.
    XLarge = 3,
}

impl SizeClass {
    /// All slab size classes in ascending order.
    pub const ALL: [Self; 4] = [Self::Small, Self::Medium, Self::Large, Self::XLarge];

    /// Byte capacity of this slab size class.
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Small => 4 * 1024,
            Self::Medium => 16 * 1024,
            Self::Large => 32 * 1024,
            Self::XLarge => 64 * 1024,
        }
    }

    /// Returns the smallest size class able to hold `len` bytes (clamped to [`Self::XLarge`]).
    #[inline]
    pub const fn for_size(len: usize) -> Self {
        if len <= Self::Small.bytes() {
            Self::Small
        } else if len <= Self::Medium.bytes() {
            Self::Medium
        } else if len <= Self::Large.bytes() {
            Self::Large
        } else {
            Self::XLarge
        }
    }

    /// Steps up to the next larger slab class (capped at `max`).
    #[inline]
    #[must_use]
    pub const fn scale_up(self, max: Self) -> Self {
        let next = match self {
            Self::Small => Self::Medium,
            Self::Medium => Self::Large,
            Self::Large | Self::XLarge => Self::XLarge,
        };
        if (next as usize) > (max as usize) {
            max
        } else {
            next
        }
    }

    /// Steps down to the next smaller slab class (floored at `min`).
    #[inline]
    #[must_use]
    pub const fn scale_down(self, min: Self) -> Self {
        let prev = match self {
            Self::Small | Self::Medium => Self::Small,
            Self::Large => Self::Medium,
            Self::XLarge => Self::Large,
        };
        if (prev as usize) < (min as usize) {
            min
        } else {
            prev
        }
    }

    #[inline]
    const fn bucket_index(self) -> usize {
        self as usize
    }
}

/// Snapshot of global slab pool statistics for telemetry and benchmarks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub hits: u64,
    pub misses: u64,
    pub returns: u64,
    pub drops_over_capacity: u64,
}

static POOL_HITS: AtomicU64 = AtomicU64::new(0);
static POOL_MISSES: AtomicU64 = AtomicU64::new(0);
static POOL_RETURNS: AtomicU64 = AtomicU64::new(0);
static POOL_DROPS_OVER_CAPACITY: AtomicU64 = AtomicU64::new(0);

/// Returns a relaxed global snapshot of slab pool hit/miss counters.
pub fn pool_stats() -> PoolStats {
    PoolStats {
        hits: POOL_HITS.load(Ordering::Relaxed),
        misses: POOL_MISSES.load(Ordering::Relaxed),
        returns: POOL_RETURNS.load(Ordering::Relaxed),
        drops_over_capacity: POOL_DROPS_OVER_CAPACITY.load(Ordering::Relaxed),
    }
}

struct ThreadLocalPool {
    buckets: [Vec<BytesMut>; 4],
    max_per_bucket: usize,
}

impl ThreadLocalPool {
    fn new() -> Self {
        Self {
            buckets: [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
            max_per_bucket: DEFAULT_MAX_SLABS_PER_BUCKET,
        }
    }

    fn acquire(&mut self, class: SizeClass) -> BytesMut {
        if let Some(buf) = self.buckets[class.bucket_index()].pop() {
            POOL_HITS.fetch_add(1, Ordering::Relaxed);
            buf
        } else {
            POOL_MISSES.fetch_add(1, Ordering::Relaxed);
            BytesMut::zeroed(class.bytes())
        }
    }

    fn release(&mut self, class: SizeClass, buf: BytesMut) {
        // Only retain clean, un-grown slabs matching their bucket size class.
        let bucket = &mut self.buckets[class.bucket_index()];
        if buf.len() == class.bytes() && bucket.len() < self.max_per_bucket {
            bucket.push(buf);
            POOL_RETURNS.fetch_add(1, Ordering::Relaxed);
        } else {
            POOL_DROPS_OVER_CAPACITY.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn set_max_per_bucket(&mut self, max_per_bucket: usize) {
        self.max_per_bucket = max_per_bucket;
        for bucket in &mut self.buckets {
            bucket.truncate(max_per_bucket);
            bucket.shrink_to_fit();
        }
    }

    fn clear(&mut self) {
        for bucket in &mut self.buckets {
            bucket.clear();
            bucket.shrink_to_fit();
        }
    }

    fn cached_count(&self, class: SizeClass) -> usize {
        self.buckets[class.bucket_index()].len()
    }
}

thread_local! {
    static LOCAL_POOL: RefCell<ThreadLocalPool> = RefCell::new(ThreadLocalPool::new());
}

/// Configures the per-bucket slab retention cap for the current thread (e.g., mobile profiles).
pub fn set_thread_pool_cap(max_per_bucket: usize) {
    LOCAL_POOL.with(|pool| pool.borrow_mut().set_max_per_bucket(max_per_bucket));
}

/// Purges all cached slabs on the current thread, releasing memory immediately to the allocator.
pub fn clear_thread_pool() {
    LOCAL_POOL.with(|pool| pool.borrow_mut().clear());
}

/// Returns the number of currently cached slabs of `class` on the current thread.
pub fn thread_pool_cached(class: SizeClass) -> usize {
    LOCAL_POOL.with(|pool| pool.borrow().cached_count(class))
}

/// RAII handle to a pooled `BytesMut` slab that automatically returns to the thread-local pool on drop.
#[derive(Debug)]
pub struct PooledBuf {
    buf: Option<BytesMut>,
    class: SizeClass,
}

impl PooledBuf {
    /// Acquires a fixed-size initialized slab of `class` from the thread-local pool.
    #[inline]
    pub fn acquire(class: SizeClass) -> Self {
        let buf = LOCAL_POOL.with(|pool| pool.borrow_mut().acquire(class));
        Self {
            buf: Some(buf),
            class,
        }
    }

    /// Returns the slab's [`SizeClass`].
    #[inline]
    pub const fn size_class(&self) -> SizeClass {
        self.class
    }

    /// Returns the fixed byte size of this slab.
    #[inline]
    pub const fn slab_len(&self) -> usize {
        self.class.bytes()
    }

    /// Returns a shared slice over the entire slab buffer.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_deref().unwrap_or(&[])
    }

    /// Returns a mutable slice over the entire slab buffer for zero-allocation reads.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().unwrap_or(&mut [])
    }

    /// Accesses the underlying [`BytesMut`] directly when needed.
    #[inline]
    pub fn as_bytes_mut(&mut self) -> Option<&mut BytesMut> {
        self.buf.as_mut()
    }
}

impl Deref for PooledBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for PooledBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for PooledBuf {
    #[inline]
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            // Ignore errors during thread destruction (AccessError).
            let _ = LOCAL_POOL.try_with(|pool| {
                if let Ok(mut guard) = pool.try_borrow_mut() {
                    guard.release(self.class, buf);
                }
            });
        }
    }
}
