//! Session identifiers, metadata, and zero-contention atomic traffic counters.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::address::{Address, Network};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Monotonically unique identifier for a tracked proxy session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(u64);

impl SessionId {
    /// Generates a fresh, unique [`SessionId`].
    pub fn next() -> Self {
        Self(NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed))
    }

    /// Reconstructs a [`SessionId`] from a raw numeric identifier (e.g. from control-plane APIs).
    pub const fn from_raw(id: u64) -> Self {
        Self(id)
    }

    /// Returns the raw numeric identifier.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sess-{}", self.0)
    }
}

/// Complete metadata describing a live proxy session across inbound, routing, and outbound layers.
#[derive(Debug, Clone)]
pub struct SessionMeta {
    pub id: SessionId,
    pub network: Network,
    pub source: SocketAddr,
    pub destination: Address,
    pub sniffed_domain: Option<String>,
    pub sniffed_protocol: Option<String>,
    pub inbound_tag: Arc<str>,
    pub outbound_tag: Option<Arc<str>>,
    pub user_id: Option<Arc<str>>,
    pub route_rule: Option<Arc<str>>,
    pub created_at: Instant,
}

impl SessionMeta {
    /// Constructs a new [`SessionMeta`] with an auto-generated [`SessionId`].
    pub fn new(
        network: Network,
        source: SocketAddr,
        destination: Address,
        inbound_tag: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            id: SessionId::next(),
            network,
            source,
            destination,
            sniffed_domain: None,
            sniffed_protocol: None,
            inbound_tag: inbound_tag.into(),
            outbound_tag: None,
            user_id: None,
            route_rule: None,
            created_at: Instant::now(),
        }
    }

    /// Attaches an authenticated user identifier to the session.
    #[must_use]
    pub fn with_user(mut self, user_id: impl Into<Arc<str>>) -> Self {
        self.user_id = Some(user_id.into());
        self
    }

    /// Returns the effective destination, applying `sniffed_domain` when `override_dest` is true.
    pub fn effective_destination(&self, override_dest: bool) -> Address {
        if override_dest && let Some(domain) = &self.sniffed_domain {
            return Address::from_domain(domain.clone(), self.destination.port);
        }
        self.destination.clone()
    }
}

/// Lock-free, cache-friendly atomic byte and packet counters using `Ordering::Relaxed`.
#[derive(Debug, Default)]
pub struct TrafficCounters {
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    packets_up: AtomicU64,
    packets_down: AtomicU64,
}

/// Point-in-time snapshot of [`TrafficCounters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub packets_up: u64,
    pub packets_down: u64,
}

impl TrafficCounters {
    /// Creates zero-initialized counters.
    pub const fn new() -> Self {
        Self {
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            packets_up: AtomicU64::new(0),
            packets_down: AtomicU64::new(0),
        }
    }

    /// Records uploaded bytes and increments the upload packet counter by 1.
    #[inline]
    pub fn record_up(&self, bytes: u64) {
        self.bytes_up.fetch_add(bytes, Ordering::Relaxed);
        self.packets_up.fetch_add(1, Ordering::Relaxed);
    }

    /// Records downloaded bytes and increments the download packet counter by 1.
    #[inline]
    pub fn record_down(&self, bytes: u64) {
        self.bytes_down.fetch_add(bytes, Ordering::Relaxed);
        self.packets_down.fetch_add(1, Ordering::Relaxed);
    }

    /// Records uploaded bytes with an explicit packet/chunk count.
    #[inline]
    pub fn record_up_batch(&self, bytes: u64, packets: u64) {
        self.bytes_up.fetch_add(bytes, Ordering::Relaxed);
        self.packets_up.fetch_add(packets, Ordering::Relaxed);
    }

    /// Records downloaded bytes with an explicit packet/chunk count.
    #[inline]
    pub fn record_down_batch(&self, bytes: u64, packets: u64) {
        self.bytes_down.fetch_add(bytes, Ordering::Relaxed);
        self.packets_down.fetch_add(packets, Ordering::Relaxed);
    }

    /// Returns a relaxed snapshot of current byte and packet totals.
    #[inline]
    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            packets_up: self.packets_up.load(Ordering::Relaxed),
            packets_down: self.packets_down.load(Ordering::Relaxed),
        }
    }
}
