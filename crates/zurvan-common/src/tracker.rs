//! Sharded zero-leak connection tracker, concurrency semaphores, and deterministic RAII guards.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cancel::ConnectionCancellation;
use crate::error::{Result, ZurvanError};
use crate::session::{SessionId, SessionMeta, TrafficCounters, TrafficSnapshot};

/// Strict timeout guardrails preventing half-open and idle socket leaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutPolicy {
    pub handshake: Duration,
    pub idle: Duration,
    pub half_close: Duration,
}

impl Default for TimeoutPolicy {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(300),
            half_close: Duration::from_secs(15),
        }
    }
}

impl TimeoutPolicy {
    /// Runs a handshake future bounded by [`Self::handshake`] and cancellation.
    pub async fn run_handshake<F, T>(&self, cancel: &CancellationToken, fut: F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(ZurvanError::Cancelled),
            res = tokio::time::timeout(self.handshake, fut) => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => Err(ZurvanError::Timeout {
                        operation: "handshake",
                        duration: self.handshake,
                    }),
                }
            }
        }
    }
}

/// Configuration for [`ConnectionTracker`].
#[derive(Debug, Clone, Copy)]
pub struct TrackerConfig {
    pub max_connections: usize,
    pub max_connections_per_user: Option<usize>,
    pub timeouts: TimeoutPolicy,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self {
            max_connections: 100_000,
            max_connections_per_user: None,
            timeouts: TimeoutPolicy::default(),
        }
    }
}

/// Snapshot of active connection and task gauges for observability and leak testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackerSnapshot {
    pub active_connections: usize,
    pub active_tasks: usize,
    pub tracked_entries: usize,
    pub active_user_buckets: usize,
    pub available_global_permits: usize,
    pub total_connections: u64,
    pub rejected_connections: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
}

/// Read-only view of a currently active session stored in [`ConnectionTracker`].
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub meta: SessionMeta,
    pub traffic: TrafficSnapshot,
}

#[derive(Debug)]
struct TrackedEntry {
    meta: SessionMeta,
    counters: Arc<TrafficCounters>,
    cancel: ConnectionCancellation,
}

/// Lock-free / sharded connection registry enforcing concurrency caps and zero-leak lifecycle cleanup.
#[derive(Debug)]
pub struct ConnectionTracker {
    config: TrackerConfig,
    global_semaphore: Arc<Semaphore>,
    per_user_semaphores: DashMap<Arc<str>, Arc<Semaphore>>,
    sessions: DashMap<SessionId, TrackedEntry>,
    active_connections: AtomicUsize,
    active_tasks: AtomicUsize,
    total_connections: AtomicU64,
    rejected_connections: AtomicU64,
    completed_bytes_up: AtomicU64,
    completed_bytes_down: AtomicU64,
}

impl ConnectionTracker {
    /// Creates a new [`ConnectionTracker`] wrapped in an [`Arc`].
    pub fn new(config: TrackerConfig) -> Arc<Self> {
        Arc::new(Self {
            global_semaphore: Arc::new(Semaphore::new(config.max_connections)),
            per_user_semaphores: DashMap::new(),
            sessions: DashMap::new(),
            active_connections: AtomicUsize::new(0),
            active_tasks: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            completed_bytes_up: AtomicU64::new(0),
            completed_bytes_down: AtomicU64::new(0),
            config,
        })
    }

    /// Returns the tracker's configured timeout policy.
    pub const fn timeouts(&self) -> TimeoutPolicy {
        self.config.timeouts
    }

    /// Attempts to register a new session, enforcing global and per-user concurrency caps.
    ///
    /// Returns a deterministic RAII [`SessionGuard`] that automatically cleans up all registry
    /// entries, cancels child read/write halves, flushes counters, and releases permits on drop.
    pub fn try_register(
        self: &Arc<Self>,
        meta: SessionMeta,
        cancel: ConnectionCancellation,
    ) -> Result<SessionGuard> {
        let Ok(global_permit) = Arc::clone(&self.global_semaphore).try_acquire_owned() else {
            self.rejected_connections.fetch_add(1, Ordering::Relaxed);
            return Err(ZurvanError::LimitExceeded(format!(
                "global connection limit ({}) reached",
                self.config.max_connections
            )));
        };

        let (user_key, user_permit) = if let (Some(limit), Some(user_id)) =
            (self.config.max_connections_per_user, meta.user_id.as_ref())
        {
            let sem = self
                .per_user_semaphores
                .entry(Arc::clone(user_id))
                .or_insert_with(|| Arc::new(Semaphore::new(limit)))
                .clone();

            let Ok(permit) = sem.try_acquire_owned() else {
                self.rejected_connections.fetch_add(1, Ordering::Relaxed);
                return Err(ZurvanError::LimitExceeded(format!(
                    "per-user connection limit ({limit}) reached for user '{user_id}'"
                )));
            };
            (Some(Arc::clone(user_id)), Some(permit))
        } else {
            (None, None)
        };

        let session_id = meta.id;
        let counters = Arc::new(TrafficCounters::new());

        self.sessions.insert(
            session_id,
            TrackedEntry {
                meta,
                counters: Arc::clone(&counters),
                cancel: cancel.clone(),
            },
        );
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);

        Ok(SessionGuard {
            session_id,
            tracker: Arc::clone(self),
            counters,
            cancel,
            user_key,
            _global_permit: global_permit,
            user_permit,
        })
    }

    /// Acquires a deterministic RAII [`TaskGuard`] that increments `active_tasks` immediately
    /// and decrements it on drop (even across aborts or panics).
    pub fn track_task(self: &Arc<Self>) -> TaskGuard {
        self.active_tasks.fetch_add(1, Ordering::Relaxed);
        TaskGuard {
            tracker: Arc::clone(self),
        }
    }

    /// Spawns a Tokio task guarded by [`TaskGuard`] and wired to `cancel`.
    ///
    /// Even if the returned [`JoinHandle`] is aborted immediately or the future panics,
    /// `active_tasks` is guaranteed to return to exact `0`.
    pub fn spawn_tracked<F>(
        self: &Arc<Self>,
        cancel: CancellationToken,
        fut: F,
    ) -> JoinHandle<Option<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let guard = self.track_task();
        tokio::spawn(async move {
            let _guard = guard;
            tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                output = fut => Some(output),
            }
        })
    }

    /// Requests cancellation for a specific active session by [`SessionId`].
    pub fn kill_session(&self, id: SessionId) -> bool {
        if let Some(entry) = self.sessions.get(&id) {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Cancels every currently tracked session.
    pub fn kill_all(&self) {
        for entry in &self.sessions {
            entry.value().cancel.cancel();
        }
    }

    /// Lists snapshots of all currently active sessions.
    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        self.sessions
            .iter()
            .map(|entry| SessionInfo {
                meta: entry.value().meta.clone(),
                traffic: entry.value().counters.snapshot(),
            })
            .collect()
    }

    /// Captures a point-in-time metrics snapshot of the tracker.
    pub fn snapshot(&self) -> TrackerSnapshot {
        let mut live_up = 0_u64;
        let mut live_down = 0_u64;
        for entry in &self.sessions {
            let snap = entry.value().counters.snapshot();
            live_up = live_up.saturating_add(snap.bytes_up);
            live_down = live_down.saturating_add(snap.bytes_down);
        }

        TrackerSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            active_tasks: self.active_tasks.load(Ordering::Relaxed),
            tracked_entries: self.sessions.len(),
            active_user_buckets: self.per_user_semaphores.len(),
            available_global_permits: self.global_semaphore.available_permits(),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            total_bytes_up: self
                .completed_bytes_up
                .load(Ordering::Relaxed)
                .saturating_add(live_up),
            total_bytes_down: self
                .completed_bytes_down
                .load(Ordering::Relaxed)
                .saturating_add(live_down),
        }
    }

    fn cleanup_user_bucket(&self, user_key: &Arc<str>) {
        if let Some(limit) = self.config.max_connections_per_user {
            self.per_user_semaphores.remove_if(user_key, |_, sem| {
                sem.available_permits() == limit && Arc::strong_count(sem) == 1
            });
        }
    }
}

/// Deterministic RAII guard representing an active registered session.
///
/// Dropping this guard (normally, via cancellation, task abort, or unwind) guarantees:
/// 1. The connection's [`ConnectionCancellation`] (and both read/write halves) are cancelled.
/// 2. The session entry is removed from [`ConnectionTracker`].
/// 3. Byte totals are flushed and `active_connections` is decremented.
/// 4. Global and per-user semaphore permits are released (and idle user buckets pruned).
#[derive(Debug)]
pub struct SessionGuard {
    session_id: SessionId,
    tracker: Arc<ConnectionTracker>,
    counters: Arc<TrafficCounters>,
    cancel: ConnectionCancellation,
    user_key: Option<Arc<str>>,
    _global_permit: OwnedSemaphorePermit,
    user_permit: Option<OwnedSemaphorePermit>,
}

impl SessionGuard {
    /// Returns the guarded session's unique [`SessionId`].
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Returns a shared handle to this session's atomic traffic counters.
    pub fn counters(&self) -> Arc<TrafficCounters> {
        Arc::clone(&self.counters)
    }

    /// Returns the connection cancellation handle for this session.
    pub const fn cancellation(&self) -> &ConnectionCancellation {
        &self.cancel
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        let _ = self.tracker.sessions.remove(&self.session_id);

        let snap = self.counters.snapshot();
        self.tracker
            .completed_bytes_up
            .fetch_add(snap.bytes_up, Ordering::Relaxed);
        self.tracker
            .completed_bytes_down
            .fetch_add(snap.bytes_down, Ordering::Relaxed);
        self.tracker
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);

        // Explicitly drop the per-user permit before checking if the user bucket is idle.
        drop(self.user_permit.take());
        if let Some(user_key) = &self.user_key {
            self.tracker.cleanup_user_bucket(user_key);
        }
    }
}

/// Deterministic RAII guard tracking a spawned async task.
#[derive(Debug)]
pub struct TaskGuard {
    tracker: Arc<ConnectionTracker>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.tracker.active_tasks.fetch_sub(1, Ordering::Relaxed);
    }
}
