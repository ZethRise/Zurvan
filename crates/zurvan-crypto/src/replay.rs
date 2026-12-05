//! Sharded time-window replay filter preventing Shadowsocks 2022, VLESS, and REALITY replay attacks.

use std::sync::RwLock;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Bounded, rotating 2-generation replay filter.
///
/// Any nonce/salt/SessionId seen within `[window, 2*window]` is rejected with zero lock contention
/// on the read/insert fast path, while memory is strictly bounded by `max_entries_per_gen`.
#[derive(Debug)]
pub struct ReplayFilter {
    window: Duration,
    max_entries_per_gen: usize,
    state: RwLock<FilterGenerations>,
}

#[derive(Debug)]
struct FilterGenerations {
    current: DashMap<[u8; 16], ()>,
    previous: DashMap<[u8; 16], ()>,
    rotated_at: Instant,
}

impl ReplayFilter {
    /// Creates a new [`ReplayFilter`] with the given retention `window` and per-generation cap.
    pub fn new(window: Duration, max_entries_per_gen: usize) -> Self {
        Self {
            window,
            max_entries_per_gen: max_entries_per_gen.max(64),
            state: RwLock::new(FilterGenerations {
                current: DashMap::new(),
                previous: DashMap::new(),
                rotated_at: Instant::now(),
            }),
        }
    }

    /// Checks whether `token` is fresh and records it.
    ///
    /// Returns `true` if `token` has NOT been seen before (accepted), or `false` if it is a replay.
    pub fn check_and_insert(&self, token: &[u8]) -> bool {
        let digest = blake3::hash(token);
        let mut key = [0_u8; 16];
        key.copy_from_slice(&digest.as_bytes()[..16]);

        self.maybe_rotate();

        let Ok(guard) = self.state.read() else {
            return false;
        };

        if guard.previous.contains_key(&key) {
            return false;
        }
        guard.current.insert(key, ()).is_none()
    }

    /// Returns total entries currently stored across both generations.
    pub fn len(&self) -> usize {
        self.state
            .read()
            .map_or(0, |g| g.current.len() + g.previous.len())
    }

    /// Returns `true` if no tokens are recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn maybe_rotate(&self) {
        let should_rotate = self.state.read().is_ok_and(|g| {
            g.rotated_at.elapsed() >= self.window || g.current.len() >= self.max_entries_per_gen
        });
        if !should_rotate {
            return;
        }
        if let Ok(mut guard) = self.state.write()
            && (guard.rotated_at.elapsed() >= self.window
                || guard.current.len() >= self.max_entries_per_gen)
        {
            let fresh = DashMap::new();
            let old_current = std::mem::replace(&mut guard.current, fresh);
            guard.previous = old_current;
            guard.rotated_at = Instant::now();
        }
    }
}
