//! Zero-restart control plane state: dynamic user management, resettable billing counters,
//! constant-time bearer auth, and health/sysinfo reporting.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zurvan_common::{ConnectionTracker, Outbound, Result, SessionId, ZurvanError};
use zurvan_config::Config;
use zurvan_core::{SelectorOutbound, ZurvanEngine};

use crate::metrics::MetricsRegistry;

/// Dynamic user record managed via the Control Plane API without restarting listeners.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicUser {
    pub id: String,
    pub inbound_tag: String,
    pub credential: String,
}

/// Snapshot of per-user or per-inbound traffic counters for panel billing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficStat {
    pub name: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// System health and runtime summary returned by `/health` and management RPCs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthInfo {
    pub status: &'static str,
    pub version: &'static str,
    pub uptime_secs: u64,
    pub active_connections: usize,
    pub dynamic_users: usize,
    pub generation: u64,
}

#[derive(Debug, Default)]
struct AtomicPair {
    up: AtomicU64,
    down: AtomicU64,
}

impl AtomicPair {
    fn add(&self, up: u64, down: u64) {
        self.up.fetch_add(up, Ordering::Relaxed);
        self.down.fetch_add(down, Ordering::Relaxed);
    }

    fn read(&self, reset: bool) -> (u64, u64) {
        if reset {
            (
                self.up.swap(0, Ordering::AcqRel),
                self.down.swap(0, Ordering::AcqRel),
            )
        } else {
            (
                self.up.load(Ordering::Relaxed),
                self.down.load(Ordering::Relaxed),
            )
        }
    }
}

/// Shared control-plane state backing both Management API and Clash REST/WebSocket endpoints.
pub struct ControlPlane {
    started_at: Instant,
    auth_token: Option<String>,
    engine: Option<Arc<ZurvanEngine>>,
    tracker: Arc<ConnectionTracker>,
    metrics: Arc<MetricsRegistry>,
    users: DashMap<String, DynamicUser>,
    user_stats: DashMap<String, AtomicPair>,
    inbound_stats: DashMap<String, AtomicPair>,
    selectors: DashMap<String, Arc<SelectorOutbound>>,
}

impl std::fmt::Debug for ControlPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlPlane")
            .field("has_auth_token", &self.auth_token.is_some())
            .field("dynamic_users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl ControlPlane {
    /// Create a new control-plane coordinator.
    pub fn new(
        tracker: Arc<ConnectionTracker>,
        metrics: Arc<MetricsRegistry>,
        engine: Option<Arc<ZurvanEngine>>,
        auth_token: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            auth_token,
            engine,
            tracker,
            metrics,
            users: DashMap::new(),
            user_stats: DashMap::new(),
            inbound_stats: DashMap::new(),
            selectors: DashMap::new(),
        })
    }

    /// Constant-time verification of an API bearer token.
    pub fn authorize(&self, presented: Option<&str>) -> bool {
        let Some(expected) = &self.auth_token else {
            return true;
        };
        let Some(got) = presented else {
            return false;
        };
        if expected.len() != got.len() {
            return false;
        }
        bool::from(expected.as_bytes().ct_eq(got.as_bytes()))
    }

    /// Register a selector outbound so Clash `/proxies/{name}` can switch it live.
    pub fn register_selector(&self, selector: Arc<SelectorOutbound>) {
        self.selectors.insert(selector.tag().to_owned(), selector);
    }

    /// Switch an active selector group member live.
    pub fn switch_selector(&self, group: &str, target: &str) -> Result<()> {
        let sel = self
            .selectors
            .get(group)
            .ok_or_else(|| ZurvanError::Other(format!("selector '{group}' not found")))?;
        sel.select(target)
    }

    /// Return current `(group_name, selected_member)` pairs.
    pub fn list_selectors(&self) -> Vec<(String, String)> {
        self.selectors
            .iter()
            .map(|e| (e.key().clone(), e.value().current()))
            .collect()
    }

    /// Add or update a user at runtime without interrupting existing sessions.
    pub fn add_user(&self, user: DynamicUser) {
        let id = user.id.clone();
        self.users.insert(id.clone(), user);
        self.user_stats.entry(id).or_default();
    }

    /// Remove a user at runtime (existing sessions of other users remain untouched).
    pub fn remove_user(&self, id: &str) -> bool {
        self.users.remove(id).is_some()
    }

    /// List all dynamically registered users.
    pub fn list_users(&self) -> Vec<DynamicUser> {
        self.users.iter().map(|e| e.value().clone()).collect()
    }

    /// Record uplink/downlink bytes for a user (used by protocol handlers).
    pub fn record_user_traffic(&self, user_id: &str, bytes_up: u64, bytes_down: u64) {
        self.user_stats
            .entry(user_id.to_owned())
            .or_default()
            .add(bytes_up, bytes_down);
    }

    /// Record uplink/downlink bytes for an inbound tag.
    pub fn record_inbound_traffic(&self, inbound_tag: &str, bytes_up: u64, bytes_down: u64) {
        self.inbound_stats
            .entry(inbound_tag.to_owned())
            .or_default()
            .add(bytes_up, bytes_down);
    }

    /// Query per-user traffic stats, optionally atomically resetting counters for panel billing.
    pub fn query_user_stats(&self, reset: bool) -> Vec<TrafficStat> {
        self.user_stats
            .iter()
            .map(|e| {
                let (bytes_up, bytes_down) = e.value().read(reset);
                TrafficStat {
                    name: e.key().clone(),
                    bytes_up,
                    bytes_down,
                }
            })
            .collect()
    }

    /// Query per-inbound traffic stats, optionally resetting counters.
    pub fn query_inbound_stats(&self, reset: bool) -> Vec<TrafficStat> {
        self.inbound_stats
            .iter()
            .map(|e| {
                let (bytes_up, bytes_down) = e.value().read(reset);
                TrafficStat {
                    name: e.key().clone(),
                    bytes_up,
                    bytes_down,
                }
            })
            .collect()
    }

    /// Trigger a transactional zero-downtime hot reload on the attached [`ZurvanEngine`].
    pub async fn trigger_reload(&self, config: Config) -> Result<()> {
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| ZurvanError::Other("no engine attached to control plane".into()))?;
        let _diff = engine.reload(config).await?;
        Ok(())
    }

    /// Kill an active session by numeric session ID.
    pub fn kill_session(&self, session_id: u64) -> bool {
        self.tracker.kill_session(SessionId::from_raw(session_id))
    }

    /// Access the underlying [`ZurvanEngine`] if attached.
    pub fn engine(&self) -> Option<&Arc<ZurvanEngine>> {
        self.engine.as_ref()
    }

    /// Access the shared [`ConnectionTracker`].
    pub fn tracker(&self) -> &Arc<ConnectionTracker> {
        &self.tracker
    }

    /// Access the shared [`MetricsRegistry`].
    pub fn metrics(&self) -> &Arc<MetricsRegistry> {
        &self.metrics
    }

    /// Compute a health & sysinfo snapshot.
    pub fn health(&self) -> HealthInfo {
        let generation = self.engine.as_ref().map_or(0, |e| e.snapshot().generation);
        HealthInfo {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_connections: self.tracker.snapshot().active_connections,
            dynamic_users: self.users.len(),
            generation,
        }
    }
}
