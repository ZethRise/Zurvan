//! Zero-downtime `arc-swap` hot reload, transactional listener diffing, and graceful shutdown.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zurvan_common::{ConnectionTracker, Result, RootCancellation, ZurvanError};
use zurvan_config::{Config, InboundConfig, validate_config};
use zurvan_route::{Router, RuleSpec};

use crate::outbound::{CircuitBreakerConfig, GenerationCounter, OutboundManager};

/// Canonical bind identity of an inbound listener used for transactional diffing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenerSpec {
    pub tag: String,
    pub bind_addr: SocketAddr,
}

impl ListenerSpec {
    /// Extract a [`ListenerSpec`] from an [`InboundConfig`] if it has a valid IP + non-zero port.
    pub fn from_inbound(inbound: &InboundConfig) -> Option<Self> {
        let ip: IpAddr = inbound.listen.parse().ok()?;
        Some(Self {
            tag: inbound.tag.clone(),
            bind_addr: SocketAddr::new(ip, inbound.listen_port),
        })
    }
}

/// Result of diffing old and new listener sets during hot reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerDiff {
    /// Listeners kept bound without interruption.
    pub unchanged: Vec<ListenerSpec>,
    /// Newly added listeners that must be bound before swapping the snapshot.
    pub added: Vec<ListenerSpec>,
    /// Removed listeners whose accept loops will be gracefully drained after swap.
    pub removed: Vec<ListenerSpec>,
}

/// Compute the transactional diff between `current` and `desired` listeners.
pub fn diff_listeners(current: &[ListenerSpec], desired: &[ListenerSpec]) -> ListenerDiff {
    let cur_set: BTreeSet<&ListenerSpec> = current.iter().collect();
    let new_set: BTreeSet<&ListenerSpec> = desired.iter().collect();

    let unchanged = desired
        .iter()
        .filter(|s| cur_set.contains(s))
        .cloned()
        .collect();
    let added = desired
        .iter()
        .filter(|s| !cur_set.contains(s))
        .cloned()
        .collect();
    let removed = current
        .iter()
        .filter(|s| !new_set.contains(s))
        .cloned()
        .collect();

    ListenerDiff {
        unchanged,
        added,
        removed,
    }
}

/// Immutable hot-swappable runtime snapshot read wait-free on every packet/connection.
pub struct CoreSnapshot {
    pub generation: u64,
    pub config: Config,
    pub router: Arc<Router>,
    pub outbounds: Arc<OutboundManager>,
    pub listeners: Vec<ListenerSpec>,
}

impl std::fmt::Debug for CoreSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreSnapshot")
            .field("generation", &self.generation)
            .field("listeners", &self.listeners)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct ActiveListener {
    cancel: CancellationToken,
    _local_addr: SocketAddr,
}

/// OS signal events handled by the core lifecycle loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalEvent {
    /// `SIGHUP`: trigger transactional zero-downtime hot reload.
    Reload,
    /// `SIGTERM` / `SIGINT`: trigger graceful drain and shutdown.
    Shutdown,
}

/// Unified Zurvan runtime engine supporting wait-free reads, zero-downtime transactional reloads,
/// and bounded-deadline graceful shutdown.
pub struct ZurvanEngine {
    snapshot: ArcSwap<CoreSnapshot>,
    generation: GenerationCounter,
    root_cancel: RootCancellation,
    tracker: Arc<ConnectionTracker>,
    active_listeners: Mutex<BTreeMap<ListenerSpec, ActiveListener>>,
    bind_sockets: bool,
}

impl std::fmt::Debug for ZurvanEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZurvanEngine")
            .field("generation", &self.generation.current())
            .field(
                "active_sessions",
                &self.tracker.snapshot().active_connections,
            )
            .finish_non_exhaustive()
    }
}

impl ZurvanEngine {
    /// Create a new engine from an initial validated [`Config`].
    ///
    /// Set `bind_sockets = true` to bind real TCP listeners for each inbound; set `false`
    /// for control-plane-only or dry-run orchestration.
    pub async fn start(
        config: Config,
        tracker: Arc<ConnectionTracker>,
        bind_sockets: bool,
    ) -> Result<Self> {
        validate_config(&config).map_err(|e| ZurvanError::Other(e.to_string()))?;
        let generation = GenerationCounter::default();
        let gen_id = generation.next();
        let router = Arc::new(build_router_from_config(&config)?);
        let outbounds = Arc::new(OutboundManager::new(CircuitBreakerConfig::default()));
        let listeners: Vec<ListenerSpec> = config
            .inbounds
            .iter()
            .filter_map(ListenerSpec::from_inbound)
            .collect();

        let root_cancel = RootCancellation::new();
        let mut active_map = BTreeMap::new();
        if bind_sockets {
            for spec in &listeners {
                let bound = spawn_listener_stub(spec, root_cancel.token()).await?;
                active_map.insert(spec.clone(), bound);
            }
        }

        let snap = CoreSnapshot {
            generation: gen_id,
            config,
            router,
            outbounds,
            listeners,
        };

        Ok(Self {
            snapshot: ArcSwap::from_pointee(snap),
            generation,
            root_cancel,
            tracker,
            active_listeners: Mutex::new(active_map),
            bind_sockets,
        })
    }

    /// Wait-free hot-path load of the current immutable runtime snapshot.
    pub fn snapshot(&self) -> Arc<CoreSnapshot> {
        self.snapshot.load_full()
    }

    /// Connection tracker shared across all generations (active sessions survive reloads).
    pub fn tracker(&self) -> &Arc<ConnectionTracker> {
        &self.tracker
    }

    /// Transactionally reload the engine with `new_config`:
    /// 1. Validate `new_config` (aborts immediately on error, leaving old state untouched).
    /// 2. Build new `Router` and `OutboundManager`.
    /// 3. Diff listeners: keep unchanged listeners bound, bind newly added listeners first
    ///    (rolling back new binds if any fail).
    /// 4. Atomically swap the `ArcSwap<CoreSnapshot>` pointer.
    /// 5. Cancel and drain removed listeners without touching active sessions.
    pub async fn reload(&self, new_config: Config) -> Result<ListenerDiff> {
        validate_config(&new_config).map_err(|e| ZurvanError::Other(e.to_string()))?;

        let old_snap = self.snapshot.load_full();
        let new_listeners: Vec<ListenerSpec> = new_config
            .inbounds
            .iter()
            .filter_map(ListenerSpec::from_inbound)
            .collect();
        let diff = diff_listeners(&old_snap.listeners, &new_listeners);

        // Bind newly added listeners before committing the swap.
        let mut newly_bound: Vec<(ListenerSpec, ActiveListener)> = Vec::new();
        if self.bind_sockets {
            for spec in &diff.added {
                match spawn_listener_stub(spec, self.root_cancel.token()).await {
                    Ok(active) => newly_bound.push((spec.clone(), active)),
                    Err(err) => {
                        for (_, bound) in newly_bound {
                            bound.cancel.cancel();
                        }
                        return Err(err);
                    }
                }
            }
        }

        let new_router = Arc::new(build_router_from_config(&new_config)?);
        let new_outbounds = Arc::new(OutboundManager::new(CircuitBreakerConfig::default()));
        let gen_id = self.generation.next();

        let new_snap = Arc::new(CoreSnapshot {
            generation: gen_id,
            config: new_config,
            router: new_router,
            outbounds: new_outbounds,
            listeners: new_listeners,
        });

        // Atomic wait-free pointer swap.
        self.snapshot.store(new_snap);

        // Commit newly bound listeners and gracefully cancel removed ones.
        if let Ok(mut map) = self.active_listeners.lock() {
            for (spec, active) in newly_bound {
                map.insert(spec, active);
            }
            for removed in &diff.removed {
                if let Some(old) = map.remove(removed) {
                    old.cancel.cancel();
                }
            }
        }

        info!(
            generation = gen_id,
            unchanged = diff.unchanged.len(),
            added = diff.added.len(),
            removed = diff.removed.len(),
            "zero-downtime reload committed"
        );
        Ok(diff)
    }

    /// Gracefully shut down the engine: cancel all listeners and wait up to `drain_timeout`
    /// for active sessions in `ConnectionTracker` to finish cleanly.
    ///
    /// Returns the number of sessions still open when the deadline expired (`0` = clean drain).
    pub async fn shutdown(&self, drain_timeout: Duration) -> usize {
        self.root_cancel.cancel();
        if let Ok(mut map) = self.active_listeners.lock() {
            let listeners = std::mem::take(&mut *map);
            for (_, listener) in listeners {
                listener.cancel.cancel();
            }
        }

        let deadline = Instant::now() + drain_timeout;
        while self.tracker.snapshot().active_connections > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let remaining = self.tracker.snapshot().active_connections;
        if remaining > 0 {
            warn!(
                remaining,
                "graceful shutdown deadline expired with active sessions"
            );
        }
        remaining
    }
}

async fn spawn_listener_stub(
    spec: &ListenerSpec,
    parent_cancel: CancellationToken,
) -> Result<ActiveListener> {
    let listener = TcpListener::bind(spec.bind_addr)
        .await
        .map_err(ZurvanError::Io)?;
    let local_addr = listener.local_addr().map_err(ZurvanError::Io)?;
    let child_cancel = parent_cancel.child_token();
    let loop_cancel = child_cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = loop_cancel.cancelled() => break,
                res = listener.accept() => {
                    if res.is_err() {
                        break;
                    }
                }
            }
        }
    });
    Ok(ActiveListener {
        cancel: child_cancel,
        _local_addr: local_addr,
    })
}

fn build_router_from_config(cfg: &Config) -> Result<Router> {
    let default_tag = cfg
        .route
        .final_outbound
        .clone()
        .unwrap_or_else(|| "direct".to_owned());
    let specs: Vec<RuleSpec> = cfg
        .route
        .rules
        .iter()
        .map(|rule| RuleSpec {
            outbound: rule.outbound.clone(),
            inbounds: rule.inbound.clone(),
            domains: rule.domain.clone(),
            domain_suffixes: rule.domain_suffix.clone(),
            domain_keywords: rule.domain_keyword.clone(),
            ip_cidrs: rule.ip_cidr.clone(),
            ports: rule.port.clone(),
            ..RuleSpec::default()
        })
        .collect();
    Router::new(specs, default_tag)
}

/// Wait for the next OS lifecycle signal (`SIGHUP` -> Reload, `SIGINT`/`SIGTERM` -> Shutdown).
#[cfg(unix)]
pub async fn wait_for_signal() -> Result<SignalEvent> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sighup = signal(SignalKind::hangup()).map_err(ZurvanError::Io)?;
    let mut sigterm = signal(SignalKind::terminate()).map_err(ZurvanError::Io)?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(ZurvanError::Io)?;

    tokio::select! {
        _ = sighup.recv() => Ok(SignalEvent::Reload),
        _ = sigterm.recv() => Ok(SignalEvent::Shutdown),
        _ = sigint.recv() => Ok(SignalEvent::Shutdown),
    }
}

/// Non-Unix fallback signal waiter (`Ctrl-C` -> Shutdown).
#[cfg(not(unix))]
pub async fn wait_for_signal() -> Result<SignalEvent> {
    tokio::signal::ctrl_c().await.map_err(ZurvanError::Io)?;
    Ok(SignalEvent::Shutdown)
}
