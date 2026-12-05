//! Background Observatory health-probing engine for `urltest` / `fallback` outbound groups.
//!
//! Periodically measures end-to-end real delay (`real_delay_ping`) across group members,
//! updates `UrlTestOutbound` (with hysteresis tolerance) and `OutboundManager` circuit breakers,
//! and exposes live per-node health snapshots.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::outbound::{OutboundManager, UrlTestOutbound};
use crate::ping::{DEFAULT_PING_URL, real_delay_ping};

/// Specification for one `urltest` group monitored by [`Observatory`].
#[derive(Debug, Clone)]
pub struct ObservatoryGroupSpec {
    pub tag: String,
    pub members: Vec<String>,
    pub url: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub group: Arc<UrlTestOutbound>,
}

/// Latest health/latency observation for a single outbound node.
#[derive(Debug, Clone, Serialize)]
pub struct ObservatoryNodeStatus {
    pub tag: String,
    pub alive: bool,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

/// Live background Observatory probing configured `urltest` groups.
#[derive(Debug)]
pub struct Observatory {
    manager: Arc<OutboundManager>,
    groups: Vec<ObservatoryGroupSpec>,
    statuses: Arc<DashMap<String, ObservatoryNodeStatus>>,
}

impl Observatory {
    /// Create a new [`Observatory`] monitoring `groups` backed by `manager`.
    pub fn new(manager: Arc<OutboundManager>, groups: Vec<ObservatoryGroupSpec>) -> Self {
        Self {
            manager,
            groups,
            statuses: Arc::new(DashMap::new()),
        }
    }

    /// Returns `true` if there are no groups to probe.
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Snapshot the latest per-node health & latency status map.
    pub fn snapshot(&self) -> BTreeMap<String, ObservatoryNodeStatus> {
        self.statuses
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }

    /// Run one immediate probe cycle across all monitored groups and update their active picks.
    pub async fn probe_once(&self) {
        let sem = Arc::new(Semaphore::new(8));
        for spec in &self.groups {
            let mut join_set = tokio::task::JoinSet::new();
            for member in &spec.members {
                let Some(ob) = self.manager.get(member) else {
                    continue;
                };
                let member_tag = member.clone();
                let url = if spec.url.is_empty() {
                    DEFAULT_PING_URL.to_owned()
                } else {
                    spec.url.clone()
                };
                let timeout = spec.timeout;
                let permit_sem = Arc::clone(&sem);
                join_set.spawn(async move {
                    let _permit = permit_sem.acquire_owned().await;
                    let res = real_delay_ping(ob.as_ref(), &url, timeout).await;
                    (member_tag, res)
                });
            }

            while let Some(Ok((member_tag, res))) = join_set.join_next().await {
                let rtt_dur = res.rtt_ms.map(Duration::from_millis);
                spec.group.record_probe(&member_tag, rtt_dur);
                if let Some(breaker) = self.manager.breaker(&member_tag) {
                    if let Some(d) = rtt_dur {
                        breaker.record_success(d);
                    } else {
                        breaker.record_failure(Instant::now());
                    }
                }
                self.statuses.insert(
                    member_tag.clone(),
                    ObservatoryNodeStatus {
                        tag: member_tag,
                        alive: res.rtt_ms.is_some(),
                        rtt_ms: res.rtt_ms,
                        error: res.error,
                    },
                );
            }
            debug!(
                group = %spec.tag,
                active = %spec.group.active(),
                "observatory updated urltest group"
            );
        }
    }

    /// Spawn the background periodic probe loop until `cancel` is triggered.
    pub fn spawn(self: Arc<Self>, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let min_interval = self
            .groups
            .iter()
            .map(|g| g.interval)
            .min()
            .unwrap_or(Duration::from_secs(180))
            .max(Duration::from_secs(5));
        info!(
            groups = self.groups.len(),
            interval_secs = min_interval.as_secs(),
            "observatory background probing started"
        );
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(min_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        self.probe_once().await;
                    }
                }
            }
        })
    }
}
