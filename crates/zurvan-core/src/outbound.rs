use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use zurvan_common::{
    Address, Dialer, Outbound, PacketConn, ProxyStream, Result, SessionMeta, ZurvanError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,

    Open,

    HalfOpen,
}

#[derive(Debug, Clone, Copy)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,

    pub cooldown: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
struct CircuitInner {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    ewma_latency_us: Option<u64>,
}

#[derive(Debug)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    inner: Mutex<CircuitInner>,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(CircuitInner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                opened_at: None,
                ewma_latency_us: None,
            }),
        }
    }

    pub fn allow_request(&self, now: Instant) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return true;
        };
        match g.state {
            CircuitState::Closed | CircuitState::HalfOpen => true,
            CircuitState::Open => {
                if g.opened_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= self.config.cooldown)
                {
                    g.state = CircuitState::HalfOpen;
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn record_success(&self, latency: Duration) {
        if let Ok(mut g) = self.inner.lock() {
            g.state = CircuitState::Closed;
            g.consecutive_failures = 0;
            g.opened_at = None;
            let sample_us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);

            g.ewma_latency_us = Some(match g.ewma_latency_us {
                Some(prev) => (prev.saturating_mul(3).saturating_add(sample_us)) / 4,
                None => sample_us,
            });
        }
    }

    pub fn record_failure(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.consecutive_failures = g.consecutive_failures.saturating_add(1);
            if g.state == CircuitState::HalfOpen
                || g.consecutive_failures >= self.config.failure_threshold
            {
                g.state = CircuitState::Open;
                g.opened_at = Some(now);
            }
        }
    }

    pub fn state(&self) -> CircuitState {
        self.inner.lock().map_or(CircuitState::Closed, |g| g.state)
    }

    pub fn ewma_latency_us(&self) -> Option<u64> {
        self.inner.lock().ok().and_then(|g| g.ewma_latency_us)
    }
}

pub struct OutboundManager {
    outbounds: dashmap::DashMap<String, Arc<dyn Outbound>>,
    breakers: dashmap::DashMap<String, Arc<CircuitBreaker>>,
    detours: dashmap::DashMap<String, String>,
    breaker_cfg: CircuitBreakerConfig,
}

impl std::fmt::Debug for OutboundManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tags: Vec<String> = self.outbounds.iter().map(|e| e.key().clone()).collect();
        f.debug_struct("OutboundManager")
            .field("tags", &tags)
            .finish_non_exhaustive()
    }
}

impl OutboundManager {
    pub fn new(breaker_cfg: CircuitBreakerConfig) -> Self {
        Self {
            outbounds: dashmap::DashMap::new(),
            breakers: dashmap::DashMap::new(),
            detours: dashmap::DashMap::new(),
            breaker_cfg,
        }
    }

    pub fn register(&mut self, outbound: Arc<dyn Outbound>, detour: Option<String>) {
        self.register_shared(outbound, detour);
    }

    pub fn register_shared(&self, outbound: Arc<dyn Outbound>, detour: Option<String>) {
        let tag = outbound.tag().to_owned();
        self.outbounds.insert(tag.clone(), outbound);
        self.breakers
            .insert(tag.clone(), Arc::new(CircuitBreaker::new(self.breaker_cfg)));
        if let Some(next_hop) = detour {
            self.detours.insert(tag, next_hop);
        }
    }

    pub fn get(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(tag).map(|e| Arc::clone(e.value()))
    }

    pub fn breaker(&self, tag: &str) -> Option<Arc<CircuitBreaker>> {
        self.breakers.get(tag).map(|e| Arc::clone(e.value()))
    }

    pub fn resolve_detour_chain(&self, tag: &str) -> Result<Vec<String>> {
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut current = tag.to_owned();
        while visited.insert(current.clone()) {
            if !self.outbounds.contains_key(&current) {
                return Err(ZurvanError::Other(format!(
                    "unknown outbound tag '{current}' in detour chain"
                )));
            }
            chain.push(current.clone());
            if let Some(next) = self.detours.get(&current) {
                current.clone_from(next.value());
            } else {
                return Ok(chain);
            }
        }
        Err(ZurvanError::Other(format!(
            "detour cycle detected involving outbound '{current}'"
        )))
    }

    pub async fn dial_tcp_checked(
        &self,
        tag: &str,
        meta: &SessionMeta,
    ) -> Result<Box<dyn ProxyStream>> {
        let ob = self
            .get(tag)
            .ok_or_else(|| ZurvanError::Other(format!("outbound '{tag}' not found")))?;
        let breaker = self.breaker(tag);
        let start = Instant::now();
        if let Some(b) = &breaker
            && !b.allow_request(start)
        {
            return Err(ZurvanError::Other(format!(
                "outbound '{tag}': circuit breaker open"
            )));
        }
        match ob.dial_tcp(meta).await {
            Ok(stream) => {
                if let Some(b) = &breaker {
                    b.record_success(start.elapsed());
                }
                Ok(stream)
            }
            Err(err) => {
                if let Some(b) = &breaker {
                    b.record_failure(Instant::now());
                }
                Err(err)
            }
        }
    }

    pub async fn dial_tcp_direct(
        &self,
        tag: &str,
        meta: &SessionMeta,
    ) -> Result<Box<dyn ProxyStream>> {
        let ob = self
            .get(tag)
            .ok_or_else(|| ZurvanError::Other(format!("outbound '{tag}' not found")))?;
        let breaker = self.breaker(tag);
        let start = Instant::now();
        match ob.dial_tcp(meta).await {
            Ok(stream) => {
                if let Some(b) = &breaker {
                    b.record_success(start.elapsed());
                }
                Ok(stream)
            }
            Err(err) => {
                if let Some(b) = &breaker {
                    b.record_failure(Instant::now());
                }
                Err(err)
            }
        }
    }
}

pub struct DetourDialer {
    detour: Arc<dyn Outbound>,
}

impl std::fmt::Debug for DetourDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetourDialer")
            .field("detour_tag", &self.detour.tag())
            .finish()
    }
}

impl DetourDialer {
    pub fn new(detour: Arc<dyn Outbound>) -> Self {
        Self { detour }
    }
}

impl Dialer for DetourDialer {
    fn dial_tcp<'a>(
        &'a self,
        target: &'a Address,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let meta = SessionMeta::new(
                zurvan_common::Network::Tcp,
                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                target.clone(),
                "detour",
            );
            self.detour.dial_tcp(&meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a Address,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let meta = SessionMeta::new(
                zurvan_common::Network::Udp,
                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                target.clone(),
                "detour",
            );
            self.detour.dial_udp(&meta).await
        })
    }
}

pub struct SelectorOutbound {
    tag: String,
    members: Vec<String>,
    selected: ArcSwap<String>,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for SelectorOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectorOutbound")
            .field("tag", &self.tag)
            .field("selected", &self.current())
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

impl SelectorOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        default_member: impl Into<String>,
        manager: Arc<OutboundManager>,
    ) -> Result<Self> {
        let default = default_member.into();
        if !members.contains(&default) {
            return Err(ZurvanError::Other(format!(
                "selector default '{default}' is not in members"
            )));
        }
        Ok(Self {
            tag: tag.into(),
            members,
            selected: ArcSwap::from_pointee(default),
            manager,
        })
    }

    pub fn current(&self) -> String {
        self.selected.load().as_ref().clone()
    }

    pub fn select(&self, member: &str) -> Result<()> {
        if !self.members.iter().any(|m| m == member) {
            return Err(ZurvanError::Other(format!(
                "member '{member}' is not in selector '{}'",
                self.tag
            )));
        }
        self.selected.store(Arc::new(member.to_owned()));
        Ok(())
    }
}

impl Outbound for SelectorOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let target_tag = self.current();
            self.manager.dial_tcp_checked(&target_tag, meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let target_tag = self.current();
            let ob = self
                .manager
                .get(&target_tag)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{target_tag}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

pub struct FallbackOutbound {
    tag: String,
    members: Vec<String>,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for FallbackOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackOutbound")
            .field("tag", &self.tag)
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

impl FallbackOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        manager: Arc<OutboundManager>,
    ) -> Self {
        Self {
            tag: tag.into(),
            members,
            manager,
        }
    }

    pub fn pick_member(&self, now: Instant) -> Option<&str> {
        for member in &self.members {
            let allowed = self
                .manager
                .breaker(member)
                .is_none_or(|b| b.allow_request(now));
            if allowed {
                return Some(member.as_str());
            }
        }
        self.members.first().map(String::as_str)
    }
}

impl Outbound for FallbackOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let mut last_err = None;
            for member in &self.members {
                match self.manager.dial_tcp_checked(member, meta).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                ZurvanError::Other(format!(
                    "outbound '{}': all fallback members failed",
                    self.tag
                ))
            }))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let member = self.pick_member(Instant::now()).ok_or_else(|| {
                ZurvanError::Other(format!("outbound '{}': empty fallback group", self.tag))
            })?;
            let ob = self
                .manager
                .get(member)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{member}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

pub struct UrlTestOutbound {
    tag: String,
    members: Vec<String>,
    tolerance_us: u64,
    active: ArcSwap<String>,
    latencies: Mutex<HashMap<String, Option<u64>>>,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for UrlTestOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlTestOutbound")
            .field("tag", &self.tag)
            .field("active", &self.active())
            .finish_non_exhaustive()
    }
}

impl UrlTestOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        tolerance: Duration,
        manager: Arc<OutboundManager>,
    ) -> Result<Self> {
        let first = members
            .first()
            .cloned()
            .ok_or_else(|| ZurvanError::Other("urltest group cannot be empty".into()))?;
        Ok(Self {
            tag: tag.into(),
            members,
            tolerance_us: u64::try_from(tolerance.as_micros()).unwrap_or(50_000),
            active: ArcSwap::from_pointee(first),
            latencies: Mutex::new(HashMap::new()),
            manager,
        })
    }

    pub fn active(&self) -> String {
        self.active.load().as_ref().clone()
    }

    pub fn record_probe(&self, member: &str, rtt: Option<Duration>) {
        if let Some(breaker) = self.manager.breaker(member) {
            match rtt {
                Some(d) => breaker.record_success(d),
                None => breaker.record_failure(Instant::now()),
            }
        }
        let Ok(mut map) = self.latencies.lock() else {
            return;
        };
        map.insert(
            member.to_owned(),
            rtt.map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX)),
        );

        let best = self
            .members
            .iter()
            .filter_map(|m| map.get(m).and_then(|v| v.map(|lat| (m, lat))))
            .min_by_key(|(_, lat)| *lat);

        if let Some((best_tag, best_lat)) = best {
            let current = self.active();
            let current_lat = map.get(&current).copied().flatten();
            let should_switch = match current_lat {
                None => true,
                Some(cur_lat) => best_lat.saturating_add(self.tolerance_us) < cur_lat,
            };
            if should_switch {
                self.active.store(Arc::new(best_tag.clone()));
            }
        }
    }
}

impl Outbound for UrlTestOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let target = self.active();
            self.manager.dial_tcp_checked(&target, meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let target = self.active();
            let ob = self
                .manager
                .get(&target)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{target}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadBalanceStrategy {
    RoundRobin,
    LeastLatency,
    ConsistentHash,
}

pub struct LoadBalanceOutbound {
    tag: String,
    members: Vec<String>,
    strategy: LoadBalanceStrategy,
    rr_counter: AtomicUsize,
    manager: Arc<OutboundManager>,
}

impl std::fmt::Debug for LoadBalanceOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadBalanceOutbound")
            .field("tag", &self.tag)
            .field("strategy", &self.strategy)
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

impl LoadBalanceOutbound {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<String>,
        strategy: LoadBalanceStrategy,
        manager: Arc<OutboundManager>,
    ) -> Self {
        Self {
            tag: tag.into(),
            members,
            strategy,
            rr_counter: AtomicUsize::new(0),
            manager,
        }
    }

    pub fn pick_member(&self, dest: &Address, now: Instant) -> Option<&str> {
        let healthy: Vec<&String> = self
            .members
            .iter()
            .filter(|m| self.manager.breaker(m).is_none_or(|b| b.allow_request(now)))
            .collect();
        let pool: Vec<&String> = if healthy.is_empty() {
            self.members.iter().collect()
        } else {
            healthy
        };
        if pool.is_empty() {
            return None;
        }
        match self.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % pool.len();
                Some(pool[idx].as_str())
            }
            LoadBalanceStrategy::LeastLatency => pool
                .iter()
                .min_by_key(|m| {
                    self.manager
                        .breaker(m)
                        .and_then(|b| b.ewma_latency_us())
                        .unwrap_or(u64::MAX)
                })
                .map(|m| m.as_str()),
            LoadBalanceStrategy::ConsistentHash => {
                let key = dest.to_string();
                let hash = blake3::hash(key.as_bytes());
                let bytes = hash.as_bytes();
                let h = u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                let idx = (h as usize) % pool.len();
                Some(pool[idx].as_str())
            }
        }
    }
}

impl Outbound for LoadBalanceOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let member = self
                .pick_member(&meta.destination, Instant::now())
                .ok_or_else(|| {
                    ZurvanError::Other(format!("outbound '{}': empty load-balance group", self.tag))
                })?;
            self.manager.dial_tcp_checked(member, meta).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        Box::pin(async move {
            let member = self
                .pick_member(&meta.destination, Instant::now())
                .ok_or_else(|| {
                    ZurvanError::Other(format!("outbound '{}': empty load-balance group", self.tag))
                })?;
            let ob = self
                .manager
                .get(member)
                .ok_or_else(|| ZurvanError::Other(format!("outbound '{member}' not found")))?;
            ob.dial_udp(meta).await
        })
    }
}

#[derive(Debug, Default)]
pub struct GenerationCounter(AtomicU64);

impl GenerationCounter {
    pub fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn current(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

pub struct MuxOutbound {
    tag: String,
    inner: Arc<dyn Outbound>,
    config: zurvan_transport::MuxConfig,
    cancel: tokio_util::sync::CancellationToken,
    session: tokio::sync::Mutex<Option<Arc<zurvan_transport::MuxSession>>>,
}

impl std::fmt::Debug for MuxOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxOutbound")
            .field("tag", &self.tag)
            .field("inner", &self.inner.tag())
            .field("stream_channel_depth", &self.config.stream_channel_depth)
            .finish_non_exhaustive()
    }
}

impl MuxOutbound {
    pub fn new(
        tag: impl Into<String>,
        inner: Arc<dyn Outbound>,
        config: zurvan_transport::MuxConfig,
    ) -> Self {
        Self {
            tag: tag.into(),
            inner,
            config,
            cancel: tokio_util::sync::CancellationToken::new(),
            session: tokio::sync::Mutex::new(None),
        }
    }

    async fn get_or_open_session(
        &self,
        meta: &SessionMeta,
    ) -> Result<Arc<zurvan_transport::MuxSession>> {
        let mut guard = self.session.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let raw = self.inner.dial_tcp(meta).await?;
        let sess = zurvan_transport::MuxSession::new(raw, true, self.config, &self.cancel);
        *guard = Some(Arc::clone(&sess));
        Ok(sess)
    }
}

impl Outbound for MuxOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>> + Send + 'a>> {
        Box::pin(async move {
            let sess = self.get_or_open_session(meta).await?;
            if let Ok(stream) = sess.open_stream().await {
                Ok(Box::new(stream) as Box<dyn ProxyStream>)
            } else {
                {
                    let mut guard = self.session.lock().await;
                    *guard = None;
                }
                let fresh = self.get_or_open_session(meta).await?;
                let stream = fresh.open_stream().await?;
                Ok(Box::new(stream) as Box<dyn ProxyStream>)
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        meta: &'a SessionMeta,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PacketConn>>> + Send + 'a>> {
        self.inner.dial_udp(meta)
    }
}
