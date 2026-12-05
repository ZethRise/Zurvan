//! Unified async DNS routing, caching, ECS, and FakeIP engine.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use hickory_proto::rr::RecordType;
use ipnet::IpNet;
use zurvan_common::{BoxFuture, Result, ZurvanError};
use zurvan_net::{DnsResolver, DomainStrategy, order_addresses};

use crate::cache::{CacheLookup, DnsCache, DnsCacheConfig, DnsCacheKey, DnsCacheStats};
use crate::fakeip::FakeIpPool;
use crate::hosts::HostsTable;
use crate::upstream::{DnsUpstream, build_query, extract_ips_and_ttl};

/// DNS routing rule mapping domains or domain suffixes to a specific upstream server tag.
#[derive(Debug, Clone)]
pub struct DnsRouteRule {
    pub exact_domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub server_tag: String,
    pub disable_cache: bool,
}

impl DnsRouteRule {
    /// Returns `true` if `normalized_domain` matches this rule.
    pub fn matches(&self, normalized_domain: &str) -> bool {
        if self
            .exact_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(normalized_domain))
        {
            return true;
        }
        for suffix in &self.domain_suffixes {
            let clean = suffix.trim_start_matches('.').to_ascii_lowercase();
            if normalized_domain == clean
                || (normalized_domain.len() > clean.len()
                    && normalized_domain.ends_with(&clean)
                    && normalized_domain.as_bytes()[normalized_domain.len() - clean.len() - 1]
                        == b'.')
            {
                return true;
            }
        }
        false
    }
}

/// Unified async DNS engine integrating `/etc/hosts`, rule-based upstream routing,
/// EDNS0 Client Subnet (ECS), `moka` TTL/negative/stale-while-revalidate caching, and FakeIP.
pub struct DnsEngine {
    upstreams: HashMap<String, Arc<dyn DnsUpstream>>,
    rules: Vec<DnsRouteRule>,
    final_server: String,
    strategy: DomainStrategy,
    ecs: Option<IpNet>,
    hosts: HostsTable,
    cache: Arc<DnsCache>,
    fakeip: Option<Arc<FakeIpPool>>,
}

impl std::fmt::Debug for DnsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsEngine")
            .field("servers", &self.upstreams.keys().collect::<Vec<_>>())
            .field("final_server", &self.final_server)
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

/// Builder for [`DnsEngine`].
pub struct DnsEngineBuilder {
    upstreams: HashMap<String, Arc<dyn DnsUpstream>>,
    rules: Vec<DnsRouteRule>,
    final_server: Option<String>,
    strategy: DomainStrategy,
    ecs: Option<IpNet>,
    hosts: HostsTable,
    cache_config: DnsCacheConfig,
    fakeip: Option<Arc<FakeIpPool>>,
}

impl std::fmt::Debug for DnsEngineBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsEngineBuilder")
            .field("final_server", &self.final_server)
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

impl Default for DnsEngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsEngineBuilder {
    /// Creates a new [`DnsEngineBuilder`].
    pub fn new() -> Self {
        Self {
            upstreams: HashMap::new(),
            rules: Vec::new(),
            final_server: None,
            strategy: DomainStrategy::PreferIpv4,
            ecs: None,
            hosts: HostsTable::new(),
            cache_config: DnsCacheConfig::default(),
            fakeip: None,
        }
    }

    /// Registers a named DNS upstream server.
    #[must_use]
    pub fn add_upstream(mut self, upstream: Arc<dyn DnsUpstream>) -> Self {
        let tag = upstream.tag().to_owned();
        if self.final_server.is_none() {
            self.final_server = Some(tag.clone());
        }
        self.upstreams.insert(tag, upstream);
        self
    }

    /// Appends a DNS routing rule.
    #[must_use]
    pub fn add_rule(mut self, rule: DnsRouteRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Sets the fallback upstream tag when no routing rule matches.
    #[must_use]
    pub fn final_server(mut self, tag: impl Into<String>) -> Self {
        self.final_server = Some(tag.into());
        self
    }

    /// Sets the dual-stack query strategy.
    #[must_use]
    pub const fn strategy(mut self, strategy: DomainStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Configures EDNS0 Client Subnet (ECS) sent to upstreams.
    #[must_use]
    pub const fn client_subnet(mut self, ecs: IpNet) -> Self {
        self.ecs = Some(ecs);
        self
    }

    /// Sets the static `/etc/hosts` table.
    #[must_use]
    pub fn hosts(mut self, hosts: HostsTable) -> Self {
        self.hosts = hosts;
        self
    }

    /// Sets cache parameters.
    #[must_use]
    pub const fn cache_config(mut self, config: DnsCacheConfig) -> Self {
        self.cache_config = config;
        self
    }

    /// Attaches a [`FakeIpPool`] for reverse-lookup inspection.
    #[must_use]
    pub fn fakeip_pool(mut self, pool: Arc<FakeIpPool>) -> Self {
        self.fakeip = Some(pool);
        self
    }

    /// Builds the [`DnsEngine`].
    pub fn build(self) -> Result<Arc<DnsEngine>> {
        let Some(final_server) = self.final_server else {
            return Err(ZurvanError::Other(
                "DnsEngine requires at least one upstream server".to_owned(),
            ));
        };
        if !self.upstreams.contains_key(&final_server) {
            return Err(ZurvanError::Other(format!(
                "DnsEngine final server '{final_server}' is not registered"
            )));
        }
        Ok(Arc::new(DnsEngine {
            upstreams: self.upstreams,
            rules: self.rules,
            final_server,
            strategy: self.strategy,
            ecs: self.ecs,
            hosts: self.hosts,
            cache: Arc::new(DnsCache::new(self.cache_config)),
            fakeip: self.fakeip,
        }))
    }
}

impl DnsEngine {
    /// Returns the attached [`FakeIpPool`], if configured.
    pub fn fakeip_pool(&self) -> Option<&Arc<FakeIpPool>> {
        self.fakeip.as_ref()
    }

    /// Returns DNS cache telemetry statistics.
    pub fn cache_stats(&self) -> DnsCacheStats {
        self.cache.stats()
    }

    /// Resolves `domain` according to hosts, DNS routing rules, cache, and configured upstreams.
    pub async fn resolve_domain(self: &Arc<Self>, domain: &str) -> Result<Vec<IpAddr>> {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();

        // 1. Check /etc/hosts first.
        if let Some(static_ips) = self.hosts.lookup(&normalized) {
            let ordered = order_addresses(static_ips, self.strategy);
            if !ordered.is_empty() {
                return Ok(ordered);
            }
        }

        // 2. Match DNS routing rules to select upstream server (prevents split-brain DNS leaks).
        let (server_tag, disable_cache) = self.select_server(&normalized);
        let Some(upstream) = self.upstreams.get(server_tag) else {
            return Err(ZurvanError::Other(format!(
                "unknown DNS upstream tag '{server_tag}'"
            )));
        };

        let cache_key = DnsCacheKey {
            domain: normalized.clone(),
            server_tag: server_tag.to_owned(),
        };

        // 3. Check moka cache (supports fresh hits, negative caching, and stale-while-revalidate).
        if !disable_cache {
            match self.cache.get(&cache_key).await {
                CacheLookup::Fresh(entry) => {
                    return Self::finish_cached(entry.ips, entry.negative, &normalized);
                }
                CacheLookup::Stale(entry) => {
                    // Trigger asynchronous background refresh without blocking caller.
                    let bg_self = Arc::clone(self);
                    let bg_domain = normalized.clone();
                    let bg_upstream = Arc::clone(upstream);
                    let bg_key = cache_key.clone();
                    tokio::spawn(async move {
                        let _ = bg_self
                            .query_and_store(&bg_domain, &bg_upstream, bg_key, false)
                            .await;
                    });
                    return Self::finish_cached(entry.ips, entry.negative, &normalized);
                }
                CacheLookup::Miss => {}
            }
        }

        self.query_and_store(&normalized, upstream, cache_key, disable_cache)
            .await
    }

    fn select_server(&self, normalized_domain: &str) -> (&str, bool) {
        for rule in &self.rules {
            if rule.matches(normalized_domain) {
                return (rule.server_tag.as_str(), rule.disable_cache);
            }
        }
        (self.final_server.as_str(), false)
    }

    fn finish_cached(ips: Vec<IpAddr>, negative: bool, domain: &str) -> Result<Vec<IpAddr>> {
        if negative || ips.is_empty() {
            return Err(ZurvanError::InvalidAddress(format!(
                "DNS NXDOMAIN/NODATA for '{domain}'"
            )));
        }
        Ok(ips)
    }

    async fn query_and_store(
        &self,
        domain: &str,
        upstream: &Arc<dyn DnsUpstream>,
        cache_key: DnsCacheKey,
        disable_cache: bool,
    ) -> Result<Vec<IpAddr>> {
        let mut all_ips = Vec::new();
        let mut min_ttl = std::time::Duration::from_secs(u64::MAX);
        let mut saw_nxdomain = false;

        let record_types: &[RecordType] = match self.strategy {
            DomainStrategy::Ipv4Only => &[RecordType::A],
            DomainStrategy::Ipv6Only => &[RecordType::AAAA],
            DomainStrategy::PreferIpv4 | DomainStrategy::PreferIpv6 | DomainStrategy::AsIs => {
                &[RecordType::A, RecordType::AAAA]
            }
        };

        for &rtype in record_types {
            let query = build_query(domain, rtype, self.ecs)?;
            let resp = upstream.exchange(&query).await?;
            let (ips, ttl, nxdomain) = extract_ips_and_ttl(&resp);
            saw_nxdomain |= nxdomain;
            if !ips.is_empty() {
                min_ttl = min_ttl.min(ttl);
                all_ips.extend(ips);
            }
        }

        let ordered = order_addresses(&all_ips, self.strategy);
        if ordered.is_empty() {
            if !disable_cache {
                self.cache.insert_negative(cache_key).await;
            }
            let detail = if saw_nxdomain { "NXDOMAIN" } else { "NODATA" };
            return Err(ZurvanError::InvalidAddress(format!(
                "DNS {detail} for '{domain}'"
            )));
        }

        if !disable_cache {
            let ttl = if min_ttl.as_secs() == u64::MAX {
                std::time::Duration::from_secs(60)
            } else {
                min_ttl
            };
            self.cache
                .insert_positive(cache_key, ordered.clone(), ttl)
                .await;
        }

        Ok(ordered)
    }

    /// Answers a raw RFC 1035 DNS wire query packet using this engine's split-DNS rules,
    /// `/etc/hosts`, `moka` cache, and configured upstreams (UDP / TCP / DoH / FakeIP / System).
    pub async fn answer_raw_packet(self: &Arc<Self>, raw_query: &[u8]) -> Result<Vec<u8>> {
        use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::{A, AAAA};
        use hickory_proto::rr::{RData, Record};
        use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};

        let query = Message::from_bytes(raw_query)
            .map_err(|err| ZurvanError::Protocol(format!("DNS query decode failed: {err}")))?;
        let mut resp = Message::new();
        resp.set_id(query.id());
        resp.set_message_type(MessageType::Response);
        resp.set_op_code(OpCode::Query);
        resp.set_recursion_desired(true);
        resp.set_recursion_available(true);

        let mut any_answer = false;
        for q in query.queries() {
            resp.add_query(q.clone());
            let domain = q.name().to_utf8();
            if let Ok(ips) = self.resolve_domain(&domain).await {
                for ip in ips {
                    match (q.query_type(), ip) {
                        (RecordType::A, IpAddr::V4(v4)) => {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(v4)),
                            ));
                            any_answer = true;
                        }
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::AAAA(AAAA(v6)),
                            ));
                            any_answer = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        if !any_answer {
            resp.set_response_code(ResponseCode::NXDomain);
        }
        resp.to_bytes()
            .map_err(|err| ZurvanError::Protocol(format!("DNS response encode failed: {err}")))
    }
}

/// Wrapper implementing [`zurvan_net::DnsResolver`] for `Arc<DnsEngine>`.
#[derive(Debug, Clone)]
pub struct SharedDnsResolver(pub Arc<DnsEngine>);

impl DnsResolver for SharedDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move { self.0.resolve_domain(host).await })
    }
}
