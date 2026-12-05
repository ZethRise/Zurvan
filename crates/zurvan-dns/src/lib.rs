#![forbid(unsafe_code)]
//! Unified async DNS engine, `moka` TTL/negative/SWR cache, `/etc/hosts`, EDNS0 ECS, and FakeIP.

pub mod cache;
pub mod engine;
pub mod fakeip;
pub mod hosts;
pub mod upstream;

pub use cache::{CacheLookup, DnsCache, DnsCacheConfig, DnsCacheEntry, DnsCacheKey, DnsCacheStats};
pub use engine::{DnsEngine, DnsEngineBuilder, DnsRouteRule, SharedDnsResolver};
pub use fakeip::{FakeIpPool, FakeIpPoolConfig};
pub use hosts::HostsTable;
pub use upstream::{
    DnsUpstream, DoH3Upstream, DoHUpstream, DoQUpstream, DoTUpstream, FakeIpUpstream,
    SystemUpstream, TcpUpstream, UdpUpstream, answer_fakeip_dns_packet, build_query,
    extract_ips_and_ttl,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use zurvan_common::{BoxFuture, Result};
    use zurvan_net::DomainStrategy;

    use super::*;

    struct CountingMockUpstream {
        tag: String,
        ip: Ipv4Addr,
        queries: AtomicUsize,
        nxdomain: bool,
    }

    impl CountingMockUpstream {
        fn new(tag: &str, ip: Ipv4Addr) -> Arc<Self> {
            Arc::new(Self {
                tag: tag.to_owned(),
                ip,
                queries: AtomicUsize::new(0),
                nxdomain: false,
            })
        }

        fn count(&self) -> usize {
            self.queries.load(Ordering::SeqCst)
        }
    }

    impl DnsUpstream for CountingMockUpstream {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message>> {
            Box::pin(async move {
                self.queries.fetch_add(1, Ordering::SeqCst);
                let mut resp = Message::new();
                resp.set_id(query.id());
                resp.set_message_type(MessageType::Response);
                if self.nxdomain {
                    resp.set_response_code(ResponseCode::NXDomain);
                    return Ok(resp);
                }
                for q in query.queries() {
                    resp.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            120,
                            RData::A(A(self.ip)),
                        ));
                    }
                }
                Ok(resp)
            })
        }
    }

    #[tokio::test]
    async fn dns_routing_prevents_leaks_and_caches_responses() {
        let local_dns = CountingMockUpstream::new("local", Ipv4Addr::new(10, 0, 0, 1));
        let doh_dns = CountingMockUpstream::new("doh", Ipv4Addr::new(1, 1, 1, 1));

        let hosts = HostsTable::parse("127.0.0.1 localhost my.internal\n");

        let engine = DnsEngineBuilder::new()
            .add_upstream(Arc::clone(&local_dns) as Arc<dyn DnsUpstream>)
            .add_upstream(Arc::clone(&doh_dns) as Arc<dyn DnsUpstream>)
            .final_server("doh")
            .strategy(DomainStrategy::Ipv4Only)
            .hosts(hosts)
            .add_rule(DnsRouteRule {
                exact_domains: vec![],
                domain_suffixes: vec![".corp.local".to_owned()],
                server_tag: "local".to_owned(),
                disable_cache: false,
            })
            .build()
            .unwrap();

        // /etc/hosts resolves without touching any upstream.
        let internal = engine.resolve_domain("my.internal").await.unwrap();
        assert_eq!(internal, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert_eq!(local_dns.count(), 0);
        assert_eq!(doh_dns.count(), 0);

        // Matched suffix routes exclusively to `local` (zero leak to `doh`).
        let corp = engine.resolve_domain("api.corp.local").await.unwrap();
        assert_eq!(corp, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
        assert_eq!(local_dns.count(), 1);
        assert_eq!(doh_dns.count(), 0);

        // Second lookup is served from moka cache (still 1 upstream query).
        let corp_cached = engine.resolve_domain("api.corp.local").await.unwrap();
        assert_eq!(corp_cached, corp);
        assert_eq!(local_dns.count(), 1);
        assert!(engine.cache_stats().hits >= 1);

        // Unmatched domain routes exclusively to `doh` (zero leak to `local`).
        let ext = engine.resolve_domain("example.org").await.unwrap();
        assert_eq!(ext, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
        assert_eq!(local_dns.count(), 1);
        assert_eq!(doh_dns.count(), 1);
    }

    #[test]
    fn fakeip_resolves_reverse_maps_100k_domains_and_persists() {
        let pool = Arc::new(FakeIpPool::new(FakeIpPoolConfig::default()));

        let mut sample_ip = Ipv4Addr::UNSPECIFIED;
        for i in 0..100_000_u32 {
            let domain = format!("d{i}.example.test");
            let ip = pool.assign_v4(&domain);
            assert!(pool.contains(IpAddr::V4(ip)));
            if i == 42_000 {
                sample_ip = ip;
            }
        }

        assert_eq!(pool.len_v4(), 100_000);
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(sample_ip)).as_deref(),
            Some("d42000.example.test")
        );

        // Persistence round-trip on a small pool
        let small = FakeIpPool::new(FakeIpPoolConfig::default());
        let a = small.assign_v4("alpha.example");
        let b = small.assign_v6("beta.example").unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        small.save_to_file(file.path()).unwrap();

        let restored = FakeIpPool::new(FakeIpPoolConfig::default());
        let loaded = restored.load_from_file(file.path()).unwrap();
        assert_eq!(loaded, 2);
        assert_eq!(
            restored.lookup_domain(IpAddr::V4(a)).as_deref(),
            Some("alpha.example")
        );
        assert_eq!(
            restored.lookup_domain(IpAddr::V6(b)).as_deref(),
            Some("beta.example")
        );
    }
}
