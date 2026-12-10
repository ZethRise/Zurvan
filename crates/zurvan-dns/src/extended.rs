use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;

use ipnet::IpNet;
use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Default)]
pub struct HostsResolver {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str, ips: Vec<IpAddr>) {
        self.entries
            .insert(domain.trim().trim_end_matches('.').to_ascii_lowercase(), ips);
    }

    pub fn parse_hosts_text(&mut self, content: &str) {
        for line in content.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            let mut parts = clean.split_whitespace();
            let Some(ip_str) = parts.next() else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            for host in parts {
                let key = host.trim_end_matches('.').to_ascii_lowercase();
                self.entries.entry(key).or_default().push(ip);
            }
        }
    }

    pub fn lookup(&self, domain: &str) -> Vec<IpAddr> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.entries.get(&key).cloned().unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct RcodeResolver {
    pub rcode: u8,
}

impl RcodeResolver {
    pub const fn new(rcode: u8) -> Self {
        Self { rcode }
    }
}

#[derive(Debug, Clone)]
pub struct DhcpResolver {
    pub interface: Option<String>,
    pub servers: Vec<IpAddr>,
}

impl DhcpResolver {
    pub fn from_resolv_conf(interface: Option<String>) -> Self {
        let mut servers = Vec::new();
        if let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in raw.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver")
                    && let Some(ip_s) = rest.split_whitespace().next()
                    && let Ok(ip) = ip_s.parse::<IpAddr>()
                {
                    servers.push(ip);
                }
            }
        }
        Self { interface, servers }
    }
}

#[derive(Debug, Default)]
pub struct TailscaleDnsResolver {
    records: RwLock<BTreeMap<String, Vec<IpAddr>>>,
}

impl TailscaleDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_record(&self, name: &str, ips: Vec<IpAddr>) {
        if let Ok(mut g) = self.records.write() {
            g.insert(name.trim().trim_end_matches('.').to_ascii_lowercase(), ips);
        }
    }

    pub fn lookup(&self, domain: &str) -> Vec<IpAddr> {
        let needle = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.records
            .read()
            .ok()
            .and_then(|g| g.get(&needle).cloned())
            .unwrap_or_default()
    }
}

#[derive(Debug)]
struct SingleFakePool {
    cidr: IpNet,
    capacity: usize,
    next_offset: u32,
    domain_to_ip: HashMap<String, IpAddr>,
    ip_to_domain: HashMap<IpAddr, String>,
    lru: VecDeque<IpAddr>,
}

impl SingleFakePool {
    fn new(cidr: IpNet, capacity: usize) -> Self {
        Self {
            cidr,
            capacity: capacity.max(16),
            next_offset: 1,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    fn allocate(&mut self, domain: &str) -> IpAddr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&existing) = self.domain_to_ip.get(&key) {
            return existing;
        }
        if self.lru.len() >= self.capacity
            && let Some(old_ip) = self.lru.pop_front()
            && let Some(old_dom) = self.ip_to_domain.remove(&old_ip)
        {
            self.domain_to_ip.remove(&old_dom);
        }
        let ip = match self.cidr {
            IpNet::V4(v4net) => {
                let base = u32::from(v4net.network());
                let host_bits = 32 - u32::from(v4net.prefix_len());
                let max_hosts = if host_bits >= 32 {
                    u32::MAX
                } else {
                    (1_u32 << host_bits).saturating_sub(2).max(1)
                };
                let offset = (self.next_offset % max_hosts).max(1);
                self.next_offset = self.next_offset.wrapping_add(1);
                IpAddr::V4(Ipv4Addr::from(base.wrapping_add(offset)))
            }
            IpNet::V6(v6net) => {
                let base = u128::from(v6net.network());
                let offset = u128::from(self.next_offset.max(1));
                self.next_offset = self.next_offset.wrapping_add(1);
                IpAddr::V6(Ipv6Addr::from(base.wrapping_add(offset)))
            }
        };
        self.domain_to_ip.insert(key.clone(), ip);
        self.ip_to_domain.insert(ip, key);
        self.lru.push_back(ip);
        ip
    }

    fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.ip_to_domain.get(&ip).cloned()
    }
}

#[derive(Debug)]
pub struct MultiPoolFakeIp {
    pools: RwLock<Vec<SingleFakePool>>,
}

impl MultiPoolFakeIp {
    pub fn new(specs: Vec<(IpNet, usize)>) -> Self {
        let pools = specs
            .into_iter()
            .map(|(cidr, cap)| SingleFakePool::new(cidr, cap))
            .collect();
        Self {
            pools: RwLock::new(pools),
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Result<IpAddr> {
        let mut guard = self
            .pools
            .write()
            .map_err(|_| ZurvanError::Other("multipool fakeip lock poisoned".into()))?;
        for pool in guard.iter_mut() {
            if matches!(pool.cidr, IpNet::V4(_)) {
                return Ok(pool.allocate(domain));
            }
        }
        Err(ZurvanError::Protocol("no IPv4 FakeDNS pool configured".into()))
    }

    pub fn allocate_v6(&self, domain: &str) -> Result<IpAddr> {
        let mut guard = self
            .pools
            .write()
            .map_err(|_| ZurvanError::Other("multipool fakeip lock poisoned".into()))?;
        for pool in guard.iter_mut() {
            if matches!(pool.cidr, IpNet::V6(_)) {
                return Ok(pool.allocate(domain));
            }
        }
        Err(ZurvanError::Protocol("no IPv6 FakeDNS pool configured".into()))
    }

    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        let guard = self.pools.read().ok()?;
        for pool in guard.iter() {
            if let Some(dom) = pool.reverse_lookup(ip) {
                return Some(dom);
            }
        }
        None
    }
}

pub fn encode_edns0_client_subnet(subnet: IpNet) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&8_u16.to_be_bytes());
    let (family, prefix_len, addr_bytes): (u16, u8, Vec<u8>) = match subnet {
        IpNet::V4(v4) => {
            let p = v4.prefix_len();
            let byte_len = usize::from(p).div_ceil(8);
            (1, p, v4.network().octets()[..byte_len].to_vec())
        }
        IpNet::V6(v6) => {
            let p = v6.prefix_len();
            let byte_len = usize::from(p).div_ceil(8);
            (2, p, v6.network().octets()[..byte_len].to_vec())
        }
    };
    let opt_len = (4 + addr_bytes.len()) as u16;
    out.extend_from_slice(&opt_len.to_be_bytes());
    out.extend_from_slice(&family.to_be_bytes());
    out.push(prefix_len);
    out.push(0);
    out.extend_from_slice(&addr_bytes);
    out
}

fn build_dns_answer_message(query: &hickory_proto::op::Message, ips: &[IpAddr], rcode: u8) -> hickory_proto::op::Message {
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{RData, Record, RecordType};

    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query.op_code());
    resp.set_recursion_desired(query.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::from(0, rcode));
    for q in query.queries() {
        resp.add_query(q.clone());
        for &ip in ips {
            match (q.query_type(), ip) {
                (RecordType::A, IpAddr::V4(v4)) => {
                    resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(v4))));
                }
                (RecordType::AAAA, IpAddr::V6(v6)) => {
                    resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::AAAA(AAAA(v6))));
                }
                _ => {}
            }
        }
    }
    resp
}

#[derive(Debug)]
pub struct HostsUpstream {
    tag: String,
    resolver: HostsResolver,
}

impl HostsUpstream {
    pub fn new(tag: String, resolver: HostsResolver) -> Self {
        Self { tag, resolver }
    }

    pub fn from_system_hosts(tag: String) -> Self {
        let mut resolver = HostsResolver::new();
        if let Ok(content) = std::fs::read_to_string("/etc/hosts") {
            resolver.parse_hosts_text(&content);
        }
        Self { tag, resolver }
    }
}

impl crate::DnsUpstream for HostsUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        Box::pin(async move {
            let domain = query
                .queries()
                .first()
                .map(|q| q.name().to_utf8())
                .unwrap_or_default();
            let ips = self.resolver.lookup(&domain);
            let rcode = if ips.is_empty() { 3 } else { 0 };
            Ok(build_dns_answer_message(query, &ips, rcode))
        })
    }
}

#[derive(Debug)]
pub struct RcodeUpstream {
    tag: String,
    resolver: RcodeResolver,
}

impl RcodeUpstream {
    pub const fn new(tag: String, rcode: u8) -> Self {
        Self {
            tag,
            resolver: RcodeResolver { rcode },
        }
    }
}

impl crate::DnsUpstream for RcodeUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        Box::pin(async move { Ok(build_dns_answer_message(query, &[], self.resolver.rcode)) })
    }
}

#[derive(Debug)]
pub struct TailscaleDnsUpstream {
    tag: String,
    resolver: TailscaleDnsResolver,
}

impl TailscaleDnsUpstream {
    pub fn new(tag: String, resolver: TailscaleDnsResolver) -> Self {
        Self { tag, resolver }
    }
}

impl crate::DnsUpstream for TailscaleDnsUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        Box::pin(async move {
            let domain = query
                .queries()
                .first()
                .map(|q| q.name().to_utf8())
                .unwrap_or_default();
            let ips = self.resolver.lookup(&domain);
            let rcode = if ips.is_empty() { 3 } else { 0 };
            Ok(build_dns_answer_message(query, &ips, rcode))
        })
    }
}

#[derive(Debug)]
pub struct DhcpUpstream {
    tag: String,
    inner: crate::UdpUpstream,
}

impl DhcpUpstream {
    pub fn new(tag: String, interface: Option<String>, timeout: std::time::Duration) -> Self {
        let discovered = DhcpResolver::from_resolv_conf(interface);
        let server = discovered.servers.first().map_or_else(
            || std::net::SocketAddr::from(([1, 1, 1, 1], 53)),
            |ip| std::net::SocketAddr::new(*ip, 53),
        );
        Self {
            inner: crate::UdpUpstream::new(tag.clone(), server, timeout),
            tag,
        }
    }
}

impl crate::DnsUpstream for DhcpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(
        &'a self,
        query: &'a hickory_proto::op::Message,
    ) -> zurvan_common::BoxFuture<'a, Result<hickory_proto::op::Message>> {
        self.inner.exchange(query)
    }
}
