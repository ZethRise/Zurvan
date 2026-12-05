//! Lock-free sharded FakeIP pool (`198.18.0.0/15` + IPv6 ULA) with reverse IP -> domain
//! lookup, bounded ring eviction, and optional disk persistence.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use dashmap::DashMap;
use ipnet::{Ipv4Net, Ipv6Net};

/// Configuration for [`FakeIpPool`].
#[derive(Debug, Clone, Copy)]
pub struct FakeIpPoolConfig {
    /// IPv4 CIDR pool (default `198.18.0.0/15` — 131,070 usable host addresses).
    pub inet4_range: Ipv4Net,
    /// Optional IPv6 ULA CIDR pool (default `Some(fc00::/18)`).
    pub inet6_range: Option<Ipv6Net>,
    /// Maximum number of IPv4 entries retained before ring reuse.
    pub max_v4_entries: u32,
    /// Maximum number of IPv6 entries retained before ring reuse.
    pub max_v6_entries: u64,
}

impl Default for FakeIpPoolConfig {
    fn default() -> Self {
        Self {
            inet4_range: Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
            inet6_range: Some(Ipv6Net::new_assert(
                Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
                18,
            )),
            max_v4_entries: 131_000,
            max_v6_entries: 131_000,
        }
    }
}

/// Lock-free / sharded FakeIP allocator with bidirectional `domain <-> IP` mapping.
#[derive(Debug)]
pub struct FakeIpPool {
    v4_net: Ipv4Net,
    v4_base: u32,
    v4_capacity: u32,
    v4_cursor: AtomicU32,

    v6_net: Option<Ipv6Net>,
    v6_base: u128,
    v6_capacity: u64,
    v6_cursor: AtomicU64,

    domain_to_v4: DashMap<Arc<str>, Ipv4Addr>,
    v4_to_domain: DashMap<Ipv4Addr, Arc<str>>,
    domain_to_v6: DashMap<Arc<str>, Ipv6Addr>,
    v6_to_domain: DashMap<Ipv6Addr, Arc<str>>,
}

impl FakeIpPool {
    /// Creates a new [`FakeIpPool`] from `config`.
    pub fn new(config: FakeIpPoolConfig) -> Self {
        let v4_net = config.inet4_range.trunc();
        let host_bits_v4 = 32_u32.saturating_sub(u32::from(v4_net.prefix_len()));
        // Skip network (.0) and broadcast (.255) addresses.
        let usable_v4 = if host_bits_v4 >= 2 {
            (1_u32.checked_shl(host_bits_v4).unwrap_or(u32::MAX)).saturating_sub(2)
        } else {
            1
        };
        let v4_capacity = usable_v4.min(config.max_v4_entries.max(1));
        let v4_base = u32::from(v4_net.network()).saturating_add(1);

        let (v6_net, v6_base, v6_capacity) = if let Some(net6) = config.inet6_range {
            let trunc = net6.trunc();
            let base = u128::from(trunc.network()).saturating_add(1);
            (Some(trunc), base, config.max_v6_entries.max(1))
        } else {
            (None, 0, 0)
        };

        Self {
            v4_net,
            v4_base,
            v4_capacity,
            v4_cursor: AtomicU32::new(0),
            v6_net,
            v6_base,
            v6_capacity,
            v6_cursor: AtomicU64::new(0),
            domain_to_v4: DashMap::new(),
            v4_to_domain: DashMap::new(),
            domain_to_v6: DashMap::new(),
            v6_to_domain: DashMap::new(),
        }
    }

    /// Returns `true` if `ip` belongs to this FakeIP pool's IPv4 or IPv6 CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4_net.contains(&v4),
            IpAddr::V6(v6) => self.v6_net.is_some_and(|net| net.contains(&v6)),
        }
    }

    /// Assigns (or returns an existing) FakeIPv4 address for `domain`.
    pub fn assign_v4(&self, domain: &str) -> Ipv4Addr {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(existing) = self.domain_to_v4.get(normalized.as_str()) {
            return *existing;
        }

        let slot = self.v4_cursor.fetch_add(1, Ordering::Relaxed) % self.v4_capacity;
        let ip = Ipv4Addr::from(self.v4_base.wrapping_add(slot));
        let key: Arc<str> = Arc::from(normalized);

        // Evict previous domain mapped to this ring slot if wrapping around.
        if let Some(old_domain) = self.v4_to_domain.insert(ip, Arc::clone(&key)) {
            let _ = self.domain_to_v4.remove(&old_domain);
        }
        self.domain_to_v4.insert(key, ip);
        ip
    }

    /// Assigns (or returns an existing) FakeIPv6 address for `domain` if IPv6 FakeIP is enabled.
    pub fn assign_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        self.v6_net?;
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(existing) = self.domain_to_v6.get(normalized.as_str()) {
            return Some(*existing);
        }

        let slot = self.v6_cursor.fetch_add(1, Ordering::Relaxed) % self.v6_capacity;
        let ip = Ipv6Addr::from(self.v6_base.wrapping_add(u128::from(slot)));
        let key: Arc<str> = Arc::from(normalized);

        if let Some(old_domain) = self.v6_to_domain.insert(ip, Arc::clone(&key)) {
            let _ = self.domain_to_v6.remove(&old_domain);
        }
        self.domain_to_v6.insert(key, ip);
        Some(ip)
    }

    /// Reverse-maps a FakeIP address back to its original domain name.
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<Arc<str>> {
        match ip {
            IpAddr::V4(v4) => self.v4_to_domain.get(&v4).map(|entry| Arc::clone(&entry)),
            IpAddr::V6(v6) => self.v6_to_domain.get(&v6).map(|entry| Arc::clone(&entry)),
        }
    }

    /// Number of currently mapped IPv4 FakeIP entries.
    pub fn len_v4(&self) -> usize {
        self.v4_to_domain.len()
    }

    /// Number of currently mapped IPv6 FakeIP entries.
    pub fn len_v6(&self) -> usize {
        self.v6_to_domain.len()
    }

    /// Persists current FakeIP mappings to a compact tab-separated file for restart continuity.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let mut out = String::with_capacity((self.len_v4() + self.len_v6()) * 40);
        for entry in &self.v4_to_domain {
            out.push_str(&entry.key().to_string());
            out.push('\t');
            out.push_str(entry.value());
            out.push('\n');
        }
        for entry in &self.v6_to_domain {
            out.push_str(&entry.key().to_string());
            out.push('\t');
            out.push_str(entry.value());
            out.push('\n');
        }
        std::fs::write(path, out)
    }

    /// Restores persisted FakeIP mappings from disk, ignoring any IPs outside the current CIDR.
    pub fn load_from_file(&self, path: impl AsRef<Path>) -> io::Result<usize> {
        let content = std::fs::read_to_string(path)?;
        let mut loaded = 0_usize;
        for line in content.lines() {
            let Some((ip_str, domain_str)) = line.split_once('\t') else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            if !self.contains(ip) || domain_str.is_empty() {
                continue;
            }
            let key: Arc<str> = Arc::from(domain_str.to_ascii_lowercase());
            match ip {
                IpAddr::V4(v4) => {
                    self.v4_to_domain.insert(v4, Arc::clone(&key));
                    self.domain_to_v4.insert(key, v4);
                    loaded += 1;
                }
                IpAddr::V6(v6) => {
                    self.v6_to_domain.insert(v6, Arc::clone(&key));
                    self.domain_to_v6.insert(key, v6);
                    loaded += 1;
                }
            }
        }
        Ok(loaded)
    }
}
