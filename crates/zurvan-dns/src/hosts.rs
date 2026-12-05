//! Local `/etc/hosts` table parser and lookup engine.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::Path;

/// Static hostname-to-IP table loaded from `/etc/hosts` or explicit entries.
#[derive(Debug, Clone, Default)]
pub struct HostsTable {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsTable {
    /// Creates an empty hosts table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses standard `/etc/hosts` syntax from `content`.
    pub fn parse(content: &str) -> Self {
        let mut table = Self::new();
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(ip_str) = parts.next() else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            for host in parts {
                table.insert(host, ip);
            }
        }
        table
    }

    /// Loads a hosts table from a file path (e.g. `/etc/hosts`).
    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(Self::parse(&content))
    }

    /// Inserts an `ip` mapping for `hostname`.
    pub fn insert(&mut self, hostname: &str, ip: IpAddr) {
        let key = hostname.trim_end_matches('.').to_ascii_lowercase();
        let entry = self.entries.entry(key).or_default();
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }

    /// Looks up static IPs for `hostname`.
    pub fn lookup(&self, hostname: &str) -> Option<&[IpAddr]> {
        let key = hostname.trim_end_matches('.').to_ascii_lowercase();
        self.entries.get(&key).map(Vec::as_slice)
    }
}
