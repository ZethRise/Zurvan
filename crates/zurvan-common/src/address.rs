//! Network address and transport protocol primitives.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ZurvanError;

/// Layer-4 transport network kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    Udp,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
        }
    }
}

/// Destination host component (IP address or domain name).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => fmt::Display::fmt(ip, f),
            Self::Domain(domain) => f.write_str(domain),
        }
    }
}

/// Unified proxy target address (`IP:port` or `domain:port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address {
    pub host: Host,
    pub port: u16,
}

impl Address {
    /// Creates an [`Address`] from a resolved [`SocketAddr`].
    pub const fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            host: Host::Ip(addr.ip()),
            port: addr.port(),
        }
    }

    /// Creates an [`Address`] from an [`IpAddr`] and port.
    pub const fn from_ip(ip: IpAddr, port: u16) -> Self {
        Self {
            host: Host::Ip(ip),
            port,
        }
    }

    /// Creates an [`Address`] from a domain name and port.
    pub fn from_domain(domain: impl Into<String>, port: u16) -> Self {
        Self {
            host: Host::Domain(domain.into()),
            port,
        }
    }

    /// Returns a [`SocketAddr`] if the host is already an IP address.
    pub const fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self.host {
            Host::Ip(ip) => Some(SocketAddr::new(ip, self.port)),
            Host::Domain(_) => None,
        }
    }

    /// Returns the domain string if this address targets a hostname.
    pub fn domain(&self) -> Option<&str> {
        match &self.host {
            Host::Domain(domain) => Some(domain.as_str()),
            Host::Ip(_) => None,
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(value: SocketAddr) -> Self {
        Self::from_socket_addr(value)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]:{}", self.port),
            Host::Ip(IpAddr::V4(v4)) => write!(f, "{v4}:{}", self.port),
            Host::Domain(domain) => write!(f, "{domain}:{}", self.port),
        }
    }
}

impl FromStr for Address {
    type Err = ZurvanError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(sock) = s.parse::<SocketAddr>() {
            return Ok(Self::from_socket_addr(sock));
        }

        let Some((host_raw, port_str)) = s.rsplit_once(':') else {
            return Err(ZurvanError::InvalidAddress(s.to_owned()));
        };

        let port: u16 = port_str
            .parse()
            .map_err(|_| ZurvanError::InvalidAddress(s.to_owned()))?;

        let host_clean = host_raw.trim_matches(|c| c == '[' || c == ']');
        if host_clean.is_empty() {
            return Err(ZurvanError::InvalidAddress(s.to_owned()));
        }

        if let Ok(ip) = host_clean.parse::<IpAddr>() {
            Ok(Self::from_ip(ip, port))
        } else {
            Ok(Self::from_domain(host_clean, port))
        }
    }
}
