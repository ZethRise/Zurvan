use std::time::Duration;

use crate::dns_tunnel::dnstt::{DnsttClientConfig, DnsttServerConfig, DnsttWireMode};
use crate::dns_tunnel::kcp::KcpConfig;
use crate::mux::MuxConfig;

#[derive(Debug, Clone)]
pub struct NoizDnsConfig {
    pub domain: String,
    pub key: [u8; 32],
    pub randomize_case: bool,
    pub chaff_max: usize,
    pub edns_payload_size: u16,
    pub poll_interval: Duration,
}

impl NoizDnsConfig {
    pub fn new(domain: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            domain: domain.into(),
            key,
            randomize_case: true,
            chaff_max: 8,
            edns_payload_size: 1232,
            poll_interval: Duration::from_millis(25),
        }
    }

    pub fn wire_mode(&self) -> DnsttWireMode {
        DnsttWireMode::NoizDns {
            randomize_case: self.randomize_case,
            chaff_max: self.chaff_max,
        }
    }

    pub fn into_client_config(self) -> DnsttClientConfig {
        let mode = self.wire_mode();
        DnsttClientConfig {
            domain: self.domain,
            server_pubkey: self.key,
            mode,
            edns_payload_size: self.edns_payload_size,
            poll_interval: self.poll_interval,
            kcp: KcpConfig::default(),
            mux: MuxConfig::default(),
        }
    }

    pub fn into_server_config(self) -> DnsttServerConfig {
        let mode = self.wire_mode();
        DnsttServerConfig {
            domain: self.domain,
            server_privkey: self.key,
            mode,
            auto_detect_noiz: true,
            max_response_bytes: 900,
            kcp: KcpConfig::default(),
            mux: MuxConfig::default(),
        }
    }
}
