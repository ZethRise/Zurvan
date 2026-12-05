//! Canonical Zurvan configuration schema supporting TOML, JSON, and YAML.

use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::secret::SecretString;

/// Top-level Zurvan configuration document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub log: LogConfig,

    #[serde(default)]
    pub dns: Option<DnsConfig>,

    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,

    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,

    #[serde(default)]
    pub route: RouteConfig,

    #[serde(default)]
    pub api: Option<ApiConfig>,

    #[serde(default)]
    pub experimental: ExperimentalConfig,
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: LogLevel,

    #[serde(default)]
    pub format: LogFormat,

    #[serde(default)]
    pub output: Option<PathBuf>,

    #[serde(default = "default_true")]
    pub timestamp: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: LogFormat::default(),
            output: None,
            timestamp: true,
        }
    }
}

/// Supported log verbosity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

/// Log serialization format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Compact,
    Json,
}

/// Dual-stack IP resolution preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStrategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
    AsIs,
}

/// Unified DNS engine configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,

    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,

    #[serde(default, rename = "final")]
    pub final_server: Option<String>,

    #[serde(default)]
    pub strategy: DomainStrategy,

    #[serde(default = "default_dns_cache_capacity")]
    pub cache_capacity: usize,

    #[serde(default)]
    pub fakeip: Option<FakeIpConfig>,
}

/// Individual upstream DNS server definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServerConfig {
    pub tag: String,
    pub address: String,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub strategy: Option<DomainStrategy>,
    #[serde(default)]
    pub client_subnet: Option<IpNet>,
}

/// DNS routing rule mapping domains to a specific DNS server tag.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRuleConfig {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub rule_set: Vec<String>,
    pub server: String,
    #[serde(default)]
    pub disable_cache: bool,
}

/// FakeIP subsystem configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub inet4_range: IpNet,
    #[serde(default)]
    pub inet6_range: Option<IpNet>,
}

/// Inbound listener configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    pub tag: String,

    #[serde(default = "default_listen_addr")]
    pub listen: String,

    #[serde(default)]
    pub listen_port: u16,

    #[serde(default)]
    pub sniff: bool,

    #[serde(default)]
    pub sniff_override_destination: bool,

    #[serde(flatten)]
    pub settings: InboundSettings,
}

impl InboundConfig {
    /// Parses `listen` as an `IpAddr` when applicable.
    pub fn parsed_listen_ip(&self) -> Result<IpAddr, std::net::AddrParseError> {
        self.listen.parse()
    }
}

/// Protocol-specific inbound settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum InboundSettings {
    Socks {
        #[serde(default)]
        users: Vec<AuthUser>,
    },
    Http {
        #[serde(default)]
        users: Vec<AuthUser>,
    },
    Mixed {
        #[serde(default)]
        users: Vec<AuthUser>,
    },
    Vless {
        #[serde(default)]
        users: Vec<VlessUser>,
        #[serde(default)]
        decryption: Option<SecretString>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Vmess {
        #[serde(default)]
        users: Vec<VlessUser>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    WireGuard {
        private_key: SecretString,
        #[serde(default)]
        peers: Vec<String>,
        #[serde(default)]
        mtu: Option<u16>,
    },
    Trojan {
        #[serde(default)]
        users: Vec<TrojanUser>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Shadowsocks {
        method: String,
        password: SecretString,
        #[serde(default)]
        users: Vec<ShadowsocksUser>,
    },
    Hysteria2 {
        #[serde(default)]
        users: Vec<Hysteria2User>,
        #[serde(default)]
        up_mbps: Option<u64>,
        #[serde(default)]
        down_mbps: Option<u64>,
        #[serde(default)]
        obfs: Option<Hysteria2ObfsConfig>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
    },
    Tuic {
        #[serde(default)]
        users: Vec<TuicUser>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
    },
    AnyTls {
        #[serde(default)]
        users: Vec<AnyTlsUser>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
    },
    Tun {
        #[serde(default)]
        interface_name: Option<String>,
        #[serde(default)]
        inet4_address: Option<IpNet>,
        #[serde(default)]
        inet6_address: Option<IpNet>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        auto_route: bool,
        #[serde(default)]
        strict_route: bool,
    },
    Tproxy {
        #[serde(default)]
        network: Option<String>,
    },
    Redirect,
    Tunnel {
        target_host: String,
        target_port: u16,
    },
}

/// Basic username/password credential for SOCKS5/HTTP inbounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthUser {
    pub username: String,
    pub password: SecretString,
}

/// VLESS user entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessUser {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: SecretString,
    #[serde(default)]
    pub flow: Option<String>,
}

/// Trojan user entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanUser {
    #[serde(default)]
    pub name: Option<String>,
    pub password: SecretString,
}

/// Shadowsocks 2022 multi-user entry (SIP023).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksUser {
    pub name: String,
    pub password: SecretString,
}

/// Hysteria 2 user entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2User {
    #[serde(default)]
    pub name: Option<String>,
    pub password: SecretString,
}

/// Hysteria 2 Salamander obfuscation config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2ObfsConfig {
    #[serde(rename = "type")]
    pub kind: String,
    pub password: SecretString,
}

/// TUIC v5 user entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuicUser {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: SecretString,
    pub password: SecretString,
}

/// AnyTLS user entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsUser {
    #[serde(default)]
    pub name: Option<String>,
    pub password: SecretString,
}

/// Outbound handler configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub tag: String,

    #[serde(default)]
    pub detour: Option<String>,

    #[serde(flatten)]
    pub settings: OutboundSettings,
}

/// Behavior for the `block` outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockMode {
    #[default]
    Silent,
    Rst,
    Nxdomain,
}

/// Protocol-specific outbound settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OutboundSettings {
    Direct {
        #[serde(default)]
        bind_interface: Option<String>,
        #[serde(default)]
        routing_mark: Option<u32>,
        #[serde(default)]
        domain_strategy: Option<DomainStrategy>,
    },
    Block {
        #[serde(default)]
        mode: BlockMode,
    },
    Socks {
        server: String,
        server_port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<SecretString>,
    },
    Http {
        server: String,
        server_port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<SecretString>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    Vless {
        server: String,
        server_port: u16,
        uuid: SecretString,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default)]
        encryption: Option<SecretString>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Vmess {
        server: String,
        server_port: u16,
        uuid: SecretString,
        #[serde(default)]
        security: Option<String>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Trojan {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
    },
    Shadowsocks {
        server: String,
        server_port: u16,
        method: String,
        password: SecretString,
    },
    ShadowTls {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        version: Option<u8>,
    },
    Ssh {
        server: String,
        server_port: u16,
        user: String,
        #[serde(default)]
        password: Option<SecretString>,
        #[serde(default)]
        private_key: Option<SecretString>,
        #[serde(default)]
        client_version: Option<String>,
    },
    Hysteria2 {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        up_mbps: Option<u64>,
        #[serde(default)]
        down_mbps: Option<u64>,
        #[serde(default)]
        obfs: Option<Hysteria2ObfsConfig>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    Tuic {
        server: String,
        server_port: u16,
        uuid: SecretString,
        password: SecretString,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    AnyTls {
        server: String,
        server_port: u16,
        password: SecretString,
        #[serde(default)]
        tls: Option<TlsClientConfig>,
    },
    WireGuard {
        server: String,
        server_port: u16,
        private_key: SecretString,
        peer_public_key: String,
        #[serde(default)]
        pre_shared_key: Option<SecretString>,
        #[serde(default)]
        local_address: Vec<IpNet>,
        #[serde(default)]
        mtu: Option<u16>,
    },
    Selector {
        outbounds: Vec<String>,
        #[serde(default)]
        default: Option<String>,
    },
    UrlTest {
        outbounds: Vec<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        interval_secs: Option<u64>,
        #[serde(default)]
        tolerance_ms: Option<u64>,
    },
    Fallback {
        outbounds: Vec<String>,
    },
    LoadBalance {
        outbounds: Vec<String>,
        #[serde(default)]
        strategy: Option<String>,
    },
}

/// Server-side TLS / REALITY settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub certificate_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub reality: Option<RealityServerConfig>,
}

/// Server-side REALITY configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub handshake_server: String,
    #[serde(default = "default_https_port")]
    pub handshake_port: u16,
    pub private_key: SecretString,
    #[serde(default)]
    pub short_ids: Vec<SecretString>,
    #[serde(default)]
    pub server_names: Vec<String>,
}

/// Client-side TLS / ECH / REALITY settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClientConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub ech: bool,
    #[serde(default)]
    pub reality: Option<RealityClientConfig>,
}

/// Client-side REALITY configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityClientConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub public_key: String,
    #[serde(default)]
    pub short_id: Option<SecretString>,
}

/// Pluggable transport configuration (XHTTP, WS, HTTPUpgrade, gRPC).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TransportConfig {
    Xhttp {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        mode: Option<String>,
    },
    Ws {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        early_data_header: Option<String>,
        #[serde(default)]
        max_early_data: Option<usize>,
    },
    HttpUpgrade {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        host: Option<String>,
    },
    Grpc {
        #[serde(default)]
        service_name: Option<String>,
    },
}

/// Pre-match or terminal routing action (`sing-box` 1.11+ / Mihomo style).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleAction {
    /// Route traffic to `outbound` (default).
    #[default]
    Route,
    /// Reject connection immediately (TCP RST / error).
    Reject,
    /// Silently drop connection.
    RejectDrop,
    /// Force protocol sniffing before continuing.
    Sniff,
    /// Force DNS resolution before continuing.
    Resolve,
}

/// Routing table configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,

    #[serde(default)]
    pub sub_rules: std::collections::BTreeMap<String, Vec<RouteRuleConfig>>,

    #[serde(default)]
    pub rule_sets: Vec<RuleSetConfig>,

    #[serde(default, rename = "final")]
    pub final_outbound: Option<String>,

    #[serde(default)]
    pub auto_detect_interface: bool,
}

/// Individual routing rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRuleConfig {
    #[serde(default)]
    pub inbound: Vec<String>,
    #[serde(default)]
    pub network: Vec<String>,
    #[serde(default)]
    pub protocol: Vec<String>,
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub ip_cidr: Vec<IpNet>,
    #[serde(default)]
    pub source_ip_cidr: Vec<IpNet>,
    #[serde(default)]
    pub port: Vec<u16>,
    #[serde(default)]
    pub source_port: Vec<u16>,
    #[serde(default)]
    pub port_range: Vec<String>,
    #[serde(default)]
    pub user: Vec<String>,
    #[serde(default)]
    pub process_name: Vec<String>,
    #[serde(default)]
    pub process_uid: Vec<u32>,
    #[serde(default)]
    pub wifi_ssid: Vec<String>,
    #[serde(default)]
    pub wifi_bssid: Vec<String>,
    #[serde(default)]
    pub rule_set: Vec<String>,
    #[serde(default)]
    pub action: RuleAction,
    #[serde(default)]
    pub sub_rule: Option<String>,
    #[serde(default)]
    pub outbound: String,
}

/// External or memory-mapped `.zrs` rule-set definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetConfig {
    pub tag: String,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub update_interval_secs: Option<u64>,
}

/// Control plane & observability API configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    #[serde(default)]
    pub grpc_listen: Option<String>,
    #[serde(default)]
    pub rest_listen: Option<String>,
    #[serde(default)]
    pub secret: Option<SecretString>,
    #[serde(default)]
    pub metrics_listen: Option<String>,
}

/// Experimental high-performance runtime options and connection guardrails.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentalConfig {
    #[serde(default)]
    pub io_uring: bool,
    #[serde(default)]
    pub ktls: bool,
    #[serde(default = "default_true")]
    pub splice: bool,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub max_connections_per_user: Option<usize>,
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_half_close_timeout_secs")]
    pub half_close_timeout_secs: u64,
}

impl Default for ExperimentalConfig {
    fn default() -> Self {
        Self {
            io_uring: false,
            ktls: false,
            splice: true,
            max_connections: None,
            max_connections_per_user: None,
            handshake_timeout_secs: default_handshake_timeout_secs(),
            idle_timeout_secs: default_idle_timeout_secs(),
            half_close_timeout_secs: default_half_close_timeout_secs(),
        }
    }
}

const fn default_log_level() -> LogLevel {
    LogLevel::Info
}

const fn default_true() -> bool {
    true
}

const fn default_dns_cache_capacity() -> usize {
    4096
}

fn default_listen_addr() -> String {
    "127.0.0.1".to_owned()
}

const fn default_https_port() -> u16 {
    443
}

const fn default_handshake_timeout_secs() -> u64 {
    10
}

const fn default_idle_timeout_secs() -> u64 {
    300
}

const fn default_half_close_timeout_secs() -> u64 {
    15
}
