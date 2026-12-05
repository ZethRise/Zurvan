//! Ecosystem compatibility importers translating `sing-box` JSON and `Xray-core` JSON
//! configurations into canonical Zurvan [`Config`] documents with migration warnings.

use serde_json::Value;

use crate::error::{ConfigError, ValidationIssue};
use crate::schema::{
    BlockMode, Config, InboundConfig, InboundSettings, OutboundConfig, OutboundSettings,
    RealityClientConfig, RouteConfig, RouteRuleConfig, TlsClientConfig, TransportConfig,
};
use crate::secret::SecretString;

/// Source format selector for compatibility conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatSource {
    Auto,
    SingBox,
    XrayCore,
}

/// Result of importing a third-party configuration into Zurvan's canonical schema.
#[derive(Debug, Clone)]
pub struct ConversionResult {
    pub config: Config,
    pub detected_source: CompatSource,
    pub warnings: Vec<String>,
}

fn compat_err(msg: impl Into<String>) -> ConfigError {
    ConfigError::Validation(vec![ValidationIssue {
        field: "compat".to_owned(),
        message: msg.into(),
    }])
}

/// Convert an Xray-core or sing-box JSON configuration into canonical Zurvan [`Config`].
pub fn convert_compat_json(
    input: &str,
    source: CompatSource,
) -> Result<ConversionResult, ConfigError> {
    let root: Value = serde_json::from_str(input).map_err(|e| ConfigError::Parse {
        format: crate::loader::ConfigFormat::Json,
        line: Some(e.line()),
        column: Some(e.column()),
        message: e.to_string(),
    })?;

    let detected = match source {
        CompatSource::Auto => detect_source(&root),
        explicit => explicit,
    };

    match detected {
        CompatSource::SingBox => convert_sing_box(&root),
        CompatSource::XrayCore | CompatSource::Auto => convert_xray(&root),
    }
}

fn detect_source(root: &Value) -> CompatSource {
    // Xray uses `routing`, `inbounds[].protocol`, `outbounds[].protocol`.
    if root.get("routing").is_some() {
        return CompatSource::XrayCore;
    }
    if let Some(arr) = root.get("outbounds").and_then(Value::as_array)
        && arr.iter().any(|o| o.get("protocol").is_some())
    {
        return CompatSource::XrayCore;
    }
    CompatSource::SingBox
}

#[allow(clippy::too_many_lines)]
fn convert_sing_box(root: &Value) -> Result<ConversionResult, ConfigError> {
    let mut cfg = Config::default();
    let mut warnings = Vec::new();

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for (idx, item) in inbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("in-{idx}"), str::to_owned);
            let listen = item
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1")
                .to_owned();
            let listen_port = item.get("listen_port").and_then(Value::as_u64).unwrap_or(0) as u16;
            let sniff = item.get("sniff").and_then(Value::as_bool).unwrap_or(false);
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            let settings = match kind {
                "mixed" => InboundSettings::Mixed { users: Vec::new() },
                "socks" => InboundSettings::Socks { users: Vec::new() },
                "http" => InboundSettings::Http { users: Vec::new() },
                "tproxy" => InboundSettings::Tproxy { network: None },
                "redirect" => InboundSettings::Redirect,
                "tun" => InboundSettings::Tun {
                    interface_name: item
                        .get("interface_name")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    inet4_address: None,
                    inet6_address: None,
                    mtu: item.get("mtu").and_then(Value::as_u64).map(|v| v as u16),
                    auto_route: item
                        .get("auto_route")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    strict_route: item
                        .get("strict_route")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                },
                other => {
                    warnings.push(format!(
                        "sing-box inbound '{tag}' type '{other}' not directly mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.inbounds.push(InboundConfig {
                tag,
                listen,
                listen_port,
                sniff,
                sniff_override_destination: false,
                settings,
            });
        }
    }

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for (idx, item) in outbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("out-{idx}"), str::to_owned);
            let detour = item
                .get("detour")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            let settings = match kind {
                "direct" => OutboundSettings::Direct {
                    bind_interface: None,
                    routing_mark: None,
                    domain_strategy: None,
                },
                "block" => OutboundSettings::Block {
                    mode: BlockMode::Silent,
                },
                "vless" => OutboundSettings::Vless {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    uuid: SecretString::new(str_field(item, "uuid")?),
                    flow: item.get("flow").and_then(Value::as_str).map(str::to_owned),
                    encryption: None,
                    tls: parse_sb_tls(item.get("tls")),
                    transport: None,
                },
                "trojan" => OutboundSettings::Trojan {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    password: SecretString::new(str_field(item, "password")?),
                    tls: parse_sb_tls(item.get("tls")),
                    transport: None,
                },
                "shadowsocks" => OutboundSettings::Shadowsocks {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    method: str_field(item, "method")?,
                    password: SecretString::new(str_field(item, "password")?),
                },
                "hysteria2" => OutboundSettings::Hysteria2 {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    password: SecretString::new(str_field(item, "password")?),
                    up_mbps: item.get("up_mbps").and_then(Value::as_u64),
                    down_mbps: item.get("down_mbps").and_then(Value::as_u64),
                    obfs: None,
                    tls: parse_sb_tls(item.get("tls")),
                },
                "tuic" => OutboundSettings::Tuic {
                    server: str_field(item, "server")?,
                    server_port: port_field(item, "server_port")?,
                    uuid: SecretString::new(str_field(item, "uuid")?),
                    password: SecretString::new(str_field(item, "password")?),
                    congestion_control: item
                        .get("congestion_control")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    tls: parse_sb_tls(item.get("tls")),
                },
                "selector" => OutboundSettings::Selector {
                    outbounds: str_vec_field(item, "outbounds"),
                    default: item
                        .get("default")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                },
                "urltest" => OutboundSettings::UrlTest {
                    outbounds: str_vec_field(item, "outbounds"),
                    url: item.get("url").and_then(Value::as_str).map(str::to_owned),
                    interval_secs: None,
                    tolerance_ms: item.get("tolerance").and_then(Value::as_u64),
                },
                other => {
                    warnings.push(format!(
                        "sing-box outbound '{tag}' type '{other}' not mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.outbounds.push(OutboundConfig {
                tag,
                detour,
                settings,
            });
        }
    }

    if let Some(route) = root.get("route") {
        cfg.route = RouteConfig {
            final_outbound: route
                .get("final")
                .and_then(Value::as_str)
                .map(str::to_owned),
            auto_detect_interface: route
                .get("auto_detect_interface")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            rules: parse_sb_rules(route.get("rules")),
            ..RouteConfig::default()
        };
    }

    Ok(ConversionResult {
        config: cfg,
        detected_source: CompatSource::SingBox,
        warnings,
    })
}

#[allow(clippy::too_many_lines)]
fn convert_xray(root: &Value) -> Result<ConversionResult, ConfigError> {
    let mut cfg = Config::default();
    let mut warnings = Vec::new();

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for (idx, item) in inbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("in-{idx}"), str::to_owned);
            let listen = item
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1")
                .to_owned();
            let listen_port = item.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
            let sniff = item
                .get("sniffing")
                .and_then(|s| s.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let proto = item.get("protocol").and_then(Value::as_str).unwrap_or("");
            let settings = match proto {
                "socks" => InboundSettings::Socks { users: Vec::new() },
                "http" => InboundSettings::Http { users: Vec::new() },
                "dokodemo-door" => InboundSettings::Tproxy { network: None },
                other => {
                    warnings.push(format!(
                        "Xray inbound '{tag}' protocol '{other}' not directly mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.inbounds.push(InboundConfig {
                tag,
                listen,
                listen_port,
                sniff,
                sniff_override_destination: false,
                settings,
            });
        }
    }

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for (idx, item) in outbounds.iter().enumerate() {
            let tag = item
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("out-{idx}"), str::to_owned);
            let proto = item.get("protocol").and_then(Value::as_str).unwrap_or("");
            let settings = match proto {
                "freedom" => OutboundSettings::Direct {
                    bind_interface: None,
                    routing_mark: None,
                    domain_strategy: None,
                },
                "blackhole" => OutboundSettings::Block {
                    mode: BlockMode::Silent,
                },
                "vless" => {
                    let vnext = item.pointer("/settings/vnext/0").ok_or_else(|| {
                        compat_err(format!("Xray VLESS '{tag}' missing settings.vnext[0]"))
                    })?;
                    let user = vnext.pointer("/users/0").ok_or_else(|| {
                        compat_err(format!("Xray VLESS '{tag}' missing users[0]"))
                    })?;
                    let stream = item.get("streamSettings");
                    OutboundSettings::Vless {
                        server: str_field(vnext, "address")?,
                        server_port: port_field(vnext, "port")?,
                        uuid: SecretString::new(str_field(user, "id")?),
                        flow: user
                            .get("flow")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        encryption: user
                            .get("encryption")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty() && *s != "none")
                            .map(SecretString::new),
                        tls: parse_xray_tls(stream),
                        transport: parse_xray_transport(stream),
                    }
                }
                "trojan" => {
                    let srv = item.pointer("/settings/servers/0").ok_or_else(|| {
                        compat_err(format!("Xray Trojan '{tag}' missing settings.servers[0]"))
                    })?;
                    OutboundSettings::Trojan {
                        server: str_field(srv, "address")?,
                        server_port: port_field(srv, "port")?,
                        password: SecretString::new(str_field(srv, "password")?),
                        tls: parse_xray_tls(item.get("streamSettings")),
                        transport: parse_xray_transport(item.get("streamSettings")),
                    }
                }
                "shadowsocks" => {
                    let srv = item.pointer("/settings/servers/0").ok_or_else(|| {
                        compat_err(format!("Xray SS '{tag}' missing settings.servers[0]"))
                    })?;
                    OutboundSettings::Shadowsocks {
                        server: str_field(srv, "address")?,
                        server_port: port_field(srv, "port")?,
                        method: str_field(srv, "method")?,
                        password: SecretString::new(str_field(srv, "password")?),
                    }
                }
                other => {
                    warnings.push(format!(
                        "Xray outbound '{tag}' protocol '{other}' not mapped; skipped"
                    ));
                    continue;
                }
            };
            cfg.outbounds.push(OutboundConfig {
                tag,
                detour: item
                    .pointer("/proxySettings/tag")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                settings,
            });
        }
    }

    if let Some(rules) = root.pointer("/routing/rules").and_then(Value::as_array) {
        for r in rules {
            let Some(outbound) = r.get("outboundTag").and_then(Value::as_str) else {
                continue;
            };
            let mut domain_suffix = Vec::new();
            let mut domain = Vec::new();
            for d in str_vec_field(r, "domain") {
                if let Some(sfx) = d.strip_prefix("domain:") {
                    domain_suffix.push(format!(".{sfx}"));
                } else if let Some(full) = d.strip_prefix("full:") {
                    domain.push(full.to_owned());
                } else {
                    domain_suffix.push(d);
                }
            }
            cfg.route.rules.push(RouteRuleConfig {
                inbound: str_vec_field(r, "inboundTag"),
                protocol: str_vec_field(r, "protocol"),
                domain,
                domain_suffix,
                ip_cidr: str_vec_field(r, "ip")
                    .into_iter()
                    .filter_map(|s| s.parse().ok())
                    .collect(),
                outbound: outbound.to_owned(),
                ..RouteRuleConfig::default()
            });
        }
    }
    if cfg.route.final_outbound.is_none()
        && let Some(first_out) = cfg.outbounds.first()
    {
        cfg.route.final_outbound = Some(first_out.tag.clone());
    }

    Ok(ConversionResult {
        config: cfg,
        detected_source: CompatSource::XrayCore,
        warnings,
    })
}

fn parse_sb_tls(val: Option<&Value>) -> Option<TlsClientConfig> {
    let v = val?;
    if !v.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }
    let reality = v.get("reality").and_then(|r| {
        if r.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
            Some(RealityClientConfig {
                enabled: true,
                public_key: r
                    .get("public_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                short_id: r
                    .get("short_id")
                    .and_then(Value::as_str)
                    .map(SecretString::new),
            })
        } else {
            None
        }
    });
    Some(TlsClientConfig {
        enabled: true,
        server_name: v
            .get("server_name")
            .and_then(Value::as_str)
            .map(str::to_owned),
        alpn: str_vec_field(v, "alpn"),
        fingerprint: v
            .pointer("/utls/fingerprint")
            .and_then(Value::as_str)
            .map(str::to_owned),
        insecure: v.get("insecure").and_then(Value::as_bool).unwrap_or(false),
        ech: v
            .pointer("/ech/enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        reality,
    })
}

fn parse_xray_tls(stream: Option<&Value>) -> Option<TlsClientConfig> {
    let s = stream?;
    let security = s.get("security").and_then(Value::as_str)?;
    match security {
        "tls" => {
            let t = s.get("tlsSettings");
            Some(TlsClientConfig {
                enabled: true,
                server_name: t
                    .and_then(|v| v.get("serverName"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                alpn: t.map_or_else(Vec::new, |v| str_vec_field(v, "alpn")),
                fingerprint: t
                    .and_then(|v| v.get("fingerprint"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                insecure: t
                    .and_then(|v| v.get("allowInsecure"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ech: false,
                reality: None,
            })
        }
        "reality" => {
            let r = s.get("realitySettings");
            Some(TlsClientConfig {
                enabled: true,
                server_name: r
                    .and_then(|v| v.get("serverName"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                alpn: Vec::new(),
                fingerprint: r
                    .and_then(|v| v.get("fingerprint"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                insecure: false,
                ech: false,
                reality: Some(RealityClientConfig {
                    enabled: true,
                    public_key: r
                        .and_then(|v| v.get("publicKey"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    short_id: r
                        .and_then(|v| v.get("shortId"))
                        .and_then(Value::as_str)
                        .filter(|sid| !sid.is_empty())
                        .map(SecretString::new),
                }),
            })
        }
        _ => None,
    }
}

fn parse_xray_transport(stream: Option<&Value>) -> Option<TransportConfig> {
    let s = stream?;
    match s.get("network").and_then(Value::as_str) {
        Some("xhttp" | "splithttp") => {
            let x = s
                .get("xhttpSettings")
                .or_else(|| s.get("splithttpSettings"));
            Some(TransportConfig::Xhttp {
                path: x
                    .and_then(|v| v.get("path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                host: x
                    .and_then(|v| v.get("host"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                mode: x
                    .and_then(|v| v.get("mode"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        Some("ws") => {
            let w = s.get("wsSettings");
            Some(TransportConfig::Ws {
                path: w
                    .and_then(|v| v.get("path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                early_data_header: None,
                max_early_data: None,
            })
        }
        Some("grpc") => {
            let g = s.get("grpcSettings");
            Some(TransportConfig::Grpc {
                service_name: g
                    .and_then(|v| v.get("serviceName"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        _ => None,
    }
}

fn parse_sb_rules(rules: Option<&Value>) -> Vec<RouteRuleConfig> {
    let Some(arr) = rules.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in arr {
        let Some(outbound) = r.get("outbound").and_then(Value::as_str) else {
            continue;
        };
        out.push(RouteRuleConfig {
            inbound: str_vec_field(r, "inbound"),
            protocol: str_vec_field(r, "protocol"),
            network: str_vec_field(r, "network"),
            domain: str_vec_field(r, "domain"),
            domain_suffix: str_vec_field(r, "domain_suffix"),
            domain_keyword: str_vec_field(r, "domain_keyword"),
            ip_cidr: str_vec_field(r, "ip_cidr")
                .into_iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
            rule_set: str_vec_field(r, "rule_set"),
            outbound: outbound.to_owned(),
            ..RouteRuleConfig::default()
        });
    }
    out
}

fn str_field(v: &Value, key: &str) -> Result<String, ConfigError> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| compat_err(format!("missing string field '{key}'")))
}

fn port_field(v: &Value, key: &str) -> Result<u16, ConfigError> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| compat_err(format!("missing or invalid port field '{key}'")))
}

fn str_vec_field(v: &Value, key: &str) -> Vec<String> {
    match v.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}
