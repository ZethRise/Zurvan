use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};

use crate::error::{ConfigError, ValidationIssue};
use crate::schema::{
    DnsTunnelProtocol, Hysteria2ObfsConfig, OutboundConfig, OutboundSettings, RealityClientConfig,
    TlsClientConfig, TransportConfig,
};
use crate::secret::SecretString;

fn uri_err(msg: impl Into<String>) -> ConfigError {
    ConfigError::Validation(vec![ValidationIssue {
        field: "share_uri".to_owned(),
        message: msg.into(),
    }])
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_ascii_lowercase(), percent_decode(v));
        } else {
            map.insert(pair.to_ascii_lowercase(), String::new());
        }
    }
    map
}

fn split_host_port(authority: &str) -> Result<(String, u16), ConfigError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| uri_err("invalid IPv6 host:port"))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| uri_err(format!("invalid port '{port_part}'")))?;
        return Ok((host.to_owned(), port));
    }
    let (host, port_part) = authority
        .rsplit_once(':')
        .ok_or_else(|| uri_err("missing :port in URI authority"))?;
    let port: u16 = port_part
        .parse()
        .map_err(|_| uri_err(format!("invalid port '{port_part}'")))?;
    Ok((host.to_owned(), port))
}

fn decode_b64_flex(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .ok()?;
    String::from_utf8(decoded).ok()
}

#[allow(clippy::too_many_lines)]
pub fn parse_share_uri(uri: &str) -> Result<OutboundConfig, ConfigError> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| uri_err("missing scheme:// separator"))?;
    let scheme_lc = scheme.to_ascii_lowercase();

    if scheme_lc == "vmess" {
        return parse_vmess_uri(rest);
    }
    if scheme_lc == "dnst" {
        return parse_dnst_uri(rest);
    }
    if matches!(scheme_lc.as_str(), "tailscale" | "ts" | "tc") {
        return Ok(parse_tailscale_uri(rest));
    }

    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (
            a,
            Some(percent_decode(b).replace(['\r', '\n'], "").trim().to_owned()),
        ),
        None => (rest, None),
    };
    let (authority_part, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let authority_clean = authority_part.trim_end_matches('/');
    let params = parse_query(query_str);

    let (userinfo_raw, host_port) = authority_clean
        .rsplit_once('@')
        .ok_or_else(|| uri_err("missing userinfo@host:port"))?;
    let (server, server_port) = match split_host_port(host_port) {
        Ok(pair) => pair,
        Err(_) if scheme_lc == "ssh" && !host_port.is_empty() => {
            let host = host_port
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host_port);
            (host.to_owned(), 22)
        }
        Err(err) => return Err(err),
    };
    let tag = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{scheme_lc}-{server}-{server_port}"));

    let build_tls = |default_enabled: bool| -> Option<TlsClientConfig> {
        let security = params.get("security").map(String::as_str);
        let enabled = match security {
            Some("none") => false,
            Some("tls" | "reality") => true,
            _ => default_enabled || params.contains_key("sni") || params.contains_key("pbk"),
        };
        if !enabled {
            return None;
        }
        let reality = params.get("pbk").map(|pbk| RealityClientConfig {
            enabled: true,
            public_key: pbk.clone(),
            short_id: params
                .get("sid")
                .filter(|s| !s.is_empty())
                .map(|s| SecretString::new(s.clone())),
        });
        let alpn = params
            .get("alpn")
            .map(|a| a.split(',').map(|s| s.trim().to_owned()).collect())
            .unwrap_or_default();
        Some(TlsClientConfig {
            enabled: true,
            server_name: params.get("sni").cloned(),
            alpn,
            fingerprint: params.get("fp").cloned(),
            insecure: params
                .get("insecure")
                .is_some_and(|v| v == "1" || v == "true"),
            ech: params.get("ech").is_some_and(|v| v == "1" || v == "true"),
            reality,
        })
    };

    let build_transport = || -> Option<TransportConfig> {
        match params.get("type").map(String::as_str) {
            Some("xhttp" | "splithttp") => {
                let extra_val = params
                    .get("extra")
                    .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
                let (sc_max, xmux, dl) =
                    crate::compat::parse_xhttp_extra_value(extra_val.as_ref());
                Some(TransportConfig::Xhttp {
                    path: params.get("path").cloned(),
                    host: params.get("host").cloned(),
                    mode: params.get("mode").cloned(),
                    sc_max_each_post_bytes: sc_max,
                    xmux,
                    download_settings: dl.map(Box::new),
                })
            }
            Some("ws") => Some(TransportConfig::Ws {
                path: params.get("path").cloned(),
                host: params.get("host").cloned(),
                early_data_header: params.get("edh").cloned(),
                max_early_data: params.get("ed").and_then(|v| v.parse().ok()),
            }),
            Some("httpupgrade") => Some(TransportConfig::HttpUpgrade {
                path: params.get("path").cloned(),
                host: params.get("host").cloned(),
            }),
            Some("grpc") => Some(TransportConfig::Grpc {
                service_name: params
                    .get("serviceName")
                    .or_else(|| params.get("servicename"))
                    .cloned(),
            }),
            Some("http") => Some(TransportConfig::TcpHttp {
                path: params.get("path").cloned(),
                host: params.get("host").cloned(),
            }),
            Some("tcp" | "raw") | None
                if params
                    .get("headertype")
                    .is_some_and(|v| v.eq_ignore_ascii_case("http")) =>
            {
                Some(TransportConfig::TcpHttp {
                    path: params.get("path").cloned(),
                    host: params.get("host").cloned(),
                })
            }
            _ => None,
        }
    };

    let settings = match scheme_lc.as_str() {
        "vless" => OutboundSettings::Vless {
            server,
            server_port,
            uuid: SecretString::new(percent_decode(userinfo_raw)),
            flow: params.get("flow").filter(|s| !s.is_empty()).cloned(),
            encryption: params
                .get("encryption")
                .filter(|s| !s.is_empty() && *s != "none")
                .map(|s| SecretString::new(s.clone())),
            tls: build_tls(false),
            transport: build_transport(),
        },
        "hy2" | "hysteria2" => {
            let obfs = params
                .get("obfs")
                .filter(|s| !s.is_empty() && *s != "none")
                .map(|kind| Hysteria2ObfsConfig {
                    kind: kind.clone(),
                    password: SecretString::new(
                        params.get("obfs-password").cloned().unwrap_or_default(),
                    ),
                });
            OutboundSettings::Hysteria2 {
                server,
                server_port,
                password: SecretString::new(percent_decode(userinfo_raw)),
                up_mbps: params.get("upmbps").and_then(|v| v.parse().ok()),
                down_mbps: params.get("downmbps").and_then(|v| v.parse().ok()),
                obfs,
                ports: params
                    .get("mport")
                    .or_else(|| params.get("ports"))
                    .filter(|s| !s.is_empty())
                    .cloned(),
                hop_interval: params
                    .get("hop_interval")
                    .or_else(|| params.get("hop-interval"))
                    .and_then(|v| v.parse().ok()),
                tls: build_tls(true),
            }
        }
        "tuic" => {
            let decoded = percent_decode(userinfo_raw);
            let (uuid, password) = decoded
                .split_once(':')
                .ok_or_else(|| uri_err("tuic:// userinfo must be uuid:password"))?;
            OutboundSettings::Tuic {
                server,
                server_port,
                uuid: SecretString::new(uuid),
                password: SecretString::new(password),
                congestion_control: params.get("congestion_control").cloned(),
                tls: build_tls(true),
            }
        }
        "ss" => {
            let decoded_user = if userinfo_raw.contains(':') {
                percent_decode(userinfo_raw)
            } else {
                decode_b64_flex(userinfo_raw)
                    .ok_or_else(|| uri_err("invalid base64 userinfo in ss:// URI"))?
            };
            let (method, password) = decoded_user
                .split_once(':')
                .ok_or_else(|| uri_err("ss:// userinfo must decode to method:password"))?;
            OutboundSettings::Shadowsocks {
                server,
                server_port,
                method: method.to_owned(),
                password: SecretString::new(password),
            }
        }
        "trojan" => OutboundSettings::Trojan {
            server,
            server_port,
            password: SecretString::new(percent_decode(userinfo_raw)),
            tls: build_tls(true),
            transport: build_transport(),
        },
        "anytls" => OutboundSettings::AnyTls {
            server,
            server_port,
            password: SecretString::new(percent_decode(userinfo_raw)),
            tls: build_tls(true),
        },
        "socks" | "socks5" => {
            let decoded = percent_decode(userinfo_raw);
            let (u, p) = match decoded.split_once(':') {
                Some((user, pass)) => (Some(user.to_owned()), Some(SecretString::new(pass))),
                None if !decoded.is_empty() => (Some(decoded), None),
                None => (None, None),
            };
            OutboundSettings::Socks {
                server,
                server_port,
                username: u,
                password: p,
            }
        }
        "http" | "https" => {
            let decoded = percent_decode(userinfo_raw);
            let (u, p) = match decoded.split_once(':') {
                Some((user, pass)) => (Some(user.to_owned()), Some(SecretString::new(pass))),
                None if !decoded.is_empty() => (Some(decoded), None),
                None => (None, None),
            };
            OutboundSettings::Http {
                server,
                server_port,
                username: u,
                password: p,
                tls: if scheme_lc == "https" {
                    Some(TlsClientConfig {
                        enabled: true,
                        server_name: None,
                        alpn: Vec::new(),
                        fingerprint: None,
                        insecure: false,
                        ech: false,
                        reality: None,
                    })
                } else {
                    None
                },
            }
        }
        "ssh" => {
            let decoded = percent_decode(userinfo_raw);
            let (user, password) = match decoded.split_once(':') {
                Some((u, p)) => (
                    u.to_owned(),
                    if p.is_empty() {
                        None
                    } else {
                        Some(SecretString::new(p))
                    },
                ),
                None => (decoded, None),
            };
            if user.trim().is_empty() {
                return Err(uri_err("ssh:// missing username"));
            }
            let password = password.or_else(|| {
                params
                    .get("password")
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .map(SecretString::new)
            });
            let private_key = params
                .get("pk")
                .or_else(|| params.get("private_key"))
                .filter(|s| !s.is_empty())
                .map(|raw| {
                    if raw.contains("BEGIN ") {
                        SecretString::new(raw.clone())
                    } else {
                        SecretString::new(decode_b64_flex(raw).unwrap_or_else(|| raw.clone()))
                    }
                });
            let private_key_path = params
                .get("pk_path")
                .or_else(|| params.get("private_key_path"))
                .filter(|s| !s.is_empty())
                .cloned();
            let private_key_passphrase = params
                .get("passphrase")
                .or_else(|| params.get("private_key_passphrase"))
                .filter(|s| !s.is_empty())
                .cloned()
                .map(SecretString::new);
            let host_key = params
                .get("host_key")
                .or_else(|| params.get("hk"))
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let host_key_algorithms = params
                .get("host_key_algorithms")
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let client_version = params
                .get("client_version")
                .filter(|s| !s.is_empty())
                .cloned();
            let keepalive_interval_secs = params
                .get("keepalive")
                .or_else(|| params.get("keepalive_interval_secs"))
                .and_then(|v| v.parse().ok());
            let keepalive_max = params.get("keepalive_max").and_then(|v| v.parse().ok());
            OutboundSettings::Ssh {
                server,
                server_port,
                user,
                password,
                private_key,
                private_key_path,
                private_key_passphrase,
                host_key,
                host_key_algorithms,
                client_version,
                keepalive_interval_secs,
                keepalive_max,
            }
        }
        other => return Err(uri_err(format!("unsupported share URI scheme '{other}'"))),
    };

    Ok(OutboundConfig {
        tag,
        detour: None,
        sockopt: None,
        finalmask: None,
        settings,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_vmess_uri(b64_payload: &str) -> Result<OutboundConfig, ConfigError> {
    let json_str = decode_b64_flex(b64_payload)
        .ok_or_else(|| uri_err("vmess:// payload is not valid Base64 UTF-8"))?;
    let v: serde_json::Value = serde_json::from_str(&json_str)
        .map_err(|e| uri_err(format!("vmess:// payload is not valid JSON: {e}")))?;
    let server = v
        .get("add")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| uri_err("vmess:// missing 'add' host"))?
        .to_owned();
    let server_port = match v.get("port") {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(|| uri_err("vmess:// invalid numeric 'port'"))?,
        Some(serde_json::Value::String(s)) => s
            .parse::<u16>()
            .map_err(|_| uri_err(format!("vmess:// invalid string port '{s}'")))?,
        _ => return Err(uri_err("vmess:// missing 'port'")),
    };
    let uuid = v
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| uri_err("vmess:// missing 'id' UUID"))?
        .to_owned();
    let security = v
        .get("scy")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let tag = v
        .get("ps")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("vmess-{server}-{server_port}"), str::to_owned);

    let tls_enabled = v
        .get("tls")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("tls"));
    let sni = v
        .get("sni")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            v.get("host")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_owned);
    let insecure = ["allowInsecure", "allow_insecure", "insecure", "skip-cert-verify"]
        .iter()
        .find_map(|k| v.get(*k))
        .is_some_and(|val| match val {
            serde_json::Value::Bool(b) => *b,
            serde_json::Value::Number(n) => n.as_u64() == Some(1),
            serde_json::Value::String(s) => {
                let s = s.trim();
                s == "1" || s.eq_ignore_ascii_case("true")
            }
            _ => false,
        });
    let tls = tls_enabled.then_some(TlsClientConfig {
        enabled: true,
        server_name: sni,
        alpn: v
            .get("alpn")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|a| a.split(',').map(|x| x.trim().to_owned()).collect())
            .unwrap_or_default(),
        fingerprint: v
            .get("fp")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        insecure,
        ech: false,
        reality: None,
    });

    let net = v
        .get("net")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("tcp");
    let path = v
        .get("path")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let host = v
        .get("host")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let header_type = v
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("none");
    let transport = match net {
        "ws" => Some(TransportConfig::Ws {
            path,
            host,
            early_data_header: None,
            max_early_data: None,
        }),
        "httpupgrade" => Some(TransportConfig::HttpUpgrade { path, host }),
        "grpc" => Some(TransportConfig::Grpc { service_name: path }),
        "xhttp" | "splithttp" => Some(TransportConfig::Xhttp {
            path,
            host,
            mode: None,
            sc_max_each_post_bytes: None,
            xmux: None,
            download_settings: None,
        }),
        "http" => Some(TransportConfig::TcpHttp { path, host }),
        "tcp" | "raw" if header_type.eq_ignore_ascii_case("http") => {
            Some(TransportConfig::TcpHttp { path, host })
        }
        _ => None,
    };

    Ok(OutboundConfig {
        tag,
        detour: None,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::Vmess {
            server,
            server_port,
            uuid: SecretString::new(uuid),
            security,
            tls,
            transport,
        },
    })
}

#[allow(clippy::too_many_lines)]
pub fn to_share_uri(outbound: &OutboundConfig) -> Result<String, ConfigError> {
    match &outbound.settings {
        OutboundSettings::Vless {
            server,
            server_port,
            uuid,
            flow,
            tls,
            ..
        } => {
            let mut q = Vec::new();
            if let Some(f) = flow {
                q.push(format!("flow={f}"));
            }
            if let Some(t) = tls {
                if let Some(r) = &t.reality {
                    q.push("security=reality".to_owned());
                    q.push(format!("pbk={}", r.public_key));
                    if let Some(sid) = &r.short_id {
                        q.push(format!("sid={}", sid.expose()));
                    }
                } else if t.enabled {
                    q.push("security=tls".to_owned());
                }
                if let Some(sni) = &t.server_name {
                    q.push(format!("sni={sni}"));
                }
                if let Some(fp) = &t.fingerprint {
                    q.push(format!("fp={fp}"));
                }
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Ok(format!(
                "vless://{}@{server}:{server_port}{qs}#{}",
                uuid.expose(),
                outbound.tag
            ))
        }
        OutboundSettings::Tailscale {
            control_url,
            auth_key,
            hostname,
            state_dir,
            ephemeral,
            exit_node,
            exit_node_allow_lan_access,
            accept_routes,
            derp_url,
            derp_only,
            ..
        } => {
            let raw_url = control_url
                .as_deref()
                .unwrap_or("https://controlplane.tailscale.com");
            let (scheme_override, host_part) = if let Some(h) = raw_url.strip_prefix("http://") {
                (Some("http"), h.trim_end_matches('/'))
            } else {
                (
                    None,
                    raw_url
                        .strip_prefix("https://")
                        .unwrap_or(raw_url)
                        .trim_end_matches('/'),
                )
            };
            let mut q = Vec::new();
            if let Some(s) = scheme_override {
                q.push(format!("scheme={s}"));
            }
            if let Some(en) = exit_node {
                q.push(format!("exit_node={en}"));
            }
            if let Some(hn) = hostname {
                q.push(format!("hostname={hn}"));
            }
            if let Some(sd) = state_dir {
                q.push(format!("state_dir={}", sd.display()));
            }
            if *ephemeral {
                q.push("ephemeral=1".to_owned());
            }
            if *exit_node_allow_lan_access {
                q.push("exit_node_allow_lan_access=1".to_owned());
            }
            if *accept_routes {
                q.push("accept_routes=1".to_owned());
            }
            if let Some(du) = derp_url {
                q.push(format!("derp_url={du}"));
            }
            if *derp_only {
                q.push("derp_only=1".to_owned());
            }
            if let Some(det) = &outbound.detour {
                q.push(format!("detour={det}"));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            let auth = auth_key.as_ref().map_or("", SecretString::expose);
            Ok(format!(
                "tailscale://{auth}@{host_part}{qs}#{}",
                outbound.tag
            ))
        }
        OutboundSettings::Hysteria2 {
            server,
            server_port,
            password,
            obfs,
            tls,
            ..
        } => {
            let mut q = Vec::new();
            if let Some(t) = tls
                && let Some(sni) = &t.server_name
            {
                q.push(format!("sni={sni}"));
            }
            if let Some(o) = obfs {
                q.push(format!("obfs={}", o.kind));
                q.push(format!("obfs-password={}", o.password.expose()));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Ok(format!(
                "hy2://{}@{server}:{server_port}{qs}#{}",
                password.expose(),
                outbound.tag
            ))
        }
        OutboundSettings::Tuic {
            server,
            server_port,
            uuid,
            password,
            congestion_control,
            tls,
        } => {
            let mut q = Vec::new();
            if let Some(cc) = congestion_control {
                q.push(format!("congestion_control={cc}"));
            }
            if let Some(t) = tls
                && let Some(sni) = &t.server_name
            {
                q.push(format!("sni={sni}"));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Ok(format!(
                "tuic://{}:{}@{server}:{server_port}{qs}#{}",
                uuid.expose(),
                password.expose(),
                outbound.tag
            ))
        }
        OutboundSettings::Shadowsocks {
            server,
            server_port,
            method,
            password,
        } => {
            let cred = format!("{method}:{}", password.expose());
            let b64 = URL_SAFE_NO_PAD.encode(cred.as_bytes());
            Ok(format!(
                "ss://{b64}@{server}:{server_port}#{}",
                outbound.tag
            ))
        }
        OutboundSettings::Trojan {
            server,
            server_port,
            password,
            tls,
            ..
        } => {
            let qs = tls
                .as_ref()
                .and_then(|t| t.server_name.as_ref())
                .map_or_else(String::new, |sni| format!("?sni={sni}"));
            Ok(format!(
                "trojan://{}@{server}:{server_port}{qs}#{}",
                password.expose(),
                outbound.tag
            ))
        }
        OutboundSettings::AnyTls {
            server,
            server_port,
            password,
            tls,
        } => {
            let qs = tls
                .as_ref()
                .and_then(|t| t.server_name.as_ref())
                .map_or_else(String::new, |sni| format!("?sni={sni}"));
            Ok(format!(
                "anytls://{}@{server}:{server_port}{qs}#{}",
                password.expose(),
                outbound.tag
            ))
        }
        OutboundSettings::Ssh {
            server,
            server_port,
            user,
            password,
            private_key,
            private_key_path,
            private_key_passphrase,
            host_key,
            host_key_algorithms,
            client_version,
            keepalive_interval_secs,
            keepalive_max,
        } => {
            let mut q = Vec::new();
            if let Some(pk) = private_key {
                q.push(format!("pk={}", URL_SAFE_NO_PAD.encode(pk.expose().as_bytes())));
            }
            if let Some(path) = private_key_path {
                q.push(format!("private_key_path={path}"));
            }
            if let Some(pass) = private_key_passphrase {
                q.push(format!("passphrase={}", pass.expose()));
            }
            if !host_key.is_empty() {
                q.push(format!("host_key={}", host_key.join(",")));
            }
            if !host_key_algorithms.is_empty() {
                q.push(format!(
                    "host_key_algorithms={}",
                    host_key_algorithms.join(",")
                ));
            }
            if let Some(cv) = client_version {
                q.push(format!("client_version={cv}"));
            }
            if let Some(interval) = keepalive_interval_secs {
                q.push(format!("keepalive={interval}"));
            }
            if let Some(max) = keepalive_max {
                q.push(format!("keepalive_max={max}"));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            let userinfo = match password {
                Some(p) => format!("{user}:{}", p.expose()),
                None => user.clone(),
            };
            Ok(format!(
                "ssh://{userinfo}@{server}:{server_port}{qs}#{}",
                outbound.tag
            ))
        }
        OutboundSettings::DnsTunnel {
            protocol,
            domain,
            resolvers,
            pubkey,
            record_type,
            clientid_size,
            max_qname_len,
            dnstt_compat,
            cert,
            alpn,
            sni,
            mkey,
            auth_token,
            encryption,
            schedule,
            backend,
        } => {
            let mut q = Vec::new();
            if let Some(tok) = auth_token {
                q.push(format!("token={}", tok.expose()));
            }
            if let Some(pk) = pubkey {
                q.push(format!("pubkey={pk}"));
            }
            if !resolvers.is_empty() {
                q.push(format!("resolvers={}", resolvers.join(",")));
            }
            if let Some(rt) = record_type {
                q.push(format!("record-type={rt}"));
            }
            if let Some(cid) = clientid_size {
                q.push(format!("clientid-size={cid}"));
            }
            if let Some(ql) = max_qname_len {
                q.push(format!("qname-len={ql}"));
            }
            if *dnstt_compat {
                q.push("dnstt-compat=1".to_owned());
            }
            if let Some(c) = cert {
                q.push(format!("cert={c}"));
            }
            if let Some(a) = alpn {
                q.push(format!("alpn={a}"));
            }
            if let Some(s) = sni {
                q.push(format!("sni={s}"));
            }
            if let Some(mk) = mkey {
                q.push(format!("mkey={}", mk.expose()));
            }
            if let Some(enc) = encryption {
                q.push(format!("encryption={enc}"));
            }
            if let Some(sc) = schedule {
                q.push(format!("schedule={sc}"));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            let be = backend.as_deref().unwrap_or("custom");
            Ok(format!(
                "dnst://{domain}/{}/{be}{qs}#{}",
                protocol.as_str(),
                outbound.tag
            ))
        }
        _ => Err(uri_err(format!(
            "outbound '{}' does not have a standard share URI format",
            outbound.tag
        ))),
    }
}

pub fn parse_subscription(input: &str) -> Result<Vec<OutboundConfig>, ConfigError> {
    let trimmed = input.trim();
    let text = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        decode_b64_flex(trimmed)
            .ok_or_else(|| uri_err("subscription payload is neither URI list nor valid Base64"))?
    };

    let mut outbounds = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        outbounds.push(parse_share_uri(l)?);
    }
    Ok(outbounds)
}

fn parse_dnst_uri(rest: &str) -> Result<OutboundConfig, ConfigError> {
    let chain = parse_dnst_uri_chain(&format!("dnst://{rest}"))?;
    chain
        .into_iter()
        .next()
        .ok_or_else(|| uri_err("empty dnst:// chain"))
}

#[allow(clippy::too_many_lines)]
pub fn parse_dnst_uri_chain(uri: &str) -> Result<Vec<OutboundConfig>, ConfigError> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("dnst://")
        .or_else(|| trimmed.strip_prefix("DNST://"))
        .ok_or_else(|| uri_err("expected dnst:// scheme"))?;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (
            a,
            Some(percent_decode(b).replace(['\r', '\n'], "").trim().to_owned()),
        ),
        None => (rest, None),
    };
    let (path_part, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let mut parts = path_part.split('/').filter(|s| !s.is_empty());
    let domain = parts
        .next()
        .ok_or_else(|| uri_err("dnst:// missing tunnel domain"))?
        .to_owned();
    let transport_str = parts.next().ok_or_else(|| {
        uri_err("dnst:// missing transport (dnstt/vaydns/noizdns/slipstream/masterdns)")
    })?;
    let protocol = DnsTunnelProtocol::parse(transport_str).map_err(uri_err)?;
    let backend = parts.next().map(str::to_ascii_lowercase);
    let params = parse_query(query_str);

    let tag = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}-{domain}", protocol.as_str()));

    let resolvers = params
        .get("resolvers")
        .or_else(|| params.get("resolver"))
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let dnstt_compat = params
        .get("dnstt-compat")
        .or_else(|| params.get("dnstt_compat"))
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));

    let tunnel_tag = if backend
        .as_deref()
        .is_some_and(|b| matches!(b, "shadowsocks" | "ss" | "ssh"))
    {
        format!("{tag}-dns")
    } else {
        tag.clone()
    };

    let tunnel_outbound = OutboundConfig {
        tag: tunnel_tag.clone(),
        detour: None,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::DnsTunnel {
            protocol,
            domain,
            resolvers,
            pubkey: params.get("pubkey").cloned(),
            record_type: params
                .get("record-type")
                .or_else(|| params.get("record_type"))
                .cloned(),
            clientid_size: params
                .get("clientid-size")
                .or_else(|| params.get("clientid_size"))
                .and_then(|v| v.parse().ok()),
            max_qname_len: params
                .get("qname-len")
                .or_else(|| params.get("max_qname_len"))
                .and_then(|v| v.parse().ok()),
            dnstt_compat,
            cert: params.get("cert").cloned(),
            alpn: params.get("alpn").cloned(),
            sni: params.get("sni").cloned(),
            mkey: params.get("mkey").cloned().map(SecretString::new),
            auth_token: params
                .get("token")
                .or_else(|| params.get("auth_token"))
                .cloned()
                .map(SecretString::new),
            encryption: params.get("encryption").cloned(),
            schedule: params.get("schedule").cloned(),
            backend: backend.clone(),
        },
    };

    let mut out = vec![tunnel_outbound];

    if let Some(be) = backend.as_deref() {
        match be {
            "shadowsocks" | "ss" => {
                let method = params
                    .get("method")
                    .cloned()
                    .unwrap_or_else(|| "aes-256-gcm".to_owned());
                let password = params
                    .get("password")
                    .cloned()
                    .ok_or_else(|| uri_err("dnst:// shadowsocks backend missing password"))?;
                let port = params
                    .get("port")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(8388);
                out.push(OutboundConfig {
                    tag,
                    detour: Some(tunnel_tag),
                    sockopt: None,
                    finalmask: None,
                    settings: OutboundSettings::Shadowsocks {
                        server: "127.0.0.1".to_owned(),
                        server_port: port,
                        method,
                        password: SecretString::new(password),
                    },
                });
            }
            "ssh" => {
                let user = params
                    .get("user")
                    .cloned()
                    .unwrap_or_else(|| "root".to_owned());
                let port = params
                    .get("port")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(22);
                out.push(OutboundConfig {
                    tag,
                    detour: Some(tunnel_tag),
                    sockopt: None,
                    finalmask: None,
                    settings: OutboundSettings::Ssh {
                        server: "127.0.0.1".to_owned(),
                        server_port: port,
                        user,
                        password: params.get("password").cloned().map(SecretString::new),
                        private_key: params.get("pk").cloned().map(SecretString::new),
                        private_key_path: params.get("pk_path").cloned(),
                        private_key_passphrase: params
                            .get("passphrase")
                            .cloned()
                            .map(SecretString::new),
                        host_key: params
                            .get("host_key")
                            .map(|s| {
                                s.split(',')
                                    .map(str::trim)
                                    .filter(|v| !v.is_empty())
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default(),
                        host_key_algorithms: Vec::new(),
                        client_version: None,
                        keepalive_interval_secs: None,
                        keepalive_max: None,
                    },
                });
            }
            _ => {}
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn parse_tailscale_uri(rest: &str) -> OutboundConfig {
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (
            a,
            Some(percent_decode(b).replace(['\r', '\n'], "").trim().to_owned()),
        ),
        None => (rest, None),
    };
    let (authority_part, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let authority_clean = authority_part.trim_end_matches('/');
    let params = parse_query(query_str);

    let (auth_key, host_port) = match authority_clean.rsplit_once('@') {
        Some((u, hp)) => {
            let decoded = percent_decode(u);
            let key = if decoded.is_empty() {
                None
            } else {
                Some(SecretString::new(decoded))
            };
            (key, hp)
        }
        None => (
            params
                .get("authkey")
                .or_else(|| params.get("auth_key"))
                .filter(|s| !s.is_empty())
                .cloned()
                .map(SecretString::new),
            authority_clean,
        ),
    };

    let scheme = params
        .get("scheme")
        .filter(|s| s.eq_ignore_ascii_case("http"))
        .map_or("https", |_| "http");
    let control_url = if let Some(explicit) = params
        .get("login_server")
        .or_else(|| params.get("login-server"))
        .or_else(|| params.get("control_url"))
        .filter(|s| !s.is_empty())
    {
        Some(explicit.clone())
    } else if !host_port.is_empty() {
        Some(format!("{scheme}://{host_port}"))
    } else {
        None
    };

    let tag = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tailscale".to_owned());

    let bool_param = |k: &str| {
        params
            .get(k)
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    };

    let relay_param = params
        .get("relay")
        .or_else(|| params.get("derp_url"))
        .or_else(|| params.get("derp-url"))
        .filter(|s| !s.is_empty())
        .cloned();
    let (detour, derp_url) = match relay_param {
        Some(r) if r.starts_with("http://") || r.starts_with("https://") => (
            params.get("detour").filter(|s| !s.is_empty()).cloned(),
            Some(r),
        ),
        Some(r) => (
            Some(r),
            params
                .get("derp_url")
                .or_else(|| params.get("derp-url"))
                .filter(|s| !s.is_empty())
                .cloned(),
        ),
        None => (
            params.get("detour").filter(|s| !s.is_empty()).cloned(),
            None,
        ),
    };

    OutboundConfig {
        tag,
        detour,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::Tailscale {
            control_url,
            auth_key,
            hostname: params.get("hostname").cloned(),
            state_dir: params
                .get("state_dir")
                .or_else(|| params.get("state-dir"))
                .map(std::path::PathBuf::from),
            ephemeral: bool_param("ephemeral"),
            exit_node: params
                .get("exit_node")
                .or_else(|| params.get("exit-node"))
                .cloned(),
            exit_node_allow_lan_access: bool_param("exit_node_allow_lan_access"),
            accept_routes: params
                .get("accept_routes")
                .is_none_or(|v| v == "1" || v.eq_ignore_ascii_case("true")),
            udp_timeout_secs: params.get("udp_timeout").and_then(|v| v.parse().ok()),
            derp_url,
            derp_only: bool_param("derp_only")
                || bool_param("derp-only")
                || bool_param("derp"),
        },
    }
}
