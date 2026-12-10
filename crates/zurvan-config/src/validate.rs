use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use uuid::Uuid;

use crate::error::{ConfigError, ValidationIssue};
use crate::schema::{Config, InboundSettings, OutboundSettings};

pub fn validate_config(config: &Config) -> Result<(), ConfigError> {
    let mut issues = Vec::new();

    let inbound_tags = validate_inbounds(config, &mut issues);
    let outbound_tags = validate_outbounds(config, &mut issues);
    let rule_set_tags = validate_rule_sets(config, &mut issues);

    validate_route(
        config,
        &inbound_tags,
        &outbound_tags,
        &rule_set_tags,
        &mut issues,
    );
    validate_dns(config, &outbound_tags, &rule_set_tags, &mut issues);
    validate_api(config, &mut issues);
    validate_experimental(config, &mut issues);

    if issues.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::Validation(issues))
    }
}

fn validate_inbounds(config: &Config, issues: &mut Vec<ValidationIssue>) -> HashSet<String> {
    let mut tags = HashSet::with_capacity(config.inbounds.len());

    let mut bindings: HashMap<u16, Vec<(IpAddr, String)>> = HashMap::new();

    for (idx, inbound) in config.inbounds.iter().enumerate() {
        let prefix = format!("inbounds[{idx}]");

        if inbound.tag.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                "inbound tag must not be empty",
            ));
        } else if !tags.insert(inbound.tag.clone()) {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                format!("duplicate inbound tag '{}'", inbound.tag),
            ));
        }

        let is_tun = matches!(inbound.settings, InboundSettings::Tun { .. });
        if !is_tun {
            match inbound.parsed_listen_ip() {
                Ok(ip) => {
                    if inbound.listen_port == 0 {
                        issues.push(ValidationIssue::new(
                            format!("{prefix}.listen_port"),
                            "listen_port must be greater than 0",
                        ));
                    } else {
                        let entry = bindings.entry(inbound.listen_port).or_default();
                        for (existing_ip, existing_tag) in entry.iter() {
                            if ip_bindings_conflict(*existing_ip, ip) {
                                issues.push(ValidationIssue::new(
                                    format!("{prefix}.listen_port"),
                                    format!(
                                        "listen address {ip}:{} conflicts with inbound '{existing_tag}' ({existing_ip}:{})",
                                        inbound.listen_port, inbound.listen_port
                                    ),
                                ));
                            }
                        }
                        entry.push((ip, inbound.tag.clone()));
                    }
                }
                Err(err) => {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.listen"),
                        format!("invalid listen IP '{}': {err}", inbound.listen),
                    ));
                }
            }
        }

        validate_inbound_settings(&prefix, &inbound.settings, issues);
    }

    tags
}

#[allow(clippy::too_many_lines)]
fn validate_inbound_settings(
    prefix: &str,
    settings: &InboundSettings,
    issues: &mut Vec<ValidationIssue>,
) {
    match settings {
        InboundSettings::Vless { users, tls, .. } => {
            validate_non_empty_users(prefix, "VLESS", users.len(), issues);
            for (u_idx, user) in users.iter().enumerate() {
                validate_uuid(
                    &format!("{prefix}.users[{u_idx}].uuid"),
                    user.uuid.expose(),
                    issues,
                );
            }
            validate_opt_tls(prefix, tls.as_ref(), issues);
        }
        InboundSettings::Trojan { users, tls, .. } => {
            validate_non_empty_users(prefix, "Trojan", users.len(), issues);
            for (u_idx, user) in users.iter().enumerate() {
                if user.password.is_empty() {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.users[{u_idx}].password"),
                        "password must not be empty",
                    ));
                }
            }
            validate_opt_tls(prefix, tls.as_ref(), issues);
        }
        InboundSettings::Shadowsocks {
            method, password, ..
        } => {
            validate_non_empty(format!("{prefix}.method"), method, "cipher method", issues);
            if password.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.password"),
                    "password/PSK must not be empty",
                ));
            }
        }
        InboundSettings::Hysteria2 { users, tls, .. } => {
            validate_non_empty_users(prefix, "Hysteria2", users.len(), issues);
            validate_opt_tls(prefix, tls.as_ref(), issues);
        }
        InboundSettings::Tuic { users, tls, .. } => {
            validate_non_empty_users(prefix, "TUIC", users.len(), issues);
            for (u_idx, user) in users.iter().enumerate() {
                validate_uuid(
                    &format!("{prefix}.users[{u_idx}].uuid"),
                    user.uuid.expose(),
                    issues,
                );
            }
            validate_opt_tls(prefix, tls.as_ref(), issues);
        }
        InboundSettings::AnyTls { users, tls } => {
            validate_non_empty_users(prefix, "AnyTLS", users.len(), issues);
            validate_opt_tls(prefix, tls.as_ref(), issues);
        }
        InboundSettings::Tun {
            inet4_address,
            inet6_address,
            mtu,
            ..
        } => {
            if inet4_address.is_none() && inet6_address.is_none() {
                issues.push(ValidationIssue::new(
                    prefix.to_owned(),
                    "TUN inbound requires at least one of inet4_address or inet6_address",
                ));
            }
            if let Some(mtu_val) = mtu
                && *mtu_val < 576
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.mtu"),
                    "TUN MTU must be at least 576 bytes",
                ));
            }
        }
        InboundSettings::Socks { .. }
        | InboundSettings::Http { .. }
        | InboundSettings::Mixed { .. }
        | InboundSettings::Tproxy { .. }
        | InboundSettings::Redirect
        | InboundSettings::Tailscale { .. }
        | InboundSettings::Masque { .. }
        | InboundSettings::Naive { .. }
        | InboundSettings::ShadowTls { .. }
        | InboundSettings::Hysteria1 { .. }
        | InboundSettings::Mieru { .. } => {}
        InboundSettings::Vmess { users, tls, .. } => {
            validate_non_empty_users(prefix, "VMess", users.len(), issues);
            for (idx, u) in users.iter().enumerate() {
                validate_uuid(
                    &format!("{prefix}.users[{idx}].uuid"),
                    u.uuid.expose(),
                    issues,
                );
            }
            if let Some(tls_cfg) = tls {
                validate_tls_server(prefix, tls_cfg, issues);
            }
        }
        InboundSettings::WireGuard { private_key, .. } => {
            if private_key.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.private_key"),
                    "WireGuard inbound private_key must not be empty",
                ));
            }
        }
        InboundSettings::Tunnel {
            target_host,
            target_port,
        } => {
            validate_remote_endpoint(prefix, target_host, *target_port, issues);
        }
        InboundSettings::DnsTunnel {
            domain,
            clientid_size,
            max_qname_len,
            ..
        } => {
            if domain.trim().is_empty() || domain.len() > 200 {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.domain"),
                    "DNS tunnel domain must be 1..=200 characters",
                ));
            }
            if let Some(cid) = clientid_size
                && !(1..=8).contains(cid)
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.clientid_size"),
                    "clientid_size must be within 1..=8",
                ));
            }
            if let Some(ql) = max_qname_len
                && !(64..=253).contains(ql)
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.max_qname_len"),
                    "max_qname_len must be within 64..=253",
                ));
            }
        }
    }
}

fn validate_non_empty_users(
    prefix: &str,
    proto: &str,
    count: usize,
    issues: &mut Vec<ValidationIssue>,
) {
    if count == 0 {
        issues.push(ValidationIssue::new(
            format!("{prefix}.users"),
            format!("{proto} inbound requires at least one user"),
        ));
    }
}

fn validate_opt_tls(
    prefix: &str,
    tls: Option<&crate::schema::TlsServerConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(tls_cfg) = tls {
        validate_tls_server(&format!("{prefix}.tls"), tls_cfg, issues);
    }
}

fn validate_uuid(field: &str, raw: &str, issues: &mut Vec<ValidationIssue>) {
    if Uuid::parse_str(raw).is_err() {
        issues.push(ValidationIssue::new(
            field.to_owned(),
            "invalid UUID format",
        ));
    }
}

fn validate_non_empty(field: String, value: &str, label: &str, issues: &mut Vec<ValidationIssue>) {
    if value.trim().is_empty() {
        issues.push(ValidationIssue::new(
            field,
            format!("{label} must not be empty"),
        ));
    }
}

fn validate_non_empty_secret(
    prefix: &str,
    field: &str,
    secret: &crate::secret::SecretString,
    label: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    if secret.is_empty() {
        issues.push(ValidationIssue::new(
            format!("{prefix}.{field}"),
            format!("{label} must not be empty"),
        ));
    }
}

fn validate_tls_server(
    prefix: &str,
    tls: &crate::schema::TlsServerConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    if !tls.enabled {
        return;
    }
    if let Some(reality) = &tls.reality
        && reality.enabled
    {
        if reality.handshake_server.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("{prefix}.reality.handshake_server"),
                "REALITY handshake_server must not be empty",
            ));
        }
        if reality.handshake_port == 0 {
            issues.push(ValidationIssue::new(
                format!("{prefix}.reality.handshake_port"),
                "REALITY handshake_port must be greater than 0",
            ));
        }
        if reality.private_key.is_empty() {
            issues.push(ValidationIssue::new(
                format!("{prefix}.reality.private_key"),
                "REALITY private_key must not be empty",
            ));
        }
    } else if tls.certificate_path.is_none() || tls.key_path.is_none() {
        issues.push(ValidationIssue::new(
            prefix.to_owned(),
            "TLS server requires certificate_path and key_path unless REALITY is enabled",
        ));
    }
}

fn validate_outbounds(config: &Config, issues: &mut Vec<ValidationIssue>) -> HashSet<String> {
    let mut tags = HashSet::with_capacity(config.outbounds.len());
    let mut detour_map: HashMap<&str, &str> = HashMap::new();

    for (idx, outbound) in config.outbounds.iter().enumerate() {
        let prefix = format!("outbounds[{idx}]");

        if outbound.tag.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                "outbound tag must not be empty",
            ));
        } else if !tags.insert(outbound.tag.clone()) {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                format!("duplicate outbound tag '{}'", outbound.tag),
            ));
        }

        validate_outbound_settings(&prefix, &outbound.settings, issues);
    }

    for (idx, outbound) in config.outbounds.iter().enumerate() {
        let prefix = format!("outbounds[{idx}]");

        if let Some(detour) = &outbound.detour {
            if detour == &outbound.tag {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.detour"),
                    format!("outbound '{}' cannot detour to itself", outbound.tag),
                ));
            } else if !tags.contains(detour) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.detour"),
                    format!("dangling outbound detour reference '{detour}'"),
                ));
            } else {
                detour_map.insert(outbound.tag.as_str(), detour.as_str());
            }
        }

        match &outbound.settings {
            OutboundSettings::Selector { outbounds, default } => {
                if outbounds.is_empty() {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.outbounds"),
                        "selector outbound must contain at least one member",
                    ));
                }
                for (m_idx, member) in outbounds.iter().enumerate() {
                    if !tags.contains(member) {
                        issues.push(ValidationIssue::new(
                            format!("{prefix}.outbounds[{m_idx}]"),
                            format!("dangling selector member outbound '{member}'"),
                        ));
                    }
                }
                if let Some(def) = default
                    && !outbounds.contains(def)
                {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.default"),
                        format!("selector default '{def}' is not listed in outbounds"),
                    ));
                }
            }
            OutboundSettings::UrlTest { outbounds, .. }
            | OutboundSettings::Fallback { outbounds }
            | OutboundSettings::LoadBalance { outbounds, .. } => {
                if outbounds.is_empty() {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.outbounds"),
                        "group outbound must contain at least one member",
                    ));
                }
                for (m_idx, member) in outbounds.iter().enumerate() {
                    if !tags.contains(member) {
                        issues.push(ValidationIssue::new(
                            format!("{prefix}.outbounds[{m_idx}]"),
                            format!("dangling group member outbound '{member}'"),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    for start in detour_map.keys().copied() {
        let mut visited = HashSet::new();
        let mut cursor = start;
        while let Some(&next) = detour_map.get(cursor) {
            if !visited.insert(cursor) {
                issues.push(ValidationIssue::new(
                    format!("outbounds.{start}.detour"),
                    format!("detour cycle detected involving outbound '{cursor}'"),
                ));
                break;
            }
            cursor = next;
        }
    }

    tags
}

#[allow(clippy::too_many_lines)]
fn validate_outbound_settings(
    prefix: &str,
    settings: &OutboundSettings,
    issues: &mut Vec<ValidationIssue>,
) {
    match settings {
        OutboundSettings::Vless {
            server,
            server_port,
            uuid,
            ..
        }
        | OutboundSettings::Vmess {
            server,
            server_port,
            uuid,
            ..
        }
        | OutboundSettings::Tuic {
            server,
            server_port,
            uuid,
            ..
        } => {
            validate_remote_endpoint(prefix, server, *server_port, issues);
            validate_uuid(&format!("{prefix}.uuid"), uuid.expose(), issues);
        }
        OutboundSettings::Trojan {
            server,
            server_port,
            password,
            ..
        }
        | OutboundSettings::Hysteria2 {
            server,
            server_port,
            password,
            ..
        }
        | OutboundSettings::AnyTls {
            server,
            server_port,
            password,
            ..
        } => {
            validate_remote_endpoint(prefix, server, *server_port, issues);
            validate_non_empty_secret(prefix, "password", password, "password", issues);
        }
        OutboundSettings::Shadowsocks {
            server,
            server_port,
            method,
            password,
        } => {
            validate_remote_endpoint(prefix, server, *server_port, issues);
            validate_non_empty(format!("{prefix}.method"), method, "cipher method", issues);
            validate_non_empty_secret(prefix, "password", password, "password/PSK", issues);
        }
        OutboundSettings::Socks {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Http {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Masque {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Naive {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Hysteria1 {
            server,
            server_port,
            ..
        }
        | OutboundSettings::Mieru {
            server,
            server_port,
            ..
        }
        | OutboundSettings::OpenVpn {
            server,
            server_port,
            ..
        }
        | OutboundSettings::OpenConnect {
            server,
            server_port,
            ..
        } => {
            validate_remote_endpoint(prefix, server, *server_port, issues);
        }
        OutboundSettings::WireGuard {
            server,
            server_port,
            private_key,
            peer_public_key,
            local_address,
            ..
        } => {
            validate_remote_endpoint(prefix, server, *server_port, issues);
            if private_key.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.private_key"),
                    "WireGuard private_key must not be empty",
                ));
            }
            validate_non_empty(
                format!("{prefix}.peer_public_key"),
                peer_public_key,
                "WireGuard peer_public_key",
                issues,
            );
            if local_address.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.local_address"),
                    "WireGuard requires at least one local_address CIDR",
                ));
            }
        }
        OutboundSettings::ShadowTls {
            server,
            server_port,
            password,
            ..
        } => {
            validate_remote_endpoint(prefix, server, *server_port, issues);
            if password.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.password"),
                    "ShadowTLS password must not be empty",
                ));
            }
        }
        OutboundSettings::Ssh {
            server,
            server_port,
            user,
            private_key_path,
            keepalive_interval_secs,
            keepalive_max,
            ..
        } => {
            validate_remote_endpoint(prefix, server, *server_port, issues);
            validate_non_empty(format!("{prefix}.user"), user, "SSH user", issues);
            if let Some(path) = private_key_path
                && path.trim().is_empty()
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.private_key_path"),
                    "SSH private_key_path must not be empty when set",
                ));
            }
            if let Some(interval) = keepalive_interval_secs
                && *interval == 0
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.keepalive_interval_secs"),
                    "SSH keepalive_interval_secs must be >= 1",
                ));
            }
            if let Some(max_count) = keepalive_max
                && *max_count == 0
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.keepalive_max"),
                    "SSH keepalive_max must be >= 1",
                ));
            }
        }
        OutboundSettings::DnsTunnel {
            domain,
            pubkey,
            clientid_size,
            max_qname_len,
            ..
        } => {
            if domain.trim().is_empty() || domain.len() > 200 {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.domain"),
                    "DNS tunnel domain must be 1..=200 characters",
                ));
            }
            if let Some(pk) = pubkey {
                let t = pk.trim();
                if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.pubkey"),
                        "DNS tunnel pubkey must be a 64-character hex Curve25519 key",
                    ));
                }
            }
            if let Some(cid) = clientid_size
                && !(1..=8).contains(cid)
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.clientid_size"),
                    "clientid_size must be within 1..=8",
                ));
            }
            if let Some(ql) = max_qname_len
                && !(64..=253).contains(ql)
            {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.max_qname_len"),
                    "max_qname_len must be within 64..=253",
                ));
            }
        }
        OutboundSettings::Direct { .. }
        | OutboundSettings::Block { .. }
        | OutboundSettings::Selector { .. }
        | OutboundSettings::UrlTest { .. }
        | OutboundSettings::Fallback { .. }
        | OutboundSettings::LoadBalance { .. }
        | OutboundSettings::Tailscale { .. }
        | OutboundSettings::Tor { .. } => {}
    }
}

fn validate_remote_endpoint(
    prefix: &str,
    server: &str,
    port: u16,
    issues: &mut Vec<ValidationIssue>,
) {
    if server.trim().is_empty() {
        issues.push(ValidationIssue::new(
            format!("{prefix}.server"),
            "server host must not be empty",
        ));
    }
    if port == 0 {
        issues.push(ValidationIssue::new(
            format!("{prefix}.server_port"),
            "server_port must be greater than 0",
        ));
    }
}

fn validate_rule_sets(config: &Config, issues: &mut Vec<ValidationIssue>) -> HashSet<String> {
    let mut tags = HashSet::with_capacity(config.route.rule_sets.len());
    for (idx, rs) in config.route.rule_sets.iter().enumerate() {
        let prefix = format!("route.rule_sets[{idx}]");
        if rs.tag.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                "rule_set tag must not be empty",
            ));
        } else if !tags.insert(rs.tag.clone()) {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                format!("duplicate rule_set tag '{}'", rs.tag),
            ));
        }
        if rs.path.is_none() && rs.url.is_none() {
            issues.push(ValidationIssue::new(
                prefix,
                "rule_set must define either 'path' or 'url'",
            ));
        }
    }
    tags
}

fn validate_route(
    config: &Config,
    inbound_tags: &HashSet<String>,
    outbound_tags: &HashSet<String>,
    rule_set_tags: &HashSet<String>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(final_tag) = &config.route.final_outbound
        && !outbound_tags.contains(final_tag)
    {
        issues.push(ValidationIssue::new(
            "route.final",
            format!("dangling outbound reference '{final_tag}'"),
        ));
    }

    for (idx, rule) in config.route.rules.iter().enumerate() {
        let prefix = format!("route.rules[{idx}]");

        let is_reject = matches!(
            rule.action,
            crate::schema::RuleAction::Reject | crate::schema::RuleAction::RejectDrop
        );
        if let Some(sub) = &rule.sub_rule {
            if !config.route.sub_rules.contains_key(sub) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.sub_rule"),
                    format!("dangling sub_rule reference '{sub}'"),
                ));
            }
        } else if !is_reject && !outbound_tags.contains(&rule.outbound) {
            issues.push(ValidationIssue::new(
                format!("{prefix}.outbound"),
                format!("dangling outbound reference '{}'", rule.outbound),
            ));
        }

        for (i_idx, in_tag) in rule.inbound.iter().enumerate() {
            if !inbound_tags.contains(in_tag) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.inbound[{i_idx}]"),
                    format!("dangling inbound reference '{in_tag}'"),
                ));
            }
        }

        for (n_idx, net) in rule.network.iter().enumerate() {
            if !matches!(net.as_str(), "tcp" | "udp") {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.network[{n_idx}]"),
                    format!("unsupported network '{net}' (expected 'tcp' or 'udp')"),
                ));
            }
        }

        for (rs_idx, rs_tag) in rule.rule_set.iter().enumerate() {
            if !rule_set_tags.contains(rs_tag) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.rule_set[{rs_idx}]"),
                    format!("dangling rule_set reference '{rs_tag}'"),
                ));
            }
        }

        for (p_idx, range) in rule.port_range.iter().enumerate() {
            if !is_valid_port_range(range) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.port_range[{p_idx}]"),
                    format!(
                        "invalid port_range '{range}' (expected 'start:end' with start <= end)"
                    ),
                ));
            }
        }
    }
}

fn validate_dns(
    config: &Config,
    outbound_tags: &HashSet<String>,
    rule_set_tags: &HashSet<String>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(dns) = &config.dns else {
        return;
    };

    let mut server_tags = HashSet::with_capacity(dns.servers.len());
    for (idx, server) in dns.servers.iter().enumerate() {
        let prefix = format!("dns.servers[{idx}]");
        if server.tag.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                "DNS server tag must not be empty",
            ));
        } else if !server_tags.insert(server.tag.clone()) {
            issues.push(ValidationIssue::new(
                format!("{prefix}.tag"),
                format!("duplicate DNS server tag '{}'", server.tag),
            ));
        }

        if server.address.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("{prefix}.address"),
                "DNS server address must not be empty",
            ));
        }

        if let Some(detour) = &server.detour
            && !outbound_tags.contains(detour)
        {
            issues.push(ValidationIssue::new(
                format!("{prefix}.detour"),
                format!("dangling outbound detour reference '{detour}'"),
            ));
        }
    }

    if let Some(final_server) = &dns.final_server
        && !server_tags.contains(final_server)
    {
        issues.push(ValidationIssue::new(
            "dns.final",
            format!("dangling DNS server reference '{final_server}'"),
        ));
    }

    for (idx, rule) in dns.rules.iter().enumerate() {
        let prefix = format!("dns.rules[{idx}]");
        if !server_tags.contains(&rule.server) {
            issues.push(ValidationIssue::new(
                format!("{prefix}.server"),
                format!("dangling DNS server reference '{}'", rule.server),
            ));
        }
        for (rs_idx, rs_tag) in rule.rule_set.iter().enumerate() {
            if !rule_set_tags.contains(rs_tag) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.rule_set[{rs_idx}]"),
                    format!("dangling rule_set reference '{rs_tag}'"),
                ));
            }
        }
    }

    if let Some(fakeip) = &dns.fakeip
        && fakeip.enabled
    {
        if !matches!(fakeip.inet4_range, ipnet::IpNet::V4(_)) {
            issues.push(ValidationIssue::new(
                "dns.fakeip.inet4_range",
                "inet4_range must be an IPv4 CIDR block",
            ));
        }
        if let Some(v6) = fakeip.inet6_range
            && !matches!(v6, ipnet::IpNet::V6(_))
        {
            issues.push(ValidationIssue::new(
                "dns.fakeip.inet6_range",
                "inet6_range must be an IPv6 CIDR block",
            ));
        }
    }
}

fn validate_api(config: &Config, issues: &mut Vec<ValidationIssue>) {
    let Some(api) = &config.api else {
        return;
    };
    for (field, addr) in [
        ("api.grpc_listen", &api.grpc_listen),
        ("api.rest_listen", &api.rest_listen),
        ("api.metrics_listen", &api.metrics_listen),
    ] {
        if let Some(raw) = addr
            && raw.parse::<SocketAddr>().is_err()
        {
            issues.push(ValidationIssue::new(
                field,
                format!("invalid socket address '{raw}' (expected 'ip:port')"),
            ));
        }
    }
}

fn validate_experimental(config: &Config, issues: &mut Vec<ValidationIssue>) {
    let exp = &config.experimental;
    if exp.handshake_timeout_secs == 0 {
        issues.push(ValidationIssue::new(
            "experimental.handshake_timeout_secs",
            "handshake_timeout_secs must be greater than 0",
        ));
    }
    if exp.idle_timeout_secs == 0 {
        issues.push(ValidationIssue::new(
            "experimental.idle_timeout_secs",
            "idle_timeout_secs must be greater than 0",
        ));
    }
    if exp.half_close_timeout_secs == 0 {
        issues.push(ValidationIssue::new(
            "experimental.half_close_timeout_secs",
            "half_close_timeout_secs must be greater than 0",
        ));
    }
    if let (Some(global), Some(per_user)) = (exp.max_connections, exp.max_connections_per_user)
        && per_user > global
    {
        issues.push(ValidationIssue::new(
            "experimental.max_connections_per_user",
            format!(
                "max_connections_per_user ({per_user}) cannot exceed max_connections ({global})"
            ),
        ));
    }
}

fn ip_bindings_conflict(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (a, b),
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V4(_))
            | (IpAddr::V4(_), IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            | (IpAddr::V6(Ipv6Addr::UNSPECIFIED), IpAddr::V6(_))
            | (IpAddr::V6(_), IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    )
}

fn is_valid_port_range(range: &str) -> bool {
    let Some((start_str, end_str)) = range.split_once(':') else {
        return false;
    };
    let (Ok(start), Ok(end)) = (start_str.parse::<u16>(), end_str.parse::<u16>()) else {
        return false;
    };
    start > 0 && start <= end
}
