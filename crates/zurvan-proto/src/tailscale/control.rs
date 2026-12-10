use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::X25519Keypair;

pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
pub const TS2021_PROTOCOL_VERSION: u16 = 109;
pub const TS2021_MSG_HANDSHAKE_INIT: u8 = 1;
pub const TS2021_MSG_HANDSHAKE_RESP: u8 = 2;
pub const TS2021_MSG_TRANSPORT: u8 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleNodeState {
    pub machine_private_key: [u8; 32],
    pub node_private_key: [u8; 32],
    pub disco_private_key: [u8; 32],
}

impl TailscaleNodeState {
    pub fn generate() -> Self {
        let machine = X25519Keypair::generate();
        let node = X25519Keypair::generate();
        let disco = X25519Keypair::generate();
        Self {
            machine_private_key: *machine.secret_key().as_bytes(),
            node_private_key: *node.secret_key().as_bytes(),
            disco_private_key: *disco.secret_key().as_bytes(),
        }
    }

    pub fn load_or_generate(state_dir: Option<&Path>) -> Result<Self> {
        let Some(dir) = state_dir else {
            return Ok(Self::generate());
        };
        let path = dir.join("zurvan-tailscale-state.json");
        if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            let parsed: Self = serde_json::from_str(&raw)
                .map_err(|e| ZurvanError::Protocol(format!("tailscale state parse: {e}")))?;
            return Ok(parsed);
        }
        std::fs::create_dir_all(dir)?;
        let fresh = Self::generate();
        let json = serde_json::to_string_pretty(&fresh)
            .map_err(|e| ZurvanError::Protocol(format!("tailscale state encode: {e}")))?;
        std::fs::write(&path, json)?;
        Ok(fresh)
    }

    pub fn machine_public_key(&self) -> [u8; 32] {
        *X25519Keypair::from_secret_bytes(self.machine_private_key).public_bytes()
    }

    pub fn node_public_key(&self) -> [u8; 32] {
        *X25519Keypair::from_secret_bytes(self.node_private_key).public_bytes()
    }

    pub fn disco_public_key(&self) -> [u8; 32] {
        *X25519Keypair::from_secret_bytes(self.disco_private_key).public_bytes()
    }
}

pub fn format_ts_key(prefix: &str, key: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(prefix.len() + 64);
    hex.push_str(prefix);
    for b in key {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

pub fn parse_ts_key(raw: &str) -> Result<[u8; 32]> {
    let hex_part = raw
        .split_once(':')
        .map_or(raw, |(_, rest)| rest)
        .trim();
    if hex_part.len() != 64 {
        return Err(ZurvanError::Protocol(format!(
            "invalid tailscale key length: {}",
            hex_part.len()
        )));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in hex_part.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|e| ZurvanError::Protocol(format!("tailscale key utf8: {e}")))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|e| ZurvanError::Protocol(format!("tailscale key hex: {e}")))?;
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DerpNode {
    pub name: String,
    pub region_id: u16,
    pub host_name: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub derp_port: u16,
    pub stun_port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DerpRegion {
    pub region_id: u16,
    pub region_code: String,
    pub region_name: String,
    pub nodes: Vec<DerpNode>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DerpMap {
    pub regions: HashMap<u16, DerpRegion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub id: u64,
    pub name: String,
    pub node_key: [u8; 32],
    pub disco_key: [u8; 32],
    pub addresses: Vec<IpAddr>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub endpoints: Vec<SocketAddr>,
    pub home_derp: u16,
    pub is_exit_node: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MagicDnsConfig {
    pub suffix: String,
    pub resolvers: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetMap {
    pub self_addresses: Vec<IpAddr>,
    pub self_node_key: [u8; 32],
    pub peers: Vec<TailscalePeer>,
    pub derp_map: DerpMap,
    pub dns: MagicDnsConfig,
}

impl NetMap {
    pub fn resolve_magic_dns(&self, hostname: &str) -> Vec<IpAddr> {
        let needle = hostname
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let suffix = self.dns.suffix.trim_matches('.').to_ascii_lowercase();
        let short = if suffix.is_empty() {
            &needle
        } else {
            needle
                .strip_suffix(&format!(".{suffix}"))
                .unwrap_or(&needle)
        };
        for peer in &self.peers {
            let pname = peer.name.trim_end_matches('.').to_ascii_lowercase();
            let pshort = pname.split('.').next().unwrap_or(&pname);
            if pname == needle || pshort == short {
                return peer.addresses.clone();
            }
        }
        Vec::new()
    }

    pub fn select_peer_for_ip(&self, dst: IpAddr, exit_node: Option<&str>) -> Option<&TailscalePeer> {
        for peer in &self.peers {
            if peer.addresses.contains(&dst) {
                return Some(peer);
            }
        }
        for peer in &self.peers {
            if peer.allowed_ips.iter().any(|net| net.prefix_len() > 0 && net.contains(&dst)) {
                return Some(peer);
            }
        }
        if let Some(exit_selector) = exit_node {
            let sel = exit_selector.trim().to_ascii_lowercase();
            for peer in &self.peers {
                if !peer.is_exit_node {
                    continue;
                }
                let matches_name = peer.name.to_ascii_lowercase().starts_with(&sel);
                let matches_ip = peer.addresses.iter().any(|ip| ip.to_string() == sel);
                if matches_name || matches_ip {
                    return Some(peer);
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub version: u16,
    pub node_key: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub ephemeral: bool,
    pub advertise_routes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapRequest {
    pub version: u16,
    pub node_key: String,
    pub disco_key: String,
    pub stream: bool,
    pub endpoints: Vec<String>,
    pub home_derp: u16,
}

pub fn encode_ts2021_frame(msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| ZurvanError::Protocol("ts2021 frame payload exceeds 65535 bytes".into()))?;
    let mut out = BytesMut::with_capacity(3 + payload.len());
    out.put_u8(msg_type);
    out.put_u16(len);
    out.put_slice(payload);
    Ok(out.to_vec())
}

pub fn decode_ts2021_frame(raw: &[u8]) -> Result<(u8, &[u8])> {
    if raw.len() < 3 {
        return Err(ZurvanError::Protocol("ts2021 frame truncated".into()));
    }
    let msg_type = raw[0];
    let len = usize::from(u16::from_be_bytes([raw[1], raw[2]]));
    if raw.len() < 3 + len {
        return Err(ZurvanError::Protocol(
            "ts2021 frame shorter than declared length".into(),
        ));
    }
    Ok((msg_type, &raw[3..3 + len]))
}

#[derive(Debug, Clone)]
pub struct TailscaleControlConfig {
    pub control_url: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub ephemeral: bool,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<String>,
}

impl Default for TailscaleControlConfig {
    fn default() -> Self {
        Self {
            control_url: DEFAULT_CONTROL_URL.to_owned(),
            auth_key: None,
            hostname: "zurvan".to_owned(),
            ephemeral: false,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
        }
    }
}

impl TailscaleControlConfig {
    pub fn build_register_request(&self, state: &TailscaleNodeState) -> RegisterRequest {
        let mut routes = self.advertise_routes.clone();
        if self.advertise_exit_node {
            if !routes.iter().any(|r| r == "0.0.0.0/0") {
                routes.push("0.0.0.0/0".to_owned());
            }
            if !routes.iter().any(|r| r == "::/0") {
                routes.push("::/0".to_owned());
            }
        }
        RegisterRequest {
            version: TS2021_PROTOCOL_VERSION,
            node_key: format_ts_key("nodekey:", &state.node_public_key()),
            auth_key: self.auth_key.clone(),
            hostname: self.hostname.clone(),
            ephemeral: self.ephemeral,
            advertise_routes: routes,
        }
    }

    pub fn build_map_request(
        &self,
        state: &TailscaleNodeState,
        endpoints: Vec<String>,
        home_derp: u16,
    ) -> MapRequest {
        MapRequest {
            version: TS2021_PROTOCOL_VERSION,
            node_key: format_ts_key("nodekey:", &state.node_public_key()),
            disco_key: format_ts_key("discokey:", &state.disco_public_key()),
            stream: true,
            endpoints,
            home_derp,
        }
    }
}
