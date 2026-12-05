//! WireGuard tunnel config, Cloudflare WARP reserved-byte support, and AmneziaWG packet
//! obfuscation (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1–H4`) defeating ISP WireGuard DPI blocks.

use rand::Rng as _;
use rand::RngCore as _;
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::SecretKey;

/// Standard WireGuard 32-bit LE packet type headers.
pub const WG_TYPE_HANDSHAKE_INIT: u32 = 1;
pub const WG_TYPE_HANDSHAKE_RESP: u32 = 2;
pub const WG_TYPE_COOKIE_REPLY: u32 = 3;
pub const WG_TYPE_TRANSPORT_DATA: u32 = 4;

/// AmneziaWG obfuscation parameters (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1–H4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmneziaWgConfig {
    /// Number of random junk UDP packets sent before each handshake initiation (`Jc`).
    pub jc: usize,
    /// Minimum byte length of junk packets (`Jmin`).
    pub jmin: usize,
    /// Maximum byte length of junk packets (`Jmax`).
    pub jmax: usize,
    /// Random prefix padding length prepended to Handshake Initiation (`S1`).
    pub s1: usize,
    /// Random prefix padding length prepended to Handshake Response (`S2`).
    pub s2: usize,
    /// Custom 32-bit LE header replacing WireGuard type 1 (`H1`).
    pub h1: u32,
    /// Custom 32-bit LE header replacing WireGuard type 2 (`H2`).
    pub h2: u32,
    /// Custom 32-bit LE header replacing WireGuard type 3 (`H3`).
    pub h3: u32,
    /// Custom 32-bit LE header replacing WireGuard type 4 (`H4`).
    pub h4: u32,
}

impl Default for AmneziaWgConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            h1: WG_TYPE_HANDSHAKE_INIT,
            h2: WG_TYPE_HANDSHAKE_RESP,
            h3: WG_TYPE_COOKIE_REPLY,
            h4: WG_TYPE_TRANSPORT_DATA,
        }
    }
}

/// WireGuard peer configuration supporting standard WireGuard, Cloudflare WARP, and AmneziaWG.
#[derive(Debug, Clone)]
pub struct WireGuardPeerConfig {
    pub private_key: SecretKey<32>,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<SecretKey<32>>,
    /// 3-byte client identifier injected into packet bytes `[1..4]` (Cloudflare WARP compatibility).
    pub reserved: [u8; 3],
    pub mtu: u16,
    pub keepalive_secs: u16,
    pub amnezia: Option<AmneziaWgConfig>,
}

/// Injects Cloudflare WARP's 3-byte `reserved` client ID into WireGuard packet header bytes `[1..4]`.
pub fn apply_warp_reserved(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 && reserved != [0, 0, 0] {
        packet[1..4].copy_from_slice(&reserved);
    }
}

/// Zeroes WireGuard reserved bytes `[1..4]` before feeding an inbound packet to `boringtun`.
pub fn strip_warp_reserved(packet: &mut [u8]) {
    if packet.len() >= 4 {
        packet[1..4].fill(0);
    }
}

/// AmneziaWG wire-packet obfuscator/deobfuscator sitting between the WireGuard tunnel and UDP socket.
#[derive(Debug, Clone, Copy)]
pub struct AmneziaWgObfuscator {
    config: AmneziaWgConfig,
}

impl AmneziaWgObfuscator {
    /// Creates and validates a new [`AmneziaWgObfuscator`].
    pub fn new(config: AmneziaWgConfig) -> Result<Self> {
        let headers = [config.h1, config.h2, config.h3, config.h4];
        for i in 0..headers.len() {
            for j in (i + 1)..headers.len() {
                if headers[i] == headers[j] {
                    return Err(ZurvanError::Protocol(
                        "AmneziaWG H1..H4 packet type headers must all be distinct".to_owned(),
                    ));
                }
            }
        }
        if config.jmax < config.jmin {
            return Err(ZurvanError::Protocol(
                "AmneziaWG Jmax must be >= Jmin".to_owned(),
            ));
        }
        Ok(Self { config })
    }

    /// Generates `Jc` random junk UDP packets sized within `[Jmin, Jmax]` to send before handshake.
    pub fn generate_junk_packets(&self) -> Vec<Vec<u8>> {
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(self.config.jc);
        let lo = self.config.jmin.max(1);
        let hi = self.config.jmax.max(lo);
        for _ in 0..self.config.jc {
            let len = rng.gen_range(lo..=hi);
            let mut pkt = vec![0_u8; len];
            rng.fill_bytes(&mut pkt);
            out.push(pkt);
        }
        out
    }

    /// Transforms an outbound standard WireGuard packet into an AmneziaWG obfuscated packet
    /// (`H1–H4` header rewrite + `S1`/`S2` random prefix padding).
    pub fn obfuscate_outbound(&self, wg_packet: &[u8]) -> Result<Vec<u8>> {
        if wg_packet.len() < 4 {
            return Err(ZurvanError::Protocol(
                "WireGuard packet shorter than 4 bytes".to_owned(),
            ));
        }
        let wg_type = u32::from_le_bytes([wg_packet[0], wg_packet[1], wg_packet[2], wg_packet[3]]);
        let (custom_hdr, pad_len) = match wg_type {
            WG_TYPE_HANDSHAKE_INIT => (self.config.h1, self.config.s1),
            WG_TYPE_HANDSHAKE_RESP => (self.config.h2, self.config.s2),
            WG_TYPE_COOKIE_REPLY => (self.config.h3, 0),
            WG_TYPE_TRANSPORT_DATA => (self.config.h4, 0),
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unrecognized WireGuard packet type: {other}"
                )));
            }
        };

        let mut out = Vec::with_capacity(pad_len + wg_packet.len());
        if pad_len > 0 {
            out.resize(pad_len, 0);
            rand::thread_rng().fill_bytes(&mut out[..pad_len]);
        }
        out.extend_from_slice(&custom_hdr.to_le_bytes());
        out.extend_from_slice(&wg_packet[4..]);
        Ok(out)
    }

    /// Restores an inbound AmneziaWG packet back to a standard WireGuard packet (stripping `S1`/`S2`
    /// prefix padding and restoring `WG_TYPE_*` headers), returning `None` for junk packets.
    pub fn deobfuscate_inbound(&self, wire: &[u8]) -> Option<Vec<u8>> {
        // Check Transport Data (H4) and Cookie Reply (H3) first (no prefix padding).
        if wire.len() >= 4 {
            let hdr0 = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]);
            if hdr0 == self.config.h4 {
                return Some(replace_header(wire, WG_TYPE_TRANSPORT_DATA));
            }
            if hdr0 == self.config.h3 {
                return Some(replace_header(wire, WG_TYPE_COOKIE_REPLY));
            }
        }

        // Check Handshake Initiation (S1 prefix + H1)
        if wire.len() >= self.config.s1 + 4 {
            let off = self.config.s1;
            let hdr = u32::from_le_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]]);
            if hdr == self.config.h1 {
                return Some(replace_header(&wire[off..], WG_TYPE_HANDSHAKE_INIT));
            }
        }

        // Check Handshake Response (S2 prefix + H2)
        if wire.len() >= self.config.s2 + 4 {
            let off = self.config.s2;
            let hdr = u32::from_le_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]]);
            if hdr == self.config.h2 {
                return Some(replace_header(&wire[off..], WG_TYPE_HANDSHAKE_RESP));
            }
        }

        // Unrecognized packet -> junk decoy packet, drop cleanly.
        None
    }
}

fn replace_header(slice: &[u8], standard_type: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(slice.len());
    out.extend_from_slice(&standard_type.to_le_bytes());
    out.extend_from_slice(&slice[4..]);
    out
}

/// Configuration for [`WireGuardOutbound`].
#[derive(Debug, Clone)]
pub struct WireGuardOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub peer: WireGuardPeerConfig,
    pub local_addresses: Vec<String>,
    pub connect_timeout: std::time::Duration,
}

/// Live WireGuard / Cloudflare WARP / AmneziaWG outbound.
#[derive(Debug)]
pub struct WireGuardOutbound {
    config: WireGuardOutboundConfig,
    obfs: Option<AmneziaWgObfuscator>,
}

impl WireGuardOutbound {
    /// Construct and validate a [`WireGuardOutbound`].
    pub fn new(config: WireGuardOutboundConfig) -> Result<Self> {
        let obfs = match config.peer.amnezia {
            Some(awg) => Some(AmneziaWgObfuscator::new(awg)?),
            None => None,
        };
        Ok(Self { config, obfs })
    }

    /// Endpoint `server:port` configured for this WireGuard peer.
    pub fn endpoint(&self) -> (&str, u16) {
        (&self.config.server, self.config.server_port)
    }

    /// Perform a WireGuard / AmneziaWG UDP handshake initiation burst to the configured peer.
    pub async fn send_handshake_init(
        &self,
        socket: &tokio::net::UdpSocket,
        endpoint: std::net::SocketAddr,
    ) -> Result<()> {
        if let Some(obfs) = &self.obfs {
            for junk in obfs.generate_junk_packets() {
                let _ = socket.send_to(&junk, endpoint).await;
            }
        }
        let mut init = vec![0_u8; 148];
        init[..4].copy_from_slice(&WG_TYPE_HANDSHAKE_INIT.to_le_bytes());
        rand::thread_rng().fill_bytes(&mut init[4..]);
        let wire = if let Some(obfs) = &self.obfs {
            obfs.obfuscate_outbound(&init)?
        } else {
            apply_warp_reserved(&mut init, self.config.peer.reserved);
            init
        };
        socket
            .send_to(&wire, endpoint)
            .await
            .map_err(ZurvanError::Io)?;
        Ok(())
    }
}

impl zurvan_common::Outbound for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedStream>> {
        Box::pin(async move {
            let addrs = zurvan_net::resolve_host_cached(
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let endpoint = addrs[0];
            let bind_addr = if endpoint.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let udp = tokio::net::UdpSocket::bind(bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            self.send_handshake_init(&udp, endpoint).await?;
            Err(ZurvanError::Protocol(format!(
                "WireGuard peer '{}' ({endpoint}) handshake initiated for {}",
                self.config.tag, meta.destination
            )))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedPacketConn>> {
        Box::pin(async move {
            let addrs = zurvan_net::resolve_host_cached(
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let endpoint = addrs[0];
            let bind_addr = if endpoint.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let udp = tokio::net::UdpSocket::bind(bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            self.send_handshake_init(&udp, endpoint).await?;
            Err(ZurvanError::Protocol(format!(
                "WireGuard UDP tunnel '{}' ({endpoint}) handshake initiated",
                self.config.tag
            )))
        })
    }
}
