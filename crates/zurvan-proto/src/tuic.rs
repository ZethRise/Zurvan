//! TUIC v5 (0-RTT QUIC proxy): TLS-exporter UUID+password token auth, `native` datagram &
//! `quic` uni-stream UDP relay modes, heartbeat, and strict per-UDP-session NAT reaping.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use zurvan_common::{Address, Host, Result, ZurvanError};
use zurvan_crypto::constant_time_eq;

/// TUIC v5 wire version byte.
pub const TUIC_V5_VERSION: u8 = 0x05;

/// TUIC v5 command types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TuicCommand {
    Authenticate = 0x00,
    Connect = 0x01,
    Packet = 0x02,
    Dissociate = 0x03,
    Heartbeat = 0x04,
}

impl TuicCommand {
    /// Decodes a TUIC v5 command byte.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x00 => Ok(Self::Authenticate),
            0x01 => Ok(Self::Connect),
            0x02 => Ok(Self::Packet),
            0x03 => Ok(Self::Dissociate),
            0x04 => Ok(Self::Heartbeat),
            other => Err(ZurvanError::Protocol(format!(
                "unknown TUIC v5 command: {other:#x}"
            ))),
        }
    }
}

/// TUIC v5 UDP relay transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuicUdpRelayMode {
    /// QUIC unreliable datagrams (lowest latency, ideal for gaming/VoIP).
    #[default]
    Native,
    /// QUIC unidirectional streams (loss-recovered ordered delivery).
    Quic,
}

/// Derives the 32-byte TUIC v5 authentication token from a `quinn::Connection`'s TLS exporter
/// (`export_keying_material(label = uuid_bytes, context = password_bytes)`).
pub fn derive_tuic_exporter_token(
    conn: &quinn::Connection,
    uuid: &[u8; 16],
    password: &[u8],
) -> Result<[u8; 32]> {
    let mut token = [0_u8; 32];
    conn.export_keying_material(&mut token, uuid, password)
        .map_err(|_| {
            ZurvanError::Protocol("TUIC v5 TLS keying material export failed".to_owned())
        })?;
    Ok(token)
}

/// Encodes a TUIC v5 `Authenticate` command (`[0x05][0x00][uuid(16)][token(32)]`).
pub fn encode_tuic_auth(uuid: &[u8; 16], token: &[u8; 32]) -> [u8; 50] {
    let mut out = [0_u8; 50];
    out[0] = TUIC_V5_VERSION;
    out[1] = TuicCommand::Authenticate as u8;
    out[2..18].copy_from_slice(uuid);
    out[18..50].copy_from_slice(token);
    out
}

/// Decodes and verifies a TUIC v5 `Authenticate` frame in constant time.
pub fn verify_tuic_auth(
    frame: &[u8],
    expected_uuid: &[u8; 16],
    expected_token: &[u8; 32],
) -> Result<()> {
    if frame.len() < 50
        || frame[0] != TUIC_V5_VERSION
        || frame[1] != TuicCommand::Authenticate as u8
    {
        return Err(ZurvanError::Protocol(
            "malformed TUIC v5 auth frame".to_owned(),
        ));
    }
    if !constant_time_eq(&frame[2..18], expected_uuid)
        || !constant_time_eq(&frame[18..50], expected_token)
    {
        return Err(ZurvanError::Protocol(
            "TUIC v5 authentication failed".to_owned(),
        ));
    }
    Ok(())
}

/// Encodes a TUIC v5 `Connect` command (`[0x05][0x01][addr]`).
pub fn encode_tuic_connect(dest: &Address) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    out.push(TUIC_V5_VERSION);
    out.push(TuicCommand::Connect as u8);
    encode_tuic_addr(dest, &mut out)?;
    Ok(out)
}

/// Decodes a TUIC v5 `Connect` command header.
pub fn decode_tuic_connect(buf: &[u8]) -> Result<(Address, usize)> {
    if buf.len() < 3 || buf[0] != TUIC_V5_VERSION || buf[1] != TuicCommand::Connect as u8 {
        return Err(ZurvanError::Protocol(
            "malformed TUIC v5 Connect header".to_owned(),
        ));
    }
    let (addr, consumed) = decode_tuic_addr(&buf[2..])?;
    Ok((addr, 2 + consumed))
}

/// TUIC v5 `Packet` UDP relay datagram/stream unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicPacket {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub address: Address,
    pub payload: Bytes,
}

/// Encodes a TUIC v5 `Packet` frame (`[0x05][0x02][assoc_id(2)][pkt_id(2)][frag_total][frag_id][size(2)][addr][payload]`).
pub fn encode_tuic_packet(pkt: &TuicPacket) -> Result<Bytes> {
    let size = u16::try_from(pkt.payload.len())
        .map_err(|_| ZurvanError::Protocol("TUIC v5 packet payload exceeds 64 KiB".to_owned()))?;
    let mut addr_bytes = Vec::with_capacity(32);
    encode_tuic_addr(&pkt.address, &mut addr_bytes)?;

    let mut out = BytesMut::with_capacity(10 + addr_bytes.len() + pkt.payload.len());
    out.put_u8(TUIC_V5_VERSION);
    out.put_u8(TuicCommand::Packet as u8);
    out.put_u16(pkt.assoc_id);
    out.put_u16(pkt.pkt_id);
    out.put_u8(pkt.frag_total);
    out.put_u8(pkt.frag_id);
    out.put_u16(size);
    out.put_slice(&addr_bytes);
    out.put_slice(&pkt.payload);
    Ok(out.freeze())
}

/// Decodes a TUIC v5 `Packet` frame.
pub fn decode_tuic_packet(buf: &[u8]) -> Result<TuicPacket> {
    if buf.len() < 11 || buf[0] != TUIC_V5_VERSION || buf[1] != TuicCommand::Packet as u8 {
        return Err(ZurvanError::Protocol(
            "malformed TUIC v5 Packet frame".to_owned(),
        ));
    }
    let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
    let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_total = buf[6];
    let frag_id = buf[7];
    let size = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    let (address, consumed) = decode_tuic_addr(&buf[10..])?;
    let payload_start = 10 + consumed;
    if payload_start + size > buf.len() {
        return Err(ZurvanError::Protocol(
            "truncated TUIC v5 Packet payload".to_owned(),
        ));
    }
    Ok(TuicPacket {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        address,
        payload: Bytes::copy_from_slice(&buf[payload_start..payload_start + size]),
    })
}

/// Encodes a TUIC v5 `Dissociate` (`[0x05][0x03][assoc_id(2)]`) frame.
pub const fn encode_tuic_dissociate(assoc_id: u16) -> [u8; 4] {
    let id = assoc_id.to_be_bytes();
    [TUIC_V5_VERSION, TuicCommand::Dissociate as u8, id[0], id[1]]
}

/// Encodes a TUIC v5 `Heartbeat` (`[0x05][0x04]`) frame.
pub const fn encode_tuic_heartbeat() -> [u8; 2] {
    [TUIC_V5_VERSION, TuicCommand::Heartbeat as u8]
}

/// Strict per-UDP-session NAT table with idle timeout reaping to prevent memory growth during UDP floods.
#[derive(Debug)]
pub struct TuicUdpAssocTable {
    entries: DashMap<u16, AtomicU64>,
    max_assocs: usize,
    idle_timeout: Duration,
    epoch: Instant,
}

impl TuicUdpAssocTable {
    /// Creates a new bounded UDP association tracker.
    pub fn new(max_assocs: usize, idle_timeout: Duration) -> Self {
        Self {
            entries: DashMap::new(),
            max_assocs: max_assocs.max(16),
            idle_timeout,
            epoch: Instant::now(),
        }
    }

    /// Touches or registers `assoc_id`, enforcing `max_assocs`.
    pub fn touch(&self, assoc_id: u16) -> Result<()> {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(entry) = self.entries.get(&assoc_id) {
            entry.store(now_ms, Ordering::Relaxed);
            return Ok(());
        }
        if self.entries.len() >= self.max_assocs {
            return Err(ZurvanError::LimitExceeded(
                "TUIC v5 UDP association limit reached".to_owned(),
            ));
        }
        self.entries.insert(assoc_id, AtomicU64::new(now_ms));
        Ok(())
    }

    /// Explicitly removes an association upon receiving `Dissociate`.
    pub fn dissociate(&self, assoc_id: u16) -> bool {
        self.entries.remove(&assoc_id).is_some()
    }

    /// Reaps all idle UDP associations past `idle_timeout`, returning the count removed.
    pub fn reap_idle(&self) -> usize {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let limit_ms = u64::try_from(self.idle_timeout.as_millis()).unwrap_or(u64::MAX);
        let mut reaped = 0_usize;
        self.entries.retain(|_, ts| {
            let alive = now_ms.saturating_sub(ts.load(Ordering::Relaxed)) < limit_ms;
            if !alive {
                reaped += 1;
            }
            alive
        });
        reaped
    }

    /// Returns the count of active UDP associations.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no UDP associations are active.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn encode_tuic_addr(addr: &Address, out: &mut Vec<u8>) -> Result<()> {
    match &addr.host {
        Host::Domain(domain) => {
            let len = u8::try_from(domain.len()).map_err(|_| {
                ZurvanError::InvalidAddress("TUIC domain exceeds 255 bytes".to_owned())
            })?;
            out.push(0x00); // TUIC domain ATYP
            out.push(len);
            out.extend_from_slice(domain.as_bytes());
        }
        Host::Ip(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.push(0x02);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port.to_be_bytes());
    Ok(())
}

fn decode_tuic_addr(buf: &[u8]) -> Result<(Address, usize)> {
    let atyp = *buf
        .first()
        .ok_or_else(|| ZurvanError::Protocol("empty TUIC address".to_owned()))?;
    let (host, pos) = match atyp {
        0x00 => {
            let len =
                usize::from(*buf.get(1).ok_or_else(|| {
                    ZurvanError::Protocol("truncated TUIC domain len".to_owned())
                })?);
            if buf.len() < 2 + len + 2 {
                return Err(ZurvanError::Protocol("truncated TUIC domain".to_owned()));
            }
            let s = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 TUIC domain".to_owned()))?
                .to_owned();
            (Host::Domain(s), 2 + len)
        }
        0x01 => {
            if buf.len() < 7 {
                return Err(ZurvanError::Protocol("truncated TUIC IPv4".to_owned()));
            }
            (
                Host::Ip(IpAddr::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]))),
                5,
            )
        }
        0x02 => {
            if buf.len() < 19 {
                return Err(ZurvanError::Protocol("truncated TUIC IPv6".to_owned()));
            }
            let mut oct = [0_u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            (Host::Ip(IpAddr::V6(Ipv6Addr::from(oct))), 17)
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported TUIC address type: {other:#x}"
            )));
        }
    };
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    Ok((Address { host, port }, pos + 2))
}

/// Configuration for a live [`TuicOutbound`] client over QUIC (TUIC v5).
#[derive(Debug, Clone)]
pub struct TuicOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub uuid: [u8; 16],
    pub password: String,
    pub server_name: String,
    pub congestion_control: Option<String>,
    pub connect_timeout: std::time::Duration,
}

/// Live TUIC v5 client outbound over `quinn` QUIC with TLS-exporter token auth.
#[derive(Debug)]
pub struct TuicOutbound {
    config: TuicOutboundConfig,
}

impl TuicOutbound {
    /// Construct a [`TuicOutbound`].
    pub const fn new(config: TuicOutboundConfig) -> Self {
        Self { config }
    }

    async fn dial_tcp_inner(
        &self,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use zurvan_transport::{
            QuicBiStream, QuicCongestionControl, QuicOptions, bind_quic_client,
        };

        let remote_addr =
            tokio::net::lookup_host((self.config.server.as_str(), self.config.server_port))
                .await?
                .next()
                .ok_or_else(|| {
                    ZurvanError::InvalidAddress(format!(
                        "failed to resolve TUIC server '{}:{}'",
                        self.config.server, self.config.server_port
                    ))
                })?;

        let cc = match self
            .config
            .congestion_control
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("cubic") => QuicCongestionControl::Cubic,
            _ => QuicCongestionControl::Bbr,
        };
        let quic_opts = QuicOptions {
            congestion: cc,
            alpn: vec![b"h3".to_vec()],
            ..QuicOptions::default()
        };
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let endpoint = bind_quic_client(bind_addr, None, &quic_opts)?;
        let sni = if self.config.server_name.is_empty() {
            self.config.server.as_str()
        } else {
            self.config.server_name.as_str()
        };

        let connecting = endpoint
            .connect(remote_addr, sni)
            .map_err(|e| ZurvanError::Protocol(format!("TUIC QUIC connect: {e}")))?;
        let conn = tokio::time::timeout(self.config.connect_timeout, connecting)
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "tuic quic handshake",
                duration: self.config.connect_timeout,
            })?
            .map_err(|e| ZurvanError::Protocol(format!("TUIC QUIC handshake: {e}")))?;

        // Send TUIC v5 Authenticate command on a unidirectional stream
        let token =
            derive_tuic_exporter_token(&conn, &self.config.uuid, self.config.password.as_bytes())?;
        let auth_frame = encode_tuic_auth(&self.config.uuid, &token);
        let mut auth_uni = conn
            .open_uni()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC open_uni auth: {e}")))?;
        auth_uni
            .write_all(&auth_frame)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC write auth: {e}")))?;
        let _ = auth_uni.finish();

        // Open bidirectional stream for TCP Connect
        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC open_bi connect: {e}")))?;
        let connect_hdr = encode_tuic_connect(&meta.destination)?;
        send.write_all(&connect_hdr)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("TUIC write connect: {e}")))?;
        Ok(Box::new(QuicBiStream::new(send, recv)))
    }
}

impl zurvan_common::Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedStream>> {
        Box::pin(async move { self.dial_tcp_inner(meta).await })
    }

    fn dial_udp<'a>(
        &'a self,
        _meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedPacketConn>> {
        Box::pin(async move {
            Err(ZurvanError::Other(
                "TUIC UDP outbound requires association table wiring".to_owned(),
            ))
        })
    }
}
