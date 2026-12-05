//! Hysteria 2 protocol: HTTP/3 auth & masquerading, TCP stream framing, QUIC datagram UDP
//! fragmentation/reassembly, Salamander BLAKE3-XOR obfuscator, and automatic port hopping.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::{blake3_hash, constant_time_eq};

/// Hysteria 2 TCP request frame type varint (`0x401`).
pub const HY2_TCP_REQUEST_TYPE: u64 = 0x401;
/// Hysteria 2 HTTP/3 authentication success status code (`233`).
pub const HY2_AUTH_STATUS_OK: u16 = 233;

/// Hysteria 2 HTTP/3 masquerading mode for unauthenticated active probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hysteria2Masquerade {
    StringBody {
        status: u16,
        content_type: String,
        body: String,
    },
    StaticDir {
        root: String,
    },
    ReverseProxy {
        target_url: String,
    },
}

/// Salamander UDP packet obfuscator (8-byte random salt + BLAKE3(password || salt) XOR keystream).
#[derive(Debug, Clone)]
pub struct SalamanderObfuscator {
    password: Vec<u8>,
}

impl SalamanderObfuscator {
    /// Creates a new [`SalamanderObfuscator`] from the shared `password`.
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            password: password.into(),
        }
    }

    /// Obfuscates a raw QUIC UDP datagram into a Salamander wire packet (`[salt(8)][xor_body]`).
    pub fn obfuscate(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut salt = [0_u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = self.derive_key(&salt);

        let mut out = Vec::with_capacity(8 + plaintext.len());
        out.extend_from_slice(&salt);
        for (i, &b) in plaintext.iter().enumerate() {
            out.push(b ^ key[i % key.len()]);
        }
        out
    }

    /// Reverses [`Self::obfuscate`], returning `None` if `wire` is shorter than the 8-byte salt.
    pub fn deobfuscate(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() < 8 {
            return None;
        }
        let key = self.derive_key(&wire[..8]);
        let mut out = Vec::with_capacity(wire.len() - 8);
        for (i, &b) in wire[8..].iter().enumerate() {
            out.push(b ^ key[i % key.len()]);
        }
        Some(out)
    }

    fn derive_key(&self, salt: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(self.password.len() + salt.len());
        input.extend_from_slice(&self.password);
        input.extend_from_slice(salt);
        blake3_hash(&input)
    }
}

/// Client-side automatic UDP port hopper across a configured inclusive port range.
#[derive(Debug)]
pub struct PortHopper {
    start_port: u16,
    end_port: u16,
    interval: Duration,
    current_port: AtomicU16,
    last_hop: std::sync::Mutex<Instant>,
}

impl PortHopper {
    /// Creates a new [`PortHopper`] over `[start_port, end_port]` hopping every `interval`.
    pub fn new(start_port: u16, end_port: u16, interval: Duration) -> Self {
        let (lo, hi) = if start_port <= end_port {
            (start_port, end_port)
        } else {
            (end_port, start_port)
        };
        let initial = rand::thread_rng().gen_range(lo..=hi);
        Self {
            start_port: lo,
            end_port: hi,
            interval,
            current_port: AtomicU16::new(initial),
            last_hop: std::sync::Mutex::new(Instant::now()),
        }
    }

    /// Returns the active destination port, hopping to a fresh random port if `interval` elapsed.
    pub fn current_or_hop(&self) -> u16 {
        if let Ok(mut last) = self.last_hop.lock()
            && last.elapsed() >= self.interval
        {
            let next = rand::thread_rng().gen_range(self.start_port..=self.end_port);
            self.current_port.store(next, Ordering::Relaxed);
            *last = Instant::now();
            return next;
        }
        self.current_port.load(Ordering::Relaxed)
    }

    /// Forces an immediate hop to a new port in the range.
    pub fn force_hop(&self) -> u16 {
        let next = rand::thread_rng().gen_range(self.start_port..=self.end_port);
        self.current_port.store(next, Ordering::Relaxed);
        if let Ok(mut last) = self.last_hop.lock() {
            *last = Instant::now();
        }
        next
    }
}

/// Validates Hysteria 2 HTTP/3 `Hysteria-Auth` header in constant time.
pub fn verify_hy2_auth(offered: &str, expected_password: &str) -> bool {
    constant_time_eq(offered.as_bytes(), expected_password.as_bytes())
}

/// Encodes and writes a Hysteria 2 TCP request header (`varint(0x401) + addr + padding`).
pub async fn write_hy2_tcp_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    address: &str,
    padding_len: usize,
) -> Result<()> {
    let mut buf = Vec::with_capacity(16 + address.len() + padding_len);
    encode_quic_varint(HY2_TCP_REQUEST_TYPE, &mut buf);
    encode_quic_varint(address.len() as u64, &mut buf);
    buf.extend_from_slice(address.as_bytes());
    encode_quic_varint(padding_len as u64, &mut buf);
    let start = buf.len();
    buf.resize(start + padding_len, 0);
    rand::thread_rng().fill_bytes(&mut buf[start..]);
    writer.write_all(&buf).await?;
    Ok(())
}

/// Reads and decodes a Hysteria 2 TCP request header, returning the target `"host:port"` string.
pub async fn read_hy2_tcp_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let req_type = read_quic_varint(reader).await?;
    if req_type != HY2_TCP_REQUEST_TYPE {
        return Err(ZurvanError::Protocol(format!(
            "unexpected Hysteria 2 stream type: {req_type:#x}"
        )));
    }
    let addr_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 address length overflow".to_owned()))?;
    if addr_len == 0 || addr_len > 2048 {
        return Err(ZurvanError::Protocol(
            "invalid Hysteria 2 address length".to_owned(),
        ));
    }
    let mut addr_bytes = vec![0_u8; addr_len];
    reader.read_exact(&mut addr_bytes).await?;
    let pad_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 padding length overflow".to_owned()))?;
    if pad_len > 4096 {
        return Err(ZurvanError::Protocol(
            "Hysteria 2 padding exceeds 4 KiB".to_owned(),
        ));
    }
    if pad_len > 0 {
        let mut discard = vec![0_u8; pad_len];
        reader.read_exact(&mut discard).await?;
    }
    String::from_utf8(addr_bytes)
        .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 Hysteria 2 address".to_owned()))
}

/// Writes a Hysteria 2 TCP response (`status(1) + msg + padding`).
pub async fn write_hy2_tcp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ok: bool,
    message: &str,
) -> Result<()> {
    let mut buf = Vec::with_capacity(8 + message.len());
    buf.push(u8::from(!ok));
    encode_quic_varint(message.len() as u64, &mut buf);
    buf.extend_from_slice(message.as_bytes());
    encode_quic_varint(0, &mut buf); // 0 padding
    writer.write_all(&buf).await?;
    Ok(())
}

/// Reads a Hysteria 2 TCP response, returning `Ok(())` on status `0` or an error with server message.
pub async fn read_hy2_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let status = reader.read_u8().await?;
    let msg_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 message length overflow".to_owned()))?;
    let mut msg = vec![0_u8; msg_len.min(1024)];
    if msg_len > 0 {
        reader.read_exact(&mut msg).await?;
    }
    let pad_len = usize::try_from(read_quic_varint(reader).await?)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 resp padding overflow".to_owned()))?;
    if pad_len > 0 {
        let mut discard = vec![0_u8; pad_len.min(4096)];
        reader.read_exact(&mut discard).await?;
    }
    if status == 0 {
        Ok(())
    } else {
        Err(ZurvanError::Protocol(format!(
            "Hysteria 2 server error ({status}): {}",
            String::from_utf8_lossy(&msg)
        )))
    }
}

/// Decoded Hysteria 2 QUIC datagram UDP fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hy2UdpFragment {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub address: String,
    pub payload: Bytes,
}

/// Fragments a Hysteria 2 UDP payload into one or more QUIC datagrams bounded by `max_datagram_len`.
pub fn fragment_hy2_udp(
    session_id: u32,
    packet_id: u16,
    address: &str,
    payload: &[u8],
    max_datagram_len: usize,
) -> Result<Vec<Bytes>> {
    let header_overhead = 8 + 2 + address.len();
    let max_chunk = max_datagram_len.saturating_sub(header_overhead).max(64);
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(max_chunk).collect()
    };
    let frag_count = u8::try_from(chunks.len()).map_err(|_| {
        ZurvanError::Protocol("Hysteria 2 UDP payload requires >255 fragments".to_owned())
    })?;

    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut buf = BytesMut::with_capacity(header_overhead + chunk.len());
        buf.put_u32(session_id);
        buf.put_u16(packet_id);
        buf.put_u8(idx as u8);
        buf.put_u8(frag_count);
        let mut var = Vec::with_capacity(4);
        encode_quic_varint(address.len() as u64, &mut var);
        buf.put_slice(&var);
        buf.put_slice(address.as_bytes());
        buf.put_slice(chunk);
        out.push(buf.freeze());
    }
    Ok(out)
}

/// Decodes a single Hysteria 2 QUIC datagram fragment.
pub fn decode_hy2_udp_fragment(raw: &[u8]) -> Result<Hy2UdpFragment> {
    if raw.len() < 9 {
        return Err(ZurvanError::Protocol(
            "Hysteria 2 UDP datagram too short".to_owned(),
        ));
    }
    let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let packet_id = u16::from_be_bytes([raw[4], raw[5]]);
    let frag_id = raw[6];
    let frag_count = raw[7];
    let (addr_len, consumed) = decode_quic_varint_slice(&raw[8..])?;
    let addr_len = usize::try_from(addr_len)
        .map_err(|_| ZurvanError::Protocol("Hysteria 2 UDP addr len overflow".to_owned()))?;
    let addr_start = 8 + consumed;
    let addr_end = addr_start + addr_len;
    if addr_end > raw.len() {
        return Err(ZurvanError::Protocol(
            "truncated Hysteria 2 UDP address".to_owned(),
        ));
    }
    let address = std::str::from_utf8(&raw[addr_start..addr_end])
        .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 Hysteria 2 UDP address".to_owned()))?
        .to_owned();
    Ok(Hy2UdpFragment {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        address,
        payload: Bytes::copy_from_slice(&raw[addr_end..]),
    })
}

type ReassemblySlot = (u8, String, BTreeMap<u8, Bytes>);

/// Bounded Hysteria 2 UDP fragment reassembler preventing OOM under packet loss or floods.
#[derive(Debug)]
pub struct Hy2UdpReassembler {
    max_in_flight: usize,
    in_flight: DashMap<(u32, u16), ReassemblySlot>,
}

impl Hy2UdpReassembler {
    /// Creates a new bounded reassembler capped at `max_in_flight` partial packets.
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(16),
            in_flight: DashMap::new(),
        }
    }

    /// Feeds a decoded [`Hy2UdpFragment`], returning `(address, complete_payload)` once all
    /// fragments have arrived.
    pub fn push(&self, frag: Hy2UdpFragment) -> Option<(String, Bytes)> {
        if frag.frag_count <= 1 {
            return Some((frag.address, frag.payload));
        }
        let key = (frag.session_id, frag.packet_id);
        if !self.in_flight.contains_key(&key) && self.in_flight.len() >= self.max_in_flight {
            return None;
        }
        let mut complete = false;
        {
            let mut entry = self
                .in_flight
                .entry(key)
                .or_insert_with(|| (frag.frag_count, frag.address.clone(), BTreeMap::new()));
            entry.2.insert(frag.frag_id, frag.payload);
            if entry.2.len() == usize::from(entry.0) {
                complete = true;
            }
        }
        if complete && let Some((_, (_, addr, parts))) = self.in_flight.remove(&key) {
            let total: usize = parts.values().map(Bytes::len).sum();
            let mut combined = BytesMut::with_capacity(total);
            for part in parts.into_values() {
                combined.put_slice(&part);
            }
            return Some((addr, combined.freeze()));
        }
        None
    }
}

fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn decode_quic_varint_slice(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| ZurvanError::Protocol("empty QUIC varint".to_owned()))?;
    let len = 1_usize << (first >> 6);
    if buf.len() < len {
        return Err(ZurvanError::Protocol("truncated QUIC varint".to_owned()));
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

async fn read_quic_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let first = reader.read_u8().await?;
    let len = 1_usize << (first >> 6);
    let mut val = u64::from(first & 0x3F);
    for _ in 1..len {
        let b = reader.read_u8().await?;
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

/// Configuration for a live [`Hysteria2Outbound`] client over QUIC + Brutal CC.
#[derive(Debug, Clone)]
pub struct Hysteria2OutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub server_name: String,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
    pub connect_timeout: std::time::Duration,
}

/// Live Hysteria 2 client outbound backed by `quinn` QUIC + Brutal congestion control.
#[derive(Debug)]
pub struct Hysteria2Outbound {
    config: Hysteria2OutboundConfig,
}

impl Hysteria2Outbound {
    /// Construct a [`Hysteria2Outbound`].
    pub const fn new(config: Hysteria2OutboundConfig) -> Self {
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
                        "failed to resolve Hysteria2 server '{}:{}'",
                        self.config.server, self.config.server_port
                    ))
                })?;

        let cc = if let Some(mbps) = self.config.up_mbps {
            QuicCongestionControl::Brutal {
                target_bps: mbps.saturating_mul(125_000),
            }
        } else {
            QuicCongestionControl::Bbr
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
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 QUIC connect: {e}")))?;
        let conn = tokio::time::timeout(self.config.connect_timeout, connecting)
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "hysteria2 quic handshake",
                duration: self.config.connect_timeout,
            })?
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 QUIC handshake: {e}")))?;

        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 open_bi: {e}")))?;
        let mut bi = QuicBiStream::new(send, recv);
        write_hy2_tcp_request(&mut bi, &meta.destination.to_string(), 16).await?;
        read_hy2_tcp_response(&mut bi).await?;
        Ok(Box::new(bi))
    }
}

impl zurvan_common::Outbound for Hysteria2Outbound {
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
                "Hysteria2 UDP datagram outbound requires session table wiring".to_owned(),
            ))
        })
    }
}
