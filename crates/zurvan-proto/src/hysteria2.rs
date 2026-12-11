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

pub const HY2_TCP_REQUEST_TYPE: u64 = 0x401;

pub const HY2_AUTH_STATUS_OK: u16 = 233;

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

#[derive(Debug, Clone)]
pub struct SalamanderObfuscator {
    password: Vec<u8>,
}

impl SalamanderObfuscator {
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            password: password.into(),
        }
    }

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

#[derive(Debug)]
pub struct PortHopper {
    start_port: u16,
    end_port: u16,
    interval: Duration,
    current_port: AtomicU16,
    last_hop: std::sync::Mutex<Instant>,
}

impl PortHopper {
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

    pub fn force_hop(&self) -> u16 {
        let next = rand::thread_rng().gen_range(self.start_port..=self.end_port);
        self.current_port.store(next, Ordering::Relaxed);
        if let Ok(mut last) = self.last_hop.lock() {
            *last = Instant::now();
        }
        next
    }
}

pub fn verify_hy2_auth(offered: &str, expected_password: &str) -> bool {
    constant_time_eq(offered.as_bytes(), expected_password.as_bytes())
}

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

pub async fn write_hy2_tcp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ok: bool,
    message: &str,
) -> Result<()> {
    let mut buf = Vec::with_capacity(8 + message.len());
    buf.push(u8::from(!ok));
    encode_quic_varint(message.len() as u64, &mut buf);
    buf.extend_from_slice(message.as_bytes());
    encode_quic_varint(0, &mut buf);
    writer.write_all(&buf).await?;
    Ok(())
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hy2UdpFragment {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub address: String,
    pub payload: Bytes,
}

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

#[derive(Debug)]
pub struct Hy2UdpReassembler {
    max_in_flight: usize,
    in_flight: DashMap<(u32, u16), ReassemblySlot>,
}

impl Hy2UdpReassembler {
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(16),
            in_flight: DashMap::new(),
        }
    }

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

#[derive(Debug, Clone)]
pub struct Hysteria2OutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub server_name: String,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
    pub obfs_password: Option<String>,
    pub hop_ports: Vec<u16>,
    pub hop_interval: std::time::Duration,
    pub connect_timeout: std::time::Duration,
}

fn encode_h3_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_quic_varint(frame_type, &mut out);
    encode_quic_varint(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

fn encode_qpack_literal_header(name: &str, value: &str, out: &mut Vec<u8>) {
    let name_bytes = name.as_bytes();
    let val_bytes = value.as_bytes();
    encode_qpack_prefixed_int(0x20, 3, name_bytes.len() as u64, out);
    out.extend_from_slice(name_bytes);
    encode_qpack_prefixed_int(0x00, 7, val_bytes.len() as u64, out);
    out.extend_from_slice(val_bytes);
}

fn encode_qpack_prefixed_int(prefix_mask: u8, prefix_bits: u8, mut val: u64, out: &mut Vec<u8>) {
    let max_prefix = (1_u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7F) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

pub fn encode_hy2_h3_auth_request(password: &str, rx_bps: u64) -> Vec<u8> {
    let mut header_block = Vec::with_capacity(128 + password.len());
    header_block.push(0x00);
    header_block.push(0x00);
    header_block.push(0xC0 | 0x14);
    header_block.push(0xC0 | 0x17);
    encode_qpack_literal_header(":authority", "hysteria", &mut header_block);
    encode_qpack_literal_header(":path", "/auth", &mut header_block);
    encode_qpack_literal_header("hysteria-auth", password, &mut header_block);
    encode_qpack_literal_header("hysteria-cc-rx", &rx_bps.to_string(), &mut header_block);
    let pad_len = rand::thread_rng().gen_range(64..=128);
    let pad: String = (0..pad_len).map(|_| 'a').collect();
    encode_qpack_literal_header("hysteria-padding", &pad, &mut header_block);
    encode_h3_frame(0x01, &header_block)
}

pub fn encode_hy2_h3_auth_response(status: u16, udp_enabled: bool, rx_bps: u64) -> Vec<u8> {
    let mut header_block = Vec::with_capacity(96);
    header_block.push(0x00);
    header_block.push(0x00);
    encode_qpack_literal_header(":status", &status.to_string(), &mut header_block);
    encode_qpack_literal_header(
        "hysteria-udp",
        if udp_enabled { "true" } else { "false" },
        &mut header_block,
    );
    encode_qpack_literal_header("hysteria-cc-rx", &rx_bps.to_string(), &mut header_block);
    encode_h3_frame(0x01, &header_block)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn verify_hy2_h3_auth_response(raw: &[u8]) -> Result<()> {
    let (frame_type, consumed_t) = decode_quic_varint_slice(raw)?;
    if frame_type != 0x01 {
        return Err(ZurvanError::Protocol(format!(
            "unexpected Hysteria2 auth HTTP/3 frame type: {frame_type:#x}"
        )));
    }
    let (frame_len, consumed_l) = decode_quic_varint_slice(&raw[consumed_t..])?;
    let body_start = consumed_t + consumed_l;
    let body_len = usize::try_from(frame_len)
        .map_err(|_| ZurvanError::Protocol("Hysteria2 auth frame length overflow".to_owned()))?;
    let body_end = body_start.saturating_add(body_len).min(raw.len());
    let body = &raw[body_start..body_end];
    if contains_subslice(body, b"233") {
        Ok(())
    } else {
        Err(ZurvanError::Protocol(
            "Hysteria2 server rejected /auth handshake (expected HTTP/3 233)".to_owned(),
        ))
    }
}

struct Hy2Session {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
}

impl std::fmt::Debug for Hy2Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2Session")
            .field("remote", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

fn parse_hy2_address(s: &str) -> Result<zurvan_common::Address> {
    if let Ok(sock) = s.parse::<std::net::SocketAddr>() {
        return Ok(zurvan_common::Address::from_socket_addr(sock));
    }
    let (host, port_s) = s
        .rsplit_once(':')
        .ok_or_else(|| ZurvanError::InvalidAddress(format!("invalid Hysteria2 addr '{s}'")))?;
    let port: u16 = port_s
        .parse()
        .map_err(|_| ZurvanError::InvalidAddress(format!("invalid Hysteria2 port '{port_s}'")))?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
        Ok(zurvan_common::Address::from_ip(ip, port))
    } else {
        Ok(zurvan_common::Address::from_domain(host_clean.to_owned(), port))
    }
}

#[derive(Debug)]
pub struct Hy2UdpPacketConn {
    conn: quinn::Connection,
    session_id: u32,
    next_packet_id: AtomicU16,
    reassembler: Hy2UdpReassembler,
    local_addr: std::net::SocketAddr,
}

impl Hy2UdpPacketConn {
    fn new(conn: quinn::Connection, session_id: u32) -> Self {
        let local_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
        );
        Self {
            conn,
            session_id,
            next_packet_id: AtomicU16::new(1),
            reassembler: Hy2UdpReassembler::new(256),
            local_addr,
        }
    }
}

impl zurvan_common::PacketConn for Hy2UdpPacketConn {
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> zurvan_common::BoxFuture<'a, Result<(usize, zurvan_common::Address)>> {
        Box::pin(async move {
            loop {
                let dgram = self
                    .conn
                    .read_datagram()
                    .await
                    .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 UDP recv: {e}")))?;
                let Ok(frag) = decode_hy2_udp_fragment(&dgram) else {
                    continue;
                };
                if frag.session_id != self.session_id {
                    continue;
                }
                if let Some((addr_str, payload)) = self.reassembler.push(frag) {
                    let addr = parse_hy2_address(&addr_str)?;
                    let n = payload.len().min(buf.len());
                    buf[..n].copy_from_slice(&payload[..n]);
                    return Ok((n, addr));
                }
            }
        })
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a zurvan_common::Address,
    ) -> zurvan_common::BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
            let pkt_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
            let frags = fragment_hy2_udp(
                self.session_id,
                pkt_id,
                &target.to_string(),
                buf,
                max_dgram,
            )?;
            for frag in frags {
                self.conn
                    .send_datagram(frag)
                    .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 UDP send: {e}")))?;
            }
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.local_addr)
    }

    fn close(&self) -> zurvan_common::BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug)]
pub struct Hysteria2Outbound {
    config: Hysteria2OutboundConfig,
    session: tokio::sync::Mutex<Option<std::sync::Arc<Hy2Session>>>,
    next_udp_session: std::sync::atomic::AtomicU32,
}

impl Hysteria2Outbound {
    pub fn new(config: Hysteria2OutboundConfig) -> Self {
        Self {
            config,
            session: tokio::sync::Mutex::new(None),
            next_udp_session: std::sync::atomic::AtomicU32::new(1),
        }
    }

    async fn connect_fresh_session(&self) -> Result<std::sync::Arc<Hy2Session>> {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use zurvan_transport::{QuicCongestionControl, QuicOptions, bind_quic_client};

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
            salamander_password: self.config.obfs_password.clone(),
            hop_ports: self.config.hop_ports.clone(),
            hop_interval: self.config.hop_interval,
            logical_server_port: self.config.server_port,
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

        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 open_uni control: {e}")))?;
        let mut settings_stream = vec![0x00];
        settings_stream.extend_from_slice(&encode_h3_frame(0x04, &[]));
        ctrl.write_all(&settings_stream)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 write settings: {e}")))?;

        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 open_bi auth: {e}")))?;
        let rx_bps = self
            .config
            .down_mbps
            .unwrap_or(0)
            .saturating_mul(125_000);
        let auth_req = encode_hy2_h3_auth_request(&self.config.password, rx_bps);
        auth_send
            .write_all(&auth_req)
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 write auth: {e}")))?;
        let _ = auth_send.finish();

        let auth_resp = tokio::time::timeout(
            self.config.connect_timeout,
            auth_recv.read_to_end(8192),
        )
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "hysteria2 auth response",
            duration: self.config.connect_timeout,
        })?
        .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 read auth response: {e}")))?;
        verify_hy2_h3_auth_response(&auth_resp)?;

        Ok(std::sync::Arc::new(Hy2Session {
            _endpoint: endpoint,
            conn,
        }))
    }

    async fn get_or_connect_session(&self) -> Result<(std::sync::Arc<Hy2Session>, bool)> {
        let mut guard = self.session.lock().await;
        if let Some(ref existing) = *guard
            && existing.conn.close_reason().is_none()
        {
            return Ok((std::sync::Arc::clone(existing), true));
        }
        let fresh = self.connect_fresh_session().await?;
        *guard = Some(std::sync::Arc::clone(&fresh));
        drop(guard);
        Ok((fresh, false))
    }

    async fn invalidate_session(&self, failed: &std::sync::Arc<Hy2Session>) {
        let mut guard = self.session.lock().await;
        if guard
            .as_ref()
            .is_some_and(|cur| std::sync::Arc::ptr_eq(cur, failed) || cur.conn.close_reason().is_some())
        {
            *guard = None;
        }
    }

    async fn open_tcp_on(
        session: &Hy2Session,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        let (send, recv) = session
            .conn
            .open_bi()
            .await
            .map_err(|e| ZurvanError::Protocol(format!("Hysteria2 open_bi: {e}")))?;
        let mut bi = zurvan_transport::QuicBiStream::new(send, recv);
        write_hy2_tcp_request(&mut bi, &meta.destination.to_string(), 16).await?;
        read_hy2_tcp_response(&mut bi).await?;
        Ok(Box::new(bi))
    }

    async fn dial_tcp_inner(
        &self,
        meta: &zurvan_common::SessionMeta,
    ) -> Result<zurvan_common::BoxedStream> {
        let (session, reused) = self.get_or_connect_session().await?;
        match Self::open_tcp_on(&session, meta).await {
            Ok(stream) => Ok(stream),
            Err(first_err) if reused => {
                self.invalidate_session(&session).await;
                let (fresh, _) = self.get_or_connect_session().await?;
                Self::open_tcp_on(&fresh, meta).await.map_err(|_| first_err)
            }
            Err(err) => {
                self.invalidate_session(&session).await;
                Err(err)
            }
        }
    }

    async fn dial_udp_inner(&self) -> Result<zurvan_common::BoxedPacketConn> {
        let (session, _) = self.get_or_connect_session().await?;
        let session_id = self.next_udp_session.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Hy2UdpPacketConn::new(
            session.conn.clone(),
            session_id,
        )))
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
        Box::pin(async move { self.dial_udp_inner().await })
    }
}
