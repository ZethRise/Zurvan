//! Lightweight stream multiplexer (`smux`/`sing-mux` style) with optional padding,
//! bounded per-stream backpressure, and unified zero-leak cancellation.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zurvan_common::{ProxyStream, Result, ZurvanError};

const MUX_VER: u8 = 0x01;
const CMD_SYN: u8 = 0x01;
const CMD_FIN: u8 = 0x02;
const CMD_PSH: u8 = 0x03;
const CMD_NOP: u8 = 0x04;
const MAX_MUX_PAYLOAD: usize = 32 * 1024;

/// Configuration for [`MuxSession`].
#[derive(Debug, Clone, Copy)]
pub struct MuxConfig {
    /// Bounded incoming queue depth per multiplexed sub-stream.
    pub stream_channel_depth: usize,
    /// Enable optional random frame padding (0 = disabled).
    pub max_padding: u16,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            stream_channel_depth: 64,
            max_padding: 0,
        }
    }
}

/// Multiplexed session driving many concurrent [`MuxStream`]s over one underlying [`ProxyStream`].
#[derive(Debug)]
pub struct MuxSession {
    next_id: AtomicU32,
    out_tx: mpsc::Sender<Bytes>,
    streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<MuxStream>>,
    cancel: CancellationToken,
    config: MuxConfig,
}

impl MuxSession {
    /// Starts a client or server [`MuxSession`] over `transport`.
    pub fn new<S: ProxyStream>(
        transport: S,
        is_client: bool,
        config: MuxConfig,
        parent_cancel: &CancellationToken,
    ) -> Arc<Self> {
        let cancel = parent_cancel.child_token();
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(256);
        let (accept_tx, accept_rx) = mpsc::channel::<MuxStream>(64);
        let streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());

        let (mut reader, mut writer) = tokio::io::split(transport);

        // Writer loop
        let w_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = w_cancel.cancelled() => break,
                    maybe_frame = out_rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if writer.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = writer.shutdown().await;
            w_cancel.cancel();
        });

        // Reader demux loop
        let r_streams = Arc::clone(&streams);
        let r_out_tx = out_tx.clone();
        let r_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut hdr = [0_u8; 10]; // ver(1) + cmd(1) + id(4) + len(2) + pad(2)
            loop {
                let read_res = tokio::select! {
                    biased;
                    () = r_cancel.cancelled() => break,
                    res = reader.read_exact(&mut hdr) => res,
                };
                if read_res.is_err() || hdr[0] != MUX_VER {
                    break;
                }
                let cmd = hdr[1];
                let id = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
                let data_len = usize::from(u16::from_be_bytes([hdr[6], hdr[7]]));
                let pad_len = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
                if data_len > MAX_MUX_PAYLOAD || pad_len > 2048 {
                    break;
                }

                let mut payload = vec![0_u8; data_len];
                if data_len > 0 && reader.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if pad_len > 0 {
                    let mut discard = vec![0_u8; pad_len];
                    if reader.read_exact(&mut discard).await.is_err() {
                        break;
                    }
                }

                match cmd {
                    CMD_SYN => {
                        let (tx, rx) = mpsc::channel(config.stream_channel_depth.max(4));
                        r_streams.insert(id, tx);
                        let sub = MuxStream {
                            id,
                            rx,
                            rx_buf: Bytes::new(),
                            out_tx: r_out_tx.clone(),
                            streams: Arc::clone(&r_streams),
                            max_padding: config.max_padding,
                            closed: false,
                        };
                        if accept_tx.send(sub).await.is_err() {
                            r_streams.remove(&id);
                        }
                    }
                    CMD_PSH => {
                        if let Some(tx) = r_streams.get(&id).map(|e| e.value().clone()) {
                            let _ = tx.send(Bytes::from(payload)).await;
                        }
                    }
                    CMD_FIN => {
                        let _ = r_streams.remove(&id);
                    }
                    CMD_NOP => {}
                    _ => break,
                }
            }
            r_streams.clear();
            r_cancel.cancel();
        });

        Arc::new(Self {
            // Odd IDs for client, even IDs for server (eliminates stream ID collisions).
            next_id: AtomicU32::new(if is_client { 1 } else { 2 }),
            out_tx,
            streams,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            cancel,
            config,
        })
    }

    /// Opens a new logical outbound [`MuxStream`] over this session.
    pub async fn open_stream(&self) -> Result<MuxStream> {
        if self.cancel.is_cancelled() {
            return Err(ZurvanError::Cancelled);
        }
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(self.config.stream_channel_depth.max(4));
        self.streams.insert(id, tx);

        let syn = encode_mux_frame(CMD_SYN, id, &[], self.config.max_padding);
        self.out_tx
            .send(syn)
            .await
            .map_err(|_| ZurvanError::Closed("mux session writer closed"))?;

        Ok(MuxStream {
            id,
            rx,
            rx_buf: Bytes::new(),
            out_tx: self.out_tx.clone(),
            streams: Arc::clone(&self.streams),
            max_padding: self.config.max_padding,
            closed: false,
        })
    }

    /// Accepts the next inbound logical [`MuxStream`] opened by the peer.
    pub async fn accept_stream(&self) -> Result<MuxStream> {
        let mut guard = self.accept_rx.lock().await;
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(ZurvanError::Cancelled),
            maybe = guard.recv() => maybe.ok_or(ZurvanError::Closed("mux session closed")),
        }
    }

    /// Sends a keepalive `NOP` frame.
    pub async fn ping(&self) -> Result<()> {
        let nop = encode_mux_frame(CMD_NOP, 0, &[], 0);
        self.out_tx
            .send(nop)
            .await
            .map_err(|_| ZurvanError::Closed("mux session closed"))
    }

    /// Closes the entire multiplexed session and all child streams.
    pub fn close(&self) {
        self.cancel.cancel();
    }
}

/// Logical bidirectional stream multiplexed inside a [`MuxSession`].
#[derive(Debug)]
pub struct MuxStream {
    id: u32,
    rx: mpsc::Receiver<Bytes>,
    rx_buf: Bytes,
    out_tx: mpsc::Sender<Bytes>,
    streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    max_padding: u16,
    closed: bool,
}

impl MuxStream {
    /// Returns this logical sub-stream's ID.
    pub const fn id(&self) -> u32 {
        self.id
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let _ = self.streams.remove(&self.id);
        if !self.closed {
            let fin = encode_mux_frame(CMD_FIN, self.id, &[], 0);
            let _ = self.out_tx.try_send(fin);
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.rx_buf.is_empty() {
            let n = this.rx_buf.len().min(buf.remaining());
            buf.put_slice(&this.rx_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.rx_buf = chunk.slice(n..);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let chunk_len = buf.len().min(MAX_MUX_PAYLOAD);
        let frame = encode_mux_frame(CMD_PSH, self.id, &buf[..chunk_len], self.max_padding);
        match self.out_tx.try_send(frame) {
            Ok(()) => Poll::Ready(Ok(chunk_len)),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            let fin = encode_mux_frame(CMD_FIN, self.id, &[], 0);
            let _ = self.out_tx.try_send(fin);
        }
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for MuxStream {}

fn encode_mux_frame(cmd: u8, id: u32, payload: &[u8], max_padding: u16) -> Bytes {
    let pad_len: u16 = if max_padding > 0 && cmd == CMD_PSH {
        rand::thread_rng().gen_range(0..=max_padding)
    } else {
        0
    };
    let mut out = BytesMut::with_capacity(10 + payload.len() + usize::from(pad_len));
    out.put_u8(MUX_VER);
    out.put_u8(cmd);
    out.put_u32(id);
    out.put_u16(payload.len() as u16);
    out.put_u16(pad_len);
    out.put_slice(payload);
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + usize::from(pad_len), 0);
        rand::thread_rng().fill_bytes(&mut out[start..]);
    }
    out.freeze()
}

/// Canonical `sing-mux` magic destination domain (`sp.mux.sing-box.arpa:444`).
pub const SING_MUX_DESTINATION_HOST: &str = "sp.mux.sing-box.arpa";
pub const SING_MUX_DESTINATION_PORT: u16 = 444;
pub const SING_MUX_VERSION: u8 = 1;

/// Multiplexing protocol negotiated in a `sing-mux` v1 handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SingMuxProtocol {
    Smux = 0,
    Yamux = 1,
    H2Mux = 2,
}

impl SingMuxProtocol {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Smux),
            1 => Ok(Self::Yamux),
            2 => Ok(Self::H2Mux),
            other => Err(ZurvanError::Protocol(format!(
                "unsupported sing-mux protocol byte: {other}"
            ))),
        }
    }
}

/// `sing-mux` v1 connection handshake header (`version(1) || protocol(1) || padding(1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingMuxRequest {
    pub version: u8,
    pub protocol: SingMuxProtocol,
    pub padding: bool,
}

/// Encode a `sing-mux` v1 session header into 3 bytes.
pub fn encode_sing_mux_request(req: SingMuxRequest) -> [u8; 3] {
    [req.version, req.protocol as u8, u8::from(req.padding)]
}

/// Decode a `sing-mux` v1 session header from 3 bytes.
pub fn decode_sing_mux_request(raw: &[u8]) -> Result<SingMuxRequest> {
    if raw.len() < 3 {
        return Err(ZurvanError::Protocol("truncated sing-mux request".into()));
    }
    if raw[0] != SING_MUX_VERSION {
        return Err(ZurvanError::Protocol(format!(
            "unsupported sing-mux version: {}",
            raw[0]
        )));
    }
    Ok(SingMuxRequest {
        version: raw[0],
        protocol: SingMuxProtocol::from_u8(raw[1])?,
        padding: raw[2] != 0,
    })
}

/// Per-stream metadata header sent at the start of each `sing-mux` sub-stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingMuxStreamRequest {
    /// `1` = TCP, `2` = UDP.
    pub network: u8,
    /// Bit 0 = PacketAddr (UDP full-cone), Bit 1 = MultiStream.
    pub flags: u16,
    pub destination: zurvan_common::Address,
}

/// Encode a `sing-mux` sub-stream header (`network(1) || flags(2) || socks_addr`).
pub fn encode_sing_mux_stream_request(req: &SingMuxStreamRequest) -> Result<Vec<u8>> {
    use zurvan_common::Host;

    let mut out = BytesMut::with_capacity(32);
    out.put_u8(req.network);
    out.put_u16(req.flags);
    match &req.destination.host {
        Host::Ip(std::net::IpAddr::V4(v4)) => {
            out.put_u8(0x01);
            out.put_slice(&v4.octets());
        }
        Host::Ip(std::net::IpAddr::V6(v6)) => {
            out.put_u8(0x04);
            out.put_slice(&v6.octets());
        }
        Host::Domain(dom) => {
            let len = u8::try_from(dom.len())
                .map_err(|_| ZurvanError::Protocol("sing-mux domain exceeds 255 bytes".into()))?;
            out.put_u8(0x03);
            out.put_u8(len);
            out.put_slice(dom.as_bytes());
        }
    }
    out.put_u16(req.destination.port);
    Ok(out.to_vec())
}

/// Decode a `sing-mux` sub-stream header into `(request, bytes_consumed)`.
pub fn decode_sing_mux_stream_request(raw: &[u8]) -> Result<(SingMuxStreamRequest, usize)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    if raw.len() < 4 {
        return Err(ZurvanError::Protocol(
            "truncated sing-mux stream request".into(),
        ));
    }
    let network = raw[0];
    let flags = u16::from_be_bytes([raw[1], raw[2]]);
    let atyp = raw[3];
    let (host, pos) = match atyp {
        0x01 => {
            if raw.len() < 10 {
                return Err(ZurvanError::Protocol("truncated sing-mux IPv4".into()));
            }
            let ip = IpAddr::V4(Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]));
            (zurvan_common::Host::Ip(ip), 8)
        }
        0x04 => {
            if raw.len() < 22 {
                return Err(ZurvanError::Protocol("truncated sing-mux IPv6".into()));
            }
            let mut oct = [0_u8; 16];
            oct.copy_from_slice(&raw[4..20]);
            (zurvan_common::Host::Ip(IpAddr::V6(Ipv6Addr::from(oct))), 20)
        }
        0x03 => {
            if raw.len() < 5 {
                return Err(ZurvanError::Protocol(
                    "truncated sing-mux domain len".into(),
                ));
            }
            let dlen = usize::from(raw[4]);
            if raw.len() < 5 + dlen + 2 {
                return Err(ZurvanError::Protocol("truncated sing-mux domain".into()));
            }
            let dom = String::from_utf8_lossy(&raw[5..5 + dlen]).into_owned();
            (zurvan_common::Host::Domain(dom), 5 + dlen)
        }
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported sing-mux atyp: {other:#x}"
            )));
        }
    };
    let port = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
    let destination = match host {
        zurvan_common::Host::Ip(ip) => {
            zurvan_common::Address::from_socket_addr(SocketAddr::new(ip, port))
        }
        zurvan_common::Host::Domain(d) => zurvan_common::Address::from_domain(d, port),
    };
    Ok((
        SingMuxStreamRequest {
            network,
            flags,
            destination,
        },
        pos + 2,
    ))
}

#[cfg(test)]
mod sing_mux_tests {
    use super::*;

    #[test]
    fn sing_mux_v1_and_stream_request_roundtrip() {
        let req = SingMuxRequest {
            version: SING_MUX_VERSION,
            protocol: SingMuxProtocol::H2Mux,
            padding: true,
        };
        let wire = encode_sing_mux_request(req);
        assert_eq!(decode_sing_mux_request(&wire).unwrap(), req);

        let stream_req = SingMuxStreamRequest {
            network: 1,
            flags: 0x0003,
            destination: zurvan_common::Address::from_domain("dns.google", 443),
        };
        let encoded = encode_sing_mux_stream_request(&stream_req).unwrap();
        let (decoded, used) = decode_sing_mux_stream_request(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(decoded, stream_req);
    }
}
