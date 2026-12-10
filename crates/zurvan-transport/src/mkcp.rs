use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxedStream, ProxyStream, Result, ZurvanError};

pub const MKCP_CMD_PUSH: u8 = 81;
pub const MKCP_CMD_ACK: u8 = 82;
pub const MKCP_CMD_WASK: u8 = 83;
pub const MKCP_CMD_WINS: u8 = 84;
pub const MKCP_HEADER_LEN: usize = 24;

#[derive(Debug, Clone)]
pub struct MkcpConfig {
    pub mtu: u16,
    pub tti_ms: u16,
    pub uplink_capacity_mbps: u32,
    pub downlink_capacity_mbps: u32,
    pub congestion: bool,
    pub read_buffer_mb: u32,
    pub write_buffer_mb: u32,
    pub seed: Option<String>,
}

impl Default for MkcpConfig {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti_ms: 50,
            uplink_capacity_mbps: 5,
            downlink_capacity_mbps: 20,
            congestion: false,
            read_buffer_mb: 2,
            write_buffer_mb: 2,
            seed: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MkcpSegment {
    pub conv: u32,
    pub cmd: u8,
    pub frg: u8,
    pub wnd: u16,
    pub ts: u32,
    pub sn: u32,
    pub una: u32,
    pub payload: Vec<u8>,
}

pub fn encode_mkcp_segment(seg: &MkcpSegment) -> Result<Vec<u8>> {
    let len = u32::try_from(seg.payload.len())
        .map_err(|_| ZurvanError::Protocol("mKCP payload exceeds u32".into()))?;
    let mut out = BytesMut::with_capacity(MKCP_HEADER_LEN + seg.payload.len());
    out.put_u32_le(seg.conv);
    out.put_u8(seg.cmd);
    out.put_u8(seg.frg);
    out.put_u16_le(seg.wnd);
    out.put_u32_le(seg.ts);
    out.put_u32_le(seg.sn);
    out.put_u32_le(seg.una);
    out.put_u32_le(len);
    out.put_slice(&seg.payload);
    Ok(out.to_vec())
}

pub fn decode_mkcp_segment(buf: &[u8]) -> Result<(MkcpSegment, usize)> {
    if buf.len() < MKCP_HEADER_LEN {
        return Err(ZurvanError::Protocol("mKCP segment truncated".into()));
    }
    let conv = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let cmd = buf[4];
    let frg = buf[5];
    let wnd = u16::from_le_bytes([buf[6], buf[7]]);
    let ts = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let sn = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let una = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
    if buf.len() < MKCP_HEADER_LEN + len {
        return Err(ZurvanError::Protocol("mKCP payload truncated".into()));
    }
    Ok((
        MkcpSegment {
            conv,
            cmd,
            frg,
            wnd,
            ts,
            sn,
            una,
            payload: buf[MKCP_HEADER_LEN..MKCP_HEADER_LEN + len].to_vec(),
        },
        MKCP_HEADER_LEN + len,
    ))
}

#[derive(Debug)]
pub struct MkcpStream {
    inner: DuplexStream,
}

impl AsyncRead for MkcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MkcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for MkcpStream {}

fn xor_seed(data: &mut [u8], seed: Option<&[u8; 32]>) {
    if let Some(key) = seed {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= key[i % 32];
        }
    }
}

pub async fn connect_mkcp(remote: SocketAddr, config: MkcpConfig) -> Result<BoxedStream> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().map_err(|e| ZurvanError::Other(format!("{e}")))?
    } else {
        "0.0.0.0:0".parse().map_err(|e| ZurvanError::Other(format!("{e}")))?
    };
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    sock.connect(remote).await?;
    let conv: u32 = rand::random();
    let seed_key = config.seed.as_deref().map(|s| *blake3::hash(s.as_bytes()).as_bytes());
    let max_chunk = usize::from(config.mtu.max(128)).saturating_sub(MKCP_HEADER_LEN).max(64);
    let tti = Duration::from_millis(u64::from(config.tti_ms.clamp(10, 200)));

    let (client_end, mut bridge_end) = tokio::io::duplex(256 * 1024);
    let tok = CancellationToken::new();

    tokio::spawn(async move {
        let mut send_sn = 0_u32;
        let mut recv_nxt = 0_u32;
        let mut unacked: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut out_of_order: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut read_buf = vec![0_u8; max_chunk];
        let mut udp_buf = vec![0_u8; 65535];
        let mut tick = tokio::time::interval(tti);

        loop {
            tokio::select! {
                biased;
                () = tok.cancelled() => break,
                res = bridge_end.read(&mut read_buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let seg = MkcpSegment {
                                conv,
                                cmd: MKCP_CMD_PUSH,
                                frg: 0,
                                wnd: 128,
                                ts: 0,
                                sn: send_sn,
                                una: recv_nxt,
                                payload: read_buf[..n].to_vec(),
                            };
                            if let Ok(mut pkt) = encode_mkcp_segment(&seg) {
                                xor_seed(&mut pkt, seed_key.as_ref());
                                let _ = sock.send(&pkt).await;
                                unacked.insert(send_sn, pkt);
                                send_sn = send_sn.wrapping_add(1);
                            }
                        }
                    }
                }
                res = sock.recv(&mut udp_buf) => {
                    let Ok(n) = res else { break; };
                    xor_seed(&mut udp_buf[..n], seed_key.as_ref());
                    let Ok((seg, _)) = decode_mkcp_segment(&udp_buf[..n]) else { continue; };
                    if seg.conv != conv {
                        continue;
                    }
                    unacked.retain(|&sn, _| sn >= seg.una);
                    if seg.cmd == MKCP_CMD_ACK {
                        unacked.remove(&seg.sn);
                    } else if seg.cmd == MKCP_CMD_PUSH {
                        let ack = MkcpSegment {
                            conv,
                            cmd: MKCP_CMD_ACK,
                            frg: 0,
                            wnd: 128,
                            ts: seg.ts,
                            sn: seg.sn,
                            una: recv_nxt,
                            payload: Vec::new(),
                        };
                        if let Ok(mut apkt) = encode_mkcp_segment(&ack) {
                            xor_seed(&mut apkt, seed_key.as_ref());
                            let _ = sock.send(&apkt).await;
                        }
                        if seg.sn >= recv_nxt {
                            out_of_order.insert(seg.sn, seg.payload);
                            while let Some(data) = out_of_order.remove(&recv_nxt) {
                                recv_nxt = recv_nxt.wrapping_add(1);
                                if bridge_end.write_all(&data).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    for pkt in unacked.values() {
                        let _ = sock.send(pkt).await;
                    }
                }
            }
        }
    });

    Ok(Box::new(MkcpStream { inner: client_end }))
}

#[derive(Debug)]
pub struct MkcpListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(BoxedStream, SocketAddr)>,
    cancel: CancellationToken,
}

impl Drop for MkcpListener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl MkcpListener {
    #[allow(clippy::too_many_lines)]
    pub async fn bind(addr: SocketAddr, config: MkcpConfig) -> Result<Self> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let sock = Arc::new(UdpSocket::bind(addr).await?);
        let local_addr = sock.local_addr()?;
        let seed_key = config.seed.as_deref().map(|s| *blake3::hash(s.as_bytes()).as_bytes());
        let max_chunk = usize::from(config.mtu.max(128)).saturating_sub(MKCP_HEADER_LEN).max(64);
        let (accept_tx, accept_rx) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let tok = cancel.clone();

        tokio::spawn(async move {
            let mut sessions: HashMap<(SocketAddr, u32), mpsc::Sender<MkcpSegment>> = HashMap::new();
            let mut udp_buf = vec![0_u8; 65535];
            loop {
                tokio::select! {
                    biased;
                    () = tok.cancelled() => break,
                    res = sock.recv_from(&mut udp_buf) => {
                        let Ok((n, peer)) = res else { break; };
                        xor_seed(&mut udp_buf[..n], seed_key.as_ref());
                        let Ok((seg, _)) = decode_mkcp_segment(&udp_buf[..n]) else { continue; };
                        let key = (peer, seg.conv);
                        if let Some(tx) = sessions.get(&key) {
                            if tx.send(seg).await.is_err() {
                                sessions.remove(&key);
                            }
                            continue;
                        }
                        let (seg_tx, mut seg_rx) = mpsc::channel::<MkcpSegment>(128);
                        let _ = seg_tx.send(seg).await;
                        sessions.insert(key, seg_tx);

                        let (app_end, mut bridge_end) = tokio::io::duplex(256 * 1024);
                        let sess_cancel = tok.child_token();
                        let sess_tok = sess_cancel.clone();
                        let sock_c = Arc::clone(&sock);
                        let conv = key.1;
                        tokio::spawn(async move {
                            let mut send_sn = 0_u32;
                            let mut recv_nxt = 0_u32;
                            let mut out_of_order: HashMap<u32, Vec<u8>> = HashMap::new();
                            let mut read_buf = vec![0_u8; max_chunk];
                            loop {
                                tokio::select! {
                                    biased;
                                    () = sess_tok.cancelled() => break,
                                    maybe = seg_rx.recv() => {
                                        let Some(seg) = maybe else { break; };
                                        if seg.cmd == MKCP_CMD_PUSH {
                                            let ack = MkcpSegment {
                                                conv,
                                                cmd: MKCP_CMD_ACK,
                                                frg: 0,
                                                wnd: 128,
                                                ts: seg.ts,
                                                sn: seg.sn,
                                                una: recv_nxt,
                                                payload: Vec::new(),
                                            };
                                            if let Ok(mut apkt) = encode_mkcp_segment(&ack) {
                                                xor_seed(&mut apkt, seed_key.as_ref());
                                                let _ = sock_c.send_to(&apkt, peer).await;
                                            }
                                            if seg.sn >= recv_nxt {
                                                out_of_order.insert(seg.sn, seg.payload);
                                                while let Some(data) = out_of_order.remove(&recv_nxt) {
                                                    recv_nxt = recv_nxt.wrapping_add(1);
                                                    if bridge_end.write_all(&data).await.is_err() {
                                                        return;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    res = bridge_end.read(&mut read_buf) => {
                                        match res {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                let seg = MkcpSegment {
                                                    conv,
                                                    cmd: MKCP_CMD_PUSH,
                                                    frg: 0,
                                                    wnd: 128,
                                                    ts: 0,
                                                    sn: send_sn,
                                                    una: recv_nxt,
                                                    payload: read_buf[..n].to_vec(),
                                                };
                                                if let Ok(mut pkt) = encode_mkcp_segment(&seg) {
                                                    xor_seed(&mut pkt, seed_key.as_ref());
                                                    let _ = sock_c.send_to(&pkt, peer).await;
                                                    send_sn = send_sn.wrapping_add(1);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        });

                        let stream: BoxedStream = Box::new(MkcpStream { inner: app_end });
                        if accept_tx.send((stream, peer)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            rx: accept_rx,
            cancel,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&mut self) -> Result<(BoxedStream, SocketAddr)> {
        self.rx
            .recv()
            .await
            .ok_or(ZurvanError::Closed("mKCP listener closed"))
    }
}
