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
