//! Leak-free XHTTP (SplitHTTP) transport (H1 / H2 / H3-ready) with bounded reordering queues,
//! unified GET/POST cancellation, aggressive idle reaping, and non-uniform anti-DPI padding.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use rand::Rng as _;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use zurvan_common::{Result, ZurvanError};

/// XHTTP transport mode (matching Xray-core v26 semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XhttpMode {
    /// Single bidirectional HTTP/2 or HTTP/3 stream (`POST` with streaming request & response body).
    StreamOne,
    /// Separate streaming `POST` uplink + `GET` downlink.
    StreamUp,
    /// Sequenced `POST /<path>/<session_id>/<seq>` uploads + `GET /<path>/<session_id>` downlink.
    PacketUp,
    /// Automatically chooses `StreamOne` on H2/H3 or `PacketUp` on H1/CDNs.
    #[default]
    Auto,
}

/// Optional decoupled downlink endpoint (`downloadSettings`) for asymmetric CDN routing.
#[derive(Debug, Clone)]
pub struct DownloadSettings {
    pub host: String,
    pub path: String,
    pub mode: XhttpMode,
}

/// Non-uniform, multi-modal web-traffic padding generator defeating Xray's predictable
/// uniform 100–1000 byte `X-Padding` DPI signature.
#[derive(Debug, Clone, Copy)]
pub struct AdaptivePaddingProfile {
    /// Probability weight (0..100) for small API-like padding (32..256 B).
    pub small_weight: u8,
    /// Probability weight (0..100) for medium JSON-like padding (256..1200 B).
    pub medium_weight: u8,
    /// Hard maximum padding size (bytes).
    pub max_bytes: usize,
}

impl Default for AdaptivePaddingProfile {
    fn default() -> Self {
        Self {
            small_weight: 55,
            medium_weight: 35,
            max_bytes: 2048,
        }
    }
}

impl AdaptivePaddingProfile {
    /// Samples a realistic non-uniform padding length in bytes.
    pub fn sample_len(&self) -> usize {
        let mut rng = rand::thread_rng();
        let roll: u8 = rng.gen_range(0..100);
        let raw = if roll < self.small_weight {
            rng.gen_range(32..=256)
        } else if roll < self.small_weight.saturating_add(self.medium_weight) {
            rng.gen_range(257..=1200)
        } else {
            rng.gen_range(1201..=self.max_bytes.max(1201))
        };
        raw.min(self.max_bytes)
    }

    /// Generates an ASCII-safe `X-Padding` header value with non-uniform length.
    pub fn generate_header_value(&self) -> String {
        const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let len = self.sample_len();
        let mut rng = rand::thread_rng();
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = rng.gen_range(0..ALPHABET.len());
            out.push(ALPHABET[idx] as char);
        }
        out
    }
}

/// XHTTP transport configuration with strict anti-leak bounds.
#[derive(Debug, Clone)]
pub struct XhttpConfig {
    pub path: String,
    pub host: String,
    pub mode: XhttpMode,
    /// Hard cap on out-of-order packets buffered per session (prevents RSS creep).
    pub max_buffered_packets: usize,
    /// Hard cap on out-of-order bytes buffered per session (default 1 MiB).
    pub max_buffered_bytes: usize,
    /// Maximum idle time before a session is reaped and its FDs/tasks cancelled.
    pub idle_timeout: Duration,
    /// Optional decoupled downlink configuration for asymmetric CDN topologies.
    pub download_settings: Option<DownloadSettings>,
    /// Anti-DPI non-uniform padding profile.
    pub padding: AdaptivePaddingProfile,
}

impl Default for XhttpConfig {
    fn default() -> Self {
        Self {
            path: "/".to_owned(),
            host: "localhost".to_owned(),
            mode: XhttpMode::Auto,
            max_buffered_packets: 64,
            max_buffered_bytes: 1024 * 1024,
            idle_timeout: Duration::from_secs(30),
            download_settings: None,
            padding: AdaptivePaddingProfile::default(),
        }
    }
}

/// Strictly bounded sequence reordering buffer for XHTTP `packet-up` mode.
///
/// Guarantees O(1) bounded memory per session — never allows an attacker or stalled mobile
/// connection to inflate RSS with far-future sequence gaps.
#[derive(Debug)]
pub struct XhttpReorderBuffer {
    next_seq: u64,
    max_packets: usize,
    max_bytes: usize,
    buffered_bytes: usize,
    pending: BTreeMap<u64, Bytes>,
}

impl XhttpReorderBuffer {
    /// Creates a new bounded reorder buffer starting at sequence `0`.
    pub const fn new(max_packets: usize, max_bytes: usize) -> Self {
        Self {
            next_seq: 0,
            max_packets,
            max_bytes,
            buffered_bytes: 0,
            pending: BTreeMap::new(),
        }
    }

    /// Inserts a sequenced packet and drains any now-contiguous in-order chunks.
    pub fn push(&mut self, seq: u64, payload: Bytes) -> Result<Vec<Bytes>> {
        if seq < self.next_seq {
            // Duplicate / already-delivered packet; ignore cleanly.
            return Ok(Vec::new());
        }
        if seq == self.next_seq {
            let mut ready = vec![payload];
            self.next_seq += 1;
            while let Some(next_chunk) = self.pending.remove(&self.next_seq) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(next_chunk.len());
                ready.push(next_chunk);
                self.next_seq += 1;
            }
            return Ok(ready);
        }

        // Out-of-order packet: enforce strict packet count & byte bounds.
        if self.pending.contains_key(&seq) {
            return Ok(Vec::new());
        }
        if self.pending.len() >= self.max_packets
            || self.buffered_bytes.saturating_add(payload.len()) > self.max_bytes
        {
            return Err(ZurvanError::LimitExceeded(
                "XHTTP reorder buffer window exceeded (anti-leak guard)".to_owned(),
            ));
        }

        self.buffered_bytes += payload.len();
        self.pending.insert(seq, payload);
        Ok(Vec::new())
    }

    /// Returns the number of currently buffered out-of-order bytes.
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Returns the number of currently buffered out-of-order packets.
    pub fn buffered_packets(&self) -> usize {
        self.pending.len()
    }
}

/// Active XHTTP paired uplink/downlink session with unified cancellation.
#[derive(Debug)]
pub struct XhttpSession {
    pub id: String,
    cancel: CancellationToken,
    reorder: Mutex<XhttpReorderBuffer>,
    uplink_tx: mpsc::Sender<Bytes>,
    downlink_tx: mpsc::Sender<Bytes>,
    last_activity_ms: AtomicU64,
    epoch: Instant,
}

impl XhttpSession {
    /// Returns the unified cancellation token linking both GET and POST halves.
    pub fn cancellation(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Pushes a sequenced `packet-up` POST chunk into the session, delivering ordered chunks to uplink.
    pub async fn push_sequenced(&self, seq: u64, data: Bytes) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(ZurvanError::Cancelled);
        }
        self.touch();
        let ready = {
            let mut guard = self.reorder.lock().await;
            guard.push(seq, data)?
        };
        for chunk in ready {
            self.uplink_tx
                .send(chunk)
                .await
                .map_err(|_| ZurvanError::Closed("XHTTP uplink closed"))?;
        }
        Ok(())
    }

    /// Pushes downlink bytes to be streamed over the paired GET response.
    pub async fn send_downlink(&self, data: Bytes) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(ZurvanError::Cancelled);
        }
        self.touch();
        self.downlink_tx
            .send(data)
            .await
            .map_err(|_| ZurvanError::Closed("XHTTP downlink closed"))
    }

    /// Cancels both GET and POST halves immediately.
    pub fn close(&self) {
        self.cancel.cancel();
    }

    fn touch(&self) {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
    }

    fn is_idle_past(&self, timeout: Duration) -> bool {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        let limit_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        now_ms.saturating_sub(last) >= limit_ms
    }
}

/// Sharded XHTTP session registry with strict idle reaping and zero-leak RAII cleanup.
#[derive(Debug)]
pub struct XhttpSessionRegistry {
    config: XhttpConfig,
    sessions: DashMap<String, Arc<XhttpSession>>,
    epoch: Instant,
}

impl XhttpSessionRegistry {
    /// Creates a new [`XhttpSessionRegistry`].
    pub fn new(config: XhttpConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            sessions: DashMap::new(),
            epoch: Instant::now(),
        })
    }

    /// Registers a new XHTTP session, returning `(session, uplink_rx, downlink_rx)`.
    pub fn create_session(
        &self,
        session_id: impl Into<String>,
        parent_cancel: &CancellationToken,
    ) -> Result<(
        Arc<XhttpSession>,
        mpsc::Receiver<Bytes>,
        mpsc::Receiver<Bytes>,
    )> {
        let id = session_id.into();
        if self.sessions.contains_key(&id) {
            return Err(ZurvanError::Protocol(format!(
                "duplicate XHTTP session id '{id}'"
            )));
        }

        // Bounded per-session channels (backpressure prevents OOM under slow clients).
        let (uplink_tx, uplink_rx) = mpsc::channel(self.config.max_buffered_packets.max(8));
        let (downlink_tx, downlink_rx) = mpsc::channel(self.config.max_buffered_packets.max(8));
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);

        let session = Arc::new(XhttpSession {
            id: id.clone(),
            cancel: parent_cancel.child_token(),
            reorder: Mutex::new(XhttpReorderBuffer::new(
                self.config.max_buffered_packets,
                self.config.max_buffered_bytes,
            )),
            uplink_tx,
            downlink_tx,
            last_activity_ms: AtomicU64::new(now_ms),
            epoch: self.epoch,
        });

        self.sessions.insert(id, Arc::clone(&session));
        Ok((session, uplink_rx, downlink_rx))
    }

    /// Looks up an active session by ID.
    pub fn get(&self, id: &str) -> Option<Arc<XhttpSession>> {
        self.sessions.get(id).map(|e| Arc::clone(e.value()))
    }

    /// Removes and cancels a session explicitly.
    pub fn remove(&self, id: &str) -> bool {
        if let Some((_, sess)) = self.sessions.remove(id) {
            sess.close();
            true
        } else {
            false
        }
    }

    /// Reaps all cancelled or idle sessions, returning the number removed.
    pub fn reap_idle(&self) -> usize {
        let timeout = self.config.idle_timeout;
        let mut reaped = 0_usize;
        self.sessions.retain(|_, sess| {
            let dead = sess.cancel.is_cancelled() || sess.is_idle_past(timeout);
            if dead {
                sess.close();
                reaped += 1;
            }
            !dead
        });
        reaped
    }

    /// Number of currently tracked sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if no sessions are active.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

/// Bidirectional [`zurvan_common::ProxyStream`] running XHTTP `stream-one` over HTTP/2 (`h2`).
///
/// Sends a streaming `POST <path>` with non-uniform `X-Padding` (matching Xray-core v25/v26
/// XHTTP `stream-one` / `auto` over TLS+H2) and streams raw proxy bytes as HTTP/2 `DATA` frames.
#[derive(Debug)]
pub struct XhttpH2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    buffered_in: Bytes,
}

impl XhttpH2Stream {
    /// Open a client-side XHTTP `stream-one` HTTP/2 stream over `io`.
    pub async fn connect<S: zurvan_common::ProxyStream>(
        io: S,
        host: &str,
        path: &str,
        padding: &AdaptivePaddingProfile,
    ) -> Result<Self> {
        let (mut client, conn) = h2::client::handshake(io)
            .await
            .map_err(|err| ZurvanError::Protocol(format!("xhttp h2 handshake: {err}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let norm_path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let x_pad = padding.generate_header_value();
        let req = http::Request::builder()
            .method("POST")
            .uri(format!("https://{host}{norm_path}"))
            .header("x-padding", x_pad)
            .header("content-type", "application/octet-stream")
            .header(
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
            )
            .body(())
            .map_err(|err| ZurvanError::Protocol(format!("xhttp request build: {err}")))?;

        let (resp_fut, send) = client
            .send_request(req, false)
            .map_err(|err| ZurvanError::Protocol(format!("xhttp send_request: {err}")))?;
        let resp = resp_fut
            .await
            .map_err(|err| ZurvanError::Protocol(format!("xhttp response: {err}")))?;
        if !resp.status().is_success() {
            return Err(ZurvanError::Protocol(format!(
                "xhttp server returned HTTP {}",
                resp.status()
            )));
        }

        Ok(Self {
            send,
            recv: resp.into_body(),
            buffered_in: Bytes::new(),
        })
    }

    /// Accept a single server-side XHTTP `stream-one` HTTP/2 stream on `io`.
    pub async fn accept_one<S: zurvan_common::ProxyStream>(io: S) -> Result<(String, Self)> {
        let mut server = h2::server::handshake(io)
            .await
            .map_err(|err| ZurvanError::Protocol(format!("xhttp h2 server handshake: {err}")))?;
        let Some(next) = server.accept().await else {
            return Err(ZurvanError::Closed(
                "xhttp h2 connection closed before request",
            ));
        };
        let (req, mut respond) =
            next.map_err(|err| ZurvanError::Protocol(format!("xhttp h2 accept: {err}")))?;
        let path = req.uri().path().to_owned();
        let recv = req.into_body();

        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("content-type", "application/octet-stream")
            .header("cache-control", "no-store")
            .body(())
            .map_err(|err| ZurvanError::Protocol(format!("xhttp response build: {err}")))?;
        let send = respond
            .send_response(resp, false)
            .map_err(|err| ZurvanError::Protocol(format!("xhttp send_response: {err}")))?;

        tokio::spawn(async move { while let Some(Ok(_)) = server.accept().await {} });

        Ok((
            path,
            Self {
                send,
                recv,
                buffered_in: Bytes::new(),
            },
        ))
    }
}

impl tokio::io::AsyncRead for XhttpH2Stream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.buffered_in.is_empty() {
            let take = self.buffered_in.len().min(buf.remaining());
            let chunk = self.buffered_in.split_to(take);
            buf.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }

        loop {
            match self.recv.poll_data(cx) {
                std::task::Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        continue;
                    }
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.buffered_in = chunk.slice(take..);
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(Err(err))) => {
                    return std::task::Poll::Ready(Err(std::io::Error::other(err.to_string())));
                }
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl tokio::io::AsyncWrite for XhttpH2Stream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        let max_chunk = buf.len().min(16 * 1024);
        self.send.reserve_capacity(max_chunk);
        match self.send.poll_capacity(cx) {
            std::task::Poll::Ready(Some(Ok(cap))) => {
                let send_len = cap.min(max_chunk);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..send_len]), false)
                    .map_err(|err| std::io::Error::other(err.to_string()))?;
                std::task::Poll::Ready(Ok(send_len))
            }
            std::task::Poll::Ready(Some(Err(err))) => {
                std::task::Poll::Ready(Err(std::io::Error::other(err.to_string())))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xhttp h2 send stream closed",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        std::task::Poll::Ready(Ok(()))
    }
}

impl zurvan_common::ProxyStream for XhttpH2Stream {}
