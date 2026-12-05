//! FinalMask — composable socket-level wire obfuscation & traffic shaping pipeline operating
//! directly below TLS/QUIC/protocol layers.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{ProxyStream, Result};
use zurvan_crypto::blake3_derive_key;

/// TCP ClientHello fragmentation policy defeating stateless SNI Deep Packet Inspection.
#[derive(Debug, Clone, Copy)]
pub struct TcpFragmentConfig {
    /// Minimum bytes per fragmented segment (e.g., 16).
    pub min_len: usize,
    /// Maximum bytes per fragmented segment (e.g., 64).
    pub max_len: usize,
    /// Minimum inter-segment jitter delay.
    pub min_delay: Duration,
    /// Maximum inter-segment jitter delay.
    pub max_delay: Duration,
    /// Only fragment the first `max_initial_bytes` written on the connection (e.g., ClientHello).
    pub max_initial_bytes: usize,
}

impl Default for TcpFragmentConfig {
    fn default() -> Self {
        Self {
            min_len: 16,
            max_len: 64,
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            max_initial_bytes: 512,
        }
    }
}

impl TcpFragmentConfig {
    /// Parse a compact CLI/config spec like `"10-40:5-15"` (`min_len-max_len:min_ms-max_ms`)
    /// or `"10-40"` (default 1–5 ms delay).
    pub fn parse_spec(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
            return Ok(Self::default());
        }
        let (len_part, delay_part) = match trimmed.split_once(':') {
            Some((l, d)) => (l, Some(d)),
            None => (trimmed, None),
        };
        let (min_len, max_len) = parse_u64_range(len_part)?;
        let (min_ms, max_ms) = match delay_part {
            Some(d) => parse_u64_range(d)?,
            None => (1, 5),
        };
        Ok(Self {
            min_len: usize::try_from(min_len.max(1)).unwrap_or(16),
            max_len: usize::try_from(max_len.max(min_len).max(1)).unwrap_or(64),
            min_delay: Duration::from_millis(min_ms),
            max_delay: Duration::from_millis(max_ms.max(min_ms)),
            max_initial_bytes: 512,
        })
    }
}

fn parse_u64_range(part: &str) -> Result<(u64, u64)> {
    if let Some((a, b)) = part.split_once('-') {
        let lo = a.trim().parse::<u64>().map_err(|e| {
            zurvan_common::ZurvanError::Other(format!("invalid range '{part}': {e}"))
        })?;
        let hi = b.trim().parse::<u64>().map_err(|e| {
            zurvan_common::ZurvanError::Other(format!("invalid range '{part}': {e}"))
        })?;
        Ok((lo.min(hi), lo.max(hi)))
    } else {
        let v = part.trim().parse::<u64>().map_err(|e| {
            zurvan_common::ZurvanError::Other(format!("invalid number '{part}': {e}"))
        })?;
        Ok((v, v))
    }
}

static DEFAULT_TCP_FRAGMENT: std::sync::OnceLock<std::sync::Mutex<Option<TcpFragmentConfig>>> =
    std::sync::OnceLock::new();

/// Configure a process-wide default [`TcpFragmentConfig`] applied to outbound TLS/REALITY
/// ClientHello handshakes to defeat SNI-based DPI.
pub fn set_default_tcp_fragment(cfg: Option<TcpFragmentConfig>) {
    let cell = DEFAULT_TCP_FRAGMENT.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = cfg;
    }
}

/// Read the active process-wide [`TcpFragmentConfig`], if enabled.
pub fn default_tcp_fragment() -> Option<TcpFragmentConfig> {
    let cell = DEFAULT_TCP_FRAGMENT.get_or_init(|| std::sync::Mutex::new(None));
    cell.lock().ok().and_then(|g| *g)
}

/// Send `count` randomized UDP decoy/noise packets to `target` before a QUIC/WG handshake.
pub async fn send_udp_noise(
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    count: usize,
    min_len: usize,
    max_len: usize,
) -> Result<()> {
    let mask = UdpWireMask::new(b"zurvan-udp-noise", count, min_len, max_len);
    for pkt in mask.generate_noise_packets() {
        let _ = socket.send_to(&pkt, target).await;
    }
    Ok(())
}

/// Splits `payload` into jittered TCP segments and writes them sequentially to `stream`.
pub async fn write_fragmented_tcp<W: AsyncWrite + Unpin>(
    stream: &mut W,
    payload: &[u8],
    config: TcpFragmentConfig,
) -> Result<()> {
    let min_len = config.min_len.max(1);
    let max_len = config.max_len.max(min_len);
    let mut offset = 0_usize;

    while offset < payload.len() {
        let seg_len = if offset >= config.max_initial_bytes {
            payload.len() - offset
        } else {
            let chosen = rand::thread_rng().gen_range(min_len..=max_len);
            chosen.min(payload.len() - offset)
        };
        stream.write_all(&payload[offset..offset + seg_len]).await?;
        stream.flush().await?;
        offset += seg_len;

        if offset < payload.len() && !config.max_delay.is_zero() {
            let min_us = u64::try_from(config.min_delay.as_micros()).unwrap_or(0);
            let max_us = u64::try_from(config.max_delay.as_micros())
                .unwrap_or(min_us)
                .max(min_us);
            let delay_us = if max_us > min_us {
                rand::thread_rng().gen_range(min_us..=max_us)
            } else {
                min_us
            };
            if delay_us > 0 {
                tokio::time::sleep(Duration::from_micros(delay_us)).await;
            }
        }
    }
    Ok(())
}

/// Composable stream wrapper applying TCP ClientHello fragmentation to the initial writes
/// before passing all subsequent traffic directly through with zero overhead.
#[derive(Debug)]
pub struct FragmentedStream<S> {
    inner: S,
    config: TcpFragmentConfig,
    bytes_written: usize,
}

impl<S> FragmentedStream<S> {
    /// Wraps `inner` with TCP fragmentation on the opening `config.max_initial_bytes`.
    pub const fn new(inner: S, config: TcpFragmentConfig) -> Self {
        Self {
            inner,
            config,
            bytes_written: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let slice = if this.bytes_written < this.config.max_initial_bytes && !buf.is_empty() {
            let min_l = this.config.min_len.max(1);
            let max_l = this.config.max_len.max(min_l);
            let cap = rand::thread_rng().gen_range(min_l..=max_l).min(buf.len());
            &buf[..cap]
        } else {
            buf
        };
        match Pin::new(&mut this.inner).poll_write(cx, slice) {
            Poll::Ready(Ok(n)) => {
                this.bytes_written = this.bytes_written.saturating_add(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for FragmentedStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.bytes_written >= self.config.max_initial_bytes {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

/// Composable UDP wire mask supporting pre-handshake noise injection and deterministic
/// salted BLAKE3-XOR obfuscation.
#[derive(Debug, Clone)]
pub struct UdpWireMask {
    key: [u8; 32],
    pub noise_count: usize,
    pub noise_min_len: usize,
    pub noise_max_len: usize,
}

impl UdpWireMask {
    /// Creates a new [`UdpWireMask`] keyed from `secret`.
    pub fn new(
        secret: &[u8],
        noise_count: usize,
        noise_min_len: usize,
        noise_max_len: usize,
    ) -> Self {
        Self {
            key: blake3_derive_key("zurvan finalmask udp", secret),
            noise_count,
            noise_min_len: noise_min_len.max(8),
            noise_max_len: noise_max_len.max(noise_min_len.max(8)),
        }
    }

    /// Generates `noise_count` random pre-handshake UDP decoy packets.
    pub fn generate_noise_packets(&self) -> Vec<Vec<u8>> {
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(self.noise_count);
        for _ in 0..self.noise_count {
            let len = rng.gen_range(self.noise_min_len..=self.noise_max_len);
            let mut pkt = vec![0_u8; len];
            rng.fill_bytes(&mut pkt);
            out.push(pkt);
        }
        out
    }

    /// Obfuscates a UDP datagram by prepending an 8-byte random salt and XORing the body with a
    /// BLAKE3-derived keystream.
    pub fn mask_packet(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut salt = [0_u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut out = Vec::with_capacity(8 + plaintext.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(plaintext);
        xor_with_blake3_stream(&self.key, salt, &mut out[8..]);
        out
    }

    /// Reverses [`Self::mask_packet`], returning `None` if the packet is shorter than 8 bytes.
    pub fn unmask_packet(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() < 8 {
            return None;
        }
        let mut salt = [0_u8; 8];
        salt.copy_from_slice(&wire[..8]);
        let mut plain = wire[8..].to_vec();
        xor_with_blake3_stream(&self.key, salt, &mut plain);
        Some(plain)
    }
}

fn xor_with_blake3_stream(key: &[u8; 32], salt: [u8; 8], data: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&salt);
    let mut reader = hasher.finalize_xof();
    let mut block = [0_u8; 64];
    for chunk in data.chunks_mut(block.len()) {
        reader.fill(&mut block[..chunk.len()]);
        for (b, &k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
    }
}
