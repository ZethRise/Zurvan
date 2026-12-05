//! Bounded peek-buffer protocol sniffing engine (TLS, HTTP/1.x, QUIC Initial, DNS, BitTorrent).

pub mod http;
pub mod quic;
pub mod tls;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use zurvan_common::{ProxyStream, Result};

/// Detected application-layer protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Tls,
    Http,
    Quic,
    Dns,
    BitTorrent,
    Ssh,
    Rdp,
    Stun,
    Dtls,
}

impl SniffProtocol {
    /// Canonical lowercase protocol identifier used in routing rules.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Quic => "quic",
            Self::Dns => "dns",
            Self::BitTorrent => "bittorrent",
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Stun => "stun",
            Self::Dtls => "dtls",
        }
    }
}

/// Owned sniffing result extracted from a stream or datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: SniffProtocol,
    pub domain: Option<String>,
    pub alpn: Option<String>,
}

/// Configuration for [`sniff_stream`].
#[derive(Debug, Clone, Copy)]
pub struct SniffConfig {
    /// Maximum time to wait for client-speaks-first bytes before falling through (protects SSH/SMTP).
    pub timeout: Duration,
    /// Maximum bytes to peek from the stream head.
    pub max_peek_bytes: usize,
    /// Whether callers should override the session destination with the sniffed domain.
    pub override_destination: bool,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(150),
            max_peek_bytes: 4096,
            override_destination: true,
        }
    }
}

/// Sniffs a TCP payload prefix for TLS ClientHello (SNI/ALPN), HTTP/1.x (`Host`), BitTorrent, or TCP DNS.
pub fn sniff_tcp(buf: &[u8]) -> Option<SniffResult> {
    if let Some(tls_res) = tls::sniff_tls_any(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Tls,
            domain: tls_res.sni,
            alpn: tls_res.alpn,
        });
    }
    if let Some(host) = http::sniff_http_host(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Http,
            domain: Some(host.to_owned()),
            alpn: None,
        });
    }
    if http::is_bittorrent(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::BitTorrent,
            domain: None,
            alpn: None,
        });
    }
    if is_ssh_banner(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Ssh,
            domain: None,
            alpn: None,
        });
    }
    if is_rdp_connection_request(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Rdp,
            domain: None,
            alpn: None,
        });
    }
    if http::is_dns_tcp_query(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Dns,
            domain: None,
            alpn: None,
        });
    }
    None
}

/// Sniffs a UDP datagram for QUIC Initial (RFC 9001 SNI/ALPN), DTLS, STUN, or UDP DNS.
pub fn sniff_udp(buf: &[u8]) -> Option<SniffResult> {
    if let Some(quic_res) = quic::sniff_quic_initial(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Quic,
            domain: quic_res.sni,
            alpn: quic_res.alpn,
        });
    }
    if is_dtls_client_hello(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Dtls,
            domain: None,
            alpn: None,
        });
    }
    if is_stun_packet(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Stun,
            domain: None,
            alpn: None,
        });
    }
    if http::is_dns_udp_query(buf) {
        return Some(SniffResult {
            protocol: SniffProtocol::Dns,
            domain: None,
            alpn: None,
        });
    }
    None
}

/// Detect SSH-2.0 / SSH-1.x protocol identification banner (`SSH-2.0-...`).
fn is_ssh_banner(buf: &[u8]) -> bool {
    buf.starts_with(b"SSH-2.0-") || buf.starts_with(b"SSH-1.")
}

/// Detect RDP TPKT v3 (`0x03 0x00`) + X.224 Connection Request (`0xE0`).
fn is_rdp_connection_request(buf: &[u8]) -> bool {
    if buf.len() < 11 || buf[0] != 0x03 || buf[1] != 0x00 {
        return false;
    }
    let tpkt_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    tpkt_len >= 11 && buf[5] == 0xE0
}

/// Detect RFC 5389 / 8489 STUN packet (top two bits `00` + magic cookie `0x2112A442`).
fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20 && (buf[0] & 0xC0) == 0 && buf[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

/// Detect DTLS 1.0 (`0xFE 0xFF`) or DTLS 1.2 (`0xFE 0xFD`) Handshake ClientHello.
fn is_dtls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 25
        && buf[0] == 22
        && buf[1] == 0xFE
        && (buf[2] == 0xFF || buf[2] == 0xFD)
        && buf[13] == 1
}

/// Stream wrapper preserving peeked bytes without copying the rest of the stream.
#[derive(Debug)]
pub struct PeekedStream<S> {
    peeked: Bytes,
    inner: S,
}

impl<S> PeekedStream<S> {
    /// Returns the number of buffered peek bytes still unread.
    pub fn remaining_peeked(&self) -> usize {
        self.peeked.len()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PeekedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.peeked.is_empty() {
            let n = self.peeked.len().min(buf.remaining());
            buf.put_slice(&self.peeked.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PeekedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for PeekedStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.peeked.is_empty() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

/// Peeks the opening bytes of `stream` with a strict timeout guard (never stalling
/// server-speaks-first protocols like SSH or SMTP) and returns `(Option<SniffResult>, PeekedStream)`.
pub async fn sniff_stream<S: ProxyStream>(
    mut stream: S,
    config: SniffConfig,
) -> Result<(Option<SniffResult>, PeekedStream<S>)> {
    let mut buf = vec![0_u8; config.max_peek_bytes.clamp(64, 16 * 1024)];
    let sniffed = match tokio::time::timeout(config.timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            let res = sniff_tcp(&buf);
            return Ok((
                res,
                PeekedStream {
                    peeked: Bytes::from(buf),
                    inner: stream,
                },
            ));
        }
        Ok(Ok(_)) => {
            buf.clear();
            None
        }
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            // Timeout elapsed (e.g. server-speaks-first SSH/SMTP): fall through cleanly.
            buf.clear();
            None
        }
    };

    Ok((
        sniffed,
        PeekedStream {
            peeked: Bytes::from(buf),
            inner: stream,
        },
    ))
}
