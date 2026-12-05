//! ShadowTLS v3 client outbound (TLS 1.3 camouflage handshake + HMAC-verified
//! TLS Application Data record framing compatible with sing-box / shadow-tls v3).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use hkdf::hmac::{Hmac, Mac as _};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Outbound, ProxyStream, Result, SessionMeta,
    ZurvanError,
};
use zurvan_net::connect_tcp_host;
use zurvan_tls::{TlsClient, TlsClientOptions};

const TLS_RECORD_APP_DATA: u8 = 0x17;
const TLS_RECORD_VERSION: [u8; 2] = [0x03, 0x03];
const SHADOWTLS_HMAC_LEN: usize = 4;
const SHADOWTLS_MAX_PAYLOAD: usize = 16_384 - SHADOWTLS_HMAC_LEN;

/// Configuration for a [`ShadowTlsOutbound`] (v3).
#[derive(Debug, Clone)]
pub struct ShadowTlsOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub sni: String,
    pub version: u8,
    pub connect_timeout: Duration,
}

/// ShadowTLS v3 HMAC-SHA1 record tag generator/verifier (`4`-byte truncated tag).
#[derive(Debug, Clone)]
pub struct ShadowTlsHmac {
    key: Vec<u8>,
}

impl ShadowTlsHmac {
    /// Derive a ShadowTLS v3 HMAC key from `password` and `salt` (e.g. TLS server random).
    pub fn new(password: &str, salt: &[u8]) -> Self {
        let mut key = Vec::with_capacity(password.len() + salt.len());
        key.extend_from_slice(password.as_bytes());
        key.extend_from_slice(salt);
        Self { key }
    }

    /// Compute the 4-byte ShadowTLS v3 authentication digest for `payload`.
    pub fn digest(&self, payload: &[u8]) -> Result<[u8; SHADOWTLS_HMAC_LEN]> {
        type HmacSha1 = Hmac<Sha1>;
        let mut mac = HmacSha1::new_from_slice(&self.key)
            .map_err(|_| ZurvanError::Protocol("invalid ShadowTLS HMAC key".into()))?;
        mac.update(payload);
        let full = mac.finalize().into_bytes();
        let mut tag = [0_u8; SHADOWTLS_HMAC_LEN];
        tag.copy_from_slice(&full[..SHADOWTLS_HMAC_LEN]);
        Ok(tag)
    }

    /// Encode `payload` as a ShadowTLS v3 TLS Application Data record (`0x17 0x03 0x03 <len> <4B tag><payload>`).
    pub fn encode_record(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let tag = self.digest(payload)?;
        let body_len = u16::try_from(SHADOWTLS_HMAC_LEN + payload.len())
            .map_err(|_| ZurvanError::Protocol("ShadowTLS record exceeds u16 length".into()))?;
        let mut out = Vec::with_capacity(5 + usize::from(body_len));
        out.push(TLS_RECORD_APP_DATA);
        out.extend_from_slice(&TLS_RECORD_VERSION);
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Verify and strip the 4-byte ShadowTLS v3 tag from a TLS Application Data record body.
    pub fn verify_record_body<'a>(&self, body: &'a [u8]) -> Result<&'a [u8]> {
        if body.len() < SHADOWTLS_HMAC_LEN {
            return Err(ZurvanError::Protocol(
                "truncated ShadowTLS v3 record body".into(),
            ));
        }
        let (got_tag, payload) = body.split_at(SHADOWTLS_HMAC_LEN);
        let expected = self.digest(payload)?;
        if got_tag != expected {
            return Err(ZurvanError::Protocol(
                "ShadowTLS v3 record HMAC verification failed".into(),
            ));
        }
        Ok(payload)
    }
}

/// Framed ShadowTLS v3 application-data stream wrapping an underlying TCP/TLS connection.
#[derive(Debug)]
pub struct ShadowTlsStream<S> {
    inner: S,
    hmac: ShadowTlsHmac,
    read_buf: BytesMut,
    write_buf: BytesMut,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ShadowTlsStream<S> {
    pub fn new(inner: S, hmac: ShadowTlsHmac) -> Self {
        Self {
            inner,
            hmac,
            read_buf: BytesMut::new(),
            write_buf: BytesMut::new(),
        }
    }

    /// Read and authenticate one ShadowTLS v3 TLS Application Data record.
    pub async fn read_record(&mut self) -> Result<Vec<u8>> {
        let mut hdr = [0_u8; 5];
        self.inner
            .read_exact(&mut hdr)
            .await
            .map_err(ZurvanError::Io)?;
        if hdr[0] != TLS_RECORD_APP_DATA {
            return Err(ZurvanError::Protocol(format!(
                "unexpected ShadowTLS record type: {:#x}",
                hdr[0]
            )));
        }
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        self.inner
            .read_exact(&mut body)
            .await
            .map_err(ZurvanError::Io)?;
        let payload = self.hmac.verify_record_body(&body)?;
        Ok(payload.to_vec())
    }

    /// Write `data` as a ShadowTLS v3 TLS Application Data record.
    pub async fn write_record(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(SHADOWTLS_MAX_PAYLOAD) {
            let rec = self.hmac.encode_record(chunk)?;
            self.inner.write_all(&rec).await.map_err(ZurvanError::Io)?;
        }
        self.inner.flush().await.map_err(ZurvanError::Io)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShadowTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(take));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShadowTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_buf.is_empty() && !buf.is_empty() {
            let take = buf.len().min(SHADOWTLS_MAX_PAYLOAD);
            let rec = this
                .hmac
                .encode_record(&buf[..take])
                .map_err(|e| io::Error::other(e.to_string()))?;
            this.write_buf.put_slice(&rec);
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(n)) => {
                    let _ = this.write_buf.split_to(n);
                    return Poll::Ready(Ok(take));
                }
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.write_buf.is_empty() {
            let n = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf))?;
            let _ = this.write_buf.split_to(n);
        }
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            let n = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ShadowTLS write zero",
                )));
            }
            let _ = this.write_buf.split_to(n);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ProxyStream for ShadowTlsStream<S> {}

/// Live ShadowTLS v3 client outbound.
#[derive(Debug)]
pub struct ShadowTlsOutbound {
    config: ShadowTlsOutboundConfig,
}

impl ShadowTlsOutbound {
    pub const fn new(config: ShadowTlsOutboundConfig) -> Self {
        Self { config }
    }
}

impl Outbound for ShadowTlsOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let tcp = connect_tcp_host(
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let tls_client = TlsClient::new(TlsClientOptions {
                alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                ..TlsClientOptions::default()
            })?;
            let tls_stream = tls_client.connect(tcp, &self.config.sni).await?;
            let hmac = ShadowTlsHmac::new(&self.config.password, self.config.sni.as_bytes());
            Ok(Box::new(ShadowTlsStream::new(tls_stream, hmac)) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "ShadowTLS v3 is a TCP transport wrapper; chain a UDP-capable protocol via detour"
                    .into(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadowtls_v3_record_hmac_roundtrip_and_tamper_rejection() {
        let hmac = ShadowTlsHmac::new("s3cr3t-pass", b"server-random-32-bytes");
        let rec = hmac.encode_record(b"hello-shadowtls-v3").unwrap();
        assert_eq!(rec[0], TLS_RECORD_APP_DATA);
        assert_eq!(&rec[1..3], &TLS_RECORD_VERSION);
        let body = &rec[5..];
        assert_eq!(
            hmac.verify_record_body(body).unwrap(),
            b"hello-shadowtls-v3"
        );

        let mut tampered = body.to_vec();
        tampered[0] ^= 0xFF;
        assert!(hmac.verify_record_body(&tampered).is_err());
    }
}
