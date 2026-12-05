//! Minimalist HTTPUpgrade (HTTP 101 Switching Protocols) client & server transport.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};

const MAX_UPGRADE_HEAD: usize = 8 * 1024;

/// Configuration for [`httpupgrade_connect`] and [`httpupgrade_accept`].
#[derive(Debug, Clone)]
pub struct HttpUpgradeConfig {
    pub path: String,
    pub host: String,
    pub upgrade_token: String,
    pub extra_headers: Vec<(String, String)>,
}

impl Default for HttpUpgradeConfig {
    fn default() -> Self {
        Self {
            path: "/".to_owned(),
            host: "localhost".to_owned(),
            upgrade_token: "websocket".to_owned(),
            extra_headers: Vec::new(),
        }
    }
}

/// Raw bidirectional stream returned after a successful HTTP 101 Upgrade handshake.
#[derive(Debug)]
pub struct HttpUpgradeStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpUpgradeStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpUpgradeStream<S> {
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

impl<S: ProxyStream> ProxyStream for HttpUpgradeStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if self.prefix.is_empty() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}

/// Client-side HTTPUpgrade handshake (`GET <path> HTTP/1.1` -> `101 Switching Protocols`).
pub async fn httpupgrade_connect<S: ProxyStream>(
    mut stream: S,
    config: &HttpUpgradeConfig,
) -> Result<HttpUpgradeStream<S>> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: {}\r\n",
        config.path, config.host, config.upgrade_token
    );
    for (k, v) in &config.extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, trailing) = read_http_head(&mut stream).await?;
    let head_str = std::str::from_utf8(&head)
        .map_err(|_| ZurvanError::Protocol("non-UTF8 HTTPUpgrade response".to_owned()))?;
    let first_line = head_str.lines().next().unwrap_or("");
    if !first_line.contains(" 101 ") {
        return Err(ZurvanError::Protocol(format!(
            "HTTPUpgrade rejected: '{first_line}'"
        )));
    }

    Ok(HttpUpgradeStream {
        prefix: Bytes::from(trailing),
        inner: stream,
    })
}

/// Server-side HTTPUpgrade handshake validating path and `Upgrade` header.
pub async fn httpupgrade_accept<S: ProxyStream>(
    mut stream: S,
    expected_path: &str,
) -> Result<HttpUpgradeStream<S>> {
    let (head, trailing) = read_http_head(&mut stream).await?;
    let head_str = std::str::from_utf8(&head)
        .map_err(|_| ZurvanError::Protocol("non-UTF8 HTTPUpgrade request".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return Err(ZurvanError::Protocol(
            "malformed HTTPUpgrade request".to_owned(),
        ));
    };
    if !method.eq_ignore_ascii_case("GET") || (!expected_path.is_empty() && path != expected_path) {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(ZurvanError::Protocol(format!(
            "HTTPUpgrade path mismatch: '{path}'"
        )));
    }

    let mut upgrade_val: Option<&str> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("upgrade")
        {
            upgrade_val = Some(v.trim());
        }
    }
    let Some(token) = upgrade_val else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(ZurvanError::Protocol("missing Upgrade header".to_owned()));
    };

    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {token}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    Ok(HttpUpgradeStream {
        prefix: Bytes::from(trailing),
        inner: stream,
    })
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0_u8; 512];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(ZurvanError::Closed("EOF during HTTPUpgrade handshake"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let trailing = buf.split_off(pos + 4);
            return Ok((buf, trailing));
        }
        if buf.len() > MAX_UPGRADE_HEAD {
            return Err(ZurvanError::Protocol(
                "HTTPUpgrade header exceeds 8 KiB bound".to_owned(),
            ));
        }
    }
}
