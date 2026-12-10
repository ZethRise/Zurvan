use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxedStream, ProxyStream, Result, ZurvanError};

#[derive(Debug, Clone)]
pub struct MeekConfig {
    pub url: String,
    pub host: String,
    pub path: String,
    pub max_payload_bytes: usize,
}

impl Default for MeekConfig {
    fn default() -> Self {
        Self {
            url: "https://example.com/".to_owned(),
            host: "example.com".to_owned(),
            path: "/".to_owned(),
            max_payload_bytes: 65536,
        }
    }
}

pub fn build_meek_post_request(host: &str, path: &str, session_id: &str, body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Session-Id: {session_id}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(hdr.len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

pub fn parse_meek_http_response(raw: &[u8]) -> Result<Vec<u8>> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ZurvanError::Protocol("malformed meek HTTP response".into()))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    if !head.contains(" 200 ") {
        let first = head.lines().next().unwrap_or("unknown");
        return Err(ZurvanError::Protocol(format!("meek HTTP rejected: {first}")));
    }
    Ok(raw[sep + 4..].to_vec())
}

#[derive(Debug)]
pub struct MeekStream {
    inner: DuplexStream,
}

impl AsyncRead for MeekStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MeekStream {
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

impl ProxyStream for MeekStream {}

async fn read_http_message<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(String, Vec<u8>)> {
    let mut head = Vec::with_capacity(256);
    let mut b = [0_u8; 1];
    loop {
        let n = stream.read(&mut b).await?;
        if n == 0 {
            return Err(ZurvanError::Closed("meek HTTP EOF"));
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 8192 {
            return Err(ZurvanError::Protocol("meek HTTP header too large".into()));
        }
    }
    let head_str = String::from_utf8_lossy(&head).into_owned();
    let content_len = head_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0_u8; content_len];
    if content_len > 0 {
        stream.read_exact(&mut body).await?;
    }
    Ok((head_str, body))
}

pub fn wrap_meek_client(mut transport: BoxedStream, config: MeekConfig) -> BoxedStream {
    let (app_end, mut bridge_end) = tokio::io::duplex(128 * 1024);
    let tok = CancellationToken::new();
    let session_id = format!("{:016x}", rand::random::<u64>());
    let max_chunk = config.max_payload_bytes.clamp(1024, 65536);

    tokio::spawn(async move {
        let mut buf = vec![0_u8; max_chunk];
        loop {
            let to_send = tokio::select! {
                biased;
                () = tok.cancelled() => break,
                res = bridge_end.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf[..n].to_vec(),
                },
            };
            let req = build_meek_post_request(&config.host, &config.path, &session_id, &to_send);
            if transport.write_all(&req).await.is_err() || transport.flush().await.is_err() {
                break;
            }
            let Ok((head, body)) = read_http_message(&mut transport).await else {
                break;
            };
            if !head.contains(" 200 ") {
                break;
            }
            if !body.is_empty() && bridge_end.write_all(&body).await.is_err() {
                break;
            }
        }
    });

    Box::new(MeekStream { inner: app_end })
}

pub fn wrap_meek_server(mut transport: BoxedStream) -> BoxedStream {
    let (app_end, mut bridge_end) = tokio::io::duplex(128 * 1024);
    let tok = CancellationToken::new();

    tokio::spawn(async move {
        let mut resp_buf = vec![0_u8; 65536];
        loop {
            let (_head, req_body) = tokio::select! {
                biased;
                () = tok.cancelled() => break,
                res = read_http_message(&mut transport) => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            if !req_body.is_empty() && bridge_end.write_all(&req_body).await.is_err() {
                break;
            }
            let reply = match tokio::time::timeout(
                std::time::Duration::from_millis(50),
                bridge_end.read(&mut resp_buf),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => &resp_buf[..n],
                _ => &[],
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                reply.len()
            );
            if transport.write_all(hdr.as_bytes()).await.is_err() {
                break;
            }
            if !reply.is_empty() && transport.write_all(reply).await.is_err() {
                break;
            }
            if transport.flush().await.is_err() {
                break;
            }
        }
    });

    Box::new(MeekStream { inner: app_end })
}
