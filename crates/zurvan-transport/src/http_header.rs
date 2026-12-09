use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zurvan_common::ProxyStream;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/53.0.2785.143 Safari/537.36";

#[derive(Debug, Clone)]
pub struct TcpHttpHeaderConfig {
    pub host: String,
    pub path: String,
}

impl Default for TcpHttpHeaderConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            path: "/".to_owned(),
        }
    }
}

fn normalize_first_csv(raw: &str) -> &str {
    raw.split(',')
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("")
}

fn build_http_request_header(cfg: &TcpHttpHeaderConfig) -> Vec<u8> {
    let raw_path = normalize_first_csv(&cfg.path);
    let path = if raw_path.is_empty() {
        "/".to_owned()
    } else if raw_path.starts_with('/') {
        raw_path.to_owned()
    } else {
        format!("/{raw_path}")
    };
    let host = normalize_first_csv(&cfg.host);
    format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: {DEFAULT_USER_AGENT}\r\n\
         Accept-Encoding: gzip, deflate\r\n\
         Connection: keep-alive\r\n\
         Pragma: no-cache\r\n\r\n"
    )
    .into_bytes()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn validate_http_response_header(header_bytes: &[u8]) -> io::Result<()> {
    let text = std::str::from_utf8(header_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid UTF-8 in TCP HTTP response header",
        )
    })?;
    let status_line = text.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected TCP HTTP response status line: {status_line}"),
        ));
    }
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TCP HTTP header transport rejected by server: {status_line}"),
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct TcpHttpHeaderStream<S> {
    inner: S,
    pending_req: Option<Vec<u8>>,
    coalesce_buf: Vec<u8>,
    coalesce_pos: usize,
    coalesce_payload_len: usize,
    resp_header_done: bool,
    resp_buf: Vec<u8>,
    leftover: Vec<u8>,
    leftover_pos: usize,
}

impl<S> TcpHttpHeaderStream<S> {
    pub fn new(inner: S, cfg: &TcpHttpHeaderConfig) -> Self {
        Self {
            inner,
            pending_req: Some(build_http_request_header(cfg)),
            coalesce_buf: Vec::new(),
            coalesce_pos: 0,
            coalesce_payload_len: 0,
            resp_header_done: false,
            resp_buf: Vec::new(),
            leftover: Vec::new(),
            leftover_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TcpHttpHeaderStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.resp_header_done {
                if this.leftover_pos < this.leftover.len() {
                    let avail = &this.leftover[this.leftover_pos..];
                    let take = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..take]);
                    this.leftover_pos += take;
                    if this.leftover_pos >= this.leftover.len() {
                        this.leftover.clear();
                        this.leftover_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            let mut chunk = [0_u8; 1024];
            let mut tmp = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.resp_buf.extend_from_slice(filled);
                    if let Some(end) = find_header_end(&this.resp_buf) {
                        validate_http_response_header(&this.resp_buf[..end])?;
                        if end < this.resp_buf.len() {
                            this.leftover.extend_from_slice(&this.resp_buf[end..]);
                            this.leftover_pos = 0;
                        }
                        this.resp_buf.clear();
                        this.resp_header_done = true;
                        continue;
                    }
                    if this.resp_buf.len() > MAX_HTTP_HEADER_BYTES {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TCP HTTP response header exceeded maximum size",
                        )));
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TcpHttpHeaderStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(hdr) = this.pending_req.take() {
            this.coalesce_buf.clear();
            this.coalesce_buf.reserve(hdr.len() + buf.len());
            this.coalesce_buf.extend_from_slice(&hdr);
            this.coalesce_buf.extend_from_slice(buf);
            this.coalesce_pos = 0;
            this.coalesce_payload_len = buf.len();
        }
        if !this.coalesce_buf.is_empty() {
            while this.coalesce_pos < this.coalesce_buf.len() {
                match Pin::new(&mut this.inner)
                    .poll_write(cx, &this.coalesce_buf[this.coalesce_pos..])
                {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero flushing TCP HTTP request header",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.coalesce_pos += n,
                }
            }
            this.coalesce_buf.clear();
            this.coalesce_pos = 0;
            let reported = this.coalesce_payload_len;
            this.coalesce_payload_len = 0;
            return Poll::Ready(Ok(reported));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(hdr) = this.pending_req.take() {
            this.coalesce_buf = hdr;
            this.coalesce_pos = 0;
            this.coalesce_payload_len = 0;
        }
        while this.coalesce_pos < this.coalesce_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.coalesce_buf[this.coalesce_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing TCP HTTP request header",
                    )));
                }
                Poll::Ready(Ok(n)) => this.coalesce_pos += n,
            }
        }
        this.coalesce_buf.clear();
        this.coalesce_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for TcpHttpHeaderStream<S> {}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn tcp_http_header_roundtrip_strips_response_and_preserves_payload() {
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let cfg = TcpHttpHeaderConfig {
            host: "cdn.example.com, backup.example.com".to_owned(),
            path: "/stream".to_owned(),
        };

        let server = tokio::spawn(async move {
            let mut buf = vec![0_u8; 1024];
            let n = s_io.read(&mut buf).await.unwrap();
            let req = &buf[..n];
            let end = find_header_end(req).unwrap();
            let hdr = std::str::from_utf8(&req[..end]).unwrap();
            assert!(hdr.starts_with("GET /stream HTTP/1.1\r\n"));
            assert!(hdr.contains("Host: cdn.example.com\r\n"));
            assert_eq!(&req[end..], b"\x00vless-req");

            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: keep-alive\r\n\r\n".to_vec();
            resp.extend_from_slice(b"\x00\x00hello-body");
            s_io.write_all(&resp).await.unwrap();
        });

        let mut cli = TcpHttpHeaderStream::new(c_io, &cfg);
        cli.write_all(b"\x00vless-req").await.unwrap();

        let mut out = [0_u8; 12];
        cli.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"\x00\x00hello-body");
        server.await.unwrap();
    }
}
