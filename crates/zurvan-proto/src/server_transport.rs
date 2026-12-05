//! Server-side CDN transport termination (WebSocket, HTTPUpgrade, XHTTP, and gRPC)
//! for hosting Zurvan VLESS / Trojan / VMess inbounds behind Cloudflare, Nginx, or Caddy.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{BoxedStream, ProxyStream, Result, ZurvanError};
use zurvan_transport::{WsConfig, WsStream};

/// Server-side transport framing applied after optional TLS termination.
#[derive(Debug, Clone, Default)]
pub enum ServerTransport {
    #[default]
    Raw,
    WebSocket {
        path: String,
    },
    HttpUpgrade {
        path: String,
    },
    Xhttp {
        path: String,
    },
    Grpc {
        service_name: String,
    },
}

/// Stream wrapper prepending any buffered early-data bytes before reading from `inner`.
struct PrefixedStream {
    prefix: BytesMut,
    inner: BoxedStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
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

impl ProxyStream for PrefixedStream {}

/// HTTP/2 bidirectional server stream adapter for XHTTP and gRPC server termination.
struct H2ServerProxyStream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    read_buf: BytesMut,
    grpc_framing: bool,
}

impl AsyncRead for H2ServerProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = self.read_buf.len().min(buf.remaining());
            let chunk = self.read_buf.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        match self.recv.poll_data(cx) {
            Poll::Ready(Some(Ok(mut data))) => {
                let _ = self.recv.flow_control().release_capacity(data.len());
                if self.grpc_framing && data.len() >= 5 {
                    // Strip 5-byte gRPC message prefix (1B compressed flag + 4B big-endian length).
                    data.advance(5);
                }
                let take = data.len().min(buf.remaining());
                buf.put_slice(&data[..take]);
                if take < data.len() {
                    self.read_buf.extend_from_slice(&data[take..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(io::Error::other(err.to_string()))),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for H2ServerProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let payload = if self.grpc_framing {
            let mut framed = BytesMut::with_capacity(5 + buf.len());
            framed.extend_from_slice(&[0_u8]);
            framed.extend_from_slice(&(buf.len() as u32).to_be_bytes());
            framed.extend_from_slice(buf);
            framed.freeze()
        } else {
            Bytes::copy_from_slice(buf)
        };
        self.send
            .send_data(payload, false)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for H2ServerProxyStream {}

/// Accept a server-side CDN transport (`Raw`, `WebSocket`, `HttpUpgrade`, `Xhttp`, `Grpc`)
/// over an already-accepted TCP/TLS stream.
pub async fn accept_server_transport(
    mut stream: BoxedStream,
    transport: &ServerTransport,
) -> Result<BoxedStream> {
    match transport {
        ServerTransport::Raw => Ok(stream),
        ServerTransport::WebSocket { path } => {
            let ws_cfg = WsConfig {
                path: path.clone(),
                ..WsConfig::default()
            };
            let ws = WsStream::accept(stream, &ws_cfg).await?;
            Ok(Box::new(ws))
        }
        ServerTransport::HttpUpgrade { path } => {
            let mut header_buf = BytesMut::with_capacity(1024);
            let mut tmp = [0_u8; 512];
            let header_end = loop {
                let n = stream.read(&mut tmp).await.map_err(ZurvanError::Io)?;
                if n == 0 {
                    return Err(ZurvanError::Closed("HTTPUpgrade EOF before headers"));
                }
                header_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if header_buf.len() > 8192 {
                    return Err(ZurvanError::Protocol(
                        "HTTPUpgrade headers too large".into(),
                    ));
                }
            };
            let req_head = String::from_utf8_lossy(&header_buf[..header_end]);
            let first_line = req_head.lines().next().unwrap_or_default();
            if !path.is_empty() && !first_line.contains(path.as_str()) {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(ZurvanError::Protocol(format!(
                    "HTTPUpgrade path mismatch (expected '{path}')"
                )));
            }
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )
                .await
                .map_err(ZurvanError::Io)?;
            stream.flush().await.map_err(ZurvanError::Io)?;
            let leftover = header_buf.split_off(header_end);
            if leftover.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(PrefixedStream {
                    prefix: leftover,
                    inner: stream,
                }))
            }
        }
        ServerTransport::Xhttp { path } => accept_h2_transport(stream, path, false).await,
        ServerTransport::Grpc { service_name } => {
            let expected = format!("/{service_name}/Tun");
            accept_h2_transport(stream, &expected, true).await
        }
    }
}

async fn accept_h2_transport(
    stream: BoxedStream,
    expected_path: &str,
    grpc_framing: bool,
) -> Result<BoxedStream> {
    let mut conn = h2::server::handshake(stream)
        .await
        .map_err(|e| ZurvanError::Protocol(format!("H2 server handshake failed: {e}")))?;
    let Some(req_res) = conn.accept().await else {
        return Err(ZurvanError::Closed("H2 client closed before request"));
    };
    let (req, mut respond) =
        req_res.map_err(|e| ZurvanError::Protocol(format!("H2 server accept failed: {e}")))?;
    if !expected_path.is_empty() && !req.uri().path().starts_with(expected_path) {
        let resp = http::Response::builder()
            .status(http::StatusCode::NOT_FOUND)
            .body(())
            .map_err(|e| ZurvanError::Other(e.to_string()))?;
        let _ = respond.send_response(resp, true);
        return Err(ZurvanError::Protocol(format!(
            "H2 transport path mismatch: got '{}', expected '{expected_path}'",
            req.uri().path()
        )));
    }

    let mut resp_builder = http::Response::builder().status(http::StatusCode::OK);
    if grpc_framing {
        resp_builder = resp_builder.header("content-type", "application/grpc");
    }
    let resp = resp_builder
        .body(())
        .map_err(|e| ZurvanError::Other(e.to_string()))?;
    let send = respond
        .send_response(resp, false)
        .map_err(|e| ZurvanError::Protocol(format!("H2 send_response failed: {e}")))?;
    let recv = req.into_body();

    // Drive the H2 connection driver in the background until the stream ends.
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| conn.poll_closed(cx)).await;
    });

    Ok(Box::new(H2ServerProxyStream {
        recv,
        send,
        read_buf: BytesMut::new(),
        grpc_framing,
    }))
}
