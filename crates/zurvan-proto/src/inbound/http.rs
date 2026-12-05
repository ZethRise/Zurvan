//! HTTP/1.1 proxy inbound supporting `CONNECT` tunneling, plain HTTP forwarding,
//! `Proxy-Authorization: Basic`, and RFC 9110 hop-by-hop header stripping.

use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    Address, BoxFuture, BoxedStream, Inbound, Network, Result, SessionMeta, ZurvanError,
};
use zurvan_net::{TcpListenerFactory, TcpListenerOptions};

use crate::inbound::{AuthStore, PrefixedStream, SessionHandler};

/// Maximum HTTP proxy request header block size (16 KiB anti-DoS bound).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// HTTP/1.1 proxy inbound listener implementing [`zurvan_common::Inbound`].
pub struct HttpInbound {
    tag: String,
    listen: SocketAddr,
    auth: Arc<AuthStore>,
    handler: Arc<dyn SessionHandler>,
    listener_options: TcpListenerOptions,
}

impl std::fmt::Debug for HttpInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpInbound")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("auth_enabled", &!self.auth.is_empty())
            .finish_non_exhaustive()
    }
}

impl HttpInbound {
    /// Creates a new HTTP proxy inbound listener.
    pub fn new(
        tag: impl Into<String>,
        listen: SocketAddr,
        auth: AuthStore,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen,
            auth: Arc::new(auth),
            handler,
            listener_options: TcpListenerOptions::default(),
        }
    }

    /// Overrides the TCP listener tuning options.
    #[must_use]
    pub fn with_listener_options(mut self, options: TcpListenerOptions) -> Self {
        self.listener_options = options;
        self
    }
}

impl Inbound for HttpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener =
                TcpListenerFactory::new(self.listener_options.clone()).bind_tokio(self.listen)?;

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accept = listener.accept() => {
                        let (stream, peer) = accept?;
                        let _ = stream.set_nodelay(true);
                        let tag = self.tag.clone();
                        let auth = Arc::clone(&self.auth);
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let _ = serve_http_stream(
                                Box::new(stream),
                                peer,
                                &tag,
                                &auth,
                                &handler,
                                conn_cancel,
                            )
                            .await;
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

/// Serves a single HTTP/1.1 proxy connection (`CONNECT` or plain HTTP forwarding).
pub async fn serve_http_stream(
    mut stream: BoxedStream,
    peer_addr: SocketAddr,
    inbound_tag: &str,
    auth: &AuthStore,
    handler: &Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let (head_bytes, trailing) = read_http_head(&mut stream).await?;
    let head_str = std::str::from_utf8(&head_bytes)
        .map_err(|_| ZurvanError::Protocol("non-UTF8 HTTP request header".to_owned()))?;

    let mut lines = head_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Err(ZurvanError::Protocol("empty HTTP request".to_owned()));
    };

    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(ZurvanError::Protocol(format!(
            "malformed HTTP request line: '{request_line}'"
        )));
    };

    let mut headers: Vec<(&str, &str)> = Vec::new();
    let mut proxy_auth_header: Option<&str> = None;
    let mut host_header: Option<&str> = None;
    let mut connection_tokens: Vec<String> = Vec::new();

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let name_trim = name.trim();
            let val_trim = val.trim();
            if name_trim.eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth_header = Some(val_trim);
            } else if name_trim.eq_ignore_ascii_case("host") {
                host_header = Some(val_trim);
            } else if name_trim.eq_ignore_ascii_case("connection")
                || name_trim.eq_ignore_ascii_case("proxy-connection")
            {
                for tok in val_trim.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        connection_tokens.push(t);
                    }
                }
            }
            headers.push((name_trim, val_trim));
        }
    }

    let authed_user = if auth.is_empty() {
        None
    } else if let Some(user) = verify_proxy_auth(proxy_auth_header, auth) {
        Some(user)
    } else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"Zurvan\"\r\n\
                  Content-Length: 0\r\n\r\n",
            )
            .await;
        return Err(ZurvanError::Protocol(
            "HTTP proxy authentication failed".to_owned(),
        ));
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let dest = parse_host_port(target, 443)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        let mut meta = SessionMeta::new(Network::Tcp, peer_addr, dest, inbound_tag);
        if let Some(user) = authed_user {
            meta = meta.with_user(user);
        }

        let wrapped: BoxedStream = if trailing.is_empty() {
            stream
        } else {
            Box::new(PrefixedStream::new(trailing, stream))
        };
        return handler.handle_tcp(meta, wrapped, cancel).await;
    }

    let (dest, origin_path) = parse_http_target(target, host_header)?;
    let rewritten = rewrite_plain_http_request(
        method,
        &origin_path,
        version,
        &headers,
        &connection_tokens,
        &dest,
        &trailing,
    );

    let mut meta = SessionMeta::new(Network::Tcp, peer_addr, dest, inbound_tag);
    if let Some(user) = authed_user {
        meta = meta.with_user(user);
    }

    let wrapped: BoxedStream = Box::new(PrefixedStream::new(rewritten, stream));
    handler.handle_tcp(meta, wrapped, cancel).await
}

fn rewrite_plain_http_request(
    method: &str,
    origin_path: &str,
    version: &str,
    headers: &[(&str, &str)],
    connection_tokens: &[String],
    dest: &Address,
    trailing: &[u8],
) -> Vec<u8> {
    let mut rewritten = Vec::with_capacity(256 + trailing.len());
    rewritten.extend_from_slice(method.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(origin_path.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(version.as_bytes());
    rewritten.extend_from_slice(b"\r\n");

    let mut has_host = false;
    for &(name, val) in headers {
        if is_hop_by_hop(name, connection_tokens) {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        rewritten.extend_from_slice(name.as_bytes());
        rewritten.extend_from_slice(b": ");
        rewritten.extend_from_slice(val.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    if !has_host {
        rewritten.extend_from_slice(b"Host: ");
        rewritten.extend_from_slice(dest.to_string().as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");
    rewritten.extend_from_slice(trailing);
    rewritten
}

async fn read_http_head(stream: &mut BoxedStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0_u8; 1024];

    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(ZurvanError::Closed("EOF while reading HTTP proxy header"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let trailing = buf.split_off(pos + 4);
            return Ok((buf, trailing));
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ZurvanError::Protocol(
                "HTTP proxy header exceeds 16 KiB limit".to_owned(),
            ));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn verify_proxy_auth(header: Option<&str>, auth: &AuthStore) -> Option<String> {
    let raw = header?;
    let encoded = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?;
    let decoded = BASE64.decode(encoded.trim()).ok()?;
    let decoded_str = std::str::from_utf8(&decoded).ok()?;
    let (user, pass) = decoded_str.split_once(':')?;
    if auth.verify(user, pass) {
        Some(user.to_owned())
    } else {
        None
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<Address> {
    if let Ok(addr) = raw.parse::<Address>() {
        return Ok(addr);
    }
    let clean = raw.trim_matches(|c| c == '[' || c == ']');
    if clean.is_empty() {
        return Err(ZurvanError::InvalidAddress(raw.to_owned()));
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        Ok(Address::from_ip(ip, default_port))
    } else {
        Ok(Address::from_domain(clean, default_port))
    }
}

fn parse_http_target(target: &str, host_header: Option<&str>) -> Result<(Address, String)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let addr = parse_host_port(authority, 80)?;
        return Ok((addr, path.to_owned()));
    }

    let Some(host) = host_header else {
        return Err(ZurvanError::Protocol(
            "plain HTTP proxy request missing absolute URI and Host header".to_owned(),
        ));
    };
    let addr = parse_host_port(host, 80)?;
    Ok((addr, target.to_owned()))
}

fn is_hop_by_hop(name: &str, connection_tokens: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "keep-alive"
            | "te"
            | "trailers"
            | "upgrade"
    ) || connection_tokens.iter().any(|t| t == &lower)
}
