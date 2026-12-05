//! Live server-side protocol inbounds: Shadowsocks (Classic AEAD + SIP022 2022),
//! AnyTLS (TLS 1.3), Hysteria 2 (QUIC/Brutal), and TUIC v5 (QUIC).

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, BoxedStream, Inbound, Network, Result, SessionMeta, ZurvanError,
};
use zurvan_tls::{SniCertResolver, TlsServer};
use zurvan_transport::{QuicBiStream, QuicCongestionControl, QuicOptions, bind_quic_server};

use crate::anytls::{AnyTlsCommand, anytls_server_auth, read_anytls_frame};
use crate::hysteria2::{read_hy2_tcp_request, write_hy2_tcp_response};
use crate::inbound::SessionHandler;
use crate::ss_outbound::{
    ShadowsocksMethod, ShadowsocksTcpStream, derive_classic_subkey, evp_bytes_to_key,
};
use crate::ss2022::decode_psk;
use crate::tuic::decode_tuic_connect;

/// Live Shadowsocks server inbound supporting both Classic AEAD (`aes-128-gcm`, `aes-256-gcm`,
/// `chacha20-ietf-poly1305`) and SIP022 Shadowsocks-2022 (`2022-blake3-*`).
pub struct ShadowsocksInbound {
    tag: String,
    bind_addr: SocketAddr,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for ShadowsocksInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl ShadowsocksInbound {
    /// Create a new [`ShadowsocksInbound`] from method name and password/PSK.
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        method_name: &str,
        password: &str,
        handler: Arc<dyn SessionHandler>,
    ) -> Result<Self> {
        let method = ShadowsocksMethod::parse(method_name)?;
        let master_key = if let Some(c2022) = method.as_ss2022() {
            decode_psk(c2022, password)?
        } else {
            let _ = derive_classic_subkey; // keep classic path explicit
            evp_bytes_to_key(password.as_bytes(), method.key_len())
        };
        Ok(Self {
            tag,
            bind_addr,
            method,
            master_key,
            handler,
        })
    }
}

impl Inbound for ShadowsocksInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                method = ?self.method,
                "Shadowsocks inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.tag, error = %err, "Shadowsocks accept failed");
                                continue;
                            }
                        };
                        let _ = tcp.set_nodelay(true);
                        let method = self.method;
                        let key = self.master_key.clone();
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            match ShadowsocksTcpStream::accept(tcp, method, &key).await {
                                Ok((dest, ss_stream)) => {
                                    let meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str());
                                    if let Err(err) = handler.handle_tcp(meta, Box::new(ss_stream), conn_cancel).await {
                                        debug!(tag = %tag, error = %err, "Shadowsocks session ended");
                                    }
                                }
                                Err(err) => {
                                    debug!(tag = %tag, %peer, error = %err, "Shadowsocks handshake rejected");
                                }
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

/// Live AnyTLS server inbound (TLS 1.3 + SHA-256 auth + framed SYN/PSH/FIN transport).
pub struct AnyTlsInbound {
    tag: String,
    bind_addr: SocketAddr,
    password: String,
    tls: Option<Arc<TlsServer>>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for AnyTlsInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl AnyTlsInbound {
    /// Create a new [`AnyTlsInbound`] with allowed user passwords and optional TLS server.
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        passwords: &[String],
        tls: Option<Arc<TlsServer>>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        let password = passwords.first().cloned().unwrap_or_default();
        Self {
            tag,
            bind_addr,
            password,
            tls,
            handler,
        }
    }
}

impl Inbound for AnyTlsInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener = TcpListener::bind(self.bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                tls = self.tls.is_some(),
                "AnyTLS inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.tag, error = %err, "AnyTLS accept failed");
                                continue;
                            }
                        };
                        let _ = tcp.set_nodelay(true);
                        let password = self.password.clone();
                        let tls = self.tls.clone();
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let mut io: BoxedStream = if let Some(tls_srv) = tls {
                                match tls_srv.accept(tcp).await {
                                    Ok(s) => Box::new(s),
                                    Err(err) => {
                                        debug!(tag = %tag, %peer, error = %err, "AnyTLS TLS accept failed");
                                        return;
                                    }
                                }
                            } else {
                                Box::new(tcp)
                            };
                            if let Err(err) = anytls_server_auth(&mut io, &password).await {
                                debug!(tag = %tag, %peer, error = %err, "AnyTLS auth failed");
                                return;
                            }
                            let Ok(frame) = read_anytls_frame(&mut io).await else {
                                return;
                            };
                            if frame.command != AnyTlsCommand::Syn {
                                return;
                            }
                            let Ok((dest, _)) = crate::ss_outbound::decode_ss_address(&frame.data) else {
                                return;
                            };
                            let meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str());
                            if let Err(err) = handler.handle_tcp(meta, io, conn_cancel).await {
                                debug!(tag = %tag, error = %err, "AnyTLS session ended");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

/// Live Hysteria 2 QUIC server inbound (`quinn` + Brutal CC / BBR + TCP stream framing).
pub struct Hysteria2Inbound {
    tag: String,
    bind_addr: SocketAddr,
    cert_resolver: Arc<SniCertResolver>,
    up_mbps: Option<u64>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for Hysteria2Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Inbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .finish_non_exhaustive()
    }
}

impl Hysteria2Inbound {
    /// Create a new [`Hysteria2Inbound`] QUIC listener.
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        cert_resolver: Arc<SniCertResolver>,
        up_mbps: Option<u64>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            bind_addr,
            cert_resolver,
            up_mbps,
            handler,
        }
    }
}

impl Inbound for Hysteria2Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let cc = self.up_mbps.map_or(QuicCongestionControl::Bbr, |mbps| {
                QuicCongestionControl::Brutal {
                    target_bps: (mbps.saturating_mul(1_000_000)) / 8,
                }
            });
            let opts = QuicOptions {
                congestion: cc,
                alpn: vec![b"h3".to_vec()],
                ..QuicOptions::default()
            };
            let endpoint =
                bind_quic_server(self.bind_addr, Arc::clone(&self.cert_resolver), &opts)?;
            info!(tag = %self.tag, addr = %self.bind_addr, "Hysteria 2 QUIC inbound listening");

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                    maybe_incoming = endpoint.accept() => {
                        let Some(incoming) = maybe_incoming else { break };
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else { return };
                            let peer = conn.remote_address();
                            while let Ok((send, recv)) = conn.accept_bi().await {
                                let mut bi = QuicBiStream::new(send, recv);
                                let h = Arc::clone(&handler);
                                let t = tag.clone();
                                let sc = conn_cancel.child_token();
                                tokio::spawn(async move {
                                    match read_hy2_tcp_request(&mut bi).await {
                                        Ok(addr_str) => {
                                            let dest = addr_str.parse::<Address>().unwrap_or_else(|_| {
                                                Address::from_domain(addr_str, 443)
                                            });
                                            if write_hy2_tcp_response(&mut bi, true, "").await.is_ok() {
                                                let meta = SessionMeta::new(Network::Tcp, peer, dest, t.as_str());
                                                let _ = h.handle_tcp(meta, Box::new(bi), sc).await;
                                            }
                                        }
                                        Err(err) => {
                                            debug!(tag = %t, error = %err, "Hysteria2 stream request invalid");
                                        }
                                    }
                                });
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

/// Live TUIC v5 QUIC server inbound (`quinn` + `Connect` bidirectional stream dispatch).
pub struct TuicInbound {
    tag: String,
    bind_addr: SocketAddr,
    cert_resolver: Arc<SniCertResolver>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for TuicInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .finish_non_exhaustive()
    }
}

impl TuicInbound {
    /// Create a new [`TuicInbound`] QUIC listener.
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        cert_resolver: Arc<SniCertResolver>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            bind_addr,
            cert_resolver,
            handler,
        }
    }
}

impl Inbound for TuicInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let opts = QuicOptions {
                alpn: vec![b"h3".to_vec()],
                ..QuicOptions::default()
            };
            let endpoint =
                bind_quic_server(self.bind_addr, Arc::clone(&self.cert_resolver), &opts)?;
            info!(tag = %self.tag, addr = %self.bind_addr, "TUIC v5 QUIC inbound listening");

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                    maybe_incoming = endpoint.accept() => {
                        let Some(incoming) = maybe_incoming else { break };
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else { return };
                            let peer = conn.remote_address();
                            while let Ok((send, mut recv)) = conn.accept_bi().await {
                                let h = Arc::clone(&handler);
                                let t = tag.clone();
                                let sc = conn_cancel.child_token();
                                tokio::spawn(async move {
                                    let mut hdr = vec![0_u8; 512];
                                    let Ok(Some(n)) = recv.read(&mut hdr).await else { return };
                                    if let Ok((dest, _consumed)) = decode_tuic_connect(&hdr[..n]) {
                                        let bi = QuicBiStream::new(send, recv);
                                        let meta = SessionMeta::new(Network::Tcp, peer, dest, t.as_str());
                                        let _ = h.handle_tcp(meta, Box::new(bi), sc).await;
                                    }
                                });
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}
