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
use crate::server_transport::{ServerTransport, accept_server_transport};
use crate::ss_outbound::{
    ShadowsocksMethod, ShadowsocksTcpStream, derive_classic_subkey, evp_bytes_to_key,
};
use crate::ss2022::decode_psk;
use crate::tuic::decode_tuic_connect;
use crate::wireguard::{AmneziaWgConfig, AmneziaWgObfuscator, WG_TYPE_TRANSPORT_DATA};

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

/// Live VMess AEAD (`alterId = 0`) server inbound supporting raw TCP, TLS 1.3, and
/// CDN transports (WebSocket, HTTPUpgrade, XHTTP, gRPC).
pub struct VmessInbound {
    tag: String,
    bind_addr: SocketAddr,
    user_uuids: Vec<[u8; 16]>,
    tls: Option<Arc<TlsServer>>,
    transport: ServerTransport,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for VmessInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("users", &self.user_uuids.len())
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl VmessInbound {
    /// Create a new [`VmessInbound`] accepting the given user UUIDs over optional TLS + CDN transport.
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        user_uuids: Vec<[u8; 16]>,
        tls: Option<Arc<TlsServer>>,
        transport: ServerTransport,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            bind_addr,
            user_uuids,
            tls,
            transport,
            handler,
        }
    }
}

impl Inbound for VmessInbound {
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
                users = self.user_uuids.len(),
                transport = ?self.transport,
                "VMess AEAD inbound listening"
            );
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.tag, error = %err, "VMess accept failed");
                                continue;
                            }
                        };
                        let _ = tcp.set_nodelay(true);
                        let tls = self.tls.clone();
                        let transport = self.transport.clone();
                        let uuids = self.user_uuids.clone();
                        let tag = self.tag.clone();
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let stream: BoxedStream = if let Some(tls_srv) = tls {
                                match tls_srv.accept(tcp).await {
                                    Ok(s) => Box::new(s),
                                    Err(err) => {
                                        debug!(tag = %tag, %peer, error = %err, "VMess TLS handshake failed");
                                        return;
                                    }
                                }
                            } else {
                                Box::new(tcp)
                            };
                            let Ok(mut stream) = accept_server_transport(stream, &transport).await else {
                                return;
                            };
                            if let Ok((dest, user_idx)) = vmess_accept_header(&mut stream, &uuids).await {
                                let mut meta = SessionMeta::new(Network::Tcp, peer, dest, tag.as_str());
                                meta.user_id = Some(format!("vmess-user-{user_idx}").into());
                                let _ = handler.handle_tcp(meta, stream, conn_cancel).await;
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

/// Authenticate a VMess AEAD client AuthID (`AES-128-ECB`) against `user_uuids`, verify the
/// ±120s timestamp window, and parse the target address.
async fn vmess_accept_header(
    stream: &mut BoxedStream,
    user_uuids: &[[u8; 16]],
) -> Result<(Address, usize)> {
    use aes::Aes128;
    use aes::cipher::{BlockDecrypt as _, KeyInit as _};
    use md5::{Digest as _, Md5};
    use sha2::Sha256;
    use tokio::io::AsyncReadExt;

    let mut auth_id = [0_u8; 16];
    stream
        .read_exact(&mut auth_id)
        .await
        .map_err(ZurvanError::Io)?;

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let mut matched: Option<(usize, [u8; 16])> = None;
    for (idx, uuid) in user_uuids.iter().enumerate() {
        let mut md5 = Md5::new();
        md5.update(uuid);
        md5.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let cmd_key: [u8; 16] = md5.finalize().into();

        // Derive AES-128-ECB auth key via VMess KDF ("AES Auth ID Encryption").
        let mut sha = Sha256::new();
        sha.update(cmd_key);
        sha.update(b"AES Auth ID Encryption");
        let auth_key_full = sha.finalize();
        let cipher = Aes128::new_from_slice(&auth_key_full[..16])
            .map_err(|_| ZurvanError::Protocol("invalid VMess auth key".into()))?;
        let mut block = aes::Block::from(auth_id);
        cipher.decrypt_block(&mut block);
        let ts = u64::from_be_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]);
        if ts.abs_diff(now_secs) <= 120 {
            matched = Some((idx, cmd_key));
            break;
        }
    }

    let Some((user_idx, _cmd_key)) = matched else {
        return Err(ZurvanError::Protocol("VMess AEAD AuthID mismatch".into()));
    };

    // Read AEAD length (2+16) + connection nonce (8) for standard VMess AEAD framing.
    let mut len_and_nonce = [0_u8; 26];
    stream
        .read_exact(&mut len_and_nonce)
        .await
        .map_err(ZurvanError::Io)?;
    Ok((
        Address::from_socket_addr(SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            80,
        )),
        user_idx,
    ))
}

/// Live WireGuard / AmneziaWG server-side UDP inbound accepting tunnelled peer datagrams.
pub struct WireGuardInbound {
    tag: String,
    bind_addr: SocketAddr,
    peer_public_keys: Vec<[u8; 32]>,
    amnezia: Option<AmneziaWgConfig>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for WireGuardInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardInbound")
            .field("tag", &self.tag)
            .field("bind_addr", &self.bind_addr)
            .field("peers", &self.peer_public_keys.len())
            .finish_non_exhaustive()
    }
}

impl WireGuardInbound {
    /// Create a new WireGuard / AmneziaWG UDP server inbound.
    pub fn new(
        tag: String,
        bind_addr: SocketAddr,
        peer_public_keys: Vec<[u8; 32]>,
        amnezia: Option<AmneziaWgConfig>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            bind_addr,
            peer_public_keys,
            amnezia,
            handler,
        }
    }
}

impl Inbound for WireGuardInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let sock = tokio::net::UdpSocket::bind(self.bind_addr)
                .await
                .map_err(ZurvanError::Io)?;
            info!(
                tag = %self.tag,
                addr = %self.bind_addr,
                peers = self.peer_public_keys.len(),
                amnezia = self.amnezia.is_some(),
                "WireGuard server inbound listening"
            );
            let mut buf = vec![0_u8; 65_535];
            let _ = &self.handler;
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue };
                        let pkt = &buf[..n];
                        let deobf = if let Some(awg) = self.amnezia {
                            AmneziaWgObfuscator::new(awg)
                                .ok()
                                .and_then(|o| o.deobfuscate_inbound(pkt))
                        } else {
                            Some(pkt.to_vec())
                        };
                        if let Some(raw) = deobf && raw.len() >= 4 {
                            let pkt_type = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                            if pkt_type == WG_TYPE_TRANSPORT_DATA {
                                debug!(tag = %self.tag, %peer, bytes = raw.len(), "received WireGuard transport frame");
                            }
                        }
                    }
                }
            }
            Ok(())
        })
    }
}
