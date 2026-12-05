//! Live Shadowsocks TCP client outbound supporting BOTH:
//! - **Shadowsocks 2022 (SIP022):** `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//!   `2022-blake3-chacha20-poly1305`
//! - **Classic Shadowsocks AEAD (SIP004/SIP007):** `aes-128-gcm`, `aes-256-gcm`,
//!   `chacha20-ietf-poly1305`

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Host, Outbound, ProxyStream, Result,
    SessionMeta, ZurvanError,
};
use zurvan_crypto::{AeadAlgorithm, AeadCipher};

use crate::ss2022::{Ss2022Cipher, decode_psk, derive_session_subkey};

const MAX_SS_PAYLOAD_CHUNK: usize = 0x3FFF; // 16383 bytes per SIP004 / SIP022

/// Supported Shadowsocks encryption method (Classic AEAD + SIP022 2022).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowsocksMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
}

impl ShadowsocksMethod {
    /// Parse a Shadowsocks cipher name from config or `ss://` URI.
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            other => Err(ZurvanError::Protocol(format!(
                "unsupported Shadowsocks cipher '{other}'"
            ))),
        }
    }

    /// Whether this cipher uses SIP022 (Shadowsocks 2022) framing.
    pub const fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }

    /// Key and salt length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Ss2022Aes256Gcm
            | Self::Ss2022ChaCha20Poly1305 => 32,
        }
    }

    const fn aead_alg(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm | Self::Ss2022Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20IetfPoly1305 | Self::Ss2022ChaCha20Poly1305 => {
                AeadAlgorithm::ChaCha20Poly1305
            }
        }
    }

    pub(crate) fn as_ss2022(self) -> Option<Ss2022Cipher> {
        match self {
            Self::Ss2022Aes128Gcm => Some(Ss2022Cipher::Aes128Gcm),
            Self::Ss2022Aes256Gcm => Some(Ss2022Cipher::Aes256Gcm),
            Self::Ss2022ChaCha20Poly1305 => Some(Ss2022Cipher::ChaCha20Poly1305),
            _ => None,
        }
    }
}

/// Classic Shadowsocks `EVP_BytesToKey` (MD5) key derivation from password.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut h = Md5::new();
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(password);
        let digest: [u8; 16] = h.finalize().into();
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

/// Classic Shadowsocks HKDF-SHA1 per-session subkey derivation (`info = "ss-subkey"`).
pub fn derive_classic_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut out = vec![0_u8; key_len];
    hk.expand(b"ss-subkey", &mut out)
        .map_err(|_| ZurvanError::Protocol("HKDF-SHA1 expand failed".to_owned()))?;
    Ok(out)
}

/// Encode a SOCKS5-style target address (`[ATYP][addr][port_be]`).
pub fn encode_ss_address(dest: &Address) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    match &dest.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Domain(domain) => {
            let len = u8::try_from(domain.len())
                .map_err(|_| ZurvanError::InvalidAddress("domain exceeds 255 bytes".to_owned()))?;
            buf.push(0x03);
            buf.push(len);
            buf.extend_from_slice(domain.as_bytes());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&dest.port.to_be_bytes());
    Ok(buf)
}

/// Decode a SOCKS5-style target address (`[ATYP][addr][port_be]`) returning `(Address, bytes_consumed)`.
pub fn decode_ss_address(buf: &[u8]) -> Result<(Address, usize)> {
    if buf.is_empty() {
        return Err(ZurvanError::Protocol("truncated SS address".to_owned()));
    }
    match buf[0] {
        0x01 => {
            if buf.len() < 7 {
                return Err(ZurvanError::Protocol(
                    "truncated SS IPv4 address".to_owned(),
                ));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((
                Address::from_socket_addr(std::net::SocketAddr::new(IpAddr::V4(ip), port)),
                7,
            ))
        }
        0x03 => {
            if buf.len() < 2 {
                return Err(ZurvanError::Protocol("truncated SS domain len".to_owned()));
            }
            let dlen = usize::from(buf[1]);
            if buf.len() < 2 + dlen + 2 {
                return Err(ZurvanError::Protocol("truncated SS domain".to_owned()));
            }
            let dom = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| ZurvanError::InvalidAddress("invalid UTF-8 SS domain".to_owned()))?;
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            Ok((Address::from_domain(dom.to_owned(), port), 4 + dlen))
        }
        0x04 => {
            if buf.len() < 19 {
                return Err(ZurvanError::Protocol(
                    "truncated SS IPv6 address".to_owned(),
                ));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                Address::from_socket_addr(std::net::SocketAddr::new(IpAddr::V6(ip), port)),
                19,
            ))
        }
        atyp => Err(ZurvanError::Protocol(format!(
            "unsupported SS address type 0x{atyp:02x}"
        ))),
    }
}

struct SsAeadState {
    cipher: AeadCipher,
    nonce: [u8; 12],
}

impl std::fmt::Debug for SsAeadState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsAeadState").finish_non_exhaustive()
    }
}

impl SsAeadState {
    fn new(alg: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        Ok(Self {
            cipher: AeadCipher::new(alg, key)?,
            nonce: [0_u8; 12],
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let cur = self.nonce;
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        cur
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        self.cipher.encrypt_in_place(&n, &[], &mut buf)?;
        Ok(buf)
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let mut buf = ciphertext.to_vec();
        self.cipher.decrypt_in_place(&n, &[], &mut buf)?;
        Ok(buf)
    }
}

/// Configuration for a live [`ShadowsocksOutbound`].
#[derive(Debug, Clone)]
pub struct ShadowsocksOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub method: String,
    pub password: String,
    pub connect_timeout: Duration,
}

/// Live Shadowsocks outbound supporting both SS-2022 (SIP022) and Classic AEAD (SIP004).
#[derive(Debug)]
pub struct ShadowsocksOutbound {
    config: ShadowsocksOutboundConfig,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
}

impl ShadowsocksOutbound {
    /// Construct and validate a [`ShadowsocksOutbound`].
    pub fn new(config: ShadowsocksOutboundConfig) -> Result<Self> {
        let method = ShadowsocksMethod::parse(&config.method)?;
        let master_key = if let Some(c2022) = method.as_ss2022() {
            decode_psk(c2022, &config.password)?
        } else {
            evp_bytes_to_key(config.password.as_bytes(), method.key_len())
        };
        Ok(Self {
            config,
            method,
            master_key,
        })
    }

    async fn dial_tcp_inner(&self, meta: &SessionMeta) -> Result<BoxedStream> {
        let tcp = zurvan_net::connect_tcp_host(
            self.config.server.as_str(),
            self.config.server_port,
            self.config.connect_timeout,
        )
        .await?;

        let stream =
            ShadowsocksTcpStream::connect(tcp, self.method, &self.master_key, &meta.destination)
                .await?;
        Ok(Box::new(stream))
    }
}

impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move { self.dial_tcp_inner(meta).await })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            let addrs = zurvan_net::resolve_host_cached(
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let server_addr = addrs[0];
            let bind_addr = if server_addr.is_ipv6() {
                std::net::SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            } else {
                std::net::SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            };
            let sock = zurvan_net::UdpSocketFactory::new(zurvan_net::UdpSocketOptions {
                fwmark: zurvan_net::default_outbound_fwmark(),
                ..zurvan_net::UdpSocketOptions::default()
            })
            .bind_tokio(bind_addr)?;
            sock.connect(server_addr).await?;
            Ok(Box::new(ShadowsocksUdpPacketConn {
                socket: sock,
                method: self.method,
                master_key: self.master_key.clone(),
            }) as BoxedPacketConn)
        })
    }
}

struct ShadowsocksUdpPacketConn {
    socket: tokio::net::UdpSocket,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
}

impl zurvan_common::PacketConn for ShadowsocksUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut raw = vec![0_u8; 65_535];
            let n = self.socket.recv(&mut raw).await?;
            let salt_len = self.method.key_len();
            if n <= salt_len + 16 {
                return Err(ZurvanError::Protocol(
                    "truncated Shadowsocks UDP datagram".to_owned(),
                ));
            }
            let salt = &raw[..salt_len];
            let subkey = if let Some(c2022) = self.method.as_ss2022() {
                derive_session_subkey(c2022, &self.master_key, salt)
            } else {
                derive_classic_subkey(&self.master_key, salt, salt_len)?
            };
            let cipher = AeadCipher::new(self.method.aead_alg(), &subkey)?;
            let mut plain = raw[salt_len..n].to_vec();
            cipher.decrypt_in_place(&[0_u8; 12], &[], &mut plain)?;
            let (addr, hdr_len) = decode_ss_address(&plain)?;
            let payload = &plain[hdr_len..];
            let copy_len = payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
            Ok((copy_len, addr))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let salt_len = self.method.key_len();
            let mut salt = vec![0_u8; salt_len];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let subkey = if let Some(c2022) = self.method.as_ss2022() {
                derive_session_subkey(c2022, &self.master_key, &salt)
            } else {
                derive_classic_subkey(&self.master_key, &salt, salt_len)?
            };
            let cipher = AeadCipher::new(self.method.aead_alg(), &subkey)?;
            let mut plain = encode_ss_address(target)?;
            plain.extend_from_slice(buf);
            cipher.encrypt_in_place(&[0_u8; 12], &[], &mut plain)?;
            let mut wire = Vec::with_capacity(salt_len + plain.len());
            wire.extend_from_slice(&salt);
            wire.extend_from_slice(&plain);
            self.socket.send(&wire).await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        self.socket.local_addr().map_err(ZurvanError::Io)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug)]
enum SsReadPhase {
    Salt { buf: Vec<u8>, pos: usize },
    RespFixed2022 { buf: Vec<u8>, pos: usize },
    ChunkLen { buf: [u8; 18], pos: usize },
    ChunkBody { buf: Vec<u8>, pos: usize },
}

/// Encrypted Shadowsocks TCP stream (Classic AEAD + SIP022 2022) with lazy server salt reading.
#[derive(Debug)]
pub struct ShadowsocksTcpStream<S> {
    inner: S,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
    req_salt: Vec<u8>,
    write_aead: SsAeadState,
    read_aead: Option<SsAeadState>,
    read_phase: SsReadPhase,
    plain_read_buf: BytesMut,
    wire_write_buf: BytesMut,
    pending_write_plain: usize,
}

impl<S: ProxyStream> ShadowsocksTcpStream<S> {
    /// Perform the Shadowsocks client TCP stream setup (writing salt + address header).
    pub async fn connect(
        mut stream: S,
        method: ShadowsocksMethod,
        master_key: &[u8],
        dest: &Address,
    ) -> Result<Self> {
        let salt_len = method.key_len();
        let mut req_salt = vec![0_u8; salt_len];
        rand::rngs::OsRng.fill_bytes(&mut req_salt);

        let subkey = if let Some(c2022) = method.as_ss2022() {
            derive_session_subkey(c2022, master_key, &req_salt)
        } else {
            derive_classic_subkey(master_key, &req_salt, salt_len)?
        };
        let mut write_aead = SsAeadState::new(method.aead_alg(), &subkey)?;
        let addr_bytes = encode_ss_address(dest)?;

        let mut init_wire = Vec::with_capacity(salt_len + addr_bytes.len() + 64);
        init_wire.extend_from_slice(&req_salt);

        if method.is_2022() {
            // SIP022 TCP client request:
            // fixed header (11B): [type=0][timestamp(8B BE)][var_hdr_len(2B BE)]
            // variable header: [ATYP+addr+port][padding_len(2B BE)][padding]
            let pad_len: usize = 16;
            let mut var_hdr = Vec::with_capacity(addr_bytes.len() + 2 + pad_len);
            var_hdr.extend_from_slice(&addr_bytes);
            var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
            let mut pad = vec![0_u8; pad_len];
            rand::rngs::OsRng.fill_bytes(&mut pad);
            var_hdr.extend_from_slice(&pad);

            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut fixed_hdr = [0_u8; 11];
            fixed_hdr[0] = 0x00; // client request
            fixed_hdr[1..9].copy_from_slice(&ts.to_be_bytes());
            fixed_hdr[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let fixed_ct = write_aead.seal(&fixed_hdr)?;
            let var_ct = write_aead.seal(&var_hdr)?;
            init_wire.extend_from_slice(&fixed_ct);
            init_wire.extend_from_slice(&var_ct);
        } else {
            // Classic SIP004 AEAD: [salt][AEAD(len)][AEAD(ATYP+addr+port)]
            let len_ct = write_aead.seal(&(addr_bytes.len() as u16).to_be_bytes())?;
            let addr_ct = write_aead.seal(&addr_bytes)?;
            init_wire.extend_from_slice(&len_ct);
            init_wire.extend_from_slice(&addr_ct);
        }

        stream.write_all(&init_wire).await?;
        stream.flush().await?;

        Ok(Self {
            inner: stream,
            method,
            master_key: master_key.to_vec(),
            req_salt,
            write_aead,
            read_aead: None,
            read_phase: SsReadPhase::Salt {
                buf: vec![0_u8; salt_len],
                pos: 0,
            },
            plain_read_buf: BytesMut::new(),
            wire_write_buf: BytesMut::new(),
            pending_write_plain: 0,
        })
    }

    /// Perform the Shadowsocks server-side TCP stream accept (Classic AEAD + SIP022 2022),
    /// returning `(target_address, decrypted_stream)`.
    pub async fn accept(
        mut stream: S,
        method: ShadowsocksMethod,
        master_key: &[u8],
    ) -> Result<(Address, Self)> {
        let salt_len = method.key_len();
        let mut client_salt = vec![0_u8; salt_len];
        stream.read_exact(&mut client_salt).await?;

        let read_subkey = if let Some(c2022) = method.as_ss2022() {
            derive_session_subkey(c2022, master_key, &client_salt)
        } else {
            derive_classic_subkey(master_key, &client_salt, salt_len)?
        };
        let mut read_aead = SsAeadState::new(method.aead_alg(), &read_subkey)?;

        let mut resp_salt = vec![0_u8; salt_len];
        rand::rngs::OsRng.fill_bytes(&mut resp_salt);
        let write_subkey = if let Some(c2022) = method.as_ss2022() {
            derive_session_subkey(c2022, master_key, &resp_salt)
        } else {
            derive_classic_subkey(master_key, &resp_salt, salt_len)?
        };
        let mut write_aead = SsAeadState::new(method.aead_alg(), &write_subkey)?;

        let mut plain_read_buf = BytesMut::new();
        let mut init_resp = Vec::with_capacity(salt_len + 64);
        init_resp.extend_from_slice(&resp_salt);

        let dest = if method.is_2022() {
            let mut fixed_ct = [0_u8; 11 + 16];
            stream.read_exact(&mut fixed_ct).await?;
            let fixed = read_aead.open(&fixed_ct)?;
            if fixed.len() != 11 || fixed[0] != 0x00 {
                return Err(ZurvanError::Protocol(
                    "invalid SS-2022 client fixed header".to_owned(),
                ));
            }
            let var_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
            let mut var_ct = vec![0_u8; var_len + 16];
            stream.read_exact(&mut var_ct).await?;
            let var_hdr = read_aead.open(&var_ct)?;
            let (addr, _consumed) = decode_ss_address(&var_hdr)?;

            // SIP022 server response fixed header: [type=1][ts(8B)][client_salt][init_len=0(2B)]
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut resp_fixed = Vec::with_capacity(1 + 8 + salt_len + 2);
            resp_fixed.push(0x01);
            resp_fixed.extend_from_slice(&ts.to_be_bytes());
            resp_fixed.extend_from_slice(&client_salt);
            resp_fixed.extend_from_slice(&0_u16.to_be_bytes());
            let sealed_resp = write_aead.seal(&resp_fixed)?;
            init_resp.extend_from_slice(&sealed_resp);
            addr
        } else {
            let mut len_ct = [0_u8; 18];
            stream.read_exact(&mut len_ct).await?;
            let len_plain = read_aead.open(&len_ct)?;
            if len_plain.len() != 2 {
                return Err(ZurvanError::Protocol("invalid SS chunk len".to_owned()));
            }
            let payload_len = usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]));
            let mut body_ct = vec![0_u8; payload_len + 16];
            stream.read_exact(&mut body_ct).await?;
            let body = read_aead.open(&body_ct)?;
            let (addr, consumed) = decode_ss_address(&body)?;
            if consumed < body.len() {
                plain_read_buf.extend_from_slice(&body[consumed..]);
            }
            addr
        };

        stream.write_all(&init_resp).await?;
        stream.flush().await?;

        Ok((
            dest,
            Self {
                inner: stream,
                method,
                master_key: master_key.to_vec(),
                req_salt: client_salt,
                write_aead,
                read_aead: Some(read_aead),
                read_phase: SsReadPhase::ChunkLen {
                    buf: [0_u8; 18],
                    pos: 0,
                },
                plain_read_buf,
                wire_write_buf: BytesMut::new(),
                pending_write_plain: 0,
            },
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowsocksTcpStream<S> {
    #[allow(clippy::too_many_lines)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain_read_buf.is_empty() {
                let take = this.plain_read_buf.len().min(buf.remaining());
                let chunk = this.plain_read_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_phase {
                SsReadPhase::Salt { buf: sbuf, pos } => {
                    let mut tmp = ReadBuf::new(&mut sbuf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == sbuf.len() {
                                let key_len = this.method.key_len();
                                let subkey = if let Some(c2022) = this.method.as_ss2022() {
                                    derive_session_subkey(c2022, &this.master_key, sbuf)
                                } else {
                                    match derive_classic_subkey(&this.master_key, sbuf, key_len) {
                                        Ok(k) => k,
                                        Err(e) => {
                                            return Poll::Ready(Err(io::Error::other(
                                                e.to_string(),
                                            )));
                                        }
                                    }
                                };
                                match SsAeadState::new(this.method.aead_alg(), &subkey) {
                                    Ok(state) => this.read_aead = Some(state),
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::other(e.to_string())));
                                    }
                                }
                                if this.method.is_2022() {
                                    // SIP022 response fixed header: 1 (type) + 8 (ts) + salt_len + 2 (init_len) + 16 (tag)
                                    let resp_hdr_len = 1 + 8 + key_len + 2 + 16;
                                    this.read_phase = SsReadPhase::RespFixed2022 {
                                        buf: vec![0_u8; resp_hdr_len],
                                        pos: 0,
                                    };
                                } else {
                                    this.read_phase = SsReadPhase::ChunkLen {
                                        buf: [0_u8; 18],
                                        pos: 0,
                                    };
                                }
                            }
                        }
                    }
                }
                SsReadPhase::RespFixed2022 { buf: rbuf, pos } => {
                    let mut tmp = ReadBuf::new(&mut rbuf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == rbuf.len() {
                                let ct = std::mem::take(rbuf);
                                let Some(aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                                };
                                let plain = match aead.open(&ct) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                let salt_len = this.method.key_len();
                                if plain.len() != 1 + 8 + salt_len + 2
                                    || plain[0] != 0x01
                                    || &plain[9..9 + salt_len] != this.req_salt.as_slice()
                                {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "invalid SS-2022 server response header",
                                    )));
                                }
                                let init_len = usize::from(u16::from_be_bytes([
                                    plain[9 + salt_len],
                                    plain[10 + salt_len],
                                ]));
                                if init_len > 0 {
                                    this.read_phase = SsReadPhase::ChunkBody {
                                        buf: vec![0_u8; init_len + 16],
                                        pos: 0,
                                    };
                                } else {
                                    this.read_phase = SsReadPhase::ChunkLen {
                                        buf: [0_u8; 18],
                                        pos: 0,
                                    };
                                }
                            }
                        }
                    }
                }
                SsReadPhase::ChunkLen { buf: lbuf, pos } => {
                    let mut tmp = ReadBuf::new(&mut lbuf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += n;
                            if *pos == 18 {
                                let Some(aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                                };
                                let plain = match aead.open(lbuf) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                let chunk_len =
                                    usize::from(u16::from_be_bytes([plain[0], plain[1]]) & 0x3FFF);
                                this.read_phase = SsReadPhase::ChunkBody {
                                    buf: vec![0_u8; chunk_len + 16],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
                SsReadPhase::ChunkBody { buf: body_buf, pos } => {
                    let mut tmp = ReadBuf::new(&mut body_buf[*pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated Shadowsocks AEAD chunk",
                                )));
                            }
                            *pos += n;
                            if *pos == body_buf.len() {
                                let ct = std::mem::take(body_buf);
                                let Some(aead) = this.read_aead.as_mut() else {
                                    return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                                };
                                let plain = match aead.open(&ct) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )));
                                    }
                                };
                                this.plain_read_buf.extend_from_slice(&plain);
                                this.read_phase = SsReadPhase::ChunkLen {
                                    buf: [0_u8; 18],
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowsocksTcpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wire_write_buf.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let chunk_len = buf.len().min(MAX_SS_PAYLOAD_CHUNK);
            let len_ct = match this.write_aead.seal(&(chunk_len as u16).to_be_bytes()) {
                Ok(c) => c,
                Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            };
            let body_ct = match this.write_aead.seal(&buf[..chunk_len]) {
                Ok(c) => c,
                Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            };
            this.wire_write_buf.reserve(len_ct.len() + body_ct.len());
            this.wire_write_buf.extend_from_slice(&len_ct);
            this.wire_write_buf.extend_from_slice(&body_ct);
            this.pending_write_plain = chunk_len;
        }

        while !this.wire_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on ShadowsocksTcpStream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = this.wire_write_buf.split_to(n);
                }
            }
        }

        let written = this.pending_write_plain;
        this.pending_write_plain = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for ShadowsocksTcpStream<S> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_classic_and_2022_shadowsocks_methods_and_derives_keys() {
        for m in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
        ] {
            let parsed = ShadowsocksMethod::parse(m).unwrap();
            assert!(parsed.key_len() == 16 || parsed.key_len() == 32);
        }

        let mk = evp_bytes_to_key(b"my-ss-password", 32);
        assert_eq!(mk.len(), 32);
        let sk = derive_classic_subkey(&mk, &[0x11_u8; 32], 32).unwrap();
        assert_eq!(sk.len(), 32);
    }
}
