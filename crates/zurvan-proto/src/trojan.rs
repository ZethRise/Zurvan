//! Trojan protocol (SHA-224 auth over TLS/REALITY with transparent HTTP fallback).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use sha2::{Digest as _, Sha224};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    Address, BoxedStream, Host, RelayConfig, Result, TrafficCounters, ZurvanError,
    copy_bidirectional_pooled,
};
use zurvan_crypto::constant_time_eq;

/// Trojan command byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrojanCommand {
    Connect = 0x01,
    UdpAssociate = 0x03,
}

/// Decoded Trojan request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanRequest {
    pub user: String,
    pub command: TrojanCommand,
    pub destination: Address,
}

/// Computes the 56-byte lowercase hex SHA-224 Trojan password hash.
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    use std::fmt::Write as _;
    let digest = Sha224::digest(password.as_bytes());
    let mut hex = String::with_capacity(56);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    let mut out = [0_u8; 56];
    out.copy_from_slice(hex.as_bytes());
    out
}

/// Writes a Trojan client request header to `writer`.
pub async fn write_trojan_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password: &str,
    command: TrojanCommand,
    dest: &Address,
) -> Result<()> {
    let hash = trojan_password_hash(password);
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(&hash);
    buf.extend_from_slice(b"\r\n");
    buf.push(command as u8);

    match &dest.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Domain(domain) => {
            let len = u8::try_from(domain.len()).map_err(|_| {
                ZurvanError::InvalidAddress("Trojan domain exceeds 255 bytes".to_owned())
            })?;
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
    buf.extend_from_slice(b"\r\n");
    writer.write_all(&buf).await?;
    Ok(())
}

/// Outcome of [`TrojanServer::handle_connection`].
pub enum TrojanAcceptOutcome {
    Authorized(TrojanRequest, BoxedStream),
    FallbackCompleted { bytes_up: u64, bytes_down: u64 },
}

impl std::fmt::Debug for TrojanAcceptOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authorized(req, _) => f.debug_tuple("Authorized").field(req).finish(),
            Self::FallbackCompleted {
                bytes_up,
                bytes_down,
            } => f
                .debug_struct("FallbackCompleted")
                .field("bytes_up", bytes_up)
                .field("bytes_down", bytes_down)
                .finish(),
        }
    }
}

/// Trojan server with constant-time SHA-224 authentication and transparent HTTP fallback.
#[derive(Debug, Clone)]
pub struct TrojanServer {
    users: HashMap<[u8; 56], String>,
    fallback_addr: Option<SocketAddr>,
}

impl TrojanServer {
    /// Creates a new [`TrojanServer`] with optional transparent fallback address.
    pub fn new(fallback_addr: Option<SocketAddr>) -> Self {
        Self {
            users: HashMap::new(),
            fallback_addr,
        }
    }

    /// Registers a user with their plaintext password (stored only as SHA-224 hex hash).
    pub fn add_user(&mut self, name: impl Into<String>, password: &str) {
        let hash = trojan_password_hash(password);
        self.users.insert(hash, name.into());
    }

    /// Authenticates an incoming stream or transparently relays unauthorized probes to `fallback_addr`.
    pub async fn handle_connection(
        &self,
        mut stream: BoxedStream,
        cancel: CancellationToken,
    ) -> Result<TrojanAcceptOutcome> {
        let mut peek = [0_u8; 58]; // 56-byte hash + "\r\n"
        let mut filled = 0_usize;
        while filled < peek.len() {
            let n = stream.read(&mut peek[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
            // If we already see a non-hex byte (e.g. HTTP "GET /..."), fall back immediately!
            if filled >= 4 && !peek[..filled.min(56)].iter().all(u8::is_ascii_hexdigit) {
                break;
            }
        }

        if filled == 58
            && &peek[56..58] == b"\r\n"
            && let Some(user) = self.find_user_ct(&peek[..56])
        {
            let cmd_byte = stream.read_u8().await?;
            let command = match cmd_byte {
                0x01 => TrojanCommand::Connect,
                0x03 => TrojanCommand::UdpAssociate,
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unsupported Trojan command: {other:#x}"
                    )));
                }
            };
            let atyp = stream.read_u8().await?;
            let host = match atyp {
                0x01 => {
                    let mut oct = [0_u8; 4];
                    stream.read_exact(&mut oct).await?;
                    Host::Ip(IpAddr::V4(Ipv4Addr::from(oct)))
                }
                0x03 => {
                    let len = usize::from(stream.read_u8().await?);
                    let mut d = vec![0_u8; len];
                    stream.read_exact(&mut d).await?;
                    let s = String::from_utf8(d).map_err(|_| {
                        ZurvanError::InvalidAddress("non-UTF8 Trojan domain".to_owned())
                    })?;
                    Host::Domain(s)
                }
                0x04 => {
                    let mut oct = [0_u8; 16];
                    stream.read_exact(&mut oct).await?;
                    Host::Ip(IpAddr::V6(Ipv6Addr::from(oct)))
                }
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unsupported Trojan ATYP: {other:#x}"
                    )));
                }
            };
            let port = stream.read_u16().await?;
            let mut crlf = [0_u8; 2];
            stream.read_exact(&mut crlf).await?;
            if &crlf != b"\r\n" {
                return Err(ZurvanError::Protocol(
                    "missing Trojan CRLF trailer".to_owned(),
                ));
            }
            return Ok(TrojanAcceptOutcome::Authorized(
                TrojanRequest {
                    user,
                    command,
                    destination: Address { host, port },
                },
                stream,
            ));
        }

        // Unauthenticated probe: transparently proxy peeked bytes + stream to fallback HTTP server.
        let Some(fallback) = self.fallback_addr else {
            return Err(ZurvanError::Protocol(
                "Trojan auth failed (no fallback)".to_owned(),
            ));
        };
        let mut dest = TcpStream::connect(fallback).await?;
        dest.write_all(&peek[..filled]).await?;
        let counters = TrafficCounters::new();
        let stats = copy_bidirectional_pooled(
            &mut stream,
            &mut dest,
            &counters,
            &cancel,
            RelayConfig::default(),
        )
        .await?;
        Ok(TrojanAcceptOutcome::FallbackCompleted {
            bytes_up: stats.a_to_b + filled as u64,
            bytes_down: stats.b_to_a,
        })
    }

    fn find_user_ct(&self, candidate: &[u8]) -> Option<String> {
        let mut matched: Option<&String> = None;
        for (hash, name) in &self.users {
            if constant_time_eq(hash, candidate) {
                matched = Some(name);
            }
        }
        matched.cloned()
    }
}
