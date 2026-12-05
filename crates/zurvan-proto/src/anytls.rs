//! AnyTLS protocol: SHA-256 password-hash authentication, reusable TLS session framing,
//! and early-write record splitting/padding defeating TLS-in-TLS heuristics.

use rand::Rng as _;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zurvan_common::{Result, ZurvanError};
use zurvan_crypto::constant_time_eq;

/// AnyTLS session command bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AnyTlsCommand {
    Waste = 0,
    Syn = 1,
    Psh = 2,
    Fin = 3,
    Settings = 4,
    Alert = 5,
}

impl AnyTlsCommand {
    /// Decodes a wire command byte.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::Waste),
            1 => Ok(Self::Syn),
            2 => Ok(Self::Psh),
            3 => Ok(Self::Fin),
            4 => Ok(Self::Settings),
            5 => Ok(Self::Alert),
            other => Err(ZurvanError::Protocol(format!(
                "unknown AnyTLS command: {other}"
            ))),
        }
    }
}

/// Configurable early-write splitting and padding scheme defeating TLS-in-TLS DPI.
#[derive(Debug, Clone, Copy)]
pub struct AnyTlsPaddingScheme {
    /// Number of initial packets to apply record splitting & waste padding.
    pub stop_after_packets: u8,
    /// Minimum random waste padding bytes injected on early writes.
    pub min_pad: u16,
    /// Maximum random waste padding bytes injected on early writes.
    pub max_pad: u16,
    /// Maximum chunk size for early-write record splitting (0 = no split).
    pub split_chunk_size: usize,
}

impl Default for AnyTlsPaddingScheme {
    fn default() -> Self {
        Self {
            stop_after_packets: 8,
            min_pad: 64,
            max_pad: 512,
            split_chunk_size: 400,
        }
    }
}

/// Computes the 32-byte SHA-256 password hash used by AnyTLS authentication.
pub fn anytls_password_hash(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Performs the AnyTLS client opening authentication write (`sha256(password) + pad_len + pad`).
pub async fn anytls_client_auth<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password: &str,
    scheme: AnyTlsPaddingScheme,
) -> Result<()> {
    let hash = anytls_password_hash(password);
    let pad_len: u16 = if scheme.max_pad > scheme.min_pad {
        rand::thread_rng().gen_range(scheme.min_pad..=scheme.max_pad)
    } else {
        scheme.min_pad
    };

    let mut buf = Vec::with_capacity(34 + usize::from(pad_len));
    buf.extend_from_slice(&hash);
    buf.extend_from_slice(&pad_len.to_be_bytes());
    let start = buf.len();
    buf.resize(start + usize::from(pad_len), 0);
    rand::thread_rng().fill_bytes(&mut buf[start..]);
    writer.write_all(&buf).await?;
    Ok(())
}

/// Verifies the AnyTLS client opening authentication header in constant time.
pub async fn anytls_server_auth<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_password: &str,
) -> Result<()> {
    let expected = anytls_password_hash(expected_password);
    let mut got = [0_u8; 32];
    reader.read_exact(&mut got).await?;
    let pad_len = usize::from(reader.read_u16().await?);
    if pad_len > 4096 {
        return Err(ZurvanError::Protocol(
            "AnyTLS auth padding exceeds 4 KiB bound".to_owned(),
        ));
    }
    if pad_len > 0 {
        let mut discard = vec![0_u8; pad_len];
        reader.read_exact(&mut discard).await?;
    }
    if !constant_time_eq(&got, &expected) {
        return Err(ZurvanError::Protocol(
            "AnyTLS authentication failed".to_owned(),
        ));
    }
    Ok(())
}

/// A decoded AnyTLS multiplexed session frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyTlsFrame {
    pub command: AnyTlsCommand,
    pub stream_id: u32,
    pub data: Vec<u8>,
}

/// Writes an AnyTLS frame, applying early-write splitting and `Waste` padding when `packet_idx < scheme.stop_after_packets`.
pub async fn write_anytls_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &AnyTlsFrame,
    packet_idx: u8,
    scheme: AnyTlsPaddingScheme,
) -> Result<()> {
    if frame.command == AnyTlsCommand::Psh
        && packet_idx < scheme.stop_after_packets
        && scheme.split_chunk_size > 0
        && frame.data.len() > scheme.split_chunk_size
    {
        for chunk in frame.data.chunks(scheme.split_chunk_size) {
            write_raw_frame(writer, AnyTlsCommand::Psh, frame.stream_id, chunk).await?;
            let waste_len: usize = if scheme.max_pad > scheme.min_pad {
                usize::from(rand::thread_rng().gen_range(scheme.min_pad..=scheme.max_pad))
            } else {
                usize::from(scheme.min_pad)
            };
            if waste_len > 0 {
                let mut waste = vec![0_u8; waste_len];
                rand::thread_rng().fill_bytes(&mut waste);
                write_raw_frame(writer, AnyTlsCommand::Waste, 0, &waste).await?;
            }
        }
        return Ok(());
    }

    write_raw_frame(writer, frame.command, frame.stream_id, &frame.data).await
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd: AnyTlsCommand,
    stream_id: u32,
    data: &[u8],
) -> Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| ZurvanError::Protocol("AnyTLS frame exceeds 64 KiB".to_owned()))?;
    let mut hdr = [0_u8; 7];
    hdr[0] = cmd as u8;
    hdr[1..5].copy_from_slice(&stream_id.to_be_bytes());
    hdr[5..7].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&hdr).await?;
    if !data.is_empty() {
        writer.write_all(data).await?;
    }
    Ok(())
}

/// Reads the next non-`Waste` AnyTLS frame from `reader` (transparently discarding padding frames).
pub async fn read_anytls_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<AnyTlsFrame> {
    let mut hdr = [0_u8; 7];
    loop {
        reader.read_exact(&mut hdr).await?;
        let command = AnyTlsCommand::from_byte(hdr[0])?;
        let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
        let mut data = vec![0_u8; len];
        if len > 0 {
            reader.read_exact(&mut data).await?;
        }
        if command == AnyTlsCommand::Waste {
            continue;
        }
        return Ok(AnyTlsFrame {
            command,
            stream_id,
            data,
        });
    }
}

/// Configuration for a live [`AnyTlsOutbound`] client.
#[derive(Debug, Clone)]
pub struct AnyTlsOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub connect_timeout: std::time::Duration,
}

/// Live AnyTLS client outbound over TLS 1.3.
#[derive(Debug)]
pub struct AnyTlsOutbound {
    config: AnyTlsOutboundConfig,
    tls_client: zurvan_tls::TlsClient,
}

impl AnyTlsOutbound {
    /// Construct and validate an [`AnyTlsOutbound`].
    pub fn new(config: AnyTlsOutboundConfig) -> Result<Self> {
        let tcp_alpn: Vec<Vec<u8>> = config
            .alpn
            .iter()
            .filter(|a| !a.eq_ignore_ascii_case("h3"))
            .map(|a| a.as_bytes().to_vec())
            .collect();
        let tls_client = zurvan_tls::TlsClient::new(zurvan_tls::TlsClientOptions {
            alpn: tcp_alpn,
            ..zurvan_tls::TlsClientOptions::default()
        })?;
        Ok(Self { config, tls_client })
    }
}

impl zurvan_common::Outbound for AnyTlsOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(
        &'a self,
        meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedStream>> {
        Box::pin(async move {
            let tcp = tokio::time::timeout(
                self.config.connect_timeout,
                tokio::net::TcpStream::connect((
                    self.config.server.as_str(),
                    self.config.server_port,
                )),
            )
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "anytls tcp connect",
                duration: self.config.connect_timeout,
            })??;
            let _ = tcp.set_nodelay(true);

            let sni = if self.config.server_name.is_empty() {
                self.config.server.as_str()
            } else {
                self.config.server_name.as_str()
            };
            let mut tls = self.tls_client.connect(tcp, sni).await?;
            anytls_client_auth(
                &mut tls,
                &self.config.password,
                AnyTlsPaddingScheme::default(),
            )
            .await?;
            let target_bytes = meta.destination.to_string().into_bytes();
            write_anytls_frame(
                &mut tls,
                &AnyTlsFrame {
                    command: AnyTlsCommand::Syn,
                    stream_id: 1,
                    data: target_bytes,
                },
                1,
                AnyTlsPaddingScheme::default(),
            )
            .await?;
            Ok(Box::new(tls) as zurvan_common::BoxedStream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _meta: &'a zurvan_common::SessionMeta,
    ) -> zurvan_common::BoxFuture<'a, Result<zurvan_common::BoxedPacketConn>> {
        Box::pin(async move {
            Err(ZurvanError::Other(
                "AnyTLS UDP outbound is not yet enabled".to_owned(),
            ))
        })
    }
}
