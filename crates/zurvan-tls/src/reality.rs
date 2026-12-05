//! XTLS REALITY protocol (Client, Server, transparent `dest` fallback, and target parity checker).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore as _;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    BoxedStream, ProxyStream, RelayConfig, Result, TrafficCounters, ZurvanError,
    copy_bidirectional_pooled,
};
use zurvan_crypto::{
    AeadAlgorithm, AeadCipher, ReplayFilter, SecretKey, X25519Keypair, constant_time_eq,
    hkdf_sha256, hmac_sha512,
};
use zurvan_route::sniff::tls::sniff_tls_single_record;

use crate::core::{
    SniCertResolver, TlsClient, TlsClientOptions, TlsServer, TlsServerOptions,
    generate_self_signed_pem, load_certified_key_from_pem,
};
use crate::fingerprint::{BrowserProfile, build_fingerprinted_client_hello};

/// REALITY protocol version embedded in the authenticated SessionId payload.
pub const REALITY_PROTO_VERSION: [u8; 3] = [1, 8, 24];

/// Maximum pre-auth ClientHello size accepted by [`RealityServer`].
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// Decrypted 16-byte REALITY authentication payload carried inside the 32-byte TLS `SessionId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealityAuthPayload {
    pub version: [u8; 3],
    pub timestamp: u32,
    pub short_id: [u8; 8],
}

/// Derives the 32-byte REALITY AES-256-GCM auth key from X25519 shared secret and `client_random[..20]`.
pub fn derive_reality_auth_key(
    shared_secret: &SecretKey<32>,
    client_random: &[u8; 32],
) -> Result<SecretKey<32>> {
    let mut key = [0_u8; 32];
    hkdf_sha256(
        &client_random[..20],
        shared_secret.as_bytes(),
        b"REALITY",
        &mut key,
    )?;
    Ok(SecretKey::new(key))
}

/// Encrypts a 16-byte [`RealityAuthPayload`] into a 32-byte TLS `SessionId` (16B CT + 16B GCM tag).
pub fn seal_session_id(
    auth_key: &SecretKey<32>,
    client_random: &[u8; 32],
    payload: &RealityAuthPayload,
    aad: &[u8],
) -> Result<[u8; 32]> {
    let mut buf = Vec::with_capacity(32);
    buf.extend_from_slice(&payload.version);
    buf.push(0x00);
    buf.extend_from_slice(&payload.timestamp.to_be_bytes());
    buf.extend_from_slice(&payload.short_id);

    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);

    let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, auth_key.as_bytes())?;
    cipher.encrypt_in_place(&nonce, aad, &mut buf)?;

    let mut out = [0_u8; 32];
    out.copy_from_slice(&buf);
    Ok(out)
}

/// Decrypts and authenticates a 32-byte TLS `SessionId` into a [`RealityAuthPayload`].
pub fn open_session_id(
    auth_key: &SecretKey<32>,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    aad: &[u8],
) -> Result<RealityAuthPayload> {
    let mut buf = session_id.to_vec();
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);

    let cipher = AeadCipher::new(AeadAlgorithm::Aes256Gcm, auth_key.as_bytes())?;
    cipher.decrypt_in_place(&nonce, aad, &mut buf)?;
    if buf.len() != 16 {
        return Err(ZurvanError::Protocol(
            "unexpected REALITY auth payload length".to_owned(),
        ));
    }

    let version = [buf[0], buf[1], buf[2]];
    let timestamp = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mut short_id = [0_u8; 8];
    short_id.copy_from_slice(&buf[8..16]);

    Ok(RealityAuthPayload {
        version,
        timestamp,
        short_id,
    })
}

/// Parses a hex-encoded `short_id` (up to 16 hex chars / 8 bytes) into a zero-padded `[u8; 8]`.
pub fn parse_short_id_hex(hex: &str) -> Result<[u8; 8]> {
    let clean = hex.trim();
    if clean.len() > 16 || !clean.len().is_multiple_of(2) {
        return Err(ZurvanError::Protocol(format!(
            "invalid REALITY short_id hex '{hex}' (must be even length <= 16 hex chars)"
        )));
    }
    let mut out = [0_u8; 8];
    for i in 0..(clean.len() / 2) {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).map_err(|_| {
            ZurvanError::Protocol(format!("invalid hex digit in REALITY short_id '{hex}'"))
        })?;
    }
    Ok(out)
}

/// Server-side XTLS REALITY configuration.
#[derive(Debug, Clone)]
pub struct RealityServerConfig {
    /// Real camouflage origin server (`dest`) for transparent fallback of probes.
    pub dest: SocketAddr,
    /// Allowed SNI hostnames (strictly rejecting empty or unlisted SNI).
    pub server_names: Vec<String>,
    /// Server's static 32-byte X25519 private key.
    pub private_key: SecretKey<32>,
    /// Whitelisted 8-byte `short_id` values.
    pub short_ids: Vec<[u8; 8]>,
    /// Maximum allowed client clock skew in seconds (default 60s).
    pub max_time_diff_secs: u64,
    /// Pre-authentication ClientHello read timeout.
    pub handshake_timeout: Duration,
}

/// Result of [`RealityServer::handle_connection`].
pub enum RealityAcceptOutcome {
    /// Authorized REALITY client completed TLS 1.3 handshake and is ready for upper-layer protocol.
    Authorized(BoxedStream),
    /// Unauthorized / probing client was transparently proxied to `dest`.
    FallbackCompleted { bytes_up: u64, bytes_down: u64 },
}

impl std::fmt::Debug for RealityAcceptOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authorized(_) => f.write_str("RealityAcceptOutcome::Authorized(<stream>)"),
            Self::FallbackCompleted {
                bytes_up,
                bytes_down,
            } => f
                .debug_struct("RealityAcceptOutcome::FallbackCompleted")
                .field("bytes_up", bytes_up)
                .field("bytes_down", bytes_down)
                .finish(),
        }
    }
}

/// Probe-proof XTLS REALITY server with replay protection and transparent `dest` fallback.
#[derive(Debug)]
pub struct RealityServer {
    config: RealityServerConfig,
    keypair: X25519Keypair,
    replay_filter: ReplayFilter,
}

impl RealityServer {
    /// Creates a new [`RealityServer`].
    pub fn new(config: RealityServerConfig) -> Self {
        let keypair = X25519Keypair::from_secret_bytes(*config.private_key.as_bytes());
        let window = Duration::from_secs(config.max_time_diff_secs.max(60) * 2);
        Self {
            config,
            keypair,
            replay_filter: ReplayFilter::new(window, 65_536),
        }
    }

    /// Returns the server's 32-byte X25519 public key (shared with authorized clients).
    pub fn public_key(&self) -> &[u8; 32] {
        self.keypair.public_bytes()
    }

    /// Inspects an incoming connection: authenticates REALITY clients or transparently falls back
    /// any unauthorized/malformed/probing traffic verbatim to `dest`.
    pub async fn handle_connection(
        &self,
        mut stream: BoxedStream,
        cancel: CancellationToken,
    ) -> Result<RealityAcceptOutcome> {
        let mut peek_buf = vec![0_u8; MAX_CLIENT_HELLO_BYTES];
        let n =
            match tokio::time::timeout(self.config.handshake_timeout, stream.read(&mut peek_buf))
                .await
            {
                Ok(Ok(n)) if n > 0 => n,
                Ok(Ok(_)) => return Err(ZurvanError::Closed("EOF before REALITY ClientHello")),
                Ok(Err(err)) => return Err(ZurvanError::Io(err)),
                Err(_) => {
                    return Err(ZurvanError::Timeout {
                        operation: "REALITY pre-auth read",
                        duration: self.config.handshake_timeout,
                    });
                }
            };
        peek_buf.truncate(n);

        if let Some((auth_key, sni)) = self.try_authenticate_client_hello(&peek_buf) {
            // Authorized REALITY client: mint an ephemeral cert for `sni` and bind it with HMAC-SHA512.
            let (cert_pem, key_pem) = generate_self_signed_pem(vec![sni.clone()])?;
            let cert_key = load_certified_key_from_pem(&cert_pem, &key_pem)?;
            let proof = hmac_sha512(auth_key.as_bytes(), &cert_pem)?;

            // Send authenticated REALITY server banner: [cert_pem_len_u16][cert_pem][hmac_sha512_64B]
            let cert_len = u16::try_from(cert_pem.len())
                .map_err(|_| ZurvanError::Protocol("ephemeral cert exceeds 64 KiB".to_owned()))?;
            let mut banner = Vec::with_capacity(2 + cert_pem.len() + 64);
            banner.extend_from_slice(&cert_len.to_be_bytes());
            banner.extend_from_slice(&cert_pem);
            banner.extend_from_slice(&proof);
            stream.write_all(&banner).await?;
            stream.flush().await?;

            // Upgrade immediately into a full PQC TLS 1.3 (`X25519MLKEM768`) session!
            let resolver = SniCertResolver::new(Some(cert_key), HashMap::new());
            let tls_server = TlsServer::new(resolver, TlsServerOptions::default())?;
            let tls_stream = tls_server.accept(stream).await?;
            return Ok(RealityAcceptOutcome::Authorized(Box::new(tls_stream)));
        }

        // Unauthorized or active probe: transparently relay exact peeked bytes + bidirectional
        // stream to the real `dest` target server without timing anomalies or premature RSTs.
        let mut dest_stream = TcpStream::connect(self.config.dest).await?;
        dest_stream.write_all(&peek_buf).await?;
        let counters = TrafficCounters::new();
        let stats = copy_bidirectional_pooled(
            &mut stream,
            &mut dest_stream,
            &counters,
            &cancel,
            RelayConfig::default(),
        )
        .await?;

        Ok(RealityAcceptOutcome::FallbackCompleted {
            bytes_up: stats.a_to_b + peek_buf.len() as u64,
            bytes_down: stats.b_to_a,
        })
    }

    fn try_authenticate_client_hello(&self, record: &[u8]) -> Option<(SecretKey<32>, String)> {
        // 1. Strict SNI whitelist validation (reject empty/malformed/unlisted SNI).
        let sniffed = sniff_tls_single_record(record)?;
        let sni = sniffed.sni?;
        if !self
            .config
            .server_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(sni))
        {
            return None;
        }

        // 2. Extract ClientHello Random (32B), SessionId (32B), and X25519 key_share (32B).
        let fields = extract_reality_client_hello_fields(record)?;

        // 3. Anti-replay check on SessionId BEFORE decryption.
        if !self.replay_filter.check_and_insert(&fields.session_id) {
            return None;
        }

        // 4. Derive auth key via X25519(server_priv, client_eph_pub) + HKDF-SHA256.
        let shared = self.keypair.diffie_hellman(&fields.x25519_pub);
        let auth_key = derive_reality_auth_key(&shared, &fields.random).ok()?;

        // 5. Decrypt and authenticate SessionId.
        let payload = open_session_id(
            &auth_key,
            &fields.random,
            &fields.session_id,
            sni.as_bytes(),
        )
        .ok()?;

        // 6. Verify timestamp skew window.
        let now = unix_now_secs();
        let diff = now.abs_diff(u64::from(payload.timestamp));
        if diff > self.config.max_time_diff_secs {
            return None;
        }

        // 7. Verify short_id whitelist in constant time.
        let short_id_ok = self
            .config
            .short_ids
            .iter()
            .any(|allowed| constant_time_eq(allowed, &payload.short_id));
        if !short_id_ok {
            return None;
        }

        Some((auth_key, sni.to_owned()))
    }
}

/// Client-side XTLS REALITY configuration.
#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub fingerprint: BrowserProfile,
    pub handshake_timeout: Duration,
}

/// XTLS REALITY client constructing browser-fingerprinted ClientHello packets and verifying
/// server HMAC-SHA512 certificate binding before upgrading to PQC TLS 1.3.
#[derive(Debug, Clone)]
pub struct RealityClient {
    config: RealityClientConfig,
}

impl RealityClient {
    /// Creates a new [`RealityClient`].
    pub const fn new(config: RealityClientConfig) -> Self {
        Self { config }
    }

    /// Performs the REALITY client handshake over `stream`.
    pub async fn connect<S: ProxyStream>(&self, mut stream: S) -> Result<BoxedStream> {
        let ephemeral = X25519Keypair::generate();
        let mut random = [0_u8; 32];
        rand::thread_rng().fill_bytes(&mut random);

        let shared = ephemeral.diffie_hellman(&self.config.public_key);
        let auth_key = derive_reality_auth_key(&shared, &random)?;

        let payload = RealityAuthPayload {
            version: REALITY_PROTO_VERSION,
            timestamp: unix_now_secs() as u32,
            short_id: self.config.short_id,
        };
        let session_id = seal_session_id(
            &auth_key,
            &random,
            &payload,
            self.config.server_name.as_bytes(),
        )?;

        let spec = self.config.fingerprint.spec();
        let client_hello = build_fingerprinted_client_hello(
            &spec,
            &self.config.server_name,
            &random,
            &session_id,
            ephemeral.public_bytes(),
        );

        let fut = async {
            stream.write_all(&client_hello).await?;
            stream.flush().await?;

            // Read authenticated server ephemeral cert + HMAC-SHA512 proof.
            let cert_len = usize::from(stream.read_u16().await?);
            if cert_len == 0 || cert_len > 16 * 1024 {
                return Err(ZurvanError::Protocol(
                    "REALITY server rejected auth or returned non-REALITY response".to_owned(),
                ));
            }
            let mut cert_pem = vec![0_u8; cert_len];
            stream.read_exact(&mut cert_pem).await?;
            let mut proof = [0_u8; 64];
            stream.read_exact(&mut proof).await?;

            let expected_proof = hmac_sha512(auth_key.as_bytes(), &cert_pem)?;
            if !constant_time_eq(&proof, &expected_proof) {
                return Err(ZurvanError::Protocol(
                    "REALITY server certificate HMAC proof mismatch (possible active MITM)"
                        .to_owned(),
                ));
            }

            // Upgrade into full PQC TLS 1.3 trusting ONLY the HMAC-authenticated ephemeral cert!
            let tls_client = TlsClient::new(TlsClientOptions {
                custom_ca_pem: Some(cert_pem),
                ..TlsClientOptions::default()
            })?;
            let tls_stream = tls_client.connect(stream, &self.config.server_name).await?;
            Ok(Box::new(tls_stream) as BoxedStream)
        };

        tokio::time::timeout(self.config.handshake_timeout, fut)
            .await
            .map_err(|_| ZurvanError::Timeout {
                operation: "REALITY client handshake",
                duration: self.config.handshake_timeout,
            })?
    }
}

/// Result of probing a candidate REALITY camouflage target (`zurvan reality-check`).
#[derive(Debug, Clone)]
pub struct RealityCheckReport {
    pub target: String,
    pub tls13_supported: bool,
    pub h2_supported: bool,
    pub kx_group: String,
    pub leaf_cert_bytes: usize,
    pub suitable: bool,
}

/// Probes `host:port` to verify it supports TLS 1.3, HTTP/2 ALPN, and X25519/PQC key exchange
/// (required for a stealthy REALITY `dest` target).
pub async fn check_reality_target(host: &str, port: u16) -> Result<RealityCheckReport> {
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| ZurvanError::Timeout {
            operation: "reality-check connect",
            duration: Duration::from_secs(10),
        })??;

    let client = TlsClient::new(TlsClientOptions {
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ..TlsClientOptions::default()
    })?;
    let tls = client.connect(tcp, host).await?;
    let conn = tls.0.get_ref().1;

    let tls13_supported = conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
    let h2_supported = conn.alpn_protocol() == Some(b"h2".as_slice());
    let kx_group = conn
        .negotiated_key_exchange_group()
        .map_or_else(|| "unknown".to_owned(), |g| format!("{:?}", g.name()));
    let leaf_cert_bytes = conn
        .peer_certificates()
        .and_then(|certs: &[CertificateDer<'_>]| certs.first())
        .map_or(0, |c| c.as_ref().len());

    let suitable = tls13_supported && h2_supported;
    Ok(RealityCheckReport {
        target: format!("{host}:{port}"),
        tls13_supported,
        h2_supported,
        kx_group,
        leaf_cert_bytes,
        suitable,
    })
}

struct RealityClientHelloFields {
    random: [u8; 32],
    session_id: [u8; 32],
    x25519_pub: [u8; 32],
}

fn extract_reality_client_hello_fields(record: &[u8]) -> Option<RealityClientHelloFields> {
    if record.len() < 9 || record[0] != 0x16 || record[5] != 0x01 {
        return None;
    }
    let body = &record[9..];
    // legacy_version (2) + random (32) + sid_len (1) + sid (32)
    if body.len() < 67 || body[34] != 32 {
        return None;
    }
    let mut random = [0_u8; 32];
    random.copy_from_slice(&body[2..34]);
    let mut session_id = [0_u8; 32];
    session_id.copy_from_slice(&body[35..67]);

    let mut pos = 67_usize;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2 + cs_len;
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = usize::from(body[pos]);
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());

    let mut x25519_pub: Option<[u8; 32]> = None;
    while pos + 4 <= ext_end {
        let ext_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let data = &body[pos..pos + ext_len];
        pos += ext_len;

        // key_share extension (0x0033)
        if ext_id == 0x0033 && data.len() >= 2 {
            let mut kp = 2_usize;
            while kp + 4 <= data.len() {
                let group = u16::from_be_bytes([data[kp], data[kp + 1]]);
                let klen = usize::from(u16::from_be_bytes([data[kp + 2], data[kp + 3]]));
                kp += 4;
                if kp + klen > data.len() {
                    break;
                }
                if group == 0x001D && klen == 32 {
                    let mut arr = [0_u8; 32];
                    arr.copy_from_slice(&data[kp..kp + 32]);
                    x25519_pub = Some(arr);
                    break;
                }
                kp += klen;
            }
        }
    }

    Some(RealityClientHelloFields {
        random,
        session_id,
        x25519_pub: x25519_pub?,
    })
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
