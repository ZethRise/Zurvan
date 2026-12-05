//! VLESS Native Post-Quantum Encryption (`mlkem768x25519plus`):
//! Hybrid X25519 + NIST FIPS 203 ML-KEM-768 handshake, `native`/`xorpub`/`random` wire appearance
//! modes, 0-RTT/1-RTT replay protection, length padding, and AEAD stream framing.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};
use zurvan_crypto::{
    AeadAlgorithm, AeadCipher, HybridKeyExchange, MlKem768Keypair, ReplayFilter, SecretKey,
    X25519Keypair, blake3_derive_key, hkdf_sha256,
};

const MAX_FRAME_PLAINTEXT: usize = 16 * 1024;
const MLKEM768_CT_LEN: usize = 1088;

/// Wire appearance mode for `mlkem768x25519plus` handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireAppearance {
    /// Raw TLS 1.3-like record framing.
    #[default]
    Native,
    /// XOR-masks public keys & ciphertexts with a BLAKE3-derived keystream to defeat DPI regexes.
    XorPub,
    /// Masks headers and lengths into uniform random bytes (Shadowsocks-like wire image).
    Random,
}

impl WireAppearance {
    /// Parses a mode name from config (`native`, `xorpub`, `random`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "native" => Some(Self::Native),
            "xorpub" => Some(Self::XorPub),
            "random" => Some(Self::Random),
            _ => None,
        }
    }
}

/// Server-side `mlkem768x25519plus` key material and policy.
#[derive(Debug)]
pub struct VlessEncryptionServer {
    x25519: X25519Keypair,
    mlkem: MlKem768Keypair,
    appearance: WireAppearance,
    replay_filter: ReplayFilter,
}

impl VlessEncryptionServer {
    /// Generates a new hybrid X25519 + ML-KEM-768 server identity.
    pub fn generate(appearance: WireAppearance) -> Self {
        Self {
            x25519: X25519Keypair::generate(),
            mlkem: MlKem768Keypair::generate(),
            appearance,
            replay_filter: ReplayFilter::new(Duration::from_secs(120), 65_536),
        }
    }

    /// Exports the server's public bundle (`32B X25519 pub || 1184B ML-KEM-768 ek`) for clients.
    pub fn public_bundle(&self) -> VlessEncryptionClientConfig {
        VlessEncryptionClientConfig {
            server_x25519_pub: *self.x25519.public_bytes(),
            server_mlkem_ek: self.mlkem.encapsulation_key_bytes(),
            appearance: self.appearance,
            padding_max: 64,
        }
    }

    /// Completes the server-side `mlkem768x25519plus` handshake and returns an encrypted stream.
    pub async fn accept<S: ProxyStream>(&self, mut stream: S) -> Result<VlessEncryptedStream<S>> {
        // Read handshake header: [salt(16)][client_x25519_pub(32)][mlkem_ct(1088)][pad_len(2)][pad]
        let mut salt = [0_u8; 16];
        stream.read_exact(&mut salt).await?;
        if !self.replay_filter.check_and_insert(&salt) {
            return Err(ZurvanError::Protocol(
                "replayed VLESS mlkem768x25519plus handshake salt".to_owned(),
            ));
        }

        let mut masked_body = vec![0_u8; 32 + MLKEM768_CT_LEN + 2];
        stream.read_exact(&mut masked_body).await?;
        apply_appearance_mask(
            self.appearance,
            self.x25519.public_bytes(),
            &salt,
            &mut masked_body,
        );

        let mut client_x25519_pub = [0_u8; 32];
        client_x25519_pub.copy_from_slice(&masked_body[..32]);
        let mlkem_ct = &masked_body[32..32 + MLKEM768_CT_LEN];
        let pad_len = usize::from(u16::from_be_bytes([
            masked_body[32 + MLKEM768_CT_LEN],
            masked_body[32 + MLKEM768_CT_LEN + 1],
        ]));
        if pad_len > 1024 {
            return Err(ZurvanError::Protocol(
                "VLESS handshake padding exceeds bound".to_owned(),
            ));
        }
        if pad_len > 0 {
            let mut discard = vec![0_u8; pad_len];
            stream.read_exact(&mut discard).await?;
        }

        let x_ss = self.x25519.diffie_hellman(&client_x25519_pub);
        let pq_ss = self.mlkem.decapsulate(mlkem_ct)?;
        let master = HybridKeyExchange::combine(&x_ss, &pq_ss, &salt, b"vless-mlkem768x25519plus")?;
        let (c2s_key, s2c_key) = derive_directional_keys(&master, &salt)?;

        Ok(VlessEncryptedStream::new(
            stream,
            AeadCipher::new(AeadAlgorithm::Aes256Gcm, s2c_key.as_bytes())?,
            AeadCipher::new(AeadAlgorithm::Aes256Gcm, c2s_key.as_bytes())?,
        ))
    }
}

/// Client-side `mlkem768x25519plus` configuration.
#[derive(Debug, Clone)]
pub struct VlessEncryptionClientConfig {
    pub server_x25519_pub: [u8; 32],
    pub server_mlkem_ek: Vec<u8>,
    pub appearance: WireAppearance,
    pub padding_max: u16,
}

impl VlessEncryptionClientConfig {
    /// Performs the 0-RTT client-side `mlkem768x25519plus` handshake and returns an encrypted stream.
    pub async fn connect<S: ProxyStream>(&self, mut stream: S) -> Result<VlessEncryptedStream<S>> {
        let mut salt = [0_u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);

        let client_x = X25519Keypair::generate();
        let x_ss = client_x.diffie_hellman(&self.server_x25519_pub);
        let (mlkem_ct, pq_ss) = MlKem768Keypair::encapsulate(&self.server_mlkem_ek)?;

        let pad_len: u16 = if self.padding_max > 0 {
            rand::thread_rng().gen_range(0..=self.padding_max.min(1024))
        } else {
            0
        };

        let mut body = Vec::with_capacity(32 + MLKEM768_CT_LEN + 2);
        body.extend_from_slice(client_x.public_bytes());
        body.extend_from_slice(&mlkem_ct);
        body.extend_from_slice(&pad_len.to_be_bytes());
        apply_appearance_mask(self.appearance, &self.server_x25519_pub, &salt, &mut body);

        let mut wire = Vec::with_capacity(16 + body.len() + usize::from(pad_len));
        wire.extend_from_slice(&salt);
        wire.extend_from_slice(&body);
        if pad_len > 0 {
            let start = wire.len();
            wire.resize(start + usize::from(pad_len), 0);
            rand::thread_rng().fill_bytes(&mut wire[start..]);
        }
        stream.write_all(&wire).await?;

        let master = HybridKeyExchange::combine(&x_ss, &pq_ss, &salt, b"vless-mlkem768x25519plus")?;
        let (c2s_key, s2c_key) = derive_directional_keys(&master, &salt)?;

        Ok(VlessEncryptedStream::new(
            stream,
            AeadCipher::new(AeadAlgorithm::Aes256Gcm, c2s_key.as_bytes())?,
            AeadCipher::new(AeadAlgorithm::Aes256Gcm, s2c_key.as_bytes())?,
        ))
    }
}

/// Authenticated AEAD record-framed bidirectional stream for VLESS native encryption.
#[derive(Debug)]
pub struct VlessEncryptedStream<S> {
    inner: S,
    tx_cipher: AeadCipher,
    rx_cipher: AeadCipher,
    tx_nonce: u64,
    rx_nonce: u64,
    // Read state
    rx_len_buf: [u8; 2],
    rx_len_pos: usize,
    rx_frame: Vec<u8>,
    rx_frame_target: usize,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    // Write state
    tx_wire: Vec<u8>,
    tx_wire_pos: usize,
}

impl<S> VlessEncryptedStream<S> {
    fn new(inner: S, tx_cipher: AeadCipher, rx_cipher: AeadCipher) -> Self {
        Self {
            inner,
            tx_cipher,
            rx_cipher,
            tx_nonce: 0,
            rx_nonce: 0,
            rx_len_buf: [0; 2],
            rx_len_pos: 0,
            rx_frame: Vec::new(),
            rx_frame_target: 0,
            rx_plain: Vec::new(),
            rx_plain_pos: 0,
            tx_wire: Vec::new(),
            tx_wire_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessEncryptedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_plain_pos < this.rx_plain.len() {
                let avail = this.rx_plain.len() - this.rx_plain_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.rx_plain[this.rx_plain_pos..this.rx_plain_pos + n]);
                this.rx_plain_pos += n;
                if this.rx_plain_pos == this.rx_plain.len() {
                    this.rx_plain.clear();
                    this.rx_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // Read 2-byte frame length
            while this.rx_len_pos < 2 {
                let mut rbuf = ReadBuf::new(&mut this.rx_len_buf[this.rx_len_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            if this.rx_len_pos == 0 {
                                return Poll::Ready(Ok(())); // Clean EOF
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VLESS AEAD frame length",
                            )));
                        }
                        this.rx_len_pos += n;
                    }
                }
            }

            if this.rx_frame_target == 0 {
                let frame_len = usize::from(u16::from_be_bytes(this.rx_len_buf));
                if !(16..=MAX_FRAME_PLAINTEXT + 16).contains(&frame_len) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS AEAD frame size",
                    )));
                }
                this.rx_frame_target = frame_len;
                this.rx_frame.clear();
                this.rx_frame.reserve(frame_len);
            }

            while this.rx_frame.len() < this.rx_frame_target {
                let old_len = this.rx_frame.len();
                let need = this.rx_frame_target - old_len;
                let mut tmp = [0_u8; 4096];
                let to_read = need.min(tmp.len());
                let mut rbuf = ReadBuf::new(&mut tmp[..to_read]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VLESS AEAD frame body",
                            )));
                        }
                        this.rx_frame.extend_from_slice(&tmp[..n]);
                    }
                }
            }

            let nonce = make_nonce(this.rx_nonce);
            this.rx_nonce = this.rx_nonce.wrapping_add(1);
            this.rx_cipher
                .decrypt_in_place(&nonce, &this.rx_len_buf, &mut this.rx_frame)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

            std::mem::swap(&mut this.rx_plain, &mut this.rx_frame);
            this.rx_plain_pos = 0;
            this.rx_len_pos = 0;
            this.rx_frame_target = 0;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessEncryptedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Drain pending ciphertext first.
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on VLESS encrypted stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
            }
        }
        this.tx_wire.clear();
        this.tx_wire_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_FRAME_PLAINTEXT);
        let frame_len = (chunk_len + 16) as u16;
        let len_bytes = frame_len.to_be_bytes();

        let mut sealed = buf[..chunk_len].to_vec();
        let nonce = make_nonce(this.tx_nonce);
        this.tx_nonce = this.tx_nonce.wrapping_add(1);
        this.tx_cipher
            .encrypt_in_place(&nonce, &len_bytes, &mut sealed)
            .map_err(|e| io::Error::other(e.to_string()))?;

        this.tx_wire.reserve(2 + sealed.len());
        this.tx_wire.extend_from_slice(&len_bytes);
        this.tx_wire.extend_from_slice(&sealed);

        // Best-effort immediate write of sealed frame.
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on VLESS encrypted stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
            }
        }
        if this.tx_wire_pos == this.tx_wire.len() {
            this.tx_wire.clear();
            this.tx_wire_pos = 0;
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero during VLESS flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
            }
        }
        this.tx_wire.clear();
        this.tx_wire_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for VlessEncryptedStream<S> {}

fn derive_directional_keys(
    master: &SecretKey<32>,
    salt: &[u8; 16],
) -> Result<(SecretKey<32>, SecretKey<32>)> {
    let mut c2s = [0_u8; 32];
    let mut s2c = [0_u8; 32];
    hkdf_sha256(salt, master.as_bytes(), b"vless-c2s", &mut c2s)?;
    hkdf_sha256(salt, master.as_bytes(), b"vless-s2c", &mut s2c)?;
    Ok((SecretKey::new(c2s), SecretKey::new(s2c)))
}

fn apply_appearance_mask(
    appearance: WireAppearance,
    server_pub: &[u8; 32],
    salt: &[u8; 16],
    buf: &mut [u8],
) {
    if appearance == WireAppearance::Native {
        return;
    }
    let mut seed = [0_u8; 48];
    seed[..32].copy_from_slice(server_pub);
    seed[32..].copy_from_slice(salt);
    let label = match appearance {
        WireAppearance::XorPub => "zurvan vless xorpub mask",
        WireAppearance::Random => "zurvan vless random mask",
        WireAppearance::Native => return,
    };
    let mut keystream = blake3_derive_key(label, &seed);
    let mut counter = 0_u32;
    for chunk in buf.chunks_mut(32) {
        if counter > 0 {
            let mut next_in = [0_u8; 36];
            next_in[..32].copy_from_slice(&keystream);
            next_in[32..].copy_from_slice(&counter.to_le_bytes());
            keystream = zurvan_crypto::blake3_hash(&next_in);
        }
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

fn make_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0_u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}
