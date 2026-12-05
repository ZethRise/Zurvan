//! Hardware-accelerated AEAD ciphers (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`).

use aes_gcm::{AeadInPlace, Aes128Gcm, Aes256Gcm, KeyInit, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use zurvan_common::{Result, ZurvanError};

/// Supported AEAD cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Standard 96-bit nonce length (12 bytes).
    pub const fn nonce_len(self) -> usize {
        12
    }

    /// Authentication tag length (16 bytes).
    pub const fn tag_len(self) -> usize {
        16
    }
}

/// Ready-to-use AEAD cipher instance supporting zero-copy in-place sealing and opening.
pub enum AeadCipher {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl std::fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadCipher")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

impl AeadCipher {
    /// Constructs a new [`AeadCipher`] from `algorithm` and `key`.
    pub fn new(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        if key.len() != algorithm.key_len() {
            return Err(ZurvanError::Protocol(format!(
                "invalid key length {} for {algorithm:?} (expected {})",
                key.len(),
                algorithm.key_len()
            )));
        }
        match algorithm {
            AeadAlgorithm::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(key)
                    .map_err(|err| ZurvanError::Protocol(format!("AES-128-GCM init: {err}")))?;
                Ok(Self::Aes128Gcm(Box::new(c)))
            }
            AeadAlgorithm::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(key)
                    .map_err(|err| ZurvanError::Protocol(format!("AES-256-GCM init: {err}")))?;
                Ok(Self::Aes256Gcm(Box::new(c)))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|err| ZurvanError::Protocol(format!("ChaCha20 init: {err}")))?;
                Ok(Self::ChaCha20Poly1305(Box::new(c)))
            }
        }
    }

    /// Returns the cipher's [`AeadAlgorithm`].
    pub const fn algorithm(&self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm(_) => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm(_) => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305(_) => AeadAlgorithm::ChaCha20Poly1305,
        }
    }

    /// Encrypts `buffer` in-place, appending the 16-byte authentication tag.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        match self {
            Self::Aes128Gcm(c) => c.encrypt_in_place(AesNonce::from_slice(nonce), aad, buffer),
            Self::Aes256Gcm(c) => c.encrypt_in_place(AesNonce::from_slice(nonce), aad, buffer),
            Self::ChaCha20Poly1305(c) => {
                c.encrypt_in_place(ChaChaNonce::from_slice(nonce), aad, buffer)
            }
        }
        .map_err(|_| ZurvanError::Protocol("AEAD encryption failed".to_owned()))
    }

    /// Decrypts and verifies `buffer` in-place, stripping the trailing 16-byte authentication tag.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        match self {
            Self::Aes128Gcm(c) => c.decrypt_in_place(AesNonce::from_slice(nonce), aad, buffer),
            Self::Aes256Gcm(c) => c.decrypt_in_place(AesNonce::from_slice(nonce), aad, buffer),
            Self::ChaCha20Poly1305(c) => {
                c.decrypt_in_place(ChaChaNonce::from_slice(nonce), aad, buffer)
            }
        }
        .map_err(|_| ZurvanError::Protocol("AEAD authentication failed".to_owned()))
    }
}
