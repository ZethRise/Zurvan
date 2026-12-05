use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub const fn nonce_len(self) -> usize {
        12
    }

    pub const fn tag_len(self) -> usize {
        16
    }

    fn aws_algorithm(self) -> &'static aws_lc_rs::aead::Algorithm {
        match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

pub struct AeadCipher {
    algorithm: AeadAlgorithm,
    key: LessSafeKey,
}

impl std::fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadCipher")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl AeadCipher {
    pub fn new(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        if key.len() != algorithm.key_len() {
            return Err(ZurvanError::Protocol(format!(
                "invalid key length {} for {algorithm:?} (expected {})",
                key.len(),
                algorithm.key_len()
            )));
        }
        let unbound = UnboundKey::new(algorithm.aws_algorithm(), key)
            .map_err(|_| ZurvanError::Protocol(format!("{algorithm:?} key init failed")))?;
        Ok(Self {
            algorithm,
            key: LessSafeKey::new(unbound),
        })
    }

    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), buffer)
            .map_err(|_| ZurvanError::Protocol("AEAD encryption failed".to_owned()))
    }

    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        let plain_len = self
            .key
            .open_in_place(nonce, Aad::from(aad), buffer)
            .map_err(|_| ZurvanError::Protocol("AEAD authentication failed".to_owned()))?
            .len();
        buffer.truncate(plain_len);
        Ok(())
    }
}
