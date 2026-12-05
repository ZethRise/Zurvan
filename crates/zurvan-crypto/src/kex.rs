//! Classical X25519 (RFC 7748), NIST FIPS 203 ML-KEM-768, and hybrid `X25519MLKEM768` key exchange.

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519StaticSecret};
use zurvan_common::{Result, ZurvanError};

use crate::kdf::hkdf_sha256;
use crate::secret::SecretKey;

/// X25519 keypair (RFC 7748) with automatic zeroization of the private key on drop.
pub struct X25519Keypair {
    secret: X25519StaticSecret,
    public: X25519Public,
}

impl std::fmt::Debug for X25519Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519Keypair")
            .field("public_hex", &hex_prefix(self.public.as_bytes()))
            .finish_non_exhaustive()
    }
}

impl X25519Keypair {
    /// Generates a fresh X25519 keypair using OS CSPRNG.
    pub fn generate() -> Self {
        let secret = X25519StaticSecret::random_from_rng(OsRng);
        let public = X25519Public::from(&secret);
        Self { secret, public }
    }

    /// Constructs a keypair from a 32-byte private key.
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        let secret = X25519StaticSecret::from(bytes);
        let public = X25519Public::from(&secret);
        Self { secret, public }
    }

    /// Returns the 32-byte public key.
    pub fn public_bytes(&self) -> &[u8; 32] {
        self.public.as_bytes()
    }

    /// Returns the 32-byte private key wrapped in [`SecretKey`].
    pub fn secret_key(&self) -> SecretKey<32> {
        SecretKey::new(self.secret.to_bytes())
    }

    /// Computes the 32-byte X25519 Diffie-Hellman shared secret with `peer_public`.
    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> SecretKey<32> {
        let peer = X25519Public::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);
        SecretKey::new(shared.to_bytes())
    }
}

/// NIST FIPS 203 ML-KEM-768 post-quantum key encapsulation keypair.
pub struct MlKem768Keypair {
    dk: <MlKem768 as KemCore>::DecapsulationKey,
    ek: <MlKem768 as KemCore>::EncapsulationKey,
}

impl std::fmt::Debug for MlKem768Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768Keypair")
            .field("ek_len", &self.encapsulation_key_bytes().len())
            .finish_non_exhaustive()
    }
}

impl MlKem768Keypair {
    /// Generates a fresh ML-KEM-768 keypair using OS CSPRNG.
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        Self { dk, ek }
    }

    /// Serializes the 1,184-byte ML-KEM-768 encapsulation (public) key.
    pub fn encapsulation_key_bytes(&self) -> Vec<u8> {
        self.ek.as_bytes().as_slice().to_vec()
    }

    /// Encapsulates a shared secret to a peer's 1,184-byte encapsulation key.
    ///
    /// Returns `(1088_byte_ciphertext, 32_byte_shared_secret)`.
    pub fn encapsulate(peer_ek_bytes: &[u8]) -> Result<(Vec<u8>, SecretKey<32>)> {
        let encoded = Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(peer_ek_bytes)
            .map_err(|_| {
            ZurvanError::Protocol(format!(
                "invalid ML-KEM-768 encapsulation key length: {}",
                peer_ek_bytes.len()
            ))
        })?;
        let peer_ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&encoded);
        let (ct, ss) = peer_ek
            .encapsulate(&mut OsRng)
            .map_err(|()| ZurvanError::Protocol("ML-KEM-768 encapsulation failed".to_owned()))?;
        let mut ss_arr = [0_u8; 32];
        ss_arr.copy_from_slice(ss.as_slice());
        Ok((ct.as_slice().to_vec(), SecretKey::new(ss_arr)))
    }

    /// Decapsulates a 1,088-byte ML-KEM-768 ciphertext into the 32-byte shared secret.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<SecretKey<32>> {
        let ct = Ciphertext::<MlKem768>::try_from(ct_bytes).map_err(|_| {
            ZurvanError::Protocol(format!(
                "invalid ML-KEM-768 ciphertext length: {}",
                ct_bytes.len()
            ))
        })?;
        let ss = self
            .dk
            .decapsulate(&ct)
            .map_err(|()| ZurvanError::Protocol("ML-KEM-768 decapsulation failed".to_owned()))?;
        let mut ss_arr = [0_u8; 32];
        ss_arr.copy_from_slice(ss.as_slice());
        Ok(SecretKey::new(ss_arr))
    }

    /// Constant byte length of an ML-KEM-768 encapsulation key (NIST FIPS 203: 1,184 bytes).
    pub const ENCAPSULATION_KEY_LEN: usize = 1184;
}

/// Hybrid `X25519 + ML-KEM-768` post-quantum key exchange combiner.
#[derive(Debug, Clone, Copy)]
pub struct HybridKeyExchange;

impl HybridKeyExchange {
    /// Combines an X25519 shared secret and an ML-KEM-768 shared secret into a 32-byte session key
    /// via HKDF-SHA256 (`IKM = x25519_ss || mlkem_ss`).
    pub fn combine(
        x25519_ss: &SecretKey<32>,
        mlkem_ss: &SecretKey<32>,
        salt: &[u8],
        info: &[u8],
    ) -> Result<SecretKey<32>> {
        let mut ikm = [0_u8; 64];
        ikm[..32].copy_from_slice(x25519_ss.as_bytes());
        ikm[32..].copy_from_slice(mlkem_ss.as_bytes());
        let mut out = [0_u8; 32];
        hkdf_sha256(salt, &ikm, info, &mut out)?;
        zeroize::Zeroize::zeroize(&mut ikm);
        Ok(SecretKey::new(out))
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(8);
    for b in bytes.iter().take(4) {
        let _ = write!(s, "{b:02x}");
    }
    s
}
