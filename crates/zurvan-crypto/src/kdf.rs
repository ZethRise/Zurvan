//! HKDF-SHA256, BLAKE3 KDF/MAC, HMAC-SHA256/SHA512, and constant-time comparison helpers.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use zurvan_common::{Result, ZurvanError};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// Performs HKDF-SHA256 extract + expand into `out`.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha256>::new(salt_opt, ikm);
    hk.expand(info, out)
        .map_err(|_| ZurvanError::Protocol("HKDF-SHA256 expand output too large".to_owned()))
}

/// Computes an unkeyed 32-byte BLAKE3 digest.
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Derives a 32-byte domain-separated subkey using BLAKE3's built-in KDF mode
/// (used by Shadowsocks 2022 SIP022/023).
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

/// Computes a 32-byte keyed BLAKE3 MAC.
pub fn blake3_keyed_mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Computes an HMAC-SHA256 tag.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| ZurvanError::Protocol("invalid HMAC-SHA256 key".to_owned()))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Computes an HMAC-SHA512 tag (used for REALITY temporary certificate signing).
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<[u8; 64]> {
    let mut mac = HmacSha512::new_from_slice(key)
        .map_err(|_| ZurvanError::Protocol("invalid HMAC-SHA512 key".to_owned()))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0_u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Constant-time verification of an HMAC-SHA256 tag.
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], expected: &[u8; 32]) -> bool {
    hmac_sha256(key, data).is_ok_and(|actual| constant_time_eq(&actual, expected))
}

/// Constant-time byte slice equality check.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
