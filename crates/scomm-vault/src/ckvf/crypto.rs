//! The CKVF primitives, on the one libcrypto.

use super::errors::{fail, fail_msg, CkvfError};
use super::types::SecretBytes;

pub struct AesGcmResult {
    pub ciphertext: Vec<u8>,
    pub tag: Vec<u8>,
}

/// Panics when OpenSSL has no randomness; the C ABI reports that as an error.
pub fn random_bytes(len: usize) -> Vec<u8> {
    scomm_prims::random(len).expect("OpenSSL random generator")
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    scomm_prims::sha256(data).expect("OpenSSL SHA-256")
}

pub fn constant_time_equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn aes256gcm_encrypt(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<AesGcmResult, CkvfError> {
    if key.len() != 32 || iv.len() != 12 {
        return fail_msg("ERR_FORMAT", "AES-256-GCM key or iv length");
    }
    let (ciphertext, tag) = scomm_prims::aes256gcm_encrypt(key, iv, aad, plaintext)
        .map_err(|e| CkvfError::msg("ERR_INTERNAL", e))?;
    Ok(AesGcmResult {
        ciphertext,
        tag: tag.to_vec(),
    })
}

pub fn aes256gcm_decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    aad: &[u8],
) -> Result<SecretBytes, CkvfError> {
    if key.len() != 32 || iv.len() != 12 || tag.len() != 16 {
        return fail("ERR_AEAD_DECRYPT");
    }
    scomm_prims::aes256gcm_decrypt(key, iv, aad, ciphertext, tag)
        .map(SecretBytes::from)
        .map_err(|_| CkvfError::new("ERR_AEAD_DECRYPT"))
}

pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<SecretBytes, CkvfError> {
    scomm_prims::argon2id_derive(password, salt, t, p, m_kib, 32)
        .map(SecretBytes::from)
        .map_err(|e| CkvfError::msg("ERR_KDF", e))
}
