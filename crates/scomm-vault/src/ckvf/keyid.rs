//! Absolute and short key IDs.

use super::b64;
use super::crypto::sha256;
use super::errors::{fail_msg, CkvfError};

const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub fn short_key_id_from_digest(digest: &[u8]) -> Result<String, CkvfError> {
    if digest.len() < 4 {
        return fail_msg("ERR_SHORT_KEY_ID", "digest too short");
    }
    let mut hex = String::with_capacity(8);
    for i in 0..4 {
        let b = digest[i];
        hex.push(HEX[((b >> 4) & 15) as usize] as char);
        hex.push(HEX[(b & 15) as usize] as char);
    }
    Ok(format!("{}-{}", &hex[..4], &hex[4..8]))
}

pub fn key_ids(canonical_public_key: &[u8]) -> Result<(String, String), CkvfError> {
    let digest = sha256(canonical_public_key);
    Ok((b64::encode(&digest), short_key_id_from_digest(&digest)?))
}

pub fn msk_id(public_key: &[u8]) -> String {
    b64::encode(&sha256(public_key))
}
