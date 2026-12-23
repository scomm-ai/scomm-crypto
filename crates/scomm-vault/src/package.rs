//! One private key in a password-protected JSON file (`scomm-key-package`),
//! for another device or a backup of a single key.

use serde_json::{json, Value};

use crate::ckvf::b64;
use crate::ckvf::crypto::random_bytes;
use crate::ckvf::secret::{SecretBytes, SecretJson};
use crate::error::{Result, VaultError};
use crate::session::Family;

const KIND: &str = "scomm-key-package";
const VERSION: u64 = 1;
const ITERATIONS: u32 = 3;
const MEMORY_KIB: u32 = 19_456;
const PARALLELISM: u32 = 1;

/// The file names its own Argon2id cost, so what it may ask for is bounded.
pub const MAX_ITERATIONS: u32 = 10;
pub const MAX_MEMORY_KIB: u32 = 262_144;
pub const MAX_PARALLELISM: u32 = 8;

pub struct Opened {
    pub family: Family,
    pub private: SecretBytes,
    pub fingerprint: String,
    pub locator: String,
    pub status: &'static str,
}

fn derive(password: &[u8], salt: &[u8], cost: [u32; 3]) -> Result<SecretBytes> {
    let [iterations, memory, parallelism] = cost;
    scomm_prims::argon2id_derive(password, salt, iterations, parallelism, memory, 32)
        .map(SecretBytes::from)
        .map_err(VaultError::Internal)
}

pub fn seal(
    family: Family,
    private: &[u8],
    fingerprint: &str,
    locator: &str,
    active: bool,
    password: &[u8],
) -> Result<String> {
    let entry = SecretJson(json!({
        "kind": KIND,
        "package_version": VERSION,
        "entry": {
            "kind": "content",
            "family": family.name(),
            "purpose": "encryption",
            "fingerprint": fingerprint,
            "locator": locator,
            "status": if active { "active" } else { "retired" },
            "private_material": b64::encode(private),
        },
    }));
    let plain = serde_json::to_vec(&entry.0).map(SecretBytes::from);
    let plain = plain.map_err(|e| VaultError::Internal(e.to_string()))?;
    let (salt, iv) = (random_bytes(16), random_bytes(12));
    let key = derive(password, &salt, [ITERATIONS, MEMORY_KIB, PARALLELISM])?;
    let (mut sealed, tag) =
        scomm_prims::aes256gcm_encrypt(&key, &iv, &[], &plain).map_err(VaultError::Internal)?;
    sealed.extend_from_slice(&tag);
    Ok(json!({
        "kind": KIND,
        "package_version": VERSION,
        "family": family.name(),
        "locator": locator,
        "fingerprint": fingerprint,
        "kdf": {
            "name": "argon2id",
            "iterations": ITERATIONS,
            "memory": MEMORY_KIB,
            "parallelism": PARALLELISM,
            "salt": b64::encode(&salt),
        },
        "encryption": {"name": "aes-256-gcm", "iv": b64::encode(&iv)},
        "ciphertext": b64::encode(&sealed),
    })
    .to_string())
}

fn cost(kdf: &Value, name: &str, default: u32, max: u32) -> Option<u32> {
    match kdf.get(name) {
        None | Some(Value::Null) => Some(default),
        Some(value) => u32::try_from(value.as_u64()?)
            .ok()
            .filter(|n| (1..=max).contains(n)),
    }
}

/// Only the sealed entry is authenticated: the names beside the ciphertext
/// can be edited by anyone who holds the file, so they are not used.
pub fn open(file: &[u8], password: &[u8]) -> Result<Opened> {
    let invalid = || VaultError::argument("key package");
    let outer: Value = serde_json::from_slice(file).map_err(|_| invalid())?;
    let bytes = |value: &Value| b64::decode(value.as_str()?).ok();
    let kdf = &outer["kdf"];
    let parsed = (|| {
        if outer["kind"] != KIND || outer["package_version"] != VERSION {
            return None;
        }
        let costs = [
            cost(kdf, "iterations", ITERATIONS, MAX_ITERATIONS)?,
            cost(kdf, "memory", MEMORY_KIB, MAX_MEMORY_KIB)?,
            cost(kdf, "parallelism", PARALLELISM, MAX_PARALLELISM)?,
        ];
        let iv = bytes(&outer["encryption"]["iv"]).filter(|iv| iv.len() == 12)?;
        let sealed = bytes(&outer["ciphertext"]).filter(|c| c.len() > 16)?;
        Some((costs, bytes(&kdf["salt"])?, iv, sealed))
    })();
    let (costs, salt, iv, sealed) = parsed.ok_or_else(invalid)?;
    let key = derive(password, &salt, costs)?;
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    let plain = scomm_prims::aes256gcm_decrypt(&key, &iv, &[], ciphertext, tag)
        .map(SecretBytes::from)
        .map_err(|_| VaultError::WrongPassword)?;
    let inner: SecretJson = serde_json::from_slice(&plain)
        .map(SecretJson)
        .map_err(|_| invalid())?;
    let entry = &inner.0["entry"];
    let text = |name: &str| entry[name].as_str().unwrap_or_default().to_string();
    let private = bytes(&entry["private_material"])
        .filter(|p| !p.is_empty())
        .ok_or_else(invalid)?;
    Ok(Opened {
        private: private.into(),
        family: Family::parse(&text("family"))?,
        fingerprint: text("fingerprint"),
        locator: text("locator"),
        status: if entry["status"] == "active" {
            "active"
        } else {
            "retired"
        },
    })
}

/// A PKCS#8 key as PEM.
pub(crate) fn private_key_pem(pkcs8: &[u8]) -> Vec<u8> {
    let body = SecretBytes::from(b64::encode_standard(pkcs8).into_bytes());
    let mut pem = Vec::with_capacity(body.len() + body.len() / 64 + 64);
    pem.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    for line in body.chunks(64) {
        pem.extend_from_slice(line);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END PRIVATE KEY-----\n");
    pem
}
