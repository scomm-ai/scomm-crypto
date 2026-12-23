//! What a key bundle holds, for the vault that stores it.

use openssl::x509::X509;
use scomm_smime_core::*;

use crate::bundle::{b64_decode, KeyBundle, KeyEntry};

/// The entry's public key: the SPKI of its certificate, or `spki_b64`, which
/// for post-quantum entries is the bare key.
fn public_key(entry: &KeyEntry) -> Vec<u8> {
    let certified = X509::from_pem(entry.cert_pem.as_bytes())
        .ok()
        .and_then(|c| c.public_key().ok())
        .and_then(|k| k.public_key_to_der().ok());
    let _ = openssl::error::ErrorStack::get();
    certified
        .or_else(|| b64_decode(&entry.spki_b64).ok())
        .unwrap_or_default()
}

/// Equal, or one is the SPKI around the other.
fn same_key(a: &[u8], b: &[u8]) -> bool {
    a.len() >= 32 && b.len() >= 32 && (a.ends_with(b) || b.ends_with(a))
}

fn private_entries(bundle: &KeyBundle) -> impl Iterator<Item = &KeyEntry> {
    bundle
        .entries
        .iter()
        .filter(|e| e.pkcs8_b64.as_deref().is_some_and(|k| !k.is_empty()))
}

/// Whether the bundle holds the private half of `spki` (DER).
pub fn holds_private_key(secret_bundle: &[u8], spki: &[u8]) -> Result<bool> {
    let bundle = KeyBundle::parse(secret_bundle)?;
    let found = private_entries(&bundle).any(|e| same_key(&public_key(e), spki));
    Ok(found)
}

/// Whether `bundle` holds every private key that `other` holds.
pub fn covers_private_keys(bundle: &[u8], other: &[u8]) -> Result<bool> {
    let bundle = KeyBundle::parse(bundle)?;
    let other = KeyBundle::parse(other)?;
    let held: Vec<Vec<u8>> = private_entries(&bundle).map(public_key).collect();
    let covered = private_entries(&other)
        .map(public_key)
        .all(|wanted| held.iter().any(|key| same_key(key, &wanted)));
    Ok(covered)
}

/// The raw 32-byte private key of the Ed25519 signing or X25519 encryption
/// entry.
pub fn raw_curve_secret(secret_bundle: &[u8], signing: bool) -> Result<Vec<u8>> {
    let (purpose, algorithm, missing) = if signing {
        ("signing", ALG_ED25519, SmimeError::NoSuitableSigningKey)
    } else {
        ("encryption", ALG_X25519, SmimeError::NoSuitableEncryptionKey)
    };
    let bundle = KeyBundle::parse(secret_bundle)?;
    let secret = private_entries(&bundle)
        .find(|e| e.purpose == purpose && e.alg == algorithm)
        .and_then(|e| e.pkcs8_b64.as_deref())
        .ok_or(missing)?;
    b64_decode(secret)
}

/// Every private key of the bundle and its certificates as PEM, as a
/// PKCS#12 file is made from. `None` when a key has no certificate or no
/// PKCS#8 form (Ed25519, X25519 and the post-quantum keys are kept raw).
pub fn private_pem(secret_bundle: &[u8]) -> Result<Option<Vec<u8>>> {
    let bundle = KeyBundle::parse(secret_bundle)?;
    let mut pem = String::new();
    let mut certificates: Vec<&str> = Vec::new();
    for entry in &bundle.entries {
        let Some(key) = entry.pkcs8_b64.as_deref().map(str::trim) else {
            continue;
        };
        let mut der = b64_decode(key)?;
        let is_pkcs8 = der.len() > 64 && der[0] == 0x30;
        crate::wipe(&mut der);
        if !is_pkcs8 || entry.cert_pem.trim().is_empty() {
            crate::wipe(&mut pem.into_bytes());
            return Ok(None);
        }
        // Reserved up front, so growing leaves no copy of a key behind.
        let mut next = String::with_capacity(pem.len() + key.len() + key.len() / 64 + 64);
        next.push_str(&pem);
        next.push_str("-----BEGIN PRIVATE KEY-----\n");
        for line in key.as_bytes().chunks(64) {
            next.push_str(std::str::from_utf8(line).unwrap_or_default());
            next.push('\n');
        }
        next.push_str("-----END PRIVATE KEY-----\n");
        crate::wipe(&mut std::mem::replace(&mut pem, next).into_bytes());
        for certificate in [entry.cert_pem.trim(), entry.chain_pem.trim()] {
            if !certificate.is_empty() && !certificates.contains(&certificate) {
                certificates.push(certificate);
            }
        }
    }
    if pem.is_empty() {
        return Err(SmimeError::InvalidKey("no private key".into()));
    }
    let extra: usize = certificates.iter().map(|c| c.len() + 1).sum();
    let mut out = Vec::with_capacity(pem.len() + extra);
    out.extend_from_slice(pem.as_bytes());
    crate::wipe(&mut pem.into_bytes());
    for certificate in certificates {
        out.extend_from_slice(certificate.as_bytes());
        out.push(b'\n');
    }
    Ok(Some(out))
}
