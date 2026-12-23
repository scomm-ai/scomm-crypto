//! Proofs to the key directory that this vault holds a key it publishes.
//!
//! A signature is made only over the directory's own proof text, and a
//! decryption returns only a 32-byte nonce in the directory's format, so
//! neither can be used to sign or read mail.

use scomm_smime_cms::{raw_curve_secret, CmsSmime};
use scomm_smime_core::SmimeProvider;
use serde_json::Value;

use crate::ckvf::secret::SecretBytes;
use crate::error::{Result, VaultError};
use crate::ops::material;
use crate::request::{bytes, text};
use crate::session::{Family, KeyMaterial, Session};

const SIGN_PREFIX: &[u8] = b"SComm/Pubkey/1/artifact_pop\n";
const DECRYPT_TAG: &[u8] = b"SComm/Pubkey/1/decrypt_pop";
const NONCE_LEN: usize = 32;
/// SPKI of an X25519 key, up to the key.
const X25519_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 3, 0x21, 0];

const MALFORMED: VaultError = VaultError::Refused("not a challenge of the key directory");

/// `request`: `key` or `staged`, and `method`. The signature methods sign
/// `data`; the others open the challenge in the request.
pub fn prove(session: Option<&Session>, request: &Value, data: &[u8]) -> Result<Vec<u8>> {
    let key = material(session, request)?;
    match text(request, "method")? {
        method @ ("openpgp-signature" | "ed25519" | "raw" | "rsa-pss" | "mldsa") => {
            if !data.starts_with(SIGN_PREFIX) {
                return Err(VaultError::Refused("not a proof for the key directory"));
            }
            sign(&key, method, request, data)
        }
        method => open(&key, method, request).map(|nonce| nonce.to_vec()),
    }
}

fn sign(key: &KeyMaterial, method: &str, request: &Value, data: &[u8]) -> Result<Vec<u8>> {
    let unsupported = Err(VaultError::Unsupported("proof for this kind of key"));
    match (key.family, method) {
        (Family::OpenPgp, "openpgp-signature") => {
            Ok(key.open()?.sign_pop(data, text(request, "notation")?)?)
        }
        (Family::OpenPgp, "raw") => Ok(key.open()?.sign_raw(data, text(request, "algorithm")?)?),
        (family, "ed25519") => {
            let seed = SecretBytes::from(match family {
                Family::OpenPgp => key.open()?.curve_secret(true)?,
                Family::Smime => key.with_private(|p| raw_curve_secret(p, true))?,
            });
            scomm_prims::ed25519_sign(&seed, data).map_err(VaultError::Internal)
        }
        (Family::Smime, method) => key.with_private(|private| {
            let engine = CmsSmime::new();
            match method {
                "raw" => {
                    Ok(engine.pop_sign_raw(data, private, text(request, "algorithm")?, None)?)
                }
                "rsa-pss" => Ok(engine.pop_sign_classical(data, private, None)?),
                "mldsa" => Ok(engine.pop_sign_mldsa(data, private, None)?),
                _ => unsupported,
            }
        }),
        _ => unsupported,
    }
}

fn open(key: &KeyMaterial, method: &str, request: &Value) -> Result<SecretBytes> {
    let shared = match (key.family, method) {
        (Family::OpenPgp, "openpgp-message") => {
            let message = bytes(request, "message")?;
            let plain = SecretBytes::from(key.open()?.decrypt(&message)?.plaintext);
            return tagged_nonce(&plain);
        }
        (Family::Smime, "rsa-oaep") => {
            let ciphertext = bytes(request, "ciphertext")?;
            let plain = key.with_private(|p| CmsSmime::new().pop_rsa_decrypt(&ciphertext, p, None));
            return nonce(plain?.into());
        }
        (family, "x25519") => {
            let peer = bytes(request, "ephemeral_public")?;
            let peer = peer.strip_prefix(&X25519_SPKI).ok_or(MALFORMED)?;
            let secret = SecretBytes::from(match family {
                Family::OpenPgp => key.open()?.curve_secret(false)?,
                Family::Smime => key.with_private(|p| raw_curve_secret(p, false))?,
            });
            scomm_prims::x25519_dh(&secret, peer).map_err(|_| MALFORMED)?
        }
        (family, "ecdh") => {
            let algorithm = text(request, "algorithm")?;
            let peer = bytes(request, "ephemeral_public")?;
            match family {
                Family::OpenPgp => key.open()?.ecdh_shared(algorithm, &peer)?,
                Family::Smime => key.with_private(|private| {
                    CmsSmime::new().pop_ecdh_shared(private, algorithm, &peer, None)
                })?,
            }
        }
        (Family::Smime, "hybrid") => {
            let kem = bytes(request, "kem_ciphertext")?;
            let peer = bytes(request, "ephemeral_public")?;
            key.with_private(|p| CmsSmime::new().pop_hybrid_shared(p, None, &kem, &peer))?
        }
        _ => return Err(VaultError::argument("method")),
    };
    unwrap_nonce(&SecretBytes::from(shared), &bytes(request, "ciphertext")?)
}

/// AES-256-GCM under the SHA-256 of the shared secret: IV, tag, ciphertext.
fn unwrap_nonce(shared: &[u8], wrapped: &[u8]) -> Result<SecretBytes> {
    if wrapped.len() < 28 {
        return Err(MALFORMED);
    }
    let key = SecretBytes::from(scomm_prims::sha256(shared).map_err(VaultError::Internal)?);
    let (iv, rest) = wrapped.split_at(12);
    let (tag, ciphertext) = rest.split_at(16);
    let plain =
        scomm_prims::aes256gcm_decrypt(&key, iv, &[], ciphertext, tag).map_err(|_| MALFORMED)?;
    nonce(plain.into())
}

/// Anything else would be a message put there to be read for the server.
fn nonce(plain: SecretBytes) -> Result<SecretBytes> {
    if plain.len() == NONCE_LEN {
        Ok(plain)
    } else {
        Err(MALFORMED)
    }
}

fn tagged_nonce(plain: &[u8]) -> Result<SecretBytes> {
    let rest = plain
        .strip_prefix(DECRYPT_TAG)
        .and_then(|rest| rest.strip_prefix(&[0]))
        .ok_or(MALFORMED)?;
    nonce(rest.to_vec().into())
}
