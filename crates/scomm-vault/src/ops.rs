//! Reading and signing mail by key id.

use std::sync::Arc;

use scomm_openpgp_core::{OpenPgpError, OpenPgpProvider, SignOptions, SignatureValidity};
use scomm_openpgp_sequoia::{message_recipients, DecryptOutcome, SecretCert, SequoiaOpenPgp};
use scomm_smime_cms::{mail_sign_algorithm, CmsSmime, DecryptEnvelope};
use scomm_smime_core as smime;
use scomm_smime_core::{SmimeError, SmimeProvider};
use serde_json::{json, Value};

use crate::error::{Result, VaultError};
use crate::request::{flag, opt_texts, text};
use crate::session::{Family, KeyMaterial, Session, StoredKey};
use crate::stage;

pub enum Plaintext {
    OpenPgp(DecryptOutcome),
    Smime(smime::DecryptResult),
}

pub struct Decrypted {
    /// The key that opened the message.
    pub key_id: String,
    pub plaintext: Plaintext,
}

/// What decrypting ended with. `envelope` describes an S/MIME message also
/// when no key opened it.
pub struct DecryptReport {
    pub result: Result<Decrypted>,
    pub envelope: DecryptEnvelope,
}

/// `request`: `family`, and optionally `keys`, the ids to try in this order.
pub fn decrypt(session: &Session, request: &Value, ciphertext: &[u8]) -> DecryptReport {
    let mut envelope = DecryptEnvelope::default();
    let result = Family::parse(text(request, "family").unwrap_or_default()).and_then(|family| {
        let keys = candidates(session, request, family)?;
        match family {
            Family::OpenPgp => decrypt_openpgp(session, keys, ciphertext),
            Family::Smime => decrypt_smime(keys, ciphertext, &mut envelope),
        }
    });
    DecryptReport { result, envelope }
}

/// The keys to try. Without a list: active keys, then retired, then revoked.
fn candidates(session: &Session, request: &Value, family: Family) -> Result<Vec<Arc<StoredKey>>> {
    let state = session.state();
    let usable = |k: &&Arc<StoredKey>| k.family == family && k.material.is_some();
    if let Some(ids) = opt_texts(request, "keys")? {
        let known = ids.iter().filter_map(|id| state.key(id).ok());
        return Ok(known.filter(usable).cloned().collect());
    }
    let mut keys: Vec<Arc<StoredKey>> = state.keys.iter().filter(usable).cloned().collect();
    keys.retain(|k| k.may("encrypt"));
    keys.sort_by_key(|k| match k.status.as_str() {
        "active" => 0,
        _ if k.is_revoked() => 2,
        _ => 1,
    });
    Ok(keys)
}

fn decrypt_openpgp(
    session: &Session,
    keys: Vec<Arc<StoredKey>>,
    ciphertext: &[u8],
) -> Result<Decrypted> {
    let recipients = message_recipients(ciphertext);
    let is_named = |key: &Arc<StoredKey>| {
        let ids = key.material.as_ref().map(|m| m.recipient_ids());
        ids.unwrap_or_default()
            .iter()
            .any(|id| recipients.ids.contains(id))
    };
    let (mut order, others): (Vec<_>, Vec<_>) = keys.into_iter().partition(is_named);
    if recipients.others {
        order.extend(others);
    }
    let mut failure = VaultError::NoMatchingKey;
    for key in order {
        let opened = session
            .cert(&key)
            .and_then(|cert| Ok(cert.decrypt(ciphertext)?));
        match opened {
            Ok(outcome) => {
                return Ok(Decrypted {
                    key_id: key.id.clone(),
                    plaintext: Plaintext::OpenPgp(outcome),
                })
            }
            Err(VaultError::OpenPgp(OpenPgpError::WrongPrivateKey)) => {}
            // No other key can open these.
            Err(
                e @ VaultError::OpenPgp(
                    OpenPgpError::MalformedMessage
                    | OpenPgpError::LibrePgpKyber
                    | OpenPgpError::UnsupportedPacket,
                ),
            ) => return Err(e),
            Err(e) => keep_first(&mut failure, e),
        }
    }
    Err(failure)
}

fn decrypt_smime(
    keys: Vec<Arc<StoredKey>>,
    ciphertext: &[u8],
    envelope: &mut DecryptEnvelope,
) -> Result<Decrypted> {
    let mut failure = VaultError::NoMatchingKey;
    for key in keys {
        let opened = key.material()?.with_private(|private| {
            CmsSmime::new().decrypt_with_details(ciphertext, private, envelope)
        });
        match opened {
            Ok(result) => {
                return Ok(Decrypted {
                    key_id: key.id.clone(),
                    plaintext: Plaintext::Smime(result),
                })
            }
            Err(SmimeError::WrongPrivateKey) => {}
            Err(e @ SmimeError::MalformedMessage) => return Err(e.into()),
            Err(e) => keep_first(&mut failure, e.into()),
        }
    }
    Err(failure)
}

fn keep_first(failure: &mut VaultError, e: VaultError) {
    if matches!(failure, VaultError::NoMatchingKey) {
        *failure = e;
    }
}

pub struct Signed {
    pub signature: Vec<u8>,
    /// `algorithm` and `micalg` of an S/MIME signature.
    pub details: Value,
}

/// A detached mail signature. `request`: `key`, and for S/MIME `pqc`.
pub fn sign(session: &Session, request: &Value, data: &[u8]) -> Result<Signed> {
    let state = session.state();
    let key = state.key(text(request, "key")?)?;
    let material = key.material()?;
    if key.is_revoked() {
        return Err(VaultError::KeyRevoked);
    }
    if !key.may("sign") {
        return Err(VaultError::Refused("not a signing key"));
    }
    match key.family {
        Family::OpenPgp => Ok(Signed {
            signature: sign_openpgp(&*session.cert(key)?, data)?,
            details: json!({}),
        }),
        Family::Smime => sign_smime(material, data, flag(request, "pqc", false)?),
    }
}

fn sign_openpgp(cert: &SecretCert, data: &[u8]) -> Result<Vec<u8>> {
    let options = SignOptions {
        armored: true,
        detached: true,
    };
    let signature = cert.sign(data, &options)?.bytes;
    let checked = SequoiaOpenPgp::new().verify(data, &signature, &cert.public()?)?;
    if checked.validity != SignatureValidity::CryptographicallyValid {
        return Err(VaultError::Internal("signature check failed".into()));
    }
    Ok(signature)
}

fn sign_smime(key: &KeyMaterial, data: &[u8], pqc: bool) -> Result<Signed> {
    key.with_private(|private| {
        let (algorithm, micalg) = mail_sign_algorithm(private, pqc)?;
        let engine = CmsSmime::new();
        let options = smime::SignOptions {
            detached: true,
            algorithm,
        };
        let signature = engine.sign(data, private, None, &options)?;
        let public = engine.export_public_key(private)?;
        let checked = engine.verify_detached(data, &signature, Some(&public), None)?;
        if checked.validity != smime::SignatureValidity::CryptographicallyValid {
            return Err(VaultError::Internal("signature check failed".into()));
        }
        Ok(Signed {
            signature,
            details: json!({"algorithm": algorithm, "micalg": micalg}),
        })
    })
}

/// The private key `request` names: `staged`, or `key` in the vault.
pub(crate) fn material(session: Option<&Session>, request: &Value) -> Result<Arc<KeyMaterial>> {
    if request.get("staged").is_some_and(|v| !v.is_null()) {
        return stage::key(text(request, "staged")?);
    }
    let state = session.ok_or(VaultError::Locked)?.state();
    let key = state.key(text(request, "key")?)?;
    Ok(Arc::clone(key.material()?))
}

/// Uses a key on a probe message. `request`: `key` or `staged`, `sign`,
/// `encrypt`, and for S/MIME `email`. `used` is false when the key opens but
/// cannot be used now, for example because it is expired or revoked.
pub fn test_key(session: Option<&Session>, request: &Value) -> Result<Value> {
    const PROBE: &[u8] = b"scomm-key-test";
    let key = material(session, request)?;
    let (signs, encrypts) = (
        flag(request, "sign", false)?,
        flag(request, "encrypt", false)?,
    );
    let tested = match key.family {
        Family::OpenPgp => {
            let cert = key.open()?;
            test_openpgp(&cert, PROBE, signs, encrypts)
        }
        Family::Smime => test_smime(&key, PROBE, signs, encrypts),
    };
    match tested {
        Ok(()) => Ok(json!({"opened": true, "used": signs || encrypts})),
        Err(
            VaultError::OpenPgp(
                OpenPgpError::KeyExpired
                | OpenPgpError::KeyRevoked
                | OpenPgpError::NoSuitableSigningKey
                | OpenPgpError::NoSuitableEncryptionKey,
            )
            | VaultError::Smime(
                SmimeError::KeyExpired
                | SmimeError::NoSuitableSigningKey
                | SmimeError::NoSuitableEncryptionKey,
            ),
        ) => Ok(json!({"opened": true, "used": false})),
        Err(e) => Err(e),
    }
}

fn test_openpgp(cert: &SecretCert, probe: &[u8], signs: bool, encrypts: bool) -> Result<()> {
    if signs {
        sign_openpgp(cert, probe)?;
    }
    if encrypts {
        let public = cert.public()?;
        let options = scomm_openpgp_core::EncryptOptions { armored: false };
        let message = SequoiaOpenPgp::new().encrypt(probe, &[&public], &options)?;
        if cert.decrypt(&message)?.plaintext != probe {
            return Err(VaultError::Internal("decryption check failed".into()));
        }
    }
    Ok(())
}

fn test_smime(key: &KeyMaterial, probe: &[u8], signs: bool, encrypts: bool) -> Result<()> {
    if signs {
        sign_smime(key, probe, false)?;
    }
    key.with_private(|private| {
        let engine = CmsSmime::new();
        engine.test_passphrase(private, None)?;
        if encrypts {
            let public = engine.export_public_key(private)?;
            let options = smime::EncryptOptions { armored: false };
            let message = engine.encrypt(probe, &[&public], &options)?;
            if engine.decrypt(&message, private, None)?.plaintext != probe {
                return Err(VaultError::Internal("decryption check failed".into()));
            }
        }
        Ok(())
    })
}
