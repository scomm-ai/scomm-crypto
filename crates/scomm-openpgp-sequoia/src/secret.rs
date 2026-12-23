//! A secret key that is parsed and unlocked once and then used many times.

use scomm_openpgp_core::*;
use sequoia_openpgp::crypto::Password;
use sequoia_openpgp::parse::{PacketParser, PacketParserResult, Parse};
use sequoia_openpgp::serialize::SerializeInto;
use sequoia_openpgp::types::RevocationStatus;
use sequoia_openpgp::{Cert, Packet};

use crate::pop::secret_cert;
use crate::{decrypt, decrypt_policy, export, extend, pop, sign_pop_with_cert, sign_with_cert};

/// Sequoia keeps the unlocked secrets encrypted in memory between uses.
pub struct SecretCert {
    cert: Cert,
}

impl SecretCert {
    /// A secret the passphrase does not open stays locked, and the operations
    /// skip it, as with a key whose primary secret is kept offline. A wrong
    /// passphrase is an error only when it opens nothing.
    pub fn open(private_key: &[u8], passphrase: Option<&str>) -> Result<Self> {
        let cert = secret_cert(private_key)?;
        let password = passphrase.filter(|s| !s.is_empty()).map(Password::from);
        let primary = cert.fingerprint();
        let mut usable = false;
        let mut unlocked: Vec<Packet> = Vec::new();
        for ka in cert.keys().secret() {
            if ka.key().has_unencrypted_secret() {
                usable = true;
                continue;
            }
            let Some(ref password) = password else {
                continue;
            };
            let Ok(key) = ka.key().clone().decrypt_secret(password) else {
                continue;
            };
            usable = true;
            unlocked.push(if key.fingerprint() == primary {
                Packet::SecretKey(key.role_into_primary())
            } else {
                Packet::SecretSubkey(key.role_into_subordinate())
            });
        }
        if !usable {
            return Err(OpenPgpError::DecryptionFailed);
        }
        let cert = if unlocked.is_empty() {
            cert
        } else {
            cert.insert_packets(unlocked)
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?
                .0
        };
        Ok(Self { cert })
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<decrypt::DecryptOutcome> {
        decrypt::decrypt_with_cert(ciphertext, self.cert.clone(), None, &[])
    }

    pub fn sign(&self, data: &[u8], options: &SignOptions) -> Result<SignatureResult> {
        sign_with_cert(data, &self.cert, None, options)
    }

    pub fn sign_pop(&self, data: &[u8], notation: &str) -> Result<Vec<u8>> {
        sign_pop_with_cert(data, &self.cert, None, notation)
    }

    /// Raw NIST ECDSA proof, see `pop_sign_raw`.
    pub fn sign_raw(&self, data: &[u8], algorithm: &str) -> Result<Vec<u8>> {
        pop::sign_raw(data, &self.cert, None, algorithm)
    }

    /// Raw NIST ECDH secret, see `pop_ecdh_shared`.
    pub fn ecdh_shared(&self, algorithm: &str, peer_spki: &[u8]) -> Result<Vec<u8>> {
        pop::ecdh_shared(&self.cert, None, algorithm, peer_spki)
    }

    /// The 32-byte Ed25519 seed (`signing`) or X25519 scalar.
    pub fn curve_secret(&self, signing: bool) -> Result<Vec<u8>> {
        pop::curve_secret(&self.cert, None, signing)
    }

    /// The certificate without its secrets, binary.
    pub fn public(&self) -> Result<Vec<u8>> {
        self.cert
            .clone()
            .strip_secret_key_material()
            .to_vec()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))
    }

    /// `private_key`, which this was opened from, valid until `expires`.
    pub fn extend_expiration(
        &self,
        private_key: &[u8],
        expires: Option<std::time::SystemTime>,
    ) -> Result<Vec<u8>> {
        extend::extend_expiration(private_key, &self.cert, expires)
    }

    /// Armored, every secret protected with `password`.
    pub fn export(&self, password: &str) -> Result<Vec<u8>> {
        export::relock(self.cert.clone(), None, password)
    }
}

/// Key ids and fingerprints of the keys this certificate decrypts with, to
/// compare with [`message_recipients`]. Needs no passphrase.
pub fn decryption_key_ids(private_key: &[u8]) -> Result<Vec<Vec<u8>>> {
    Ok(secret_cert(private_key)?
        .keys()
        .with_policy(&decrypt_policy(), None)
        .for_storage_encryption()
        .for_transport_encryption()
        .flat_map(|ka| {
            [
                ka.key().keyid().as_bytes().to_vec(),
                ka.key().fingerprint().as_bytes().to_vec(),
            ]
        })
        .collect())
}

/// Fingerprints of the keys whose secret half `private_key` holds.
pub fn secret_fingerprints(private_key: &[u8]) -> Result<Vec<Vec<u8>>> {
    Ok(secret_cert(private_key)?
        .keys()
        .secret()
        .map(|ka| ka.key().fingerprint().as_bytes().to_vec())
        .collect())
}

/// A secret key with another copy's newer certificate, see
/// [`join_certificates`].
pub struct JoinedCertificate {
    pub private_key: Vec<u8>,
    pub revoked: bool,
}

/// `private_key` with what the certificate of `other`, the same key, adds:
/// newer self-signatures, subkeys, revocations. The secrets stay those of
/// `private_key`. `None` when there is nothing new.
pub fn join_certificates(private_key: &[u8], other: &[u8]) -> Result<Option<JoinedCertificate>> {
    let internal = |e: sequoia_openpgp::anyhow::Error| OpenPgpError::Internal(e.to_string());
    let ours = secret_cert(private_key)?;
    let joined = ours
        .clone()
        .merge_public(secret_cert(other)?)
        .map_err(internal)?;
    let public = |cert: &Cert| cert.clone().strip_secret_key_material().to_vec();
    if public(&joined).map_err(internal)? == public(&ours).map_err(internal)? {
        return Ok(None);
    }
    let private_key = joined.as_tsk().armored().to_vec().map_err(internal)?;
    Ok(Some(JoinedCertificate {
        revoked: matches!(
            joined.revocation_status(&decrypt_policy(), None),
            RevocationStatus::Revoked(_)
        ),
        private_key,
    }))
}

/// Who an encrypted message is for, read from its first packets only.
#[derive(Debug, Default)]
pub struct MessageRecipients {
    /// Key ids (8 bytes) or fingerprints (version 6 recipients).
    pub ids: Vec<Vec<u8>>,
    /// Some recipient is hidden or could not be read, so a key the message
    /// does not name may still open it.
    pub others: bool,
}

pub fn message_recipients(message: &[u8]) -> MessageRecipients {
    let mut found = MessageRecipients::default();
    let mut next = PacketParser::from_bytes(message);
    while let Ok(PacketParserResult::Some(parser)) = next {
        match &parser.packet {
            Packet::PKESK(pkesk) => match pkesk.recipient() {
                Some(handle) if !handle.as_bytes().is_empty() => {
                    found.ids.push(handle.as_bytes().to_vec());
                }
                _ => found.others = true,
            },
            Packet::Marker(_) | Packet::Padding(_) | Packet::SKESK(_) => {}
            Packet::Unknown(_) => found.others = true,
            _ => break,
        }
        next = parser.next().map(|(_, rest)| rest);
    }
    if found.ids.is_empty() {
        found.others = true;
    }
    found
}
