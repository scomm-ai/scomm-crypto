//! Standard private-key export (audit 2026-12-08 A12).

use scomm_openpgp_core::*;
use sequoia_openpgp::crypto::Password;
use sequoia_openpgp::serialize::SerializeInto;
use sequoia_openpgp::{Cert, Packet};

use crate::{parse_cert, reject_librepgp};

/// [private_key] as an ASCII-armored transferable secret key, every secret
/// protected with [export_password], which GnuPG and Thunderbird import.
///
/// A secret that is not encrypted is used as is; an encrypted one is
/// unlocked with [current_passphrase]. An empty export password is refused,
/// so a key never leaves unprotected.
pub fn export_secret(
    private_key: &[u8],
    current_passphrase: Option<&str>,
    export_password: &str,
) -> Result<Vec<u8>> {
    let cert = parse_cert(private_key)?;
    reject_librepgp(&cert)?;
    relock(cert, current_passphrase, export_password)
}

pub(crate) fn relock(
    cert: Cert,
    current_passphrase: Option<&str>,
    export_password: &str,
) -> Result<Vec<u8>> {
    if export_password.is_empty() {
        return Err(OpenPgpError::InvalidArgument(
            "export password required".into(),
        ));
    }
    if !cert.is_tsk() {
        return Err(OpenPgpError::InvalidKey("no secret key material".into()));
    }
    let current = current_passphrase
        .filter(|s| !s.is_empty())
        .map(Password::from);
    let export = Password::from(export_password);
    let primary = cert.fingerprint();
    let mut packets: Vec<Packet> = Vec::new();
    for ka in cert.keys().secret() {
        let is_primary = ka.key().fingerprint() == primary;
        let key = ka.key().clone();
        let plain = if key.has_unencrypted_secret() {
            key
        } else {
            let Some(ref pw) = current else {
                return Err(OpenPgpError::InvalidArgument("passphrase required".into()));
            };
            key.decrypt_secret(pw)
                .map_err(|_| OpenPgpError::DecryptionFailed)?
        };
        let locked = plain
            .encrypt_secret(&export)
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        packets.push(if is_primary {
            Packet::SecretKey(locked.role_into_primary())
        } else {
            Packet::SecretSubkey(locked.role_into_subordinate())
        });
    }
    let (cert, _) = cert
        .insert_packets(packets)
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    let armored = cert.as_tsk().armored().to_vec();
    armored.map_err(|e| OpenPgpError::Internal(e.to_string()))
}
