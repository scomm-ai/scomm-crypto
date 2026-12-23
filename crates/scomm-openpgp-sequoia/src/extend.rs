//! A later expiry for an existing key (new self-signatures, same keys).

use std::time::{Duration, SystemTime};

use scomm_openpgp_core::*;
use sequoia_openpgp::cert::amalgamation::ValidAmalgamation;
use sequoia_openpgp::packet::key::{PublicParts, UnspecifiedRole};
use sequoia_openpgp::packet::{Key, Signature};
use sequoia_openpgp::serialize::SerializeInto;
use sequoia_openpgp::types::{KeyFlags, RevocationStatus};
use sequoia_openpgp::{Cert, Packet};

use crate::checked::CheckedSigner;
use crate::pop::secret_cert;
use crate::generate_policy;

/// `private_key`, the certificate `unlocked` was opened from, with every key
/// in use valid until `expires` (`None`: no end). Its secrets stay locked as
/// they are.
///
/// Of several subkeys for the same use only the newest is extended: an older
/// one was replaced, and must not come back.
pub(crate) fn extend_expiration(
    private_key: &[u8],
    unlocked: &Cert,
    expires: Option<SystemTime>,
) -> Result<Vec<u8>> {
    let policy = generate_policy();
    if expires.is_some_and(|e| e <= SystemTime::now()) {
        return Err(OpenPgpError::InvalidArgument("expires_at".into()));
    }
    let valid = unlocked.with_policy(&policy, None).map_err(unsupported)?;
    if matches!(valid.revocation_status(), RevocationStatus::Revoked(_)) {
        return Err(OpenPgpError::KeyRevoked);
    }
    wait_past_last_signature(unlocked);

    let subkeys: Vec<_> = valid
        .keys()
        .subkeys()
        .filter(|ka| !matches!(ka.revocation_status(), RevocationStatus::Revoked(_)))
        .collect();
    let flags = |ka: &sequoia_openpgp::cert::amalgamation::key::ValidSubordinateKeyAmalgamation<
        '_,
        PublicParts,
    >| ka.key_flags().unwrap_or_else(KeyFlags::empty);
    let mut signatures: Vec<Signature> = Vec::new();
    let mut primary = signer(unlocked, valid.primary_key().key().role_as_unspecified())?;
    signatures.extend(
        valid
            .primary_key()
            .set_expiration_time(&mut primary, expires)
            .map_err(unsupported)?,
    );
    for ka in &subkeys {
        let replaced = subkeys.iter().any(|other| {
            flags(other) == flags(ka) && other.key().creation_time() > ka.key().creation_time()
        });
        // Without an end of its own a subkey lasts as long as the primary key.
        if replaced || ka.key_expiration_time().is_none() {
            continue;
        }
        let signs = ka.for_signing() || ka.for_certification() || ka.for_authentication();
        let mut own = signs
            .then(|| signer(unlocked, ka.key().role_as_unspecified()))
            .transpose()?;
        signatures.extend(
            ka.set_expiration_time(
                &mut primary,
                own.as_mut().map(|s| s as &mut dyn sequoia_openpgp::crypto::Signer),
                expires,
            )
            .map_err(unsupported)?,
        );
    }

    let (extended, _) = secret_cert(private_key)?
        .insert_packets(signatures)
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    check(&extended, unlocked, expires)?;
    let armored = extended.as_tsk().armored().to_vec();
    armored.map_err(|e| OpenPgpError::Internal(e.to_string()))
}

/// Signature times have whole seconds, and of two self-signatures with the same
/// time either may count. Waits out the second of the certificate's last one.
fn wait_past_last_signature(cert: &Cert) {
    let last = cert.clone().into_packets().filter_map(|packet| match packet {
        Packet::Signature(sig) => sig.signature_creation_time(),
        _ => None,
    });
    let Some(next) = last.max().and_then(|t| t.checked_add(Duration::from_secs(1))) else {
        return;
    };
    // A time further ahead is a wrong clock, which waiting does not mend.
    if let Ok(left) = next.duration_since(SystemTime::now()) {
        if left <= Duration::from_secs(1) {
            std::thread::sleep(left);
        }
    }
}

/// The new certificate is used only when it really has the new expiry and
/// still has every key.
fn check(extended: &Cert, before: &Cert, expires: Option<SystemTime>) -> Result<()> {
    let policy = generate_policy();
    let valid = extended.with_policy(&policy, None).map_err(unsupported)?;
    let seconds = |t: Option<SystemTime>| {
        t.and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
    };
    let secrets = |cert: &Cert| {
        let mut all: Vec<_> = cert.keys().secret().map(|ka| ka.key().fingerprint()).collect();
        all.sort();
        all
    };
    let primary = valid.primary_key();
    if seconds(primary.key_expiration_time()) != seconds(expires)
        || primary.alive().is_err()
        || extended.fingerprint() != before.fingerprint()
        || secrets(extended) != secrets(before)
    {
        return Err(OpenPgpError::Internal("the new expiry was not accepted".into()));
    }
    Ok(())
}

fn signer(cert: &Cert, public: &Key<PublicParts, UnspecifiedRole>) -> Result<CheckedSigner> {
    let missing = || OpenPgpError::NoSuitableSigningKey;
    let key = cert
        .keys()
        .secret()
        .find(|ka| ka.key().fingerprint() == public.fingerprint())
        .ok_or_else(missing)?
        .key()
        .clone();
    key.into_keypair().map(CheckedSigner).map_err(|_| missing())
}

fn unsupported(e: sequoia_openpgp::anyhow::Error) -> OpenPgpError {
    OpenPgpError::UnsupportedAlgorithm(e.to_string())
}
