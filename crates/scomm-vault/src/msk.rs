//! Signing requests to the key directory with the vault's identity key.
//!
//! The key signs only the directory's own request format, for an operation
//! on the list. Whatever else a caller passes is refused, so the key cannot
//! be used to sign, for example, a proof for someone else's key.

use crate::ckvf::b64;
use crate::error::{Result, VaultError};
use crate::session::Session;

const PROTOCOL: &str = "SComm/Pubkey/1/";

const OPERATIONS: &[&str] = &[
    "enroll_msk",
    "arm_msk",
    "replace_msk",
    "arm_replacement_msk",
    "set_keys",
    "set_signing_key",
    "request_key_challenge",
    "set_encryption_key",
    "retire_key",
    "activate_key",
    "revoke_key",
    "withdraw_key",
    "update_preferences",
    "get_best_key",
    "get_me",
    "get_key_location",
    "report_vault_coverage",
    "authorize_device",
    "revoke_device",
    "list_devices",
    "complete_device_enrollment",
    "vault_upload",
    "vault_get_current",
    "vault_get_generation",
    "vault_get_pending_mutations",
    "cancel_high_risk_mutation",
    "set_recovery_envelope",
    "set_vault_backup",
    "delete_vault_backup",
    "resource_create",
    "reset_encryption",
];

/// ```text
/// SComm/Pubkey/1/<operation>
/// principal=<id>
/// timestamp=<unix ms>
/// nonce=<base64url>
/// payload_sha256=<hex>
/// ```
/// each line ending in a newline.
fn is_request(operation: &str, payload: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };
    let lines: Vec<&str> = text.split('\n').collect();
    let [head, principal, timestamp, nonce, hash, ""] = lines[..] else {
        return false;
    };
    let field = |line: &'static str, value: &dyn Fn(&str) -> bool, text: &str| {
        text.strip_prefix(line).is_some_and(value)
    };
    let hex = |v: &str| v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    head.strip_prefix(PROTOCOL) == Some(operation)
        && field(
            "principal=",
            &|v| {
                (1..=128).contains(&v.len())
                    && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            },
            principal,
        )
        && field(
            "timestamp=",
            &|v| (1..=16).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()),
            timestamp,
        )
        && field(
            "nonce=",
            &|v| (1..=128).contains(&v.len()) && b64::decode(v).is_ok(),
            nonce,
        )
        && field("payload_sha256=", &|v| v.len() == 64 && hex(v), hash)
}

/// Signs `payload` with the identity key, Ed25519 or ML-DSA-65 with Ed25519.
pub fn sign(session: &Session, operation: &str, payload: &[u8]) -> Result<Vec<u8>> {
    if !OPERATIONS.contains(&operation) {
        return Err(VaultError::Refused("operation"));
    }
    if !is_request(operation, payload) {
        return Err(VaultError::Refused("not a request for this operation"));
    }
    let state = session.state();
    let public = b64::decode(&state.msk_public).unwrap_or_default();
    let hybrid = public.len() > 32;
    let signature = state.with_msk(|seed| {
        if hybrid {
            scomm_prims::msk_sign(seed, payload)
        } else {
            scomm_prims::ed25519_sign(seed, payload)
        }
    });
    let signature = signature.map_err(VaultError::Internal)?;
    let valid = if hybrid {
        scomm_prims::msk_verify(&public, payload, &signature)
    } else {
        scomm_prims::ed25519_verify(&public, payload, &signature)
    };
    match valid {
        Ok(true) => Ok(signature),
        _ => Err(VaultError::Internal("signature check failed".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: &str) -> String {
        format!(
            "{PROTOCOL}{operation}\nprincipal=0b9c-1f\ntimestamp=1790000000000\n\
             nonce=AbC_-w\npayload_sha256={}\n",
            "0a".repeat(32)
        )
    }

    #[test]
    fn only_the_directory_request_format_is_accepted() {
        let good = request("set_keys");
        assert!(is_request("set_keys", good.as_bytes()));
        for bad in [
            request("get_me"),
            good.trim_end().to_string(),
            format!("{good}\n"),
            format!("{good}extra=1\n"),
            good.replace("nonce=AbC_-w", "nonce=AbC+9"),
            good.replace("nonce=AbC_-w", "nonce=AbC_-9"),
            good.replace("0a0a", "0A0a"),
            good.replace("timestamp=1", "timestamp=-1"),
            good.replace("/1/", "/2/"),
            String::new(),
        ] {
            assert!(!is_request("set_keys", bad.as_bytes()), "{bad:?}");
        }
    }
}
