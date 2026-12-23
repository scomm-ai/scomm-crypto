//! Identity canonicalization and identity_id.
//!
//! A canonical identity is always ASCII (international domains are punycode).
//! The caller passes that form, so this library carries no Unicode tables and
//! refuses anything else.

use super::b64;
use super::crypto::sha256;
use super::errors::{fail_msg, CkvfError};
use super::limits::DEFAULT_LIMITS;
use super::types::Identity;

pub fn identity_id(r#type: &str, canonical_value: &str) -> String {
    let input = format!("{type}:{canonical_value}");
    b64::encode(&sha256(input.as_bytes()))
}

pub fn canonicalize_email(raw: &str) -> Result<String, CkvfError> {
    let nfc = ascii(raw)?;
    let at = nfc.rfind('@').ok_or_else(|| {
        CkvfError::msg(
            "ERR_IDENTITY_CANON",
            "email must contain a non-empty local-part and domain",
        )
    })?;
    if at == 0 || at == nfc.len() - 1 {
        return fail_msg(
            "ERR_IDENTITY_CANON",
            "email must contain a non-empty local-part and domain",
        );
    }
    let local = &nfc[..at];
    let domain = &nfc[at + 1..];
    if nfc.len() > DEFAULT_LIMITS.max_identity_bytes {
        return fail_msg("ERR_PARSER_LIMIT", "identity too long");
    }
    let local_lower = local.to_ascii_lowercase();
    let domain = canonicalize_dns(domain)?;
    Ok(format!("{local_lower}@{domain}"))
}

pub fn canonicalize_dns(raw: &str) -> Result<String, CkvfError> {
    let mut s = ascii(raw)?;
    while s.ends_with('.') {
        s.pop();
    }
    if s.is_empty() {
        return fail_msg("ERR_IDENTITY_CANON", "empty DNS name");
    }
    if s.len() > DEFAULT_LIMITS.max_identity_bytes {
        return fail_msg("ERR_PARSER_LIMIT", "identity too long");
    }
    let mut labels = Vec::new();
    for label in s.split('.') {
        if label.is_empty() {
            return fail_msg("ERR_IDENTITY_CANON", "empty DNS label");
        }
        labels.push(label.to_ascii_lowercase());
    }
    Ok(labels.join("."))
}

fn ascii(raw: &str) -> Result<String, CkvfError> {
    if !raw.is_ascii() {
        return fail_msg("ERR_IDENTITY_CANON", "identity is not in its ASCII form");
    }
    Ok(raw.trim().to_string())
}

pub fn make_identity(r#type: &str, raw_value: &str) -> Result<Identity, CkvfError> {
    let value = if r#type == "email" {
        canonicalize_email(raw_value)?
    } else {
        canonicalize_dns(raw_value)?
    };
    let id = identity_id(r#type, &value);
    Ok(Identity {
        r#type: r#type.to_string(),
        value,
        identity_id: id,
    })
}

pub fn assert_identity(identity: &Identity) -> Result<(), CkvfError> {
    let expected_value = if identity.r#type == "email" {
        canonicalize_email(&identity.value)?
    } else {
        canonicalize_dns(&identity.value)?
    };
    if expected_value != identity.value {
        return fail_msg("ERR_IDENTITY_CANON", "identity.value is not canonical");
    }
    let expected = identity_id(&identity.r#type, &identity.value);
    if expected != identity.identity_id {
        return fail_msg("ERR_IDENTITY_ID", "identity_id mismatch");
    }
    Ok(())
}
