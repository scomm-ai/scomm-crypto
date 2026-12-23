//! Device unlock slots. Server-assisted slots are recognised when a container
//! is read, but never opened or created here.

use super::aad::wrap_aad;
use super::b64;
use super::crypto::{aes256gcm_decrypt, aes256gcm_encrypt, random_bytes};
use super::errors::{fail, fail_msg, CkvfError};
use super::limits::ParserLimits;
use super::types::{SecretBytes, UnlockSlot, UnlockedVault, VaultContainer, WrapParams};
use super::validate::decode_b64_len;
use super::vault::{commit_unlock_slots, open_vault_with, rfc3339};
use serde_json::Value;

pub const DEVICE_WRAP_METHOD: &str = "device-wrap-a256gcm";

pub(super) fn wrap(
    kek: &[u8],
    vek: &[u8],
    method: &str,
    slot_id: &str,
    vault_id: &str,
) -> Result<WrapParams, CkvfError> {
    let iv = random_bytes(12);
    let wrapped = aes256gcm_encrypt(kek, &iv, vek, &wrap_aad(method, slot_id, vault_id)?)?;
    Ok(WrapParams {
        alg: "A256GCM".into(),
        iv: b64::encode(&iv),
        ciphertext: b64::encode(&wrapped.ciphertext),
        tag: b64::encode(&wrapped.tag),
    })
}

pub(super) fn unwrap_slot(
    kek: &[u8],
    slot: &UnlockSlot,
    vault_id: &str,
) -> Result<SecretBytes, CkvfError> {
    aes256gcm_decrypt(
        kek,
        &decode_b64_len(&slot.wrap.iv, Some(12))?,
        &decode_b64_len(&slot.wrap.ciphertext, Some(32))?,
        &decode_b64_len(&slot.wrap.tag, Some(16))?,
        &wrap_aad(&slot.method, &slot.slot_id, vault_id)?,
    )
    .map_err(|_| CkvfError::new("ERR_WRAP_DECRYPT"))
}

fn slot_by_id(
    container: &VaultContainer,
    slot_id: &str,
    methods: &[&str],
) -> Result<UnlockSlot, CkvfError> {
    for s in &container.unlock_slots {
        if s.slot_id == slot_id {
            if !methods.contains(&s.method.as_str()) {
                return fail_msg("ERR_UNLOCK", "slot method");
            }
            return Ok(s.clone());
        }
    }
    fail("ERR_SLOT_ID")
}

pub fn wrap_device_slot(
    vault_id: &str,
    vek: &[u8],
    kek: &[u8],
    slot_id: Option<&str>,
    now: Option<&str>,
) -> Result<UnlockSlot, CkvfError> {
    if kek.len() != 32 {
        return fail_msg("ERR_UNLOCK", "device KEK must be 32 bytes");
    }
    let id = slot_id
        .map(str::to_string)
        .unwrap_or_else(|| b64::encode(&random_bytes(16)));
    Ok(UnlockSlot {
        slot_id: id.clone(),
        method: DEVICE_WRAP_METHOD.into(),
        created_at: rfc3339(now),
        kdf: None,
        oprf: None,
        wrap: wrap(kek, vek, DEVICE_WRAP_METHOD, &id, vault_id)?,
    })
}

pub fn add_device_slot(
    unlocked: &UnlockedVault,
    kek: &[u8],
    slot_id: Option<&str>,
    now: Option<&str>,
) -> Result<UnlockedVault, CkvfError> {
    let slot = wrap_device_slot(
        &unlocked.container.vault_id,
        &unlocked.vek,
        kek,
        slot_id,
        now,
    )?;
    let mut slots = unlocked.container.unlock_slots.clone();
    slots.push(slot);
    commit_unlock_slots(unlocked, slots)
}

pub fn open_vault_with_device_kek(
    container_or_json: &Value,
    slot_id: &str,
    kek: &[u8],
    limits: Option<ParserLimits>,
) -> Result<UnlockedVault, CkvfError> {
    open_vault_with(container_or_json, limits, |container| {
        let slot = slot_by_id(container, slot_id, &[DEVICE_WRAP_METHOD])?;
        unwrap_slot(kek, &slot, &container.vault_id)
    })
}
