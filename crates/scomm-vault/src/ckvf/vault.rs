//! Vault create, open and change. Key changes edit a [VaultPayload];
//! [commit_payload] seals the result as one new generation.

use serde_json::{Map, Value};
use std::collections::BTreeSet;

use super::aad::vault_aad;
use super::b64;
use super::crypto::{
    aes256gcm_decrypt, aes256gcm_encrypt, argon2id, random_bytes,
};
use super::custody::is_understood_critical_extension;
use super::errors::{fail, fail_msg, CkvfError};
use super::generation::{assert_generation_hash, compute_generation_hash};
use super::identity::{assert_identity, make_identity};
use super::jcs;
use super::keyid::{key_ids, msk_id};
use super::limits::{Argon2idParams, ParserLimits, DEFAULT_LIMITS};
use super::openpgp::canonical_openpgp_public_key;
use super::slots::{unwrap_slot, wrap};
use super::types::{
    CryptoParams, KdfParams, KeyRecord, MskCurrent, MskPrivate, MskState, SecretBytes, SecretJson, SecretString, Tombstone, UnlockSlot,
    UnlockedVault, VaultContainer, VaultMetadata, VaultPayload, CKVF_FORMAT, MSK_ED25519,
    MSK_HYBRID,
};
use super::validate::{decode_b64_len, validate_container_shape, validate_payload_shape};
use super::version::write_version;

pub const PASSWORD_METHOD: &str = "password-argon2id";

/// An Identity Key with its private half, in stored form.
pub struct NewMsk {
    pub algorithm: &'static str,
    pub public_key: Vec<u8>,
    pub private_key: MskPrivate,
}

impl NewMsk {
    pub fn ed25519(seed: &[u8]) -> Result<Self, CkvfError> {
        let (public_key, seed) = ed25519_pair(seed)?;
        Ok(Self {
            algorithm: MSK_ED25519,
            public_key,
            private_key: MskPrivate::Ed25519(b64::encode(&seed).into()),
        })
    }

    /// ML-DSA-65 and Ed25519 together; the public key is `ML-DSA ‖ Ed25519`.
    pub fn hybrid(mldsa65_seed: &[u8], ed25519_seed: &[u8]) -> Result<Self, CkvfError> {
        let mut public_key =
            scomm_prims::mldsa65_public(mldsa65_seed).map_err(|e| CkvfError::msg("ERR_MSK", e))?;
        let (ed_public, ed_seed) = ed25519_pair(ed25519_seed)?;
        public_key.extend_from_slice(&ed_public);
        Ok(Self {
            algorithm: MSK_HYBRID,
            public_key,
            private_key: MskPrivate::Hybrid {
                mldsa65_seed: b64::encode(mldsa65_seed).into(),
                ed25519_seed: b64::encode(&ed_seed).into(),
            },
        })
    }

    fn into_current(self, activated_at: &str) -> MskCurrent {
        MskCurrent {
            msk_id: msk_id(&self.public_key),
            algorithm: self.algorithm.into(),
            public_key: b64::encode(&self.public_key),
            private_key: self.private_key,
            activated_at: activated_at.into(),
        }
    }
}

fn ed25519_pair(seed: &[u8]) -> Result<(Vec<u8>, SecretBytes), CkvfError> {
    if seed.len() != 32 {
        return fail_msg("ERR_MSK", "seed length");
    }
    let (public_key, seed) =
        scomm_prims::ed25519_from_seed(seed).map_err(|e| CkvfError::msg("ERR_MSK", e))?;
    Ok((public_key.to_vec(), seed.to_vec().into()))
}

impl MskCurrent {
    /// The raw seed as `scomm_prims` takes it: 32 bytes for Ed25519, or
    /// ML-DSA-65 (32) then Ed25519 (32) for the hybrid key.
    pub fn seed(&self) -> Result<SecretBytes, CkvfError> {
        let decode =
            |text: &SecretString| decode_b64_len(text.reveal(), Some(32)).map(SecretBytes::from);
        match &self.private_key {
            MskPrivate::Ed25519(seed) => decode(seed),
            MskPrivate::Hybrid {
                mldsa65_seed,
                ed25519_seed,
            } => {
                let mut joined = Vec::with_capacity(64);
                joined.extend_from_slice(&decode(mldsa65_seed)?);
                joined.extend_from_slice(&decode(ed25519_seed)?);
                Ok(joined.into())
            }
        }
    }
}

/// Makes the unlock slots for a new vault id and VEK.
pub type SlotBuilder<'a> = dyn FnOnce(&str, &[u8]) -> Result<Vec<UnlockSlot>, CkvfError> + 'a;

pub fn create_vault(
    identity_type: &str,
    identity_value: &str,
    msk: NewMsk,
    slots: Box<SlotBuilder<'_>>,
    now: Option<&str>,
) -> Result<UnlockedVault, CkvfError> {
    let now = rfc3339(now);
    let payload = VaultPayload {
        identity: make_identity(identity_type, identity_value)?,
        msk: MskState {
            current: msk.into_current(&now),
            history: vec![],
        },
        keys: vec![],
        preferred_keys: Map::new(),
        metadata: VaultMetadata {
            created_at: now.clone(),
            updated_at: now,
        },
        tombstones: vec![],
        extensions: vec![],
        critical_extensions: vec![],
    };
    create_vault_with(payload, slots)
}

/// Seals `payload` as the first generation of a new vault.
pub fn create_vault_with(
    payload: VaultPayload,
    slots: Box<SlotBuilder<'_>>,
) -> Result<UnlockedVault, CkvfError> {
    let vault_id = b64::encode(&random_bytes(16));
    let vek = SecretBytes::from(random_bytes(32));
    let slots = slots(&vault_id, &vek)?;
    seal(payload, vek, &vault_id, 1, None, slots)
}

pub fn parse_container(raw: &Value, limits: ParserLimits) -> Result<VaultContainer, CkvfError> {
    let container = validate_container_shape(raw, limits)?;
    if !container.critical_extensions.is_empty() {
        return fail("ERR_CRITICAL_EXTENSION");
    }
    assert_generation_hash(&container)?;
    Ok(container)
}

pub fn open_vault_with<F>(
    raw: &Value,
    limits: Option<ParserLimits>,
    unwrap: F,
) -> Result<UnlockedVault, CkvfError>
where
    F: FnOnce(&VaultContainer) -> Result<SecretBytes, CkvfError>,
{
    let limits = limits.unwrap_or(DEFAULT_LIMITS);
    let container = parse_container(raw, limits)?;
    let vek = unwrap(&container)?;
    let payload = decrypt_payload(&container, &vek, limits)?;
    Ok(UnlockedVault {
        container,
        payload,
        vek,
    })
}

pub fn decrypt_payload(
    container: &VaultContainer,
    vek: &[u8],
    limits: ParserLimits,
) -> Result<VaultPayload, CkvfError> {
    let plaintext = aes256gcm_decrypt(
        vek,
        &decode_b64_len(&container.crypto.iv, Some(12))?,
        &decode_b64_len(&container.ciphertext, None)?,
        &decode_b64_len(&container.tag, Some(16))?,
        &vault_aad(container)?,
    )?;
    let json = SecretJson(
        serde_json::from_slice(&plaintext).map_err(|_| CkvfError::msg("ERR_JSON", "payload"))?,
    );
    let payload = validate_payload_shape(&json.0, limits)?;
    if !payload
        .critical_extensions
        .iter()
        .all(is_understood_critical_extension)
    {
        return fail("ERR_CRITICAL_EXTENSION");
    }
    assert_identity(&payload.identity)?;
    Ok(payload)
}

pub fn open_vault(raw: &Value, password: &str) -> Result<UnlockedVault, CkvfError> {
    open_vault_with(raw, None, |container| {
        let slot = container
            .unlock_slots
            .iter()
            .find(|s| s.method == PASSWORD_METHOD)
            .ok_or_else(|| CkvfError::msg("ERR_UNLOCK", "no password slot"))?;
        unwrap_password_slot(&container.vault_id, slot, password)
    })
}

pub fn serialize_container(container: &VaultContainer) -> Result<String, CkvfError> {
    jcs::canonicalize(&container.to_json()).map_err(|e| CkvfError::msg("ERR_JCS", e.0))
}

pub struct NewKey<'a> {
    pub family: &'a str,
    pub encoding: &'a str,
    pub algorithm: &'a str,
    pub algorithm_suite: Option<&'a str>,
    pub purpose: &'a [&'a str],
    pub private_key: &'a [u8],
    pub public_key: &'a [u8],
}

/// Adds a key and returns its id. A key already present is an error.
pub fn import_key(
    payload: &mut VaultPayload,
    key: &NewKey<'_>,
    now: &str,
) -> Result<String, CkvfError> {
    let public_bytes = if key.encoding == "openpgp-tsk" {
        canonical_openpgp_public_key(key.public_key, Some(key.private_key))?
    } else {
        key.public_key.to_vec()
    };
    let (absolute_key_id, short_key_id) = key_ids(&public_bytes)?;
    if get_key(payload, &absolute_key_id).is_some() {
        return fail_msg("ERR_KEY_ID", "key already present");
    }
    payload.keys.push(KeyRecord {
        absolute_key_id: absolute_key_id.clone(),
        short_key_id,
        family: key.family.into(),
        algorithm: key.algorithm.into(),
        algorithm_suite: key.algorithm_suite.map(str::to_string),
        encoding: key.encoding.into(),
        purpose: key.purpose.iter().map(|p| p.to_string()).collect(),
        public_key: b64::encode(&public_bytes),
        private_key: Some(b64::encode(key.private_key).into()),
        created_at: now.into(),
        status: "active".into(),
        metadata: Map::new(),
    });
    Ok(absolute_key_id)
}

pub fn get_key<'a>(payload: &'a VaultPayload, absolute_key_id: &str) -> Option<&'a KeyRecord> {
    payload
        .keys
        .iter()
        .find(|k| k.absolute_key_id == absolute_key_id)
}

pub fn get_key_mut<'a>(
    payload: &'a mut VaultPayload,
    absolute_key_id: &str,
) -> Result<&'a mut KeyRecord, CkvfError> {
    payload
        .keys
        .iter_mut()
        .find(|k| k.absolute_key_id == absolute_key_id)
        .ok_or_else(|| CkvfError::msg("ERR_KEY_ID", "not found"))
}

/// Removes the private half and leaves a tombstone, so a merge cannot bring
/// the key back.
pub fn delete_private_key(
    payload: &mut VaultPayload,
    absolute_key_id: &str,
    reason: &str,
    now: &str,
) -> Result<(), CkvfError> {
    if !matches!(reason, "user-requested" | "compromised-purge" | "policy") {
        return fail_msg("ERR_FORMAT", "tombstone reason");
    }
    let key = get_key_mut(payload, absolute_key_id)?;
    key.private_key = None;
    if key.status == "active" {
        key.status = "retired".into();
    }
    payload.tombstones.push(Tombstone {
        absolute_key_id: absolute_key_id.into(),
        deleted_at: now.into(),
        nonce: b64::encode(&random_bytes(16)),
        reason: reason.into(),
    });
    Ok(())
}

pub fn set_preferred_key(
    payload: &mut VaultPayload,
    family: &str,
    purpose: &str,
    absolute_key_id: &str,
) -> Result<(), CkvfError> {
    let key = get_key(payload, absolute_key_id).ok_or_else(|| CkvfError::new("ERR_KEY_ID"))?;
    if key.family != family || !key.purpose.iter().any(|p| p == purpose) {
        return fail_msg("ERR_KEY_ID", "preferred key family/purpose");
    }
    if key.status != "active" {
        return fail_msg("ERR_STATUS", "preferred key must be active");
    }
    payload
        .preferred_keys
        .entry(family)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| CkvfError::msg("ERR_FORMAT", "preferred_keys"))?
        .insert(purpose.into(), absolute_key_id.into());
    Ok(())
}

pub fn commit_unlock_slots(
    unlocked: &UnlockedVault,
    slots: Vec<UnlockSlot>,
) -> Result<UnlockedVault, CkvfError> {
    seal_next(
        &unlocked.container,
        unlocked.payload.clone(),
        unlocked.vek.clone(),
        slots,
    )
}

pub fn rotate_vek(
    unlocked: &UnlockedVault,
    slots: Box<SlotBuilder<'_>>,
    now: Option<&str>,
) -> Result<UnlockedVault, CkvfError> {
    let vek = SecretBytes::from(random_bytes(32));
    let slots = slots(&unlocked.container.vault_id, &vek)?;
    let mut payload = unlocked.payload.clone();
    payload.metadata.updated_at = rfc3339(now);
    seal_next(&unlocked.container, payload, vek, slots)
}

/// Seals `payload` as the generation after `unlocked`.
pub fn commit_payload(
    unlocked: &UnlockedVault,
    mut payload: VaultPayload,
    updated_at: &str,
) -> Result<UnlockedVault, CkvfError> {
    payload.metadata.updated_at = updated_at.into();
    seal_next(
        &unlocked.container,
        payload,
        unlocked.vek.clone(),
        unlocked.container.unlock_slots.clone(),
    )
}

fn seal_next(
    previous: &VaultContainer,
    payload: VaultPayload,
    vek: SecretBytes,
    slots: Vec<UnlockSlot>,
) -> Result<UnlockedVault, CkvfError> {
    seal(
        payload,
        vek,
        &previous.vault_id,
        previous.generation + 1,
        Some(&previous.generation_hash),
        slots,
    )
}

fn seal(
    payload: VaultPayload,
    vek: SecretBytes,
    vault_id: &str,
    generation: u64,
    previous_generation_hash: Option<&str>,
    unlock_slots: Vec<UnlockSlot>,
) -> Result<UnlockedVault, CkvfError> {
    if unlock_slots.is_empty() {
        return fail_msg("ERR_SLOT_ID", "a vault needs at least one unlock slot");
    }
    let mut ids = BTreeSet::new();
    if !unlock_slots.iter().all(|s| ids.insert(s.slot_id.as_str())) {
        return fail_msg("ERR_SLOT_ID", "duplicate slot_id");
    }
    let iv = random_bytes(12);
    let mut container = VaultContainer {
        format: CKVF_FORMAT.into(),
        version: write_version(&payload.msk.current.algorithm).into(),
        vault_id: vault_id.into(),
        generation,
        previous_generation_hash: previous_generation_hash.map(str::to_string),
        generation_hash: String::new(),
        crypto: CryptoParams {
            aead: "A256GCM".into(),
            iv: b64::encode(&iv),
        },
        unlock_slots,
        ciphertext: String::new(),
        tag: String::new(),
        extensions: vec![],
        critical_extensions: vec![],
    };
    let json = SecretJson(payload.to_json());
    // What is sealed must open again, so it passes the same checks first.
    validate_payload_shape(&json.0, DEFAULT_LIMITS)?;
    let plaintext = SecretBytes::from(
        jcs::canonicalize_bytes(&json.0).map_err(|e| CkvfError::msg("ERR_JCS", e.0))?,
    );
    let sealed = aes256gcm_encrypt(&vek, &iv, &plaintext, &vault_aad(&container)?)?;
    container.ciphertext = b64::encode(&sealed.ciphertext);
    container.tag = b64::encode(&sealed.tag);
    container.generation_hash = compute_generation_hash(&container)?;
    Ok(UnlockedVault {
        container,
        payload,
        vek,
    })
}

pub fn wrap_password_slot(
    vault_id: &str,
    vek: &[u8],
    password: &str,
    kdf: Argon2idParams,
    now: Option<&str>,
) -> Result<UnlockSlot, CkvfError> {
    let salt = random_bytes(16);
    let slot_id = b64::encode(&random_bytes(16));
    let kek = argon2id(password.as_bytes(), &salt, kdf.m, kdf.t, kdf.p)?;
    Ok(UnlockSlot {
        method: PASSWORD_METHOD.into(),
        created_at: rfc3339(now),
        kdf: Some(KdfParams {
            alg: "Argon2id".into(),
            salt: b64::encode(&salt),
            m: kdf.m,
            t: kdf.t,
            p: kdf.p,
            key_length: 32,
        }),
        oprf: None,
        wrap: wrap(&kek, vek, PASSWORD_METHOD, &slot_id, vault_id)?,
        slot_id,
    })
}

pub fn unwrap_password_slot(
    vault_id: &str,
    slot: &UnlockSlot,
    password: &str,
) -> Result<SecretBytes, CkvfError> {
    let kdf = slot
        .kdf
        .as_ref()
        .filter(|_| slot.method == PASSWORD_METHOD)
        .ok_or_else(|| CkvfError::msg("ERR_UNLOCK", "password slot required"))?;
    let salt = decode_b64_len(&kdf.salt, None)?;
    let kek = argon2id(password.as_bytes(), &salt, kdf.m, kdf.t, kdf.p)?;
    unwrap_slot(&kek, slot, vault_id)
}

/// `now`, or the current time as `YYYY-MM-DDThh:mm:ssZ`.
pub fn rfc3339(now: Option<&str>) -> String {
    if let Some(now) = now {
        return now.to_string();
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (year, month, day) = civil_from_days(secs / 86400);
    let rem = secs % 86400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a date (Howard Hinnant's algorithm).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}
