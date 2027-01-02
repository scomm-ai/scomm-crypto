//! Creating and changing a vault.
//!
//! A change has two steps: [apply] returns the new container, the
//! application stores it, then [commit] makes the session use it. A failed
//! store is followed by [abort], so memory and disk never disagree.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::ckvf::b64;
use crate::ckvf::identity::make_identity;
use crate::ckvf::keyid::key_ids;
use crate::ckvf::merge::merge_payloads;
use crate::ckvf::openpgp::canonical_openpgp_public_key;
use crate::ckvf::registries::status_severity;
use crate::ckvf::secret::{SecretBytes, SecretJson, SecretString};
use crate::ckvf::slots::{open_vault_with_device_kek, wrap_device_slot};
use crate::ckvf::types::{KeyRecord, UnlockSlot, UnlockedVault, VaultPayload};
use crate::ckvf::vault::{
    commit_payload, commit_unlock_slots, create_vault, create_vault_with, delete_private_key,
    get_key, get_key_mut, import_key, rfc3339, rotate_vek, serialize_container, set_preferred_key,
    NewKey, NewMsk,
};
use crate::error::{Result, VaultError};
use crate::extensions::{self, DEVICES, KEY_SECRETS, STATUS_CLOCK};
use crate::keystore::DeviceKey;
use crate::request::{bytes, flag, opt_text, opt_texts, text};
use crate::session::{
    lock, parse_container_json, Family, KeyMaterial, Pending, Session, State,
};
use crate::stage::{self, Staged};

const CSR_PREFIX: &str = "csr:";

/// A new vault, or an existing one this device can now open.
pub struct Created {
    pub container: String,
    pub device_key: String,
    pub info: Value,
}

pub struct Applied {
    /// `None` when the request changed nothing.
    pub container: Option<String>,
    pub info: Value,
}

fn generation_info(vault: &UnlockedVault) -> Value {
    let msk = &vault.payload.msk.current;
    json!({
        "identity_id": vault.payload.identity.identity_id,
        "generation": vault.container.generation,
        "generation_hash": vault.container.generation_hash,
        "msk": {
            "msk_id": msk.msk_id,
            "algorithm": msk.algorithm,
            "public_key": msk.public_key,
        },
    })
}

/// Makes a device key and the vault `seal` builds with it. When sealing
/// fails, the key store does not keep the key.
fn with_device_key(
    seal: impl FnOnce(&DeviceKey, &SecretBytes) -> Result<UnlockedVault>,
) -> Result<Created> {
    let (device_key, kek) = DeviceKey::create()?;
    let sealed = seal(&device_key, &kek)
        .and_then(|vault| Ok((serialize_container(&vault.container)?, vault)));
    match sealed {
        Ok((container, vault)) => Ok(Created {
            container,
            device_key: device_key.to_json(),
            info: generation_info(&vault),
        }),
        Err(e) => {
            let _ = device_key.forget();
            Err(e)
        }
    }
}

/// A new vault with a new identity key, or with `staged_backup` the backup's
/// content as this device's vault.
///
/// `request`: `email`, `device_id`, `device_name`, `msk` (`ed25519` or
/// `hybrid`), `staged_backup`.
pub fn create(request: &Value) -> Result<Created> {
    let email = text(request, "email")?;
    let device = json!({
        "device_id": text(request, "device_id")?,
        "name": opt_text(request, "device_name")?.unwrap_or_default(),
        "added_at": rfc3339(None),
    });
    let add_device = |payload: &mut VaultPayload, key: &DeviceKey| {
        extensions::edit(payload, DEVICES, |devices| {
            devices.insert(key.slot.clone(), device);
        });
    };
    let staged = opt_text(request, "staged_backup")?;
    let created = with_device_key(|device_key, kek| {
        let slots = |vault_id: &str, vek: &[u8]| {
            let slot = wrap_device_slot(vault_id, vek, kek, Some(&device_key.slot), None)?;
            Ok(vec![slot])
        };
        if let Some(staged) = staged {
            let mut payload = stage::backup(staged)?;
            if payload.identity.identity_id != make_identity("email", email)?.identity_id {
                return Err(VaultError::IdentityMismatch);
            }
            payload.metadata.updated_at = rfc3339(None);
            add_device(&mut payload, device_key);
            return Ok(create_vault_with(payload, Box::new(slots))?);
        }
        let seed = || SecretBytes::from(crate::ckvf::crypto::random_bytes(32));
        let msk = match opt_text(request, "msk")?.unwrap_or("ed25519") {
            "ed25519" => NewMsk::ed25519(&seed())?,
            "hybrid" => NewMsk::hybrid(&seed(), &seed())?,
            _ => return Err(VaultError::argument("msk")),
        };
        // The payload is built once by the container code, then sealed again
        // with the device entry in it, still as the first generation.
        let mut vault = create_vault("email", email, msk, Box::new(slots), None)?;
        add_device(&mut vault.payload, device_key);
        Ok(create_vault_with(vault.payload, Box::new(slots))?)
    })?;
    if let Some(staged) = staged {
        stage::discard(&[staged]);
    }
    Ok(created)
}

/// Gives the engine its own unlock slot in a vault an earlier version made,
/// opened with that version's device key. `request`: `slot_id` of that key,
/// and `replace_slot`, an engine slot that no longer opens.
pub fn enroll(request: &Value, container: &str, legacy_kek: &[u8]) -> Result<Created> {
    let raw = parse_container_json(container)?;
    let vault = open_vault_with_device_kek(&raw, text(request, "slot_id")?, legacy_kek, None)?;
    let replaced = opt_text(request, "replace_slot")?;
    with_device_key(|device_key, kek| {
        let mut slots: Vec<UnlockSlot> = vault.container.unlock_slots.clone();
        slots.retain(|s| Some(s.slot_id.as_str()) != replaced);
        slots.push(wrap_device_slot(
            &vault.container.vault_id,
            &vault.vek,
            kek,
            Some(&device_key.slot),
            None,
        )?);
        Ok(commit_unlock_slots(&vault, slots)?)
    })
}

/// `request`: `ops`, a list applied in order as one new generation;
/// `expect_generation_hash`, what the application has stored; and
/// `rotate_vek`, which also leaves this device's as the only unlock slot.
pub fn apply(session: &Session, request: &Value) -> Result<Applied> {
    let mut pending = lock(&session.pending);
    if pending.is_some() {
        return Err(VaultError::ChangePending);
    }
    let state = session.state();
    if let Some(expected) = opt_text(request, "expect_generation_hash")? {
        if expected != state.container.generation_hash {
            return Err(VaultError::StaleGeneration);
        }
    }
    let vault = state.unlocked()?;
    let mut change = Change {
        payload: vault.payload.clone(),
        device: &session.device_key.slot,
        now: rfc3339(None),
        staged: Vec::new(),
    };
    let ops = match request.get("ops") {
        None => &[][..],
        Some(ops) => ops
            .as_array()
            .ok_or_else(|| VaultError::argument("ops"))?
            .as_slice(),
    };
    let results = ops
        .iter()
        .map(|op| change.apply(op))
        .collect::<Result<Vec<Value>>>()?;
    let Change {
        payload,
        now,
        staged,
        ..
    } = change;
    let rotate = flag(request, "rotate_vek", false)?;
    if !rotate && is_same(&vault.payload, &payload) {
        stage::discard(&staged);
        let mut info = generation_info(&vault);
        info["changed"] = false.into();
        info["results"] = results.into();
        return Ok(Applied {
            container: None,
            info,
        });
    }
    let next = if rotate {
        reseal(session, &vault, payload)?
    } else {
        commit_payload(&vault, payload, &now)?
    };
    let container = serialize_container(&next.container)?;
    let mut info = generation_info(&next);
    info["changed"] = true.into();
    info["results"] = results.into();
    *pending = Some(Pending {
        state: Arc::new(State::new(next)?),
        staged,
    });
    Ok(Applied {
        container: Some(container),
        info,
    })
}

/// The application stored the container [apply] returned.
pub fn commit(session: &Session) -> Result<()> {
    let pending = lock(&session.pending).take();
    let Pending { state, staged } = pending.ok_or_else(|| VaultError::argument("no change"))?;
    session.replace_state(state);
    stage::discard(&staged);
    Ok(())
}

/// Drops a change that was not stored. Staged keys stay, for another try.
pub fn abort(session: &Session) {
    lock(&session.pending).take();
}

fn is_same(a: &VaultPayload, b: &VaultPayload) -> bool {
    SecretJson(a.to_json()).0 == SecretJson(b.to_json()).0
}

fn reseal(
    session: &Session,
    vault: &UnlockedVault,
    mut payload: VaultPayload,
) -> Result<UnlockedVault> {
    let kek = session.device_key.unprotect()?;
    let slot = &session.device_key.slot;
    extensions::edit(&mut payload, DEVICES, |devices| {
        devices.retain(|id, _| id == slot);
    });
    let changed = UnlockedVault {
        container: vault.container.clone(),
        payload,
        vek: vault.vek.clone(),
    };
    let slots = |vault_id: &str, vek: &[u8]| {
        Ok(vec![wrap_device_slot(
            vault_id,
            vek,
            &kek,
            Some(slot),
            None,
        )?])
    };
    Ok(rotate_vek(&changed, Box::new(slots), None)?)
}

struct Change<'a> {
    payload: VaultPayload,
    device: &'a str,
    now: String,
    staged: Vec<String>,
}

impl Change<'_> {
    fn apply(&mut self, op: &Value) -> Result<Value> {
        match text(op, "op")? {
            "import" => self.import(op),
            "retire" => self.set_status(text(op, "key")?, "retired"),
            "revoke" => self.set_status(text(op, "key")?, "revoked"),
            "reactivate" => self.set_status(text(op, "key")?, "active"),
            "rotate_signing_key" => self.rotate_signing_key(op),
            "set_preferred" => self.set_preferred(op),
            "set_metadata" => {
                let id = text(op, "key")?;
                self.key(id)?;
                self.edit_metadata(id, op, |meta, name, value| {
                    if value.is_null() {
                        meta.remove(name);
                    } else {
                        meta.insert(name.into(), value.clone());
                    }
                })?;
                Ok(json!({}))
            }
            "delete_private" => self.delete_private(op),
            "extend_expiration" => self.extend_expiration(op),
            "reissue_self_signed" => {
                let userid = text(op, "userid")?;
                self.rewrite_bundle(op, |b| scomm_smime_cms::reissue_self_signed(b, userid))
            }
            "add_mldsa_certificates" => {
                let email = text(op, "email")?;
                self.rewrite_bundle(op, |b| scomm_smime_cms::add_mldsa_certificates(b, email))
            }
            "remove_entries" => {
                let spkis = opt_texts(op, "spkis")?.unwrap_or_default();
                let spkis: Vec<String> = spkis.into_iter().map(str::to_string).collect();
                self.rewrite_bundle(op, |b| {
                    scomm_smime_cms::remove_entries(b, &spkis).map(Some)
                })
            }
            "set_device_name" => {
                let (slot, name) = (self.device, text(op, "name")?);
                extensions::edit(&mut self.payload, DEVICES, |devices| {
                    if let Some(device) = devices.get_mut(slot) {
                        device["name"] = name.into();
                    }
                });
                Ok(json!({}))
            }
            "merge_backup" => self.merge_backup(op),
            "store_pending_csr" => self.store_pending_csr(op),
            "remove_pending_csr" => {
                let id = format!("{CSR_PREFIX}{}", text(op, "id")?);
                self.remove_secret(&id);
                Ok(json!({}))
            }
            _ => Err(VaultError::argument("op")),
        }
    }

    fn key(&self, id: &str) -> Result<&KeyRecord> {
        get_key(&self.payload, id).ok_or(VaultError::KeyNotFound)
    }

    /// Adds a staged key. One already here keeps its private key and status;
    /// it gets what it lacks. `replace` takes the new private key when it
    /// covers everything the old one does. An S/MIME key also gets the
    /// certificates it lacks, and signs with the renewed one.
    ///
    /// A key the user deleted comes back only with `restore_deleted`, and
    /// then retired: it opens old mail.
    fn import(&mut self, op: &Value) -> Result<Value> {
        let staged_id = text(op, "staged")?;
        let staged = stage::key(staged_id)?;
        self.staged.push(staged_id.into());
        let family = staged.family;
        let invalid = || VaultError::argument("public_key");
        let private = staged.with_private(|p| SecretBytes::from(p.to_vec()));
        let public = match family {
            Family::OpenPgp => private.to_vec(),
            Family::Smime => {
                let spki = bytes(op, "public_key")?;
                if !scomm_smime_cms::holds_private_key(&private, &spki)? {
                    return Err(invalid());
                }
                spki
            }
        };
        let canonical = match family {
            Family::OpenPgp => canonical_openpgp_public_key(&public, Some(&private))?,
            Family::Smime => public.clone(),
        };
        let (id, _) = key_ids(&canonical)?;
        let known = self.key(&id).ok().map(|k| (k.status.clone(), k.family.clone()));
        let created = known.is_none();
        let deleted = self.payload.tombstones.iter().any(|t| t.absolute_key_id == id);
        if deleted && !flag(op, "restore_deleted", false)? {
            return Err(VaultError::KeyDeleted);
        }
        if let Some((_, known_family)) = known {
            if known_family != family.name() {
                return Err(invalid());
            }
            self.complete(&id, &staged, &private, flag(op, "replace", false)?)?;
            // One certificate can both sign and decrypt; the application
            // imports it once for each.
            add_purposes(&mut self.payload, &id, &purposes(op)?)?;
        } else {
            self.add(op, family, &public, &private)?;
            self.set_passphrase(&id, &staged);
        }
        // Fills in what the key's metadata lacks; nothing is overwritten.
        self.edit_metadata(&id, op, |meta, name, value| {
            meta.entry(name).or_insert_with(|| value.clone());
        })?;
        if deleted {
            self.restore_as_retired(&id)?;
        } else if flag(op, "reactivate", false)? && self.key(&id)?.status == "retired" {
            self.set_status(&id, "active")?;
        }
        let prefer_as = opt_texts(op, "prefer_as")?.unwrap_or_default();
        if self.key(&id)?.status == "active" {
            for purpose in prefer_as {
                set_preferred_key(&mut self.payload, family.name(), purpose, &id)?;
            }
        }
        Ok(json!({"key": id, "created": created, "restored": deleted}))
    }

    /// The private key of `id` is back: ends its deletion.
    fn restore_as_retired(&mut self, id: &str) -> Result<()> {
        self.payload.tombstones.retain(|t| t.absolute_key_id != id);
        if self.key(id)?.status == "active" {
            self.set_status(id, "retired")?;
        }
        Ok(())
    }

    fn add(&mut self, op: &Value, family: Family, public: &[u8], private: &[u8]) -> Result<()> {
        let purpose = purposes(op)?;
        let status = opt_text(op, "status")?.unwrap_or("active");
        if !matches!(status, "active" | "retired" | "revoked") {
            return Err(VaultError::argument("status"));
        }
        let created_at = opt_text(op, "created_at")?.unwrap_or(&self.now).to_string();
        let key = NewKey {
            family: family.name(),
            encoding: family.encoding(),
            algorithm: text(op, "algorithm")?,
            algorithm_suite: opt_text(op, "algorithm_suite")?,
            purpose: &purpose,
            private_key: private,
            public_key: public,
        };
        let id = import_key(&mut self.payload, &key, &created_at)?;
        get_key_mut(&mut self.payload, &id)?.status = status.into();
        Ok(())
    }

    fn complete(
        &mut self,
        id: &str,
        staged: &KeyMaterial,
        private: &[u8],
        replace: bool,
    ) -> Result<()> {
        let Some(current) = self.private_of(id)? else {
            self.set_private(id, private)?;
            self.set_passphrase(id, staged);
            return Ok(());
        };
        let covers = match staged.family {
            Family::Smime => scomm_smime_cms::covers_private_keys(private, &current)?,
            Family::OpenPgp => {
                let held = scomm_openpgp_sequoia::secret_fingerprints(private)?;
                scomm_openpgp_sequoia::secret_fingerprints(&current)?
                    .iter()
                    .all(|fingerprint| held.contains(fingerprint))
            }
        };
        if staged.family == Family::Smime {
            // A renewed certificate comes with the key the vault has.
            let (kept, other, prefer_other) = match replace && covers {
                true => (private, &current[..], false),
                false => (&current[..], private, true),
            };
            let joined = scomm_smime_cms::join_certificates(kept, other, prefer_other)?
                .map(SecretBytes::from);
            return self.set_private(id, joined.as_deref().unwrap_or(kept));
        }
        if replace && covers {
            self.set_private(id, private)?;
            self.set_passphrase(id, staged);
            return Ok(());
        }
        self.join_openpgp(id, &current, private)?;
        // A vault an earlier version made has locked OpenPGP keys without
        // their passphrase.
        if !self.opens(&current, self.passphrase_of(id))? {
            if staged.passphrase().is_some() && self.opens(&current, staged.passphrase())? {
                self.set_passphrase(id, staged);
            } else if covers {
                self.set_private(id, private)?;
                self.set_passphrase(id, staged);
            }
        }
        Ok(())
    }

    /// Adds what the certificate in `other` says that `current`, the stored
    /// one, does not: a later expiry, another address, a revocation.
    fn join_openpgp(&mut self, id: &str, current: &[u8], other: &[u8]) -> Result<()> {
        if let Some(joined) = scomm_openpgp_sequoia::join_certificates(current, other)? {
            self.set_private(id, &SecretBytes::from(joined.private_key))?;
            if joined.revoked {
                self.set_status(id, "revoked")?;
            }
        }
        Ok(())
    }

    /// Certificates `other` has for the keys here.
    fn join_certificates_of(&mut self, other: &VaultPayload) -> Result<()> {
        for theirs in &other.keys {
            let id = &theirs.absolute_key_id;
            let Some(private) = &theirs.private_key else {
                continue;
            };
            let Some(ours) = self.private_of(id)? else {
                continue;
            };
            let theirs = b64::decode(private.reveal())
                .map(SecretBytes::from)
                .map_err(|_| VaultError::Internal("private key encoding".into()))?;
            if self.key(id)?.family == Family::OpenPgp.name() {
                self.join_openpgp(id, &ours, &theirs)?;
                continue;
            }
            if let Some(joined) = scomm_smime_cms::join_certificates(&ours, &theirs, false)? {
                self.set_private(id, &SecretBytes::from(joined))?;
            }
        }
        Ok(())
    }

    fn opens(&self, private: &[u8], passphrase: Option<SecretBytes>) -> Result<bool> {
        let passphrase = passphrase.map(|p| p.to_vec());
        let key = KeyMaterial::new(Family::OpenPgp, private.to_vec(), passphrase)?;
        Ok(key.open().is_ok())
    }

    fn private_of(&self, id: &str) -> Result<Option<SecretBytes>> {
        let private = self.key(id)?.private_key.as_ref();
        private
            .map(|p| b64::decode(p.reveal()).map(SecretBytes::from))
            .transpose()
            .map_err(|_| VaultError::Internal("private key encoding".into()))
    }

    fn set_private(&mut self, id: &str, private: &[u8]) -> Result<()> {
        get_key_mut(&mut self.payload, id)?.private_key = Some(b64::encode(private).into());
        Ok(())
    }

    fn passphrase_of(&self, id: &str) -> Option<SecretBytes> {
        let secrets = extensions::map(&self.payload, KEY_SECRETS)?;
        let text = secrets.get(id)?.get("passphrase")?.as_str()?;
        b64::decode(text).ok().map(SecretBytes::from)
    }

    fn set_passphrase(&mut self, id: &str, staged: &KeyMaterial) {
        match staged.passphrase() {
            Some(passphrase) => {
                let entry = json!({"passphrase": b64::encode(&passphrase)});
                self.set_secret(id, entry);
            }
            None => self.remove_secret(id),
        }
    }

    fn set_secret(&mut self, id: &str, entry: Value) {
        extensions::edit(&mut self.payload, KEY_SECRETS, |secrets| {
            secrets.insert(id.into(), entry).map(SecretJson);
        });
    }

    fn remove_secret(&mut self, id: &str) {
        extensions::edit(&mut self.payload, KEY_SECRETS, |secrets| {
            secrets.remove(id).map(SecretJson);
        });
    }

    /// Calls `edit` with the key's metadata for each field of `meta` in `op`.
    fn edit_metadata(
        &mut self,
        id: &str,
        op: &Value,
        edit: impl Fn(&mut Map<String, Value>, &str, &Value),
    ) -> Result<()> {
        let new = match op.get("meta") {
            None | Some(Value::Null) => return Ok(()),
            Some(meta) => meta
                .as_object()
                .ok_or_else(|| VaultError::argument("meta"))?,
        };
        extensions::edit(&mut self.payload, &extensions::key_metadata_id(id), |all| {
            let meta = all
                .entry(id)
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(meta) = meta.as_object_mut() {
                for (name, value) in new {
                    edit(meta, name, value);
                }
            }
        });
        Ok(())
    }

    fn set_status(&mut self, id: &str, status: &str) -> Result<Value> {
        let current = self.key(id)?.status.clone();
        if extensions::is_final(&current) {
            if status == "active" {
                return Err(VaultError::KeyRevoked);
            }
            // Retired, it could become active again.
            if status_severity(status) <= status_severity(&current) {
                return Ok(json!({}));
            }
        }
        if current != status {
            get_key_mut(&mut self.payload, id)?.status = status.into();
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64);
            extensions::stamp_status(&mut self.payload, id, self.device, now_ms);
        }
        Ok(json!({}))
    }

    fn rotate_signing_key(&mut self, op: &Value) -> Result<Value> {
        let id = text(op, "key")?;
        if self.key(id)?.status == "active" {
            self.set_status(id, "retired")?;
        }
        let (family, next) = (text(op, "family")?, text(op, "new_preferred")?);
        set_preferred_key(&mut self.payload, family, "sign", next)?;
        Ok(json!({}))
    }

    /// `key` null clears the preference.
    fn set_preferred(&mut self, op: &Value) -> Result<Value> {
        let (family, purpose) = (text(op, "family")?, text(op, "purpose")?);
        match opt_text(op, "key")? {
            Some(id) => set_preferred_key(&mut self.payload, family, purpose, id)?,
            None => {
                let purposes = self.payload.preferred_keys.get_mut(family);
                if let Some(purposes) = purposes.and_then(Value::as_object_mut) {
                    purposes.remove(purpose);
                    if purposes.is_empty() {
                        self.payload.preferred_keys.remove(family);
                    }
                }
            }
        }
        Ok(json!({}))
    }

    fn delete_private(&mut self, op: &Value) -> Result<Value> {
        let id = text(op, "key")?;
        let reason = opt_text(op, "reason")?.unwrap_or("user-requested");
        if self.key(id)?.private_key.is_some() {
            delete_private_key(&mut self.payload, id, reason, &self.now)?;
        }
        self.remove_secret(id);
        Ok(json!({}))
    }

    /// Makes an OpenPGP key valid until `expires_at`, in Unix seconds, or
    /// without end for null. Its status stays.
    fn extend_expiration(&mut self, op: &Value) -> Result<Value> {
        let id = text(op, "key")?;
        let key = self.key(id)?;
        if key.family != Family::OpenPgp.name() {
            return Err(VaultError::argument("not an OpenPGP key"));
        }
        if matches!(key.status.as_str(), "revoked" | "compromised") {
            return Err(VaultError::KeyRevoked);
        }
        let expires = match op.get("expires_at") {
            Some(Value::Null) => None,
            Some(at) => Some(
                at.as_u64()
                    .and_then(|at| UNIX_EPOCH.checked_add(Duration::from_secs(at)))
                    .ok_or_else(|| VaultError::argument("expires_at"))?,
            ),
            None => return Err(VaultError::argument("expires_at")),
        };
        let old = self.private_of(id)?.ok_or(VaultError::KeyNotFound)?;
        let passphrase = self.passphrase_of(id).map(|p| p.to_vec());
        let opened = KeyMaterial::new(Family::OpenPgp, old.to_vec(), passphrase)?.open()?;
        let new = SecretBytes::from(opened.extend_expiration(&old, expires)?);
        self.set_private(id, &new)?;
        Ok(json!({}))
    }

    /// Changes an S/MIME key bundle, in every record that holds it: signing
    /// and encryption are two records of one bundle.
    fn rewrite_bundle(
        &mut self,
        op: &Value,
        rewrite: impl FnOnce(&[u8]) -> scomm_smime_core::Result<Option<Vec<u8>>>,
    ) -> Result<Value> {
        let id = text(op, "key")?;
        if self.key(id)?.family != Family::Smime.name() {
            return Err(VaultError::argument("not an S/MIME key"));
        }
        let old = self.private_of(id)?.ok_or(VaultError::KeyNotFound)?;
        let new = rewrite(&old)?.map(SecretBytes::from);
        // Also without a change: the caller may have missed the last one.
        let public = scomm_smime_core::SmimeProvider::export_public_key(
            &scomm_smime_cms::CmsSmime::new(),
            new.as_deref().unwrap_or(&old),
        )?;
        let public = String::from_utf8(public)
            .map_err(|_| VaultError::Internal("public key is not text".into()))?;
        let changed = new.is_some();
        if let Some(new) = new {
            let old = b64::encode(&old);
            for key in &mut self.payload.keys {
                if key.private_key.as_ref().is_some_and(|p| p.reveal() == old) {
                    key.private_key = Some(b64::encode(&new).into());
                }
            }
            scomm_prims::wipe(&mut old.into_bytes());
        }
        Ok(json!({"changed": changed, "public_key": public}))
    }

    fn store_pending_csr(&mut self, op: &Value) -> Result<Value> {
        let staged_id = text(op, "staged")?;
        let staged = stage::get(staged_id)?;
        let Staged::SmimeKey { pkcs8, .. } = &*staged else {
            return Err(VaultError::KeyNotFound);
        };
        self.staged.push(staged_id.into());
        let entry = json!({"pkcs8": pkcs8.map(|key| b64::encode(key))});
        self.set_secret(&format!("{CSR_PREFIX}{}", text(op, "id")?), entry);
        Ok(json!({}))
    }

    /// Adds what a backup has and this vault lacks. Where both hold a key,
    /// this vault wins, except that a revoked key stays revoked.
    ///
    /// Keys the user deleted here stay deleted and are named in `deleted`;
    /// with `restore_deleted` they come back retired. The backup's default
    /// keys count only in a vault without keys, or with `take_defaults`.
    fn merge_backup(&mut self, op: &Value) -> Result<Value> {
        let staged_id = text(op, "staged")?;
        let mut backup = stage::backup(staged_id)?;
        self.staged.push(staged_id.into());
        if backup.identity.identity_id != self.payload.identity.identity_id {
            return Err(VaultError::IdentityMismatch);
        }
        let deleted: Vec<String> = self
            .payload
            .tombstones
            .iter()
            .map(|t| t.absolute_key_id.clone())
            .filter(|id| get_key(&backup, id).is_some_and(|k| k.private_key.is_some()))
            .collect();
        let restored: Vec<_> = match flag(op, "restore_deleted", false)? {
            true => deleted.iter().map(|id| private_parts(&backup, id)).collect(),
            false => Vec::new(),
        };
        let mut current = self.payload.clone();
        if flag(op, "take_defaults", false)? {
            for (family, purposes) in backup.preferred_keys.iter() {
                let chosen = current.preferred_keys.get_mut(family);
                if let Some(chosen) = chosen.and_then(Value::as_object_mut) {
                    chosen.retain(|purpose, _| purposes.get(purpose).is_none());
                }
            }
        } else if !current.keys.is_empty() {
            backup.preferred_keys.clear();
        }
        let mut incoming = keep_current(&current, backup);
        let statuses = extensions::resolve_statuses(&current, &incoming);
        let shared: BTreeSet<String> = [&current, &incoming]
            .into_iter()
            .flat_map(|p| &p.extensions)
            .map(|e| e.id.clone())
            .filter(|id| extensions::is_app_extension(id) && id != STATUS_CLOCK)
            .collect();
        for id in shared {
            let mut all = extensions::map(&current, &id).cloned().unwrap_or_default();
            all.extend(extensions::map(&incoming, &id).cloned().unwrap_or_default());
            extensions::set(&mut current, &id, all.clone());
            extensions::set(&mut incoming, &id, all);
        }
        extensions::apply_resolution(&mut current, &statuses);
        extensions::apply_resolution(&mut incoming, &statuses);
        let merged = merge_payloads(&current, &incoming, &[], &[], 1, 1)?;
        self.payload = merged.payload;
        self.join_certificates_of(&incoming)?;
        for key in &incoming.keys {
            let purposes: Vec<&str> = key.purpose.iter().map(String::as_str).collect();
            if get_key(&self.payload, &key.absolute_key_id).is_some() {
                add_purposes(&mut self.payload, &key.absolute_key_id, &purposes)?;
            }
        }
        for (id, private, secret) in restored {
            get_key_mut(&mut self.payload, &id)?.private_key = private;
            if let Some(mut secret) = secret {
                self.set_secret(&id, std::mem::take(&mut secret.0));
            }
            self.restore_as_retired(&id)?;
        }
        let conflicts: Vec<Value> = merged
            .conflicts
            .iter()
            .map(|c| json!({"code": c.code, "message": c.message}))
            .collect();
        Ok(json!({"conflicts": conflicts, "deleted": deleted}))
    }
}

/// What an imported key is for. `key_agreement` is the application's word;
/// the container knows only `encrypt`, which always comes with it.
fn purposes(op: &Value) -> Result<Vec<&str>> {
    let mut all = opt_texts(op, "purpose")?.unwrap_or_default();
    all.retain(|p| *p != "key_agreement");
    Ok(all)
}

fn add_purposes(payload: &mut VaultPayload, id: &str, purposes: &[&str]) -> Result<()> {
    let key = get_key_mut(payload, id)?;
    for purpose in purposes {
        if !key.purpose.iter().any(|p| p == purpose) {
            key.purpose.push(purpose.to_string());
        }
    }
    Ok(())
}

type PrivateParts = (String, Option<SecretString>, Option<SecretJson>);

fn private_parts(payload: &VaultPayload, id: &str) -> PrivateParts {
    let private = get_key(payload, id).and_then(|k| k.private_key.clone());
    let secret = extensions::map(payload, KEY_SECRETS).and_then(|s| s.get(id));
    (id.into(), private, secret.cloned().map(SecretJson))
}

/// `incoming` without what must not change `current` in a merge.
fn keep_current(current: &VaultPayload, mut incoming: VaultPayload) -> VaultPayload {
    let deleted: BTreeSet<&str> = current
        .tombstones
        .iter()
        .map(|t| t.absolute_key_id.as_str())
        .collect();
    incoming.msk = current.msk.clone();
    for key in &mut incoming.keys {
        if deleted.contains(key.absolute_key_id.as_str()) {
            key.private_key = None;
        }
    }
    incoming
        .tombstones
        .retain(|t| get_key(current, &t.absolute_key_id).is_none());
    for (family, purposes) in &mut incoming.preferred_keys {
        let chosen = current.preferred_keys.get(family);
        if let Some(purposes) = purposes.as_object_mut() {
            purposes.retain(|p, _| chosen.and_then(|c| c.get(p)).is_none());
        }
    }
    incoming
        .preferred_keys
        .retain(|_, p| p.as_object().is_some_and(|p| !p.is_empty()));
    let ids: Vec<String> = incoming.extensions.iter().map(|e| e.id.clone()).collect();
    for id in ids {
        if id == DEVICES {
            extensions::set(&mut incoming, &id, Map::new());
        } else if extensions::is_app_extension(&id) && id != STATUS_CLOCK {
            let held = extensions::map(current, &id);
            extensions::edit(&mut incoming, &id, |data| {
                data.retain(|entry, _| {
                    let has_own_secret = id == KEY_SECRETS
                        && (deleted.contains(entry.as_str())
                            || get_key(current, entry).is_some_and(|k| k.private_key.is_some()));
                    !has_own_secret && held.map_or(true, |held| !held.contains_key(entry))
                });
            });
        }
    }
    incoming
}

pub(crate) fn pending_csr_ids(secrets: &Map<String, Value>) -> Vec<String> {
    secrets
        .keys()
        .filter_map(|id| id.strip_prefix(CSR_PREFIX))
        .map(str::to_string)
        .collect()
}

pub(crate) fn pending_csr_key(payload: &VaultPayload, id: &str) -> Option<SecretBytes> {
    let secrets = extensions::map(payload, KEY_SECRETS)?;
    let entry = secrets.get(&format!("{CSR_PREFIX}{id}"))?;
    let key = b64::decode(entry.get("pkcs8")?.as_str()?).ok()?;
    Some(key.into())
}
