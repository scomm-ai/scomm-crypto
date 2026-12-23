//! Private keys for the user to keep, always encrypted under a password the
//! user chose, and the public key that goes with one of them.

use serde_json::{Map, Value};

use crate::ckvf::limits::RECOMMENDED_ARGON2ID;
use crate::ckvf::types::{UnlockedVault, VaultPayload};
use crate::ckvf::vault::{get_key, rotate_vek, serialize_container, wrap_password_slot};
use crate::error::{Result, VaultError};
use crate::extensions::{self, KEY_SECRETS};
use crate::package;
use crate::request::{opt_text, opt_texts, text};
use crate::session::{Family, Session};
use crate::stage::public_key_of;

const PKCS12_ITERATIONS: u32 = 600_000;

pub fn export(session: &Session, request: &Value, password: &[u8]) -> Result<Vec<u8>> {
    if text(request, "kind")? == "public" {
        let state = session.state();
        let key = state.key(text(request, "key")?)?;
        let public = key
            .material()?
            .with_private(|private| public_key_of(key.family, private))?;
        return Ok(public.into_bytes());
    }
    if password.is_empty() {
        return Err(VaultError::argument("password"));
    }
    let password_text =
        std::str::from_utf8(password).map_err(|_| VaultError::argument("password is not UTF-8"))?;
    let state = session.state();
    let kind = text(request, "kind")?;
    if kind == "backup" {
        let mut vault = state.unlocked()?;
        if let Some(keys) = opt_texts(request, "keys")? {
            keep_only(&mut vault.payload, &keys)?;
        }
        return backup(&vault, password_text);
    }
    let key = state.key(text(request, "key")?)?;
    let material = key.material()?;
    match (kind, key.family) {
        ("openpgp", Family::OpenPgp) => Ok(session.cert(key)?.export(password_text)?),
        ("pkcs12", Family::Smime) => {
            let pem = material
                .with_private(scomm_smime_cms::private_pem)?
                .map(crate::ckvf::secret::SecretBytes::from)
                .ok_or(VaultError::Unsupported("this key has no PKCS#12 form"))?;
            scomm_prims::pkcs12_create(&pem, password, PKCS12_ITERATIONS)
                .map_err(VaultError::Internal)
        }
        ("package", family) => {
            let name = |field| Ok::<_, VaultError>(opt_text(request, field)?.unwrap_or_default());
            let (fingerprint, locator) = (name("fingerprint")?, name("locator")?);
            let active = key.status == "active";
            let sealed = |private: &[u8]| {
                package::seal(family, private, fingerprint, locator, active, password)
            };
            // A package has no field for a passphrase, so a key that has one
            // could not be used after import.
            if material.passphrase().is_some() {
                return Err(VaultError::Unsupported("this key has its own passphrase"));
            }
            Ok(material.with_private(sealed)?.into_bytes())
        }
        _ => Err(VaultError::argument("kind")),
    }
}

/// The vault under a new key that only `password` opens.
fn backup(vault: &UnlockedVault, password: &str) -> Result<Vec<u8>> {
    let slots = Box::new(move |vault_id: &str, vek: &[u8]| {
        let slot = wrap_password_slot(vault_id, vek, password, RECOMMENDED_ARGON2ID, None)?;
        Ok(vec![slot])
    });
    let sealed = rotate_vek(vault, slots, None)?;
    Ok(serialize_container(&sealed.container)?.into_bytes())
}

fn keep_only(payload: &mut VaultPayload, ids: &[&str]) -> Result<()> {
    if ids.iter().any(|id| get_key(payload, id).is_none()) {
        return Err(VaultError::KeyNotFound);
    }
    let chosen = |id: &str| ids.contains(&id);
    payload.keys.retain(|k| chosen(&k.absolute_key_id));
    for purposes in payload.preferred_keys.values_mut() {
        if let Some(purposes) = purposes.as_object_mut() {
            purposes.retain(|_, id| id.as_str().is_some_and(chosen));
        }
    }
    payload
        .preferred_keys
        .retain(|_, p| p.as_object().is_some_and(|p| !p.is_empty()));
    let mut kept: Vec<(String, Map<String, Value>)> = Vec::new();
    for extension in &payload.extensions {
        let about_keys = extension.id == KEY_SECRETS || extensions::is_key_metadata(&extension.id);
        if let (true, Some(data)) = (about_keys, extension.data.as_object()) {
            let mut data = data.clone();
            data.retain(|id, _| chosen(id));
            kept.push((extension.id.clone(), data));
        }
    }
    payload.extensions.clear();
    for (id, data) in kept {
        extensions::set(payload, &id, data);
    }
    payload.tombstones.clear();
    payload.critical_extensions.clear();
    Ok(())
}
