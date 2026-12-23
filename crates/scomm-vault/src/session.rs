//! Open vaults. A session is a random number any thread or isolate can use;
//! the keys behind it stay encrypted in memory until an operation needs one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};

use scomm_openpgp_core::OpenPgpError;
use scomm_openpgp_sequoia::{decryption_key_ids, SecretCert};
use sequoia_openpgp::crypto::mem::{Encrypted, Protected};
use serde_json::{json, Value};

use crate::change;
use crate::ckvf::b64;
use crate::ckvf::crypto::random_bytes;
use crate::ckvf::limits::DEFAULT_LIMITS;
use crate::ckvf::secret::SecretBytes;
use crate::ckvf::slots::open_vault_with_device_kek;
use crate::ckvf::types::{UnlockedVault, VaultContainer, VaultPayload};
use crate::ckvf::validate::parse_json_limited;
use crate::ckvf::vault::decrypt_payload;
use crate::error::{Result, VaultError};
use crate::extensions::{self, DEVICES, KEY_SECRETS};
use crate::keystore::DeviceKey;
use crate::stage;

/// Parsed OpenPGP keys kept per session, and for how long after their last
/// use.
const MAX_PARSED: usize = 16;
const PARSED_FOR: Duration = Duration::from_secs(5 * 60);

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic is caught at the C ABI; the data is replaced whole, so it is
    // never half changed.
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Encrypts a secret under this process's random memory key.
pub(crate) fn protect(secret: Vec<u8>) -> Result<Encrypted> {
    Encrypted::new(Protected::from(secret)).map_err(|e| VaultError::Internal(e.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    OpenPgp,
    Smime,
}

impl Family {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "openpgp" => Ok(Self::OpenPgp),
            "smime" => Ok(Self::Smime),
            _ => Err(VaultError::argument("family")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::OpenPgp => "openpgp",
            Self::Smime => "smime",
        }
    }

    /// The container's name for how the private key is stored.
    pub(crate) fn encoding(self) -> &'static str {
        match self {
            Self::OpenPgp => "openpgp-tsk",
            Self::Smime => "pkcs8",
        }
    }
}

/// A private key: an OpenPGP secret certificate, or an S/MIME key bundle.
pub(crate) struct KeyMaterial {
    pub family: Family,
    private: Encrypted,
    passphrase: Option<Encrypted>,
    recipient_ids: OnceLock<Vec<Vec<u8>>>,
}

impl KeyMaterial {
    pub fn new(family: Family, private: Vec<u8>, passphrase: Option<Vec<u8>>) -> Result<Self> {
        Ok(Self {
            family,
            private: protect(private)?,
            passphrase: passphrase.map(protect).transpose()?,
            recipient_ids: OnceLock::new(),
        })
    }

    pub fn with_private<T>(&self, f: impl FnOnce(&[u8]) -> T) -> T {
        self.private.map(|private| f(private))
    }

    pub fn passphrase(&self) -> Option<SecretBytes> {
        let copy = |p: &Encrypted| p.map(|p| SecretBytes::from(p.to_vec()));
        self.passphrase.as_ref().map(copy)
    }

    /// Parses and unlocks an OpenPGP key.
    pub fn open(&self) -> Result<SecretCert> {
        let passphrase = self.passphrase();
        let text = passphrase
            .as_deref()
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| VaultError::argument("passphrase is not UTF-8"))?;
        self.with_private(|private| SecretCert::open(private, text))
            .map_err(|e| match (e, text) {
                (OpenPgpError::DecryptionFailed, None) => VaultError::PassphraseRequired,
                (OpenPgpError::DecryptionFailed, Some(_)) => VaultError::WrongPassword,
                (e, _) => e.into(),
            })
    }

    /// The key ids and fingerprints this OpenPGP key decrypts for.
    pub fn recipient_ids(&self) -> &[Vec<u8>] {
        self.recipient_ids
            .get_or_init(|| self.with_private(|p| decryption_key_ids(p).unwrap_or_default()))
    }
}

pub(crate) struct StoredKey {
    pub id: String,
    pub family: Family,
    pub purpose: Vec<String>,
    pub status: String,
    pub material: Option<Arc<KeyMaterial>>,
}

impl StoredKey {
    pub fn material(&self) -> Result<&Arc<KeyMaterial>> {
        self.material.as_ref().ok_or(VaultError::KeyNotFound)
    }

    pub fn may(&self, purpose: &str) -> bool {
        self.purpose.iter().any(|p| p == purpose)
    }

    pub fn is_revoked(&self) -> bool {
        matches!(self.status.as_str(), "revoked" | "compromised")
    }
}

/// One generation of an open vault.
pub(crate) struct State {
    pub container: VaultContainer,
    vek: Encrypted,
    pub keys: Vec<Arc<StoredKey>>,
    msk: Encrypted,
    pub msk_public: String,
}

impl State {
    pub fn new(vault: UnlockedVault) -> Result<Self> {
        let UnlockedVault {
            container,
            payload,
            vek,
        } = vault;
        let secrets = extensions::map(&payload, KEY_SECRETS);
        let mut keys = Vec::with_capacity(payload.keys.len());
        for record in &payload.keys {
            let family = Family::parse(&record.family)?;
            let passphrase = secrets
                .and_then(|s| s.get(&record.absolute_key_id))
                .and_then(|entry| entry.get("passphrase"))
                .and_then(Value::as_str)
                .map(|text| b64::decode(text).map_err(|_| VaultError::argument("passphrase")))
                .transpose()?;
            let material = match &record.private_key {
                Some(private) => {
                    let private = b64::decode(private.reveal())
                        .map_err(|_| VaultError::Internal("private key encoding".into()))?;
                    Some(Arc::new(KeyMaterial::new(family, private, passphrase)?))
                }
                None => None,
            };
            keys.push(Arc::new(StoredKey {
                id: record.absolute_key_id.clone(),
                family,
                purpose: record.purpose.clone(),
                status: record.status.clone(),
                material,
            }));
        }
        Ok(Self {
            vek: protect(vek.to_vec())?,
            msk: protect(payload.msk.current.seed()?.to_vec())?,
            msk_public: payload.msk.current.public_key.clone(),
            container,
            keys,
        })
    }

    /// The whole vault, decrypted again from the container.
    pub fn unlocked(&self) -> Result<UnlockedVault> {
        let vek = self.vek.map(|vek| SecretBytes::from(vek.to_vec()));
        let payload = decrypt_payload(&self.container, &vek, DEFAULT_LIMITS)?;
        Ok(UnlockedVault {
            container: self.container.clone(),
            payload,
            vek,
        })
    }

    pub fn key(&self, id: &str) -> Result<&Arc<StoredKey>> {
        self.keys
            .iter()
            .find(|k| k.id == id)
            .ok_or(VaultError::KeyNotFound)
    }

    pub fn with_msk<T>(&self, f: impl FnOnce(&[u8]) -> T) -> T {
        self.msk.map(|seed| f(seed))
    }
}

pub(crate) struct Pending {
    pub state: Arc<State>,
    pub staged: Vec<String>,
}

type Parsed = HashMap<String, (Arc<SecretCert>, Instant)>;

pub struct Session {
    pub(crate) device_key: DeviceKey,
    state: RwLock<Arc<State>>,
    pub(crate) pending: Mutex<Option<Pending>>,
    parsed: Mutex<Parsed>,
}

impl Session {
    pub(crate) fn state(&self) -> Arc<State> {
        Arc::clone(&self.state.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// The parsed form of an OpenPGP key, from the cache when it was used in
    /// the last minutes.
    pub(crate) fn cert(&self, key: &StoredKey) -> Result<Arc<SecretCert>> {
        let now = Instant::now();
        {
            let mut parsed = lock(&self.parsed);
            parsed.retain(|_, (_, used)| now.duration_since(*used) < PARSED_FOR);
            if let Some((cert, used)) = parsed.get_mut(&key.id) {
                *used = now;
                return Ok(Arc::clone(cert));
            }
        }
        let cert = Arc::new(key.material()?.open()?);
        let mut parsed = lock(&self.parsed);
        if parsed.len() >= MAX_PARSED {
            let oldest = parsed.iter().min_by_key(|(_, (_, used))| *used);
            if let Some(id) = oldest.map(|(id, _)| id.clone()) {
                parsed.remove(&id);
            }
        }
        parsed.insert(key.id.clone(), (Arc::clone(&cert), now));
        Ok(cert)
    }

    pub(crate) fn replace_state(&self, state: Arc<State>) {
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = state;
        lock(&self.parsed).clear();
    }

    /// What the vault holds, without any secret.
    pub fn list(&self) -> Result<Value> {
        let state = self.state();
        let payload = state.unlocked()?.payload;
        let mut listed = public_view(&payload);
        let container = &state.container;
        listed["vault"] = json!({
            "vault_id": container.vault_id,
            "generation": container.generation,
            "generation_hash": container.generation_hash,
            "slots": container.unlock_slots.iter().map(|s| json!({
                "slot_id": s.slot_id,
                "method": s.method,
                "created_at": s.created_at,
            })).collect::<Vec<_>>(),
        });
        listed["device_slot"] = self.device_key.slot.clone().into();
        Ok(listed)
    }
}

/// `payload` field by field, so a secret added later is left out until
/// someone lists it here.
pub(crate) fn public_view(payload: &VaultPayload) -> Value {
    let msk = &payload.msk.current;
    let secrets = extensions::map(payload, KEY_SECRETS);
    let keys: Vec<Value> = payload
        .keys
        .iter()
        .map(|k| {
            json!({
                "absolute_key_id": k.absolute_key_id,
                "short_key_id": k.short_key_id,
                "family": k.family,
                "algorithm": k.algorithm,
                "algorithm_suite": k.algorithm_suite,
                "encoding": k.encoding,
                "purpose": k.purpose,
                "public_key": k.public_key,
                "has_private": k.private_key.is_some(),
                "created_at": k.created_at,
                "status": k.status,
                "metadata": k.metadata,
            })
        })
        .collect();
    let extensions: Vec<Value> = payload
        .extensions
        .iter()
        .filter(|e| e.id != KEY_SECRETS)
        .map(|e| e.to_json())
        .collect();
    json!({
        "identity": payload.identity.to_json(),
        "msk": {
            "msk_id": msk.msk_id,
            "algorithm": msk.algorithm,
            "public_key": msk.public_key,
            "activated_at": msk.activated_at,
        },
        "keys": keys,
        "preferred_keys": payload.preferred_keys,
        "metadata": payload.metadata.to_json(),
        "tombstones": payload.tombstones.iter().map(|t| t.to_json()).collect::<Vec<_>>(),
        "extensions": extensions,
        "pending_csr": secrets.map(change::pending_csr_ids).unwrap_or_default(),
        "devices": extensions::map(payload, DEVICES).cloned().unwrap_or_default(),
    })
}

static SESSIONS: RwLock<Option<HashMap<u64, Arc<Session>>>> = RwLock::new(None);

pub fn session(id: u64) -> Result<Arc<Session>> {
    let sessions = SESSIONS.read().unwrap_or_else(|e| e.into_inner());
    sessions
        .as_ref()
        .and_then(|s| s.get(&id))
        .map(Arc::clone)
        .ok_or(VaultError::Locked)
}

pub(crate) fn parse_container_json(container: &str) -> Result<Value> {
    Ok(parse_json_limited(container, DEFAULT_LIMITS)?)
}

/// Opens a vault with this device's key and returns the session number.
pub fn open(container: &str, device_key: &str) -> Result<u64> {
    let device_key = DeviceKey::parse(device_key)?;
    let raw = parse_container_json(container)?;
    let kek = device_key.unprotect()?;
    let vault = open_vault_with_device_kek(&raw, &device_key.slot, &kek, None)?;
    let session = Arc::new(Session {
        device_key,
        state: RwLock::new(Arc::new(State::new(vault)?)),
        pending: Mutex::new(None),
        parsed: Mutex::new(HashMap::new()),
    });
    let mut sessions = SESSIONS.write().unwrap_or_else(|e| e.into_inner());
    let sessions = sessions.get_or_insert_with(HashMap::new);
    loop {
        let bytes: [u8; 8] = random_bytes(8).try_into().expect("8 bytes");
        // Fits a signed 64-bit number, as Dart's integers are.
        let id = u64::from_le_bytes(bytes) >> 1;
        if id != 0 && !sessions.contains_key(&id) {
            sessions.insert(id, session);
            return Ok(id);
        }
    }
}

/// Forgets a session, or with 0 every session and every staged secret.
/// Operations already running finish.
pub fn close(id: u64) {
    let mut sessions = SESSIONS.write().unwrap_or_else(|e| e.into_inner());
    if let Some(sessions) = sessions.as_mut() {
        if id == 0 {
            sessions.clear();
        } else {
            sessions.remove(&id);
        }
    }
    if id == 0 {
        stage::clear();
    }
}
