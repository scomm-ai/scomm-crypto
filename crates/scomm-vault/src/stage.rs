//! Secrets that are not in a vault yet: generated keys, keys from a file the
//! user chose, an opened backup. They wait here, encrypted in memory, while
//! the application shows the user what was found; only the public half goes
//! back. [crate::change] moves them into a vault by their id.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use scomm_openpgp_core::{ArmorKind, GenerateKeyOptions, KeyProfile, OpenPgpProvider};
use scomm_openpgp_sequoia::{refuse_removed_algorithms, SequoiaOpenPgp};
use scomm_smime_cms::{create_csr, csr_key_spki, import, CmsSmime, CsrRequest};
use scomm_smime_core as smime;
use scomm_smime_core::SmimeProvider;
use sequoia_openpgp::crypto::mem::Encrypted;
use serde_json::{json, Value};

use crate::change::pending_csr_key;
use crate::ckvf::b64;
use crate::ckvf::crypto::random_bytes;
use crate::ckvf::limits::{ParserLimits, DEFAULT_LIMITS};
use crate::ckvf::secret::{SecretBytes, SecretJson, SecretString};
use crate::ckvf::types::VaultPayload;
use crate::ckvf::validate::parse_json_limited;
use crate::ckvf::vault::{open_vault_with, unwrap_password_slot, PASSWORD_METHOD};
use crate::error::{Result, VaultError};
use crate::package;
use crate::request::{flag, opt_text, opt_texts, text};
use crate::session::{lock, protect, public_view, Family, KeyMaterial, Session};

const MAX_ITEMS: usize = 256;
const KEEP_FOR: Duration = Duration::from_secs(30 * 60);

/// What a password-protected backup may cost to open. The file is untrusted.
const BACKUP_LIMITS: ParserLimits = ParserLimits {
    max_argon2_time: package::MAX_ITERATIONS,
    max_argon2_memory_kib: package::MAX_MEMORY_KIB,
    max_argon2_parallelism: package::MAX_PARALLELISM,
    ..DEFAULT_LIMITS
};

pub(crate) enum Staged {
    Key(Arc<KeyMaterial>),
    /// A key with its certificate, or of a certificate request. PKCS#8 DER.
    SmimeKey {
        pkcs8: Encrypted,
        cert_pem: String,
        spki_b64: String,
    },
    /// A whole vault payload as JSON.
    Backup(Encrypted),
}

struct Item {
    staged: Arc<Staged>,
    since: Instant,
}

static ITEMS: Mutex<Option<HashMap<String, Item>>> = Mutex::new(None);

fn add(staged: Staged) -> Result<String> {
    let mut items = lock(&ITEMS);
    let items = items.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    items.retain(|_, item| now.duration_since(item.since) < KEEP_FOR);
    if items.len() >= MAX_ITEMS {
        return Err(VaultError::argument("too many keys are waiting"));
    }
    let id = b64::encode(&random_bytes(16));
    items.insert(
        id.clone(),
        Item {
            staged: Arc::new(staged),
            since: now,
        },
    );
    Ok(id)
}

pub(crate) fn get(id: &str) -> Result<Arc<Staged>> {
    lock(&ITEMS)
        .as_ref()
        .and_then(|items| items.get(id))
        .map(|item| Arc::clone(&item.staged))
        .ok_or(VaultError::KeyNotFound)
}

pub(crate) fn key(id: &str) -> Result<Arc<KeyMaterial>> {
    match &*get(id)? {
        Staged::Key(key) => Ok(Arc::clone(key)),
        _ => Err(VaultError::KeyNotFound),
    }
}

pub(crate) fn backup(id: &str) -> Result<VaultPayload> {
    let Staged::Backup(payload) = &*get(id)? else {
        return Err(VaultError::KeyNotFound);
    };
    let json = payload.map(|p| serde_json::from_slice(p).map(SecretJson));
    json.ok()
        .and_then(|json| VaultPayload::from_json(&json.0))
        .ok_or_else(|| VaultError::Internal("staged backup".into()))
}

pub(crate) fn discard<S: AsRef<str>>(ids: &[S]) {
    if let Some(items) = lock(&ITEMS).as_mut() {
        for id in ids {
            items.remove(id.as_ref());
        }
    }
}

pub(crate) fn clear() {
    *lock(&ITEMS) = None;
}

/// `data` is the user's file, `secret` its password or a new passphrase.
pub fn stage(
    session: Option<&Session>,
    request: &Value,
    data: &[u8],
    secret: &[u8],
) -> Result<Value> {
    match text(request, "kind")? {
        "openpgp_generate" => openpgp_generate(request, secret),
        "openpgp_import" => openpgp_import(request, data, secret),
        "smime_generate" => smime_generate(request),
        "smime_import" => smime_import(session, request, data, secret),
        "smime_bundle" => smime_bundle(request, data),
        "smime_csr" => smime_csr(request),
        "smime_csr_key" => smime_csr_key(data),
        "key_package" => key_package(data, secret),
        "backup" => open_backup(data, secret),
        "discard" => {
            discard(&opt_texts(request, "staged")?.unwrap_or_default());
            Ok(json!({}))
        }
        _ => Err(VaultError::argument("kind")),
    }
}

fn utf8(secret: &[u8]) -> Result<&str> {
    std::str::from_utf8(secret).map_err(|_| VaultError::argument("password is not UTF-8"))
}

/// A field of `profiles`, by position as in the C ABI's profile numbers.
fn profile<T: Copy>(request: &Value, profiles: &[T]) -> Result<T> {
    request
        .get("profile")
        .and_then(Value::as_u64)
        .and_then(|n| profiles.get(n as usize).copied())
        .ok_or_else(|| VaultError::argument("profile"))
}

fn validity_years(request: &Value) -> Result<Option<u32>> {
    match request.get("validity_years") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|years| u32::try_from(years).ok())
            .map(|years| (years != 0).then_some(years))
            .ok_or_else(|| VaultError::argument("validity_years")),
    }
}

fn add_key(family: Family, private: Vec<u8>, passphrase: Option<Vec<u8>>) -> Result<String> {
    let material = KeyMaterial::new(family, private, passphrase)?;
    add(Staged::Key(Arc::new(material)))
}

/// An OpenPGP certificate as the application stores and publishes it.
fn openpgp_public(public: &[u8]) -> Result<String> {
    public_text(SequoiaOpenPgp::new().armor(ArmorKind::PublicKey, public)?)
}

/// The packets of a key file. The vault holds no armored keys.
fn openpgp_binary(file: &[u8]) -> Result<Vec<u8>> {
    let is_packet = file.first().is_some_and(|b| b & 0x80 != 0);
    if is_packet {
        return Ok(file.to_vec());
    }
    Ok(SequoiaOpenPgp::new().dearmor(file)?)
}

/// The whole public key that goes with a private one, as others need it.
pub(crate) fn public_key_of(family: Family, private: &[u8]) -> Result<String> {
    match family {
        Family::OpenPgp => openpgp_public(&SequoiaOpenPgp::new().export_public_key(private)?),
        Family::Smime => public_text(CmsSmime::new().export_public_key(private)?),
    }
}

fn public_text(public: Vec<u8>) -> Result<String> {
    String::from_utf8(public).map_err(|_| VaultError::Internal("public key is not text".into()))
}

fn openpgp_generate(request: &Value, passphrase: &[u8]) -> Result<Value> {
    const PROFILES: [KeyProfile; 10] = [
        KeyProfile::ClassicalCv25519,
        KeyProfile::Rfc9980MlDsa65,
        KeyProfile::Rfc9580Cv25519,
        KeyProfile::ClassicalP256,
        KeyProfile::ClassicalP384,
        KeyProfile::ClassicalP521,
        KeyProfile::Rfc9580P256,
        KeyProfile::Rfc9580P384,
        KeyProfile::Rfc9580P521,
        KeyProfile::Rfc9980MlDsa87,
    ];
    let mut generated = SequoiaOpenPgp::new().generate_key(&GenerateKeyOptions {
        userid: text(request, "userid")?.into(),
        passphrase: (!passphrase.is_empty())
            .then(|| utf8(passphrase).map(str::to_string))
            .transpose()?,
        profile: profile(request, &PROFILES)?,
        validity_years: validity_years(request)?,
        sign: flag(request, "sign", true)?,
        encrypt: flag(request, "encrypt", true)?,
    })?;
    let secret = std::mem::take(&mut generated.secret);
    let passphrase = (!passphrase.is_empty()).then(|| passphrase.to_vec());
    Ok(json!({
        "staged": add_key(Family::OpenPgp, secret, passphrase)?,
        "public_key": openpgp_public(&generated.public)?,
    }))
}

/// A locked key without its passphrase is not staged; the answer says so.
/// `allow_removed` is for a key the user already has in the app: it must not
/// be lost on its way into the vault because it is old.
fn openpgp_import(request: &Value, data: &[u8], passphrase: &[u8]) -> Result<Value> {
    if !flag(request, "allow_removed", false)? {
        refuse_removed_algorithms(data)?;
    }
    let info = SequoiaOpenPgp::new().inspect_key(data)?;
    if !info.has_secret {
        return Err(VaultError::argument("no private key"));
    }
    let locked = info.secret_encrypted;
    let passphrase = (locked && !passphrase.is_empty()).then(|| passphrase.to_vec());
    let public_key = openpgp_public(&SequoiaOpenPgp::new().export_public_key(data)?)?;
    let material = KeyMaterial::new(Family::OpenPgp, openpgp_binary(data)?, passphrase)?;
    match material.open() {
        Ok(_) => Ok(json!({
            "staged": add(Staged::Key(Arc::new(material)))?,
            "public_key": public_key,
            "locked": locked,
        })),
        Err(VaultError::PassphraseRequired) => Ok(json!({
            "needs_passphrase": true,
            "public_key": public_key,
        })),
        Err(e) => Err(e),
    }
}

fn smime_generate(request: &Value) -> Result<Value> {
    const PROFILES: [smime::KeyProfile; 9] = [
        smime::KeyProfile::Classical,
        smime::KeyProfile::PqcCms,
        smime::KeyProfile::PqcEncryption,
        smime::KeyProfile::PqcSigning,
        smime::KeyProfile::ClassicalP256,
        smime::KeyProfile::ClassicalP384,
        smime::KeyProfile::ClassicalP521,
        smime::KeyProfile::PqcEncryptionHigh,
        smime::KeyProfile::PqcSigningHigh,
    ];
    let mut generated = CmsSmime::new().generate_key(&smime::GenerateKeyOptions {
        userid: text(request, "userid")?.into(),
        passphrase: None,
        profile: profile(request, &PROFILES)?,
        validity_years: validity_years(request)?,
        sign: flag(request, "sign", true)?,
        encrypt: flag(request, "encrypt", true)?,
    })?;
    let secret = std::mem::take(&mut generated.secret);
    Ok(json!({
        "staged": add_key(Family::Smime, secret, None)?,
        "public_key": public_text(generated.public)?,
    }))
}

fn std_b64(text: &str) -> Result<Vec<u8>> {
    b64::decode_standard(text).map_err(|_| VaultError::argument("base64"))
}

/// Splits `u32 count, (u32 length, bytes)…`, big endian.
fn framed(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let invalid = || VaultError::argument("files");
    let mut rest = data;
    let number = |rest: &mut &[u8]| -> Result<usize> {
        let (head, tail) = rest.split_first_chunk::<4>().ok_or_else(invalid)?;
        *rest = tail;
        Ok(u32::from_be_bytes(*head) as usize)
    };
    let count = number(&mut rest)?;
    if count == 0 || count > 100 {
        return Err(invalid());
    }
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        let len = number(&mut rest)?;
        let (file, tail) = rest.split_at_checked(len).ok_or_else(invalid)?;
        files.push(file.to_vec());
        rest = tail;
    }
    if rest.is_empty() {
        Ok(files)
    } else {
        Err(invalid())
    }
}

/// Files whose bytes may hold private keys.
struct Files(Vec<Vec<u8>>);

impl Drop for Files {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|f| scomm_prims::wipe(f));
    }
}

/// `pending_csr` names requests of this vault whose private keys may match a
/// certificate in the files.
fn smime_import(
    session: Option<&Session>,
    request: &Value,
    data: &[u8],
    password: &[u8],
) -> Result<Value> {
    let mut files = Files(framed(data)?);
    let pending = opt_texts(request, "pending_csr")?.unwrap_or_default();
    if !pending.is_empty() {
        let state = session.ok_or(VaultError::Locked)?.state();
        let payload = state.unlocked()?.payload;
        for id in pending {
            if let Some(pkcs8) = pending_csr_key(&payload, id) {
                files.0.push(package::private_key_pem(&pkcs8));
            }
        }
    }
    let mut result = import(&files.0, utf8(password)?)?;
    let mut certificates = Vec::new();
    for certificate in &mut result.certificates {
        let staged = match certificate.pkcs8_b64.take().map(SecretString::from) {
            Some(key) => Some(add(Staged::SmimeKey {
                pkcs8: protect(std_b64(key.reveal())?)?,
                cert_pem: certificate.cert_pem.clone(),
                spki_b64: certificate.spki_b64.clone(),
            })?),
            None => None,
        };
        certificates.push(json!({
            "cert_pem": certificate.cert_pem,
            "spki_b64": certificate.spki_b64,
            "is_ca": certificate.is_ca,
            "key_algorithm": certificate.key_algorithm,
            "staged": staged,
        }));
    }
    Ok(json!({
        "certificates": certificates,
        "unmatched_keys": result.unmatched_keys,
    }))
}

/// Joins staged keys into the bundle one identity uses, or takes a whole
/// secret bundle (`data`) an earlier version stored.
fn smime_bundle(request: &Value, data: &[u8]) -> Result<Value> {
    let bundle = if data.is_empty() {
        let entries = request
            .get("entries")
            .and_then(Value::as_array)
            .filter(|e| !e.is_empty())
            .ok_or_else(|| VaultError::argument("entries"))?;
        let mut bundle = SecretJson(json!({"v": 1, "entries": []}));
        for entry in entries {
            let staged = get(text(entry, "staged")?)?;
            let Staged::SmimeKey {
                pkcs8,
                cert_pem,
                spki_b64,
            } = &*staged
            else {
                return Err(VaultError::KeyNotFound);
            };
            let mut joined = json!({
                "alg": text(entry, "alg")?,
                "purpose": text(entry, "purpose")?,
                "cert_pem": cert_pem,
                "spki_b64": spki_b64,
                "pkcs8_b64": pkcs8.map(|key| b64::encode_standard(key)),
            });
            if let Some(chain) = opt_text(entry, "chain_pem")? {
                joined["chain_pem"] = chain.into();
            }
            let list = bundle.0["entries"].as_array_mut().expect("made above");
            list.push(joined);
        }
        SecretBytes::from(serde_json::to_vec(&bundle.0).unwrap_or_default())
    } else {
        SecretBytes::from(data.to_vec())
    };
    let info = CmsSmime::new().inspect_key(&bundle)?;
    if !info.identities.iter().any(|i| i.has_secret) {
        return Err(VaultError::argument("no private key"));
    }
    let public_key = public_text(CmsSmime::new().export_public_key(&bundle)?)?;
    Ok(json!({
        "staged": add_key(Family::Smime, bundle.to_vec(), None)?,
        "public_key": public_key,
    }))
}

fn smime_csr(request: &Value) -> Result<Value> {
    let wanted: CsrRequest = serde_json::from_value(request.clone())
        .map_err(|_| VaultError::argument("certificate request"))?;
    let mut made = create_csr(&wanted)?;
    let key = SecretString::from(std::mem::take(&mut made.pkcs8_b64));
    Ok(json!({
        "staged": add(Staged::SmimeKey {
            pkcs8: protect(std_b64(key.reveal())?)?,
            cert_pem: String::new(),
            spki_b64: made.spki_b64.clone(),
        })?,
        "csr_pem": made.csr_pem,
        "spki_b64": made.spki_b64,
        "spki_sha256": made.spki_sha256,
    }))
}

/// The private key (PKCS#8) of a request made before the vault held them.
fn smime_csr_key(pkcs8: &[u8]) -> Result<Value> {
    let spki_b64 = csr_key_spki(pkcs8)?;
    Ok(json!({
        "staged": add(Staged::SmimeKey {
            pkcs8: protect(pkcs8.to_vec())?,
            cert_pem: String::new(),
            spki_b64: spki_b64.clone(),
        })?,
        "spki_b64": spki_b64,
    }))
}

fn key_package(file: &[u8], password: &[u8]) -> Result<Value> {
    let opened = package::open(file, password)?;
    let family = opened.family;
    let public_key = public_key_of(family, &opened.private)?;
    let locked = family == Family::OpenPgp
        && SequoiaOpenPgp::new()
            .inspect_key(&opened.private)?
            .secret_encrypted;
    let private = match family {
        Family::OpenPgp => openpgp_binary(&opened.private)?,
        Family::Smime => opened.private.to_vec(),
    };
    Ok(json!({
        "staged": add_key(family, private, None)?,
        "family": family.name(),
        "fingerprint": opened.fingerprint,
        "locator": opened.locator,
        "status": opened.status,
        "public_key": public_key,
        "needs_passphrase": locked,
    }))
}

fn open_backup(file: &[u8], password: &[u8]) -> Result<Value> {
    let json = std::str::from_utf8(file).map_err(|_| VaultError::argument("backup"))?;
    let raw = parse_json_limited(json, BACKUP_LIMITS)?;
    let password = utf8(password)?;
    let opened = open_vault_with(&raw, Some(BACKUP_LIMITS), |container| {
        let slot = container
            .unlock_slots
            .iter()
            .find(|s| s.method == PASSWORD_METHOD)
            .ok_or_else(|| crate::ckvf::errors::CkvfError::msg("ERR_UNLOCK", "no password slot"))?;
        unwrap_password_slot(&container.vault_id, slot, password)
    })?;
    let payload = SecretJson(opened.payload.to_json());
    let bytes = serde_json::to_vec(&payload.0).map_err(|e| VaultError::Internal(e.to_string()))?;
    let mut answer = public_view(&opened.payload);
    answer["staged"] = add(Staged::Backup(protect(bytes)?))?.into();
    Ok(answer)
}
