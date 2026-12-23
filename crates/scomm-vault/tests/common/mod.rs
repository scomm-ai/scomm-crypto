//! Vaults with keys in them, kept in memory.
#![allow(dead_code)]

use std::sync::Arc;

use scomm_openpgp_core::{EncryptOptions, OpenPgpProvider};
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use scomm_smime_cms::CmsSmime;
use scomm_smime_core::SmimeProvider;
use scomm_vault::ckvf::b64;
use scomm_vault::ops::{self, Decrypted, Plaintext};
use scomm_vault::{change, keystore, session, stage, Result, Session, VaultError};
use serde_json::{json, Value};

pub const EMAIL: &str = "alice@example.com";
pub const PLAIN: &[u8] = b"Content-Type: text/plain\r\n\r\nHello from the vault\r\n";

pub struct Vault {
    pub id: u64,
    pub container: String,
    pub device_key: String,
}

impl Vault {
    pub fn new() -> Self {
        Self::with(json!({}))
    }

    pub fn with(extra: Value) -> Self {
        keystore::memory::enable();
        let mut request = json!({"email": EMAIL, "device_id": "d1", "device_name": "Laptop"});
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        let made = change::create(&request).unwrap();
        Self::open(made.container, made.device_key)
    }

    pub fn open(container: String, device_key: String) -> Self {
        let id = scomm_vault::open(&container, &device_key).unwrap();
        Self {
            id,
            container,
            device_key,
        }
    }

    pub fn session(&self) -> Arc<Session> {
        session(self.id).unwrap()
    }

    /// Stores the change as the application does: container first, then
    /// commit.
    pub fn apply(&mut self, ops: Value) -> Result<Value> {
        let session = self.session();
        let applied = change::apply(&session, &json!({"ops": ops}))?;
        if let Some(container) = applied.container {
            self.container = container;
            change::commit(&session)?;
        }
        Ok(applied.info)
    }

    /// The same vault as another process would open it.
    pub fn reopened(&self) -> Self {
        Self::open(self.container.clone(), self.device_key.clone())
    }

    pub fn list(&self) -> Value {
        self.session().list().unwrap()
    }

    pub fn listed(&self, key: &str) -> Value {
        let list = self.list();
        let mut keys = list["keys"].as_array().unwrap().iter();
        keys.find(|k| k["absolute_key_id"] == key).unwrap().clone()
    }

    pub fn decrypt(&self, request: Value, message: &[u8]) -> Result<Decrypted> {
        ops::decrypt(&self.session(), &request, message).result
    }

    pub fn sign(&self, request: Value, data: &[u8]) -> Result<ops::Signed> {
        ops::sign(&self.session(), &request, data)
    }

    /// A generated OpenPGP key, in the vault.
    pub fn openpgp(&mut self, profile: u32, passphrase: &str) -> Key {
        let made = generate(
            json!({"kind": "openpgp_generate", "userid": "Alice <alice@example.com>",
                   "profile": profile}),
            passphrase,
        );
        let info = self
            .apply(json!([openpgp_import_op(&made["staged"])]))
            .unwrap();
        Key {
            id: text(&info["results"][0]["key"]),
            public: text(&made["public_key"]),
        }
    }

    /// A generated S/MIME bundle: its signing record, its encryption record.
    pub fn smime(&mut self, profile: u32) -> (Key, Key) {
        let made = generate(
            json!({"kind": "smime_generate", "userid": EMAIL, "profile": profile}),
            "",
        );
        let public = text(&made["public_key"]);
        let info = self
            .apply(json!([
                smime_import_op(&made["staged"], &public, "signing"),
                smime_import_op(&made["staged"], &public, "encryption"),
            ]))
            .unwrap();
        let key = |i: usize| Key {
            id: text(&info["results"][i]["key"]),
            public: public.clone(),
        };
        (key(0), key(1))
    }
}

pub struct Key {
    pub id: String,
    pub public: String,
}

pub fn text(value: &Value) -> String {
    value.as_str().unwrap_or_else(|| panic!("{value}")).into()
}

pub fn generate(request: Value, passphrase: &str) -> Value {
    stage::stage(None, &request, b"", passphrase.as_bytes()).unwrap()
}

pub fn openpgp_import_op(staged: &Value) -> Value {
    json!({"op": "import", "staged": staged, "algorithm": "openpgp",
           "purpose": ["sign", "encrypt"], "meta": {"locator": "l1"},
           "prefer_as": ["sign", "encrypt"]})
}

pub fn smime_import_op(staged: &Value, public_bundle: &str, purpose: &str) -> Value {
    let vault_purpose = if purpose == "signing" { "sign" } else { "encrypt" };
    json!({"op": "import", "staged": staged, "algorithm": "smime",
           "purpose": [vault_purpose], "prefer_as": [vault_purpose],
           "public_key": b64::encode(&spki(public_bundle, purpose))})
}

/// The public key the application registers for `purpose`: SPKI, also for the
/// post-quantum keys a bundle holds bare.
pub fn spki(public_bundle: &str, purpose: &str) -> Vec<u8> {
    let bundle: Value = serde_json::from_str(public_bundle).unwrap();
    let entries = bundle["entries"].as_array().unwrap();
    let mut entries: Vec<&Value> = entries.iter().filter(|e| e["purpose"] == purpose).collect();
    let post_quantum = |alg: &str| alg.starts_with("pqc") || alg.contains("mlkem");
    entries.sort_by_key(|e| !post_quantum(&text(&e["alg"])));
    let raw = b64::decode_standard(entries[0]["spki_b64"].as_str().unwrap()).unwrap();
    if !post_quantum(&text(&entries[0]["alg"])) {
        return raw;
    }
    let oid: &[u8] = match (purpose, raw.len()) {
        ("signing", 1952) => &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x12],
        ("signing", _) => &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x13],
        (_, 1216) => &[6, 8, 0x2b, 6, 1, 5, 5, 7, 6, 58],
        _ => &[6, 8, 0x2b, 6, 1, 5, 5, 7, 6, 65],
    };
    let mut algorithm = vec![0x30, oid.len() as u8];
    algorithm.extend_from_slice(oid);
    let long = |tag: u8, len: usize| vec![tag, 0x82, (len >> 8) as u8, len as u8];
    let mut out = long(0x30, algorithm.len() + 5 + raw.len());
    out.extend_from_slice(&algorithm);
    out.extend_from_slice(&long(3, raw.len() + 1));
    out.push(0);
    out.extend_from_slice(&raw);
    out
}

pub fn encrypt_openpgp(public: &[&str], plain: &[u8]) -> Vec<u8> {
    let keys: Vec<&[u8]> = public.iter().map(|k| k.as_bytes()).collect();
    let options = EncryptOptions { armored: false };
    SequoiaOpenPgp::new().encrypt(plain, &keys, &options).unwrap()
}

pub fn encrypt_smime(public: &[&str], plain: &[u8]) -> Vec<u8> {
    let keys: Vec<&[u8]> = public.iter().map(|k| k.as_bytes()).collect();
    let options = scomm_smime_core::EncryptOptions { armored: false };
    CmsSmime::new().encrypt(plain, &keys, &options).unwrap()
}

pub fn plain(opened: &Decrypted) -> &[u8] {
    match &opened.plaintext {
        Plaintext::OpenPgp(r) => &r.plaintext,
        Plaintext::Smime(r) => &r.plaintext,
    }
}

pub fn code<T>(result: Result<T>) -> i32 {
    result.err().map_or(0, |e: VaultError| e.code())
}
