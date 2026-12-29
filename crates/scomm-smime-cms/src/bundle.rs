use serde::{Deserialize, Serialize};
use scomm_smime_core::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyBundle {
    pub v: u8,
    pub entries: Vec<KeyEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyEntry {
    pub alg: String,
    pub purpose: String,
    #[serde(default)]
    pub cert_pem: String,
    #[serde(default)]
    pub spki_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkcs8_b64: Option<String>,
    /// Key IDs this entry had before it gained a certificate (task 3.4), so
    /// references to the old ID still resolve. Additive; absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legacy_key_ids: Vec<String>,
    /// Certificates this entry had before a D1 reissue, for the same key, so
    /// older messages naming them still match. Additive; absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alias_certs: Vec<String>,
    /// CA intermediates the certificate was issued under (PEM, starting with
    /// its issuer), sent in SignedData. Empty for self-signed keys.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_pem: String,
}

/// A private key is wiped wherever a copy of the entry ends.
impl Drop for KeyEntry {
    fn drop(&mut self) {
        if let Some(key) = self.pkcs8_b64.take() {
            crate::wipe(&mut key.into_bytes());
        }
    }
}

impl KeyBundle {
    pub fn to_public_json(&self) -> Result<Vec<u8>> {
        let public = KeyBundle {
            v: self.v,
            entries: self
                .entries
                .iter()
                .map(|e| KeyEntry {
                    alg: e.alg.clone(),
                    purpose: e.purpose.clone(),
                    cert_pem: e.cert_pem.clone(),
                    spki_b64: e.spki_b64.clone(),
                    pkcs8_b64: None,
                    legacy_key_ids: e.legacy_key_ids.clone(),
                    alias_certs: e.alias_certs.clone(),
                    chain_pem: e.chain_pem.clone(),
                })
                .collect(),
        };
        serde_json::to_vec(&public)
            .map_err(|e| SmimeError::Internal(format!("json: {e}")))
    }

    pub fn to_secret_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| SmimeError::Internal(format!("json: {e}")))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if let Ok(bundle) = serde_json::from_slice::<KeyBundle>(bytes) {
            if bundle.v == 1 && !bundle.entries.is_empty() {
                return Ok(bundle);
            }
        }
        // A single PEM certificate is labelled by its own key. A PKCS#8 key is
        // treated as a classical RSA blob.
        let text = String::from_utf8_lossy(bytes);
        if text.contains("BEGIN CERTIFICATE") || text.contains("BEGIN PRIVATE KEY") {
            return Ok(KeyBundle {
                v: 1,
                entries: vec![KeyEntry {
                    alg: certificate_alg(&text),
                    purpose: "encryption".into(),
                    cert_pem: text.to_string(),
                    spki_b64: String::new(),
                    pkcs8_b64: if text.contains("BEGIN PRIVATE KEY") {
                        Some(b64_encode(bytes))
                    } else {
                        None
                    },
                    legacy_key_ids: Vec::new(),
                    alias_certs: Vec::new(),
                    chain_pem: String::new(),
                }],
            });
        }
        Err(SmimeError::InvalidKey("not an S/MIME key bundle".into()))
    }

    /// The bundle without the entries whose `spki_b64` is in [spkis]. Other
    /// entries are kept unchanged. Refuses to remove every entry.
    pub fn without_entries(&self, spkis: &[String]) -> Result<Self> {
        let entries: Vec<KeyEntry> = self
            .entries
            .iter()
            .filter(|e| !spkis.contains(&e.spki_b64))
            .cloned()
            .collect();
        if entries.is_empty() {
            return Err(SmimeError::InvalidArgument(
                "removing every entry would leave an empty bundle".into(),
            ));
        }
        Ok(KeyBundle { v: self.v, entries })
    }

    pub fn encryption_entries(&self) -> impl Iterator<Item = &KeyEntry> {
        self.entries.iter().filter(|e| e.purpose == "encryption")
    }

    pub fn signing_entries(&self) -> impl Iterator<Item = &KeyEntry> {
        self.entries.iter().filter(|e| e.purpose == "signing")
    }
}

/// The entry algorithm for a plain PEM certificate. A key this engine cannot
/// encrypt to keeps its own name, which no encryption writer matches, so the
/// recipient is refused as one without an encryption key.
fn certificate_alg(pem: &str) -> String {
    let cert = if pem.contains("PRIVATE KEY") {
        None
    } else {
        openssl::x509::X509::from_pem(pem.as_bytes()).ok()
    };
    let key = cert.as_ref().and_then(|c| c.public_key().ok());
    let alg = match (&cert, &key) {
        (Some(cert), Some(key)) => encryption_alg(key)
            .map_or_else(|| crate::certinfo::key_algorithm(cert, key).0, str::to_string),
        // A certificate whose key OpenSSL cannot read.
        (Some(_), None) => "unknown".to_string(),
        // Not a certificate: the RSA reader reports what is wrong with it.
        (None, _) => ALG_RSA_OAEP.to_string(),
    };
    let _ = openssl::error::ErrorStack::get();
    alg
}

/// The algorithm this engine encrypts with to a certificate holding `key`, or
/// `None` when it cannot. A new certificate key type is added here.
pub(crate) fn encryption_alg<T: openssl::pkey::HasPublic>(
    key: &openssl::pkey::PKeyRef<T>,
) -> Option<&'static str> {
    use openssl::pkey::Id;
    match key.id() {
        Id::RSA => Some(ALG_RSA_OAEP),
        Id::EC => crate::ec::Curve::from_key(key).ok().map(|c| c.encryption()),
        Id::X25519 => Some(ALG_X25519),
        _ => match crate::certinfo::mlkem(key) {
            Some("ml-kem-768") => Some(ALG_MLKEM768),
            Some("ml-kem-1024") => Some(ALG_MLKEM1024),
            // ML-KEM-512 is refused (owner decision, 2026-12-29).
            _ => None,
        },
    }
}

pub fn b64_encode(bytes: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s.trim())
        .map_err(|_| SmimeError::InvalidKey("base64".into()))
}
