//! Message routing on the structural classifier, plus the raw primitives used
//! for key-publication proof of possession.

use openssl::encrypt::Decrypter;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer};
use scomm_smime_core::*;
use yasna::models::ObjectIdentifier;

use crate::bundle::{b64_decode, KeyBundle, KeyEntry};
use crate::cert::{ed25519_sign, rsa_from_pkcs8};
use crate::classify::{classify, Kind, Recipient};
use openssl::x509::X509;

use crate::kekri::Scheme;
use crate::{kekri, legacy, reader, signed, x25519_kari};

pub(crate) fn oid(slice: &[u64]) -> ObjectIdentifier {
    ObjectIdentifier::from_slice(slice)
}

pub(crate) fn rsa_pub_from_cert_pem(pem: &str) -> Result<PKey<openssl::pkey::Public>> {
    let key = X509::from_pem(pem.as_bytes())
        .and_then(|c| c.public_key())
        .map_err(|_| reader::ossl_failed(SmimeError::InvalidKey("X.509".into())))?;
    if key.id() != openssl::pkey::Id::RSA {
        return Err(SmimeError::InvalidKey("RSA SPKI".into()));
    }
    Ok(key)
}

pub fn inspect_cms(cms: &[u8]) -> Result<MessageInfo> {
    Ok(match classify(cms)?.kind {
        Kind::Enveloped { recipients, .. } => {
            let hybrid = recipients.contains(&Recipient::LegacyHybrid)
                || recipients
                    .iter()
                    .any(|r| matches!(r, Recipient::ScommKem(s) if s.is_hybrid()));
            let ec = recipients.contains(&Recipient::KeyAgreement);
            let x25519 = recipients.contains(&Recipient::LegacyX25519)
                || recipients.contains(&Recipient::ScommKem(Scheme::X25519));
            // Audit 2026-12-08 S6: RSA is classical too.
            let rsa = recipients.contains(&Recipient::KeyTransport)
                || recipients.contains(&Recipient::LegacyKeyTransport);
            MessageInfo {
                encrypted: true,
                signed: false,
                pqc: hybrid,
                classical_recipient: x25519 || ec || rsa,
                algorithm: if hybrid {
                    ALG_MLKEM_HYBRID
                } else if ec {
                    "smime-ecdh"
                } else if x25519 {
                    ALG_X25519
                } else {
                    ALG_RSA_OAEP
                }
                .to_string(),
            }
        }
        Kind::LegacySigned { algorithm } => MessageInfo {
            signed: true,
            pqc: algorithm == ALG_MLDSA65 || algorithm == ALG_MLDSA87,
            algorithm: algorithm.to_string(),
            ..Default::default()
        },
        Kind::Signed => {
            let algorithm = crate::signed::signer_algorithm(cms).unwrap_or_default();
            MessageInfo {
                signed: true,
                pqc: algorithm == ALG_MLDSA65 || algorithm == ALG_MLDSA87,
                algorithm: algorithm.to_string(),
                ..Default::default()
            }
        }
        Kind::Other => MessageInfo::default(),
    })
}

pub fn decrypt_with_bundle(cms: &[u8], bundle: &KeyBundle) -> Result<DecryptResult> {
    decrypt_with_envelope(cms, bundle, None)
}

pub(crate) fn decrypt_with_envelope(
    cms: &[u8],
    bundle: &KeyBundle,
    envelope: Option<&mut crate::DecryptEnvelope>,
) -> Result<DecryptResult> {
    let parsed = classify(cms)?;
    if let (
        Some(envelope),
        Kind::Enveloped {
            authenticated,
            recipients,
        },
    ) = (envelope, &parsed.kind)
    {
        envelope.format = Some(if *authenticated {
            "auth_enveloped_data"
        } else {
            "enveloped_data"
        });
        envelope.recipient_records = Some(recipients.len());
        if is_standard(*authenticated, recipients) {
            let certs: Vec<X509> = bundle
                .entries
                .iter()
                .filter(|e| !e.cert_pem.is_empty())
                .filter_map(|e| X509::from_pem(e.cert_pem.as_bytes()).ok())
                .collect();
            let _ = openssl::error::ErrorStack::get();
            envelope.details = Some(crate::classify::envelope_details(&parsed.der, &certs));
        }
    }
    match &parsed.kind {
        Kind::Enveloped {
            authenticated,
            recipients,
        } if is_standard(*authenticated, recipients) => {
            open_standard(&parsed.der, *authenticated, recipients, bundle)
        }
        Kind::Enveloped {
            authenticated: false,
            recipients,
        } => legacy::decrypt(&parsed.der, recipients, bundle),
        Kind::Enveloped { .. } => Err(SmimeError::UnsupportedAlgorithm("recipient type".into())),
        _ => Err(SmimeError::MalformedMessage),
    }
}

/// Opened by OpenSSL: any RSA or EC recipient, or a Scomm KEKRI. A KEKRI
/// sits in AuthEnvelopedData, or in EnvelopedData when the message also has
/// a standard recipient (`fix-e2ee-audit-phase-1` design 1). Legacy Scomm
/// recipients are other types and keep the legacy reader.
fn is_standard(_authenticated: bool, recipients: &[Recipient]) -> bool {
    recipients.iter().any(|r| {
        matches!(
            r,
            Recipient::KeyTransport | Recipient::KeyAgreement | Recipient::ScommKem(_)
        )
    })
}

/// D2 then D3 on the same message (D4: one failing path does not stop the
/// other). A key that matched but did not open wins over "no key matched".
fn open_standard(
    der: &[u8],
    authenticated: bool,
    recipients: &[Recipient],
    bundle: &KeyBundle,
) -> Result<DecryptResult> {
    let schemes: Vec<Scheme> = recipients
        .iter()
        .filter_map(|r| match r {
            Recipient::ScommKem(s) => Some(*s),
            _ => None,
        })
        .collect();
    let mut failure = SmimeError::WrongPrivateKey;
    if recipients.contains(&Recipient::KeyTransport)
        || recipients.contains(&Recipient::KeyAgreement)
    {
        match reader::decrypt(der, authenticated, bundle) {
            Ok(r) => return Ok(r),
            Err(SmimeError::WrongPrivateKey) => {}
            Err(e) => failure = e,
        }
    }
    if recipients.contains(&Recipient::KeyAgreement) {
        match x25519_kari::decrypt(der, authenticated, bundle) {
            Ok(r) => return Ok(r),
            Err(SmimeError::WrongPrivateKey) => {}
            Err(e) => failure = e,
        }
    }
    if !schemes.is_empty() {
        let format = if authenticated { FORMAT_F1 } else { FORMAT_F0_STD };
        match kekri::decrypt_with_bundle(der, &schemes, bundle, format) {
            Ok(r) => return Ok(r),
            Err(SmimeError::WrongPrivateKey) => {}
            Err(e) => failure = e,
        }
    }
    Err(failure)
}

/// S1 through OpenSSL CMS, S0 through the legacy reader (structural
/// routing, R8). `public` holds keys already known for the sender.
pub fn verify_detached(
    data: &[u8],
    signature: &[u8],
    public: Option<&KeyBundle>,
    sender: Option<&str>,
) -> Result<SignatureVerdict> {
    verify_detached_with_algorithms(data, signature, public, sender, None)
}

pub(crate) fn verify_detached_with_algorithms(
    data: &[u8],
    signature: &[u8],
    public: Option<&KeyBundle>,
    sender: Option<&str>,
    algorithms: Option<&mut signed::SignatureAlgorithms>,
) -> Result<SignatureVerdict> {
    let parsed = match classify(signature) {
        Ok(p) => p,
        Err(SmimeError::MalformedMessage) => return Ok(SignatureVerdict::malformed()),
        Err(e) => return Err(e),
    };
    match parsed.kind {
        Kind::Signed => {
            let known: Vec<X509> = public
                .into_iter()
                .flat_map(|b| b.signing_entries())
                .flat_map(|e| std::iter::once(&e.cert_pem).chain(e.alias_certs.iter()))
                .filter(|pem| !pem.is_empty())
                .filter_map(|pem| X509::from_pem(pem.as_bytes()).ok())
                .collect();
            let _ = openssl::error::ErrorStack::get();
            signed::verify_with_algorithms(data, &parsed.der, &known, sender, algorithms)
        }
        Kind::LegacySigned { .. } => match public {
            Some(bundle) => legacy::verify(data, &parsed.der, bundle),
            None => Ok(SignatureVerdict {
                validity: SignatureValidity::UnknownSigner,
                format: Some(SignatureFormat::S0),
                ..SignatureVerdict::malformed()
            }),
        },
        _ => Ok(SignatureVerdict::malformed()),
    }
}

/// SPKI fingerprints of the bundle's signing keys, the value verdicts report.
fn signing_key_fingerprints(public: &KeyBundle) -> Vec<String> {
    let fingerprint = |k: Option<PKey<openssl::pkey::Public>>| {
        k.and_then(|k| crate::trust::spki_fingerprint(&k).ok())
    };
    let out = public
        .signing_entries()
        .filter_map(|e| {
            if !e.cert_pem.is_empty() {
                return fingerprint(
                    X509::from_pem(e.cert_pem.as_bytes())
                        .and_then(|c| c.public_key())
                        .ok(),
                );
            }
            let raw = b64_decode(&e.spki_b64).ok()?;
            if is_pqc_catalog(&e.alg) {
                fingerprint(crate::pqc::mldsa_public_pkey(&raw).ok())
            } else {
                fingerprint(legacy::ed25519_key(&raw))
                    .or_else(|| fingerprint(PKey::public_key_from_der(&raw).ok()))
            }
        })
        .collect();
    let _ = openssl::error::ErrorStack::get();
    out
}

/// Validity of [signature] as made by one of [public]'s signing keys. A
/// standard signature carries its own certificate, which verifies it; it
/// counts here only when that certificate's key is one of [public]'s.
/// Callers that want the signer whatever it is use [verify_detached].
pub fn verify_signature(
    data: &[u8],
    signature: &[u8],
    public: &KeyBundle,
) -> Result<VerificationResult> {
    let v = verify_detached(data, signature, Some(public), None)?;
    let validity = match (v.format, v.validity, &v.signer_fingerprint) {
        (Some(SignatureFormat::S1), SignatureValidity::CryptographicallyValid, Some(signer))
            if !signing_key_fingerprints(public).contains(signer) =>
        {
            SignatureValidity::CryptographicallyInvalid
        }
        _ => v.validity,
    };
    Ok(VerificationResult { validity })
}

pub(crate) fn oaep_decrypt(sk: &PKey<Private>, ciphertext: &[u8]) -> Result<Vec<u8>> {
    oaep_decrypt_labelled(sk, ciphertext, None)
}

fn oaep_decrypt_labelled(
    sk: &PKey<Private>,
    ciphertext: &[u8],
    label: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let internal = |e: openssl::error::ErrorStack| SmimeError::Internal(e.to_string());
    let mut dec = Decrypter::new(sk).map_err(internal)?;
    dec.set_rsa_padding(Padding::PKCS1_OAEP).map_err(internal)?;
    dec.set_rsa_oaep_md(MessageDigest::sha256())
        .map_err(internal)?;
    dec.set_rsa_mgf1_md(MessageDigest::sha256())
        .map_err(internal)?;
    if let Some(label) = label {
        dec.set_rsa_oaep_label(label).map_err(internal)?;
    }
    let mut out = vec![0u8; dec.decrypt_len(ciphertext).map_err(internal)?];
    let n = dec
        .decrypt(ciphertext, &mut out)
        .map_err(|_| SmimeError::DecryptionFailed)?;
    out.truncate(n);
    Ok(out)
}

/// Raw Ed25519 signature over [data], with no pre-hash. The directory
/// verifies these bytes directly for `smime-ed25519` proof of possession.
pub fn sign_ed25519_raw(data: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    let encoded = entry
        .pkcs8_b64
        .as_ref()
        .ok_or(SmimeError::NoSuitableSigningKey)?;
    let seed = b64_decode(encoded)?;
    ed25519_sign(&seed, data)
}

/// RSA-PSS-SHA256 signature without any CMS wrapping — for artifact
/// proof-of-possession, where the server verifies the raw signature bytes.
pub fn sign_pss_raw(data: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    let pkcs8 = entry
        .pkcs8_b64
        .as_ref()
        .ok_or(SmimeError::NoSuitableSigningKey)?;
    let sk = rsa_from_pkcs8(pkcs8.as_bytes())?;
    let internal = |e: openssl::error::ErrorStack| SmimeError::Internal(e.to_string());
    let mut signing = Signer::new(MessageDigest::sha256(), &sk).map_err(internal)?;
    signing
        .set_rsa_padding(Padding::PKCS1_PSS)
        .map_err(internal)?;
    signing
        .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
        .map_err(internal)?;
    signing.update(data).map_err(internal)?;
    signing
        .sign_to_vec()
        .map_err(|_| SmimeError::Internal("rsa-pss".into()))
}

/// OAEP label of the key directory's RSA decrypt challenges. S/MIME key
/// transport uses an empty label, so a mail content key never decrypts
/// under this one: answering a challenge cannot open mail (audit S4).
pub const POP_OAEP_LABEL: &[u8] = b"SComm/Pubkey/1/decrypt_pop";

/// RSA-OAEP-SHA256 decrypt of a key directory proof-of-possession
/// challenge, always under [POP_OAEP_LABEL]. There is deliberately no
/// unlabelled raw RSA decrypt.
pub fn rsa_oaep_decrypt_pop(ciphertext: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    let pkcs8 = entry
        .pkcs8_b64
        .as_ref()
        .ok_or(SmimeError::NoSuitableEncryptionKey)?;
    let sk = rsa_from_pkcs8(pkcs8.as_bytes())?;
    oaep_decrypt_labelled(&sk, ciphertext, Some(POP_OAEP_LABEL))
}

/// Raw signature over [data] with [entry], for a directory artifact's
/// proof of possession: ECDSA in DER with the curve's hash, RSA PKCS#1 v1.5
/// or RSA-PSS with SHA-256, or Ed25519. No CMS wrapping.
pub fn pop_sign_raw(data: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    let digest = match entry.alg.as_str() {
        ALG_ED25519 => return sign_ed25519_raw(data, entry),
        ALG_RSA_PSS => return sign_pss_raw(data, entry),
        ALG_RSA_PKCS1 | ALG_ECDSA_P256 => MessageDigest::sha256(),
        ALG_ECDSA_P384 => MessageDigest::sha384(),
        ALG_ECDSA_P521 => MessageDigest::sha512(),
        other => return Err(SmimeError::UnsupportedAlgorithm(other.into())),
    };
    let pkcs8 = entry
        .pkcs8_b64
        .as_ref()
        .ok_or(SmimeError::NoSuitableSigningKey)?;
    let sk = rsa_from_pkcs8(pkcs8.as_bytes())?;
    let internal = |e: openssl::error::ErrorStack| SmimeError::Internal(e.to_string());
    let mut signer = Signer::new(digest, &sk).map_err(internal)?;
    if entry.alg == ALG_RSA_PKCS1 {
        signer.set_rsa_padding(Padding::PKCS1).map_err(internal)?;
    }
    signer.update(data).map_err(internal)?;
    signer.sign_to_vec().map_err(internal)
}

/// Raw ECDH shared secret between [entry] (X25519 or a NIST curve) and the
/// peer public key in [peer_spki_der], for a directory decrypt challenge.
/// The caller hashes it as the directory does.
pub fn pop_ecdh_shared(entry: &KeyEntry, peer_spki_der: &[u8]) -> Result<Vec<u8>> {
    if !matches!(
        entry.alg.as_str(),
        ALG_X25519 | ALG_ECDH_P256 | ALG_ECDH_P384 | ALG_ECDH_P521
    ) {
        return Err(SmimeError::UnsupportedAlgorithm(entry.alg.clone()));
    }
    let pkcs8 = entry
        .pkcs8_b64
        .as_ref()
        .ok_or(SmimeError::NoSuitableEncryptionKey)?;
    let raw = b64_decode(pkcs8).unwrap_or_default();
    // X25519 entries hold the bare 32-byte scalar.
    let sk = if entry.alg == ALG_X25519 && raw.len() == 32 {
        PKey::private_key_from_raw_bytes(&raw, openssl::pkey::Id::X25519)
            .map_err(|_| SmimeError::InvalidKey("x25519 scalar".into()))?
    } else {
        rsa_from_pkcs8(pkcs8.as_bytes())?
    };
    let peer = PKey::public_key_from_der(peer_spki_der)
        .map_err(|_| SmimeError::InvalidKey("peer public key".into()))?;
    let internal = |e: openssl::error::ErrorStack| SmimeError::Internal(e.to_string());
    let mut deriver = openssl::derive::Deriver::new(&sk).map_err(internal)?;
    deriver
        .set_peer(&peer)
        .map_err(|_| SmimeError::InvalidKey("peer key does not match".into()))?;
    deriver.derive_to_vec().map_err(internal)
}

pub fn pem_pkcs7(der: &[u8]) -> Vec<u8> {
    ::pem::Pem::new("PKCS7", der.to_vec())
        .to_string()
        .into_bytes()
}
