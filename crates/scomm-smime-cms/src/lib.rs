mod attached;
mod bundle;
mod cert;
mod certinfo;
mod classify;
mod csr;
mod ec;
mod ee_cert;
mod import;
mod cms_envelop;
mod kekri;
mod legacy;
mod legacy_writer;
mod material;
mod ostrust;
mod pqc;
mod reader;
mod revocation;
mod signed;
mod trust;
mod x25519_kari;
pub mod extkey;

/// Overwrites `buf` with zeros in a way the compiler keeps (OPENSSL_cleanse),
/// for plaintext, key material and PINs that leave a call.
pub fn wipe(buf: &mut [u8]) {
    extern "C" {
        fn OPENSSL_cleanse(ptr: *mut std::ffi::c_void, len: usize);
    }
    if !buf.is_empty() {
        unsafe { OPENSSL_cleanse(buf.as_mut_ptr().cast(), buf.len()) };
    }
}
pub mod winstore;

pub use attached::{attach_content, split_attached};
pub use certinfo::{cert_info, CertInfo};
pub use csr::{create_csr, csr_key_spki, CsrRequest, CsrResult, CSR_KEY_BITS};
pub use import::{import, ImportResult, ImportedCertificate, MAX_IMPORT_FILE_LEN};
pub use classify::{
    inspect_public_envelope, EnvelopeDetails, RecipientRecord, MAX_MESSAGE_LEN, MAX_PLAINTEXT_LEN,
};
pub use ee_cert::reissue_self_signed;
pub use material::{
    covers_private_keys, holds_private_key, join_certificates, private_pem, raw_curve_secret,
};
pub use pqc::add_mldsa_certificates;
pub use trust::{
    add_intermediates, check_certificate, set_org_anchors, set_trust_roots, with_verify_time,
};
pub use revocation::{add_revocation, ocsp_request};
pub use kekri::{with_write_options, WriteOptions};

/// DER of every RSA encryption certificate in a recipient key (a bundle or a
/// PEM certificate), for [WriteOptions::rsa_pkcs1_v15] (ABI 17).
pub fn rsa_certificate_ders(key: &[u8]) -> Vec<Vec<u8>> {
    let Ok(bundle) = KeyBundle::parse(key) else {
        return Vec::new();
    };
    let out = bundle
        .encryption_entries()
        .filter(|e| !e.cert_pem.is_empty())
        .filter_map(|e| openssl::x509::X509::from_pem(e.cert_pem.as_bytes()).ok())
        .filter(|c| c.public_key().is_ok_and(|k| k.id() == openssl::pkey::Id::RSA))
        .filter_map(|c| c.to_der().ok())
        .collect();
    let _ = openssl::error::ErrorStack::get();
    out
}
pub use signed::{
    check_new_signature, mail_sign_algorithm, signature_digest_oid, with_classical_signer,
    SignatureAlgorithms,
};

use scomm_smime_core::*;

use bundle::KeyBundle;
use cert::{ed25519_sign_entry, fingerprint_of, parse_email, x25519_encrypt_entry_for};
use cms_envelop::{
    decrypt_with_bundle, inspect_cms, pem_pkcs7, rsa_oaep_decrypt_pop, sign_pss_raw,
    verify_detached, verify_signature,
};
use legacy_writer::{encrypt_to_entries, sign_ed25519, sign_mldsa, sign_pss};
use signed::SignAlg;

/// Release 2 switch (`design.md` "Compatibility and rollout"). Off: new
/// messages stay F0-scomm and Ed25519, ML-DSA and RSA-PSS signatures stay
/// S0, so older app versions can read them. On: F1 encryption
/// (AuthEnvelopedData, RSA-OAEP-SHA256 KTRI and Scomm KEKRI) and S1
/// SignedData for every algorithm. Both writers ship either way and are
/// exercised by tests. RSA PKCS#1 v1.5 is S1 in both releases.
pub const RELEASE_2_WRITERS: bool = true;

/// S/MIME hybrid KEM v2 switch (`adopt-openssl-4-1-1-and-x25519mlkem768`,
/// approved 2026-12-03). Off: ML-KEM-768 + X25519 recipients get v1, the
/// IETF composite KEM. On: v2, OpenSSL's `X25519MLKEM768` with the D3 KDF
/// binding. Every release reads both. On since 2026-12-03: the owner flipped
/// it with the reader, because the app is greenfield and its updates are
/// controlled, so no deployed client reads only v1.
pub const HYBRID_KEM_V2_WRITER: bool = true;

/// Removes the entries named by their `spki_b64` from a secret bundle and
/// returns the rest unchanged (ABI 4). Used to drop copies another record
/// owns from a legacy combined bundle. Errors when nothing would remain.
pub fn remove_entries(secret_bundle: &[u8], spkis: &[String]) -> Result<Vec<u8>> {
    KeyBundle::parse(secret_bundle)?
        .without_entries(spkis)?
        .to_secret_json()
}

#[derive(Default)]
pub struct DecryptEnvelope {
    pub format: Option<&'static str>,
    pub recipient_records: Option<usize>,
    /// ABI 17: cipher, recipient identifiers and `originatorInfo` CA
    /// certificates of a standard envelope.
    pub details: Option<EnvelopeDetails>,
}

pub struct CmsSmime;

impl CmsSmime {
    pub fn new() -> Self {
        Self
    }
    pub fn decrypt_with_details(
        &self,
        ciphertext: &[u8],
        private_key: &[u8],
        envelope: &mut DecryptEnvelope,
    ) -> Result<DecryptResult> {
        let bundle = KeyBundle::parse(private_key)?;
        cms_envelop::decrypt_with_envelope(ciphertext, &bundle, Some(envelope))
    }

    pub fn verify_detached_with_details(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: Option<&[u8]>,
        sender: Option<&str>,
    ) -> Result<(SignatureVerdict, SignatureAlgorithms)> {
        let bundle = public_key.map(KeyBundle::parse).transpose()?;
        let mut algorithms = SignatureAlgorithms::default();
        let verdict = cms_envelop::verify_detached_with_algorithms(
            data, signature, bundle.as_ref(), sender, Some(&mut algorithms),
        )?;
        Ok((verdict, algorithms))
    }
}

impl Default for CmsSmime {
    fn default() -> Self {
        Self::new()
    }
}

fn info_from_bundle(bundle: &KeyBundle, has_secret: bool) -> SmimeKeyInfo {
    let email = bundle.entries.iter().find_map(|e| {
        if e.cert_pem.is_empty() {
            None
        } else {
            Some(parse_email(&e.cert_pem))
        }
    });
    SmimeKeyInfo {
        identities: bundle
            .entries
            .iter()
            .map(|e| {
                let identity = material::entry_identity(e);
                let material = if !e.cert_pem.is_empty() {
                    e.cert_pem.as_bytes()
                } else {
                    e.spki_b64.as_bytes()
                };
                SmimeCertInfo {
                    fingerprint: fingerprint_of(material),
                    serial: fingerprint_of(material)[..16.min(fingerprint_of(material).len())]
                        .to_string(),
                    algorithm: e.alg.clone(),
                    email: email.clone(),
                    subject: email.clone().unwrap_or_default(),
                    not_before: 0,
                    not_after: 0,
                    usage: if e.purpose == "signing" {
                        KeyUsage::Signing
                    } else {
                        KeyUsage::Encryption
                    },
                    has_secret: has_secret && e.pkcs8_b64.is_some(),
                    pqc: is_pqc_catalog(&e.alg),
                    legacy_key_ids: e.legacy_key_ids.clone(),
                    spki_b64: bundle::b64_encode(&identity.spki),
                    key_fingerprint: identity.fingerprint,
                    certificate_matches: identity.certificate_matches,
                }
            })
            .collect(),
    }
}

impl SmimeProvider for CmsSmime {
    fn inspect_key(&self, key: &[u8]) -> Result<SmimeKeyInfo> {
        let bundle = KeyBundle::parse(key)?;
        let has_secret = bundle.entries.iter().any(|e| e.pkcs8_b64.is_some());
        Ok(info_from_bundle(&bundle, has_secret))
    }

    fn generate_key(&self, options: &GenerateKeyOptions) -> Result<GeneratedKey> {
        let userid = if options.userid.is_empty() {
            "user@localhost"
        } else {
            options.userid.as_str()
        };
        let years = options.validity_years;
        if years.is_some_and(|y| !(MIN_VALIDITY_YEARS..=MAX_VALIDITY_YEARS).contains(&y)) {
            return Err(SmimeError::InvalidArgument("validity_years".into()));
        }
        let email = parse_email(userid);
        let mldsa_at = |level| {
            pqc::mldsa_sign_entry_at(level, Some(email.as_str()).filter(|e| e.contains('@')), years)
        };
        let mldsa = || mldsa_at(pqc::MlDsa::L65);
        let (sign, encrypt) = (options.sign, options.encrypt);
        if !sign && !encrypt {
            return Err(SmimeError::InvalidArgument(
                "choose signing, encryption, or both".into(),
            ));
        }
        let ec_entries = |curve| ec::entries_for(userid, curve, years, sign, encrypt);
        let entries = match options.profile {
            KeyProfile::Classical => {
                if !sign {
                    // X25519 cannot sign; its certificate is issued by the
                    // Ed25519 key, which an encryption-only run would not keep.
                    return Err(SmimeError::InvalidArgument(
                        "X25519 encryption needs the Ed25519 signing key".into(),
                    ));
                }
                let signing = ed25519_sign_entry(userid, years)?;
                if encrypt {
                    vec![x25519_encrypt_entry_for(userid, Some(&signing))?, signing]
                } else {
                    vec![signing]
                }
            }
            KeyProfile::ClassicalP256 => ec_entries(ec::Curve::P256)?,
            KeyProfile::ClassicalP384 => ec_entries(ec::Curve::P384)?,
            KeyProfile::ClassicalP521 => ec_entries(ec::Curve::P521)?,
            KeyProfile::PqcCms => {
                let signing = ed25519_sign_entry(userid, years)?;
                vec![
                x25519_encrypt_entry_for(userid, Some(&signing))?,
                signing,
                pqc::hybrid_encrypt_entry()?,
                mldsa()?,
                ]
            }
            KeyProfile::PqcEncryption => vec![pqc::hybrid_encrypt_entry()?],
            KeyProfile::PqcSigning => vec![mldsa()?],
            KeyProfile::PqcEncryptionHigh => vec![pqc::hybrid_encrypt_entry_high()?],
            KeyProfile::PqcSigningHigh => vec![mldsa_at(pqc::MlDsa::L87)?],
        };
        let bundle = KeyBundle { v: 1, entries };
        let public = bundle.to_public_json()?;
        let secret = bundle.to_secret_json()?;
        Ok(GeneratedKey {
            public,
            secret,
            info: info_from_bundle(&bundle, true),
        })
    }

    fn export_public_key(&self, secret_or_public: &[u8]) -> Result<Vec<u8>> {
        KeyBundle::parse(secret_or_public)?.to_public_json()
    }

    fn sign(
        &self,
        data: &[u8],
        private_key: &[u8],
        _passphrase: Option<&str>,
        options: &SignOptions,
    ) -> Result<Vec<u8>> {
        let bundle = KeyBundle::parse(private_key)?;
        if options.algorithm == ALG_HYBRID_MLDSA65 {
            return signed::sign_hybrid(data, &bundle);
        }
        let alg = SignAlg::from_name(options.algorithm)
            .ok_or_else(|| SmimeError::UnsupportedAlgorithm(options.algorithm.to_string()))?;
        let entry = bundle
            .signing_entries()
            .find(|e| alg.matches_entry(&e.alg))
            .ok_or(SmimeError::NoSuitableSigningKey)?;
        match alg {
            SignAlg::RsaPkcs1 | SignAlg::Ecdsa(_) => {
                signed::sign_for_bundle(data, entry, alg, &bundle)
            }
            _ if RELEASE_2_WRITERS => signed::sign_for_bundle(data, entry, alg, &bundle),
            SignAlg::Ed25519 => sign_ed25519(data, entry),
            SignAlg::MlDsa65 | SignAlg::MlDsa87 => sign_mldsa(data, entry),
            SignAlg::RsaPss => sign_pss(data, entry),
        }
    }

    fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<VerificationResult> {
        let bundle = KeyBundle::parse(public_key)?;
        verify_signature(data, signature, &bundle)
    }

    fn verify_detached(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: Option<&[u8]>,
        sender: Option<&str>,
    ) -> Result<SignatureVerdict> {
        let bundle = public_key.map(KeyBundle::parse).transpose()?;
        verify_detached(data, signature, bundle.as_ref(), sender)
    }

    fn encrypt(
        &self,
        plaintext: &[u8],
        recipient_public_keys: &[&[u8]],
        options: &EncryptOptions,
    ) -> Result<Vec<u8>> {
        let mut chosen: Vec<crate::bundle::KeyEntry> = Vec::new();
        for (index, pk) in recipient_public_keys.iter().enumerate() {
            let bundle = KeyBundle::parse(pk)?;
            let pqc = bundle
                .encryption_entries()
                .find(|e| {
                    e.alg.eq_ignore_ascii_case(ALG_MLKEM1024_X448)
                        || e.alg.eq_ignore_ascii_case(ALG_MLKEM_HYBRID)
                        || is_mlkem_alone(&e.alg)
                })
                .cloned();
            let rsa = bundle
                .encryption_entries()
                .find(|e| e.alg.contains("rsa-oaep") || e.alg.contains("rsa"))
                .cloned();
            let ec = bundle
                .encryption_entries()
                .find(|e| ec::Curve::from_encryption(&e.alg).is_some())
                .cloned();
            let x = bundle
                .encryption_entries()
                .find(|e| e.alg.contains("x25519") && !e.alg.contains("mlkem"))
                .cloned();
            // A recipient with a post-quantum key never gets a classical copy:
            // one classical wrap of the CEK makes the whole message classical.
            // Then EC and RSA, which more standard clients read than X25519
            // (audit S2).
            if let Some(pqc) = pqc {
                chosen.push(pqc);
            } else if let Some(ec) = ec {
                chosen.push(ec);
            } else if let Some(rsa) = rsa {
                chosen.push(rsa);
            } else if let Some(x) = x {
                chosen.push(x);
            } else {
                // Never drop a supplied recipient while still encrypting to the
                // others (audit CMS-01): they could not read the message.
                return Err(SmimeError::RecipientWithoutEncryptionKey { index });
            }
        }
        if chosen.is_empty() {
            return Err(SmimeError::NoSuitableEncryptionKey);
        }
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(SmimeError::InvalidArgument(format!(
                "message larger than {} MiB",
                MAX_PLAINTEXT_LEN >> 20
            )));
        }
        let refs: Vec<&crate::bundle::KeyEntry> = chosen.iter().collect();
        let has_ec = refs.iter().any(|e| ec::Curve::from_encryption(&e.alg).is_some());
        // The legacy writer knows only ML-KEM-768; "High" keys always take
        // the KEKRI writer, whose reader every supported release has.
        let has_high = refs
            .iter()
            .any(|e| e.alg.eq_ignore_ascii_case(ALG_MLKEM1024_X448));
        let der = if RELEASE_2_WRITERS || has_ec || has_high {
            kekri::encrypt_entries(plaintext, &refs)?
        } else {
            encrypt_to_entries(plaintext, &refs)?
        };
        // Many recipients could still push the envelope past what the
        // reader accepts; never hand out a message nobody can open.
        if der.len() > MAX_MESSAGE_LEN {
            return Err(classify::too_large());
        }
        if options.armored {
            Ok(pem_pkcs7(&der))
        } else {
            Ok(der)
        }
    }

    fn decrypt(
        &self,
        ciphertext: &[u8],
        private_key: &[u8],
        _passphrase: Option<&str>,
    ) -> Result<DecryptResult> {
        let bundle = KeyBundle::parse(private_key)?;
        decrypt_with_bundle(ciphertext, &bundle)
    }

    fn inspect_message(&self, message: &[u8]) -> Result<MessageInfo> {
        inspect_cms(message)
    }

    fn test_passphrase(&self, private_key: &[u8], _passphrase: Option<&str>) -> Result<()> {
        let bundle = KeyBundle::parse(private_key)?;
        if bundle.entries.iter().any(|e| e.pkcs8_b64.is_some()) {
            Ok(())
        } else {
            Err(SmimeError::InvalidKey("no secret".into()))
        }
    }

    fn pop_sign_mldsa(
        &self,
        data: &[u8],
        private_key: &[u8],
        _passphrase: Option<&str>,
    ) -> Result<Vec<u8>> {
        let bundle = KeyBundle::parse(private_key)?;
        let entry = bundle
            .signing_entries()
            .find(|e| is_pqc_catalog(&e.alg))
            .ok_or(SmimeError::NoSuitableSigningKey)?;
        pqc::sign_mldsa(data, entry)
    }

    fn pop_hybrid_shared(
        &self,
        private_key: &[u8],
        _passphrase: Option<&str>,
        kem_ciphertext: &[u8],
        ephemeral_x25519: &[u8],
    ) -> Result<Vec<u8>> {
        let bundle = KeyBundle::parse(private_key)?;
        let entry = bundle
            .encryption_entries()
            .find(|e| is_pqc_catalog(&e.alg))
            .ok_or(SmimeError::NoSuitableEncryptionKey)?;
        pqc::pop_hybrid(entry, kem_ciphertext, ephemeral_x25519)
    }

    fn pop_sign_classical(
        &self,
        data: &[u8],
        private_key: &[u8],
        _passphrase: Option<&str>,
    ) -> Result<Vec<u8>> {
        let bundle = KeyBundle::parse(private_key)?;
        let entry = bundle
            .signing_entries()
            .find(|e| e.alg.contains("rsa"))
            .ok_or(SmimeError::NoSuitableSigningKey)?;
        sign_pss_raw(data, entry)
    }

    fn pop_sign_raw(
        &self,
        data: &[u8],
        private_key: &[u8],
        algorithm: &str,
        _passphrase: Option<&str>,
    ) -> Result<Vec<u8>> {
        let bundle = KeyBundle::parse(private_key)?;
        let entry = bundle
            .signing_entries()
            .find(|e| algorithm.is_empty() || e.alg == algorithm)
            .ok_or(SmimeError::NoSuitableSigningKey)?;
        cms_envelop::pop_sign_raw(data, entry)
    }

    fn pop_ecdh_shared(
        &self,
        private_key: &[u8],
        algorithm: &str,
        peer_spki_der: &[u8],
        _passphrase: Option<&str>,
    ) -> Result<Vec<u8>> {
        let bundle = KeyBundle::parse(private_key)?;
        let entry = bundle
            .encryption_entries()
            .find(|e| e.alg == algorithm)
            .ok_or(SmimeError::NoSuitableEncryptionKey)?;
        cms_envelop::pop_ecdh_shared(entry, peer_spki_der)
    }

    fn pop_rsa_decrypt(
        &self,
        ciphertext: &[u8],
        private_key: &[u8],
        _passphrase: Option<&str>,
    ) -> Result<Vec<u8>> {
        let bundle = KeyBundle::parse(private_key)?;
        let entry = bundle
            .encryption_entries()
            .find(|e| e.alg.contains("rsa"))
            .ok_or(SmimeError::NoSuitableEncryptionKey)?;
        rsa_oaep_decrypt_pop(ciphertext, entry)
    }
}
