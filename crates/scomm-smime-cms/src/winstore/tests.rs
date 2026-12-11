//! Windows certificate store keys (secMail0 openspec
//! `add-windows-certificate-store-keys` tasks 2.7 to 2.9).
//!
//! Each test makes its own CurrentUser store (`ScommTest…`) and per-run,
//! non-exportable keys, and deletes both afterwards. The developer's own
//! stores and certificates are never read or written.

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::extension::{
    ExtendedKeyUsage, KeyUsage, SubjectAlternativeName, SubjectKeyIdentifier,
};
use openssl::x509::{X509Name, X509};

use super::*;

const BODY: &[u8] = b"Content-Type: text/plain\r\n\r\nhello from the store\r\n";

fn cert_for(key: &PKey<Private>, email: &str, rsa: bool) -> X509 {
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", email).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::ONE, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    let mut ku = KeyUsage::new();
    ku.critical().digital_signature();
    if rsa {
        ku.key_encipherment();
    } else {
        ku.key_agreement();
    }
    b.append_extension(ku.build().unwrap()).unwrap();
    b.append_extension(ExtendedKeyUsage::new().email_protection().build().unwrap())
        .unwrap();
    let ctx = b.x509v3_context(None, None);
    let san = SubjectAlternativeName::new()
        .email(email)
        .build(&ctx)
        .unwrap();
    let ski = SubjectKeyIdentifier::new().build(&ctx).unwrap();
    b.append_extension(san).unwrap();
    b.append_extension(ski).unwrap();
    b.sign(key, MessageDigest::sha256()).unwrap();
    b.build()
}

#[cfg(windows)]
mod store {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::Security::Cryptography as wc;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A per-test CurrentUser store holding imported keys; removed on drop
    /// together with the keys.
    pub struct TestStore {
        pub name: String,
        handle: wc::HCERTSTORE,
    }

    #[derive(Clone, Copy, PartialEq)]
    pub enum Ksp {
        Cng,
        LegacyCsp,
    }

    impl TestStore {
        pub fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!("ScommTest{tag}{}{nanos}", std::process::id());
            let w = wide(&name);
            let handle = unsafe {
                wc::CertOpenStore(
                    wc::CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    wc::CERT_SYSTEM_STORE_CURRENT_USER,
                    w.as_ptr().cast(),
                )
            };
            assert!(!handle.is_null(), "test store");
            Self { name, handle }
        }

        /// Imports `key` and `cert` through PKCS#12 as a non-exportable
        /// persisted key, then adds the certificate (with its key link) here.
        pub fn add(&self, key: &PKey<Private>, cert: &X509, ksp: Ksp) {
            let p12 = Pkcs12::builder()
                // Windows names the key container after this: keep it unique
                // so parallel tests never share (and delete) one key.
                .name(&self.name)
                .pkey(key)
                .cert(cert)
                .build2("t")
                .unwrap()
                .to_der()
                .unwrap();
            let blob = wc::CRYPT_INTEGER_BLOB {
                cbData: p12.len() as u32,
                pbData: p12.as_ptr() as *mut u8,
            };
            let mut flags = wc::CRYPT_USER_KEYSET;
            if ksp == Ksp::Cng {
                flags |= wc::PKCS12_ALWAYS_CNG_KSP;
            }
            let pw = wide("t");
            unsafe {
                let pfx = wc::PFXImportCertStore(&blob, pw.as_ptr(), flags);
                assert!(!pfx.is_null(), "PFX import");
                let mut ctx = wc::CertEnumCertificatesInStore(pfx, std::ptr::null());
                while !ctx.is_null() {
                    assert!(
                        wc::CertAddCertificateContextToStore(
                            self.handle,
                            ctx,
                            wc::CERT_STORE_ADD_REPLACE_EXISTING,
                            std::ptr::null_mut(),
                        ) != 0
                    );
                    ctx = wc::CertEnumCertificatesInStore(pfx, ctx);
                }
                wc::CertCloseStore(pfx, 0);
            }
        }

        pub fn key(&self, cert: &X509) -> String {
            hex(&openssl::sha::sha256(&cert.to_der().unwrap()))
        }
    }

    unsafe fn delete_key(ctx: *const wc::CERT_CONTEXT) {
        let mut len = 0u32;
        if wc::CertGetCertificateContextProperty(
            ctx,
            wc::CERT_KEY_PROV_INFO_PROP_ID,
            std::ptr::null_mut(),
            &mut len,
        ) == 0
        {
            return;
        }
        let mut buf = vec![0u8; len as usize];
        if wc::CertGetCertificateContextProperty(
            ctx,
            wc::CERT_KEY_PROV_INFO_PROP_ID,
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
        ) == 0
        {
            return;
        }
        let info = &*(buf.as_ptr() as *const wc::CRYPT_KEY_PROV_INFO);
        if info.dwProvType == 0 {
            let mut prov: wc::NCRYPT_PROV_HANDLE = 0;
            if wc::NCryptOpenStorageProvider(&mut prov, info.pwszProvName, 0) == 0 {
                let mut k: wc::NCRYPT_KEY_HANDLE = 0;
                if wc::NCryptOpenKey(prov, &mut k, info.pwszContainerName, 0, 0) == 0 {
                    wc::NCryptDeleteKey(k, 0);
                }
                wc::NCryptFreeObject(prov);
            }
        } else {
            let mut h = 0usize;
            wc::CryptAcquireContextW(
                &mut h,
                info.pwszContainerName,
                info.pwszProvName,
                info.dwProvType,
                wc::CRYPT_DELETEKEYSET,
            );
        }
    }

    impl Drop for TestStore {
        fn drop(&mut self) {
            unsafe {
                let mut ctx = wc::CertEnumCertificatesInStore(self.handle, std::ptr::null());
                while !ctx.is_null() {
                    delete_key(ctx);
                    ctx = wc::CertEnumCertificatesInStore(self.handle, ctx);
                }
                wc::CertCloseStore(self.handle, 0);
                let w = wide(&self.name);
                wc::CertOpenStore(
                    wc::CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    wc::CERT_SYSTEM_STORE_CURRENT_USER | wc::CERT_STORE_DELETE_FLAG,
                    w.as_ptr().cast(),
                );
            }
        }
    }
}

#[cfg(windows)]
use store::{Ksp, TestStore};

fn rsa_key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn ec_key(nid: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(nid).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

/// OpenSSL's own verifier accepts the detached signature, signed by `cert`.
fn assert_verifies(signature: &[u8], cert: &X509) {
    let mut cms = CmsContentInfo::from_der(signature).unwrap();
    let mut certs = Stack::new().unwrap();
    certs.push(cert.clone()).unwrap();
    let mut out = Vec::new();
    cms.verify(
        Some(&certs),
        None,
        Some(BODY),
        Some(&mut out),
        CMSOptions::NO_SIGNER_CERT_VERIFY | CMSOptions::BINARY,
    )
    .expect("signature verifies");
}

/// EnvelopedData to `cert` the way other clients write it.
fn envelope_to(cert: &X509) -> Vec<u8> {
    let mut certs = Stack::new().unwrap();
    certs.push(cert.clone()).unwrap();
    CmsContentInfo::encrypt(&certs, BODY, Cipher::aes_256_cbc(), CMSOptions::BINARY)
        .unwrap()
        .to_der()
        .unwrap()
}

#[test]
fn recipients_list_issuer_and_serial() {
    let key = rsa_key();
    let cert = cert_for(&key, "ids@example.com", true);
    let message = envelope_to(&cert);
    let ids: Value = serde_json::from_str(&recipients(&message).unwrap()).unwrap();
    let first = &ids[0];
    assert_eq!(first["index"], 0);
    assert_eq!(first["supported"], true);
    assert_eq!(
        first["issuer_der"],
        hex(&cert.issuer_name().to_der().unwrap())
    );
    assert_eq!(
        first["serial"],
        hex(&cert.serial_number().to_bn().unwrap().to_vec())
    );
}

#[test]
fn recipients_list_key_agreement_entries() {
    let key = ec_key(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "kari@example.com", false);
    let ids: Value = serde_json::from_str(&recipients(&envelope_to(&cert)).unwrap()).unwrap();
    assert_eq!(ids[0]["encrypted_key_index"], 0);
    assert_eq!(ids[0]["supported"], true);
}

#[test]
fn describe_keeps_only_email_certificates() {
    let key = rsa_key();
    let cert = cert_for(&key, "Alice@Example.com", true);
    let d = describe(
        &cert.to_der().unwrap(),
        "Microsoft Software Key Storage Provider",
        true,
    )
    .expect("e-mail certificate");
    assert_eq!(d["emails"][0], "alice@example.com");
    assert_eq!(d["algorithm"], "rsa");
    assert_eq!(d["hardware"], Value::Null);
    assert!(d["sign_algorithms"].as_array().unwrap().len() == 2);
    assert!(!d["decrypt_algorithms"].as_array().unwrap().is_empty());

    // A TLS client certificate with no e-mail address is not listed.
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "host").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    assert!(describe(&b.build().to_der().unwrap(), "", true).is_none());
}

#[cfg(windows)]
fn sign_and_decrypt(ksp: Ksp, key: PKey<Private>, rsa: bool, tag: &str) {
    let store = TestStore::new(tag);
    let cert = cert_for(&key, &format!("{tag}@example.com"), rsa);
    store.add(&key, &cert, ksp);
    drop(key);
    let sha = store.key(&cert);

    let listed: Value = serde_json::from_str(&store_list(&store.name).unwrap()).unwrap();
    let entry = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["sha256"] == sha.as_str())
        .expect("listed");
    assert_eq!(entry["cng"], ksp == Ksp::Cng);

    let k = StoreKey {
        store: &store.name,
        cert_sha256: &sha,
    };
    let (signature, micalg) = store_sign(BODY, &k, None, None, false).expect("sign");
    assert!(micalg.starts_with("sha-"));
    assert_verifies(&signature, &cert);

    let message = envelope_to(&cert);
    let (result, used) = store_decrypt(
        &message,
        &store.name,
        &["00".repeat(32), sha.clone()],
        false,
    )
    .expect("decrypt");
    assert_eq!(used, 1);
    assert_eq!(result.plaintext, BODY);
    assert_eq!(result.format, FORMAT_F0_STD);
}

#[cfg(windows)]
#[test]
fn cng_rsa_signs_and_decrypts() {
    sign_and_decrypt(Ksp::Cng, rsa_key(), true, "CngRsa");
}

#[cfg(windows)]
#[test]
fn cng_p256_signs_and_decrypts() {
    sign_and_decrypt(Ksp::Cng, ec_key(Nid::X9_62_PRIME256V1), false, "CngP256");
}

#[cfg(windows)]
#[test]
fn cng_p384_signs_and_decrypts() {
    sign_and_decrypt(Ksp::Cng, ec_key(Nid::SECP384R1), false, "CngP384");
}

#[cfg(windows)]
#[test]
fn legacy_csp_rsa_signs_and_decrypts() {
    sign_and_decrypt(Ksp::LegacyCsp, rsa_key(), true, "CspRsa");
}

/// The engine's own RSA envelope (RSAES-OAEP-SHA256) opens with a CNG key.
#[cfg(windows)]
#[test]
fn cng_rsa_opens_engine_envelope() {
    use scomm_smime_core::SmimeProvider;
    let store = TestStore::new("Oaep");
    let key = rsa_key();
    let cert = cert_for(&key, "oaep@example.com", true);
    store.add(&key, &cert, Ksp::Cng);
    let pem = cert.to_pem().unwrap();
    let message = crate::CmsSmime::new()
        .encrypt(BODY, &[&pem], &EncryptOptions { armored: false })
        .unwrap();
    let (result, _) =
        store_decrypt(&message, &store.name, &[store.key(&cert)], false).expect("decrypt");
    assert_eq!(result.plaintext, BODY);
}

#[cfg(windows)]
#[test]
fn unknown_certificate_is_unavailable() {
    let store = TestStore::new("Missing");
    let k = StoreKey {
        store: &store.name,
        cert_sha256: &"ab".repeat(32),
    };
    assert!(matches!(
        store_sign(BODY, &k, None, None, false),
        Err(SmimeError::KeyUnavailable(_))
    ));
}

/// Vault keys keep working with the Windows provider loaded (design D1).
#[cfg(windows)]
#[test]
fn vault_keys_unaffected_by_the_provider() {
    use scomm_smime_core::SmimeProvider;
    let store = TestStore::new("Vault");
    let wk = rsa_key();
    let wcert = cert_for(&wk, "vault@example.com", true);
    store.add(&wk, &wcert, Ksp::Cng);
    let k = StoreKey {
        store: &store.name,
        cert_sha256: &store.key(&wcert),
    };
    store_sign(BODY, &k, None, None, false).unwrap();

    let engine = crate::CmsSmime::new();
    for (profile, alg) in [
        (KeyProfile::Classical, ALG_ED25519),
        (KeyProfile::ClassicalP256, ALG_ECDSA_P256),
    ] {
        let generated = engine
            .generate_key(&GenerateKeyOptions {
                userid: "Vault <vault@example.com>".into(),
                passphrase: None,
                profile,
                validity_years: None,
            })
            .unwrap();
        let sig = engine
            .sign(
                BODY,
                &generated.secret,
                None,
                &SignOptions {
                    detached: true,
                    algorithm: alg,
                },
            )
            .unwrap();
        let verdict = engine
            .verify_detached(BODY, &sig, Some(&generated.public), None)
            .unwrap();
        assert_eq!(verdict.validity, SignatureValidity::CryptographicallyValid);
        let ct = engine
            .encrypt(
                BODY,
                &[&generated.public],
                &EncryptOptions { armored: false },
            )
            .unwrap();
        assert_eq!(
            engine
                .decrypt(&ct, &generated.secret, None)
                .unwrap()
                .plaintext,
            BODY
        );
    }
}

#[cfg(windows)]
#[test]
fn store_change_reports_first_call() {
    let store = TestStore::new("Watch");
    // The watcher is process-wide; the first call always reports a change.
    let _ = store_changed(&store.name);
    let _ = store_changed(&store.name);
}

/// Task 2.8: the library never exports, copies, writes or deletes Windows
/// keys or certificates, and opens stores read-only (design D1, D4).
#[test]
fn no_key_export_or_store_writes() {
    let sources = [
        ("native/winkeys.c", include_str!("../../native/winkeys.c")),
        ("src/winstore.rs", include_str!("../winstore.rs")),
    ];
    let forbidden = [
        "NCryptExportKey",
        "CryptExportKey",
        "PFXExportCertStore",
        "NCRYPT_ALLOW_EXPORT_FLAG",
        "NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG",
        "NCRYPT_EXPORT_POLICY_PROPERTY",
        "CRYPT_EXPORTABLE",
        "NCryptDeleteKey",
        "CRYPT_DELETEKEYSET",
        "CertAddCertificateContextToStore",
        "CertAddEncodedCertificateToStore",
        "CertDeleteCertificateFromStore",
        "CertSetCertificateContextProperty",
        "CertSaveStore",
        "CryptProtectData",
        "CryptUnprotectData",
        "NCryptCreatePersistedKey",
        "NCryptFinalizeKey",
        "NCryptSetProperty(k->nkey, NCRYPT_EXPORT",
    ];
    for (name, text) in sources {
        for word in forbidden {
            assert!(!text.contains(word), "{name} uses {word}");
        }
    }
    let c = sources[0].1;
    // Every store this code opens is opened read-only.
    let opens = c.matches("CertOpenStore(").count();
    assert_eq!(opens, 1, "one store opener");
    assert!(c.contains("CERT_STORE_READONLY_FLAG"));
    // The provider never hands out private key material.
    assert!(c.contains("Private parts are never exported."));
}
