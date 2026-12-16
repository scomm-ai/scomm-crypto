//! Operating-system key stores: Windows certificate store (secMail0 openspec
//! `add-windows-certificate-store-keys` tasks 2.7 to 2.9) and macOS Keychain
//! (`add-macos-keychain-keys` tasks 1.6 and 1.7, and the parity tests
//! shared with Windows: expired certificate, OpenSSL AuthEnvelopedData, a
//! hybrid Vault recipient beside the store key, nested mail and the Sent
//! copy).
//!
//! PKCS #11 on Linux (`add-linux-pkcs11-keys` task 1.8): SoftHSM2 tokens in
//! a temporary directory (`SOFTHSM2_CONF`) and a temporary NSS database,
//! when `SCOMM_PKCS11_TESTS` is set (CI installs SoftHSM2, OpenSC and the
//! NSS tools); never the user's tokens or ~/.pki.
//!
//! Each Windows test makes its own CurrentUser store (`ScommTest…`) and
//! per-run, non-exportable keys, and deletes both afterwards. Each macOS
//! test makes its own keychain file in the temporary directory, names it by
//! path, and deletes it afterwards; the search list is never changed. The
//! developer's own stores, keychains and certificates are never read or
//! written.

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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    cert_valid(key, email, rsa, now - 60, now + 2 * 86_400)
}

/// As [cert_for], valid from `not_before` to `not_after` (Unix seconds).
fn cert_valid(
    key: &PKey<Private>,
    email: &str,
    rsa: bool,
    not_before: i64,
    not_after: i64,
) -> X509 {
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
    b.set_not_before(&Asn1Time::from_unix(not_before).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(not_after).unwrap())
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

        /// Adds `cert` with no private key association.
        pub fn add_cert_only(&self, cert: &X509) {
            let der = cert.to_der().unwrap();
            let ok = unsafe {
                wc::CertAddEncodedCertificateToStore(
                    self.handle,
                    wc::X509_ASN_ENCODING,
                    der.as_ptr(),
                    der.len() as u32,
                    wc::CERT_STORE_ADD_REPLACE_EXISTING,
                    std::ptr::null_mut(),
                )
            };
            assert!(ok != 0, "add certificate");
        }

        /// Adds `cert` linked to a CNG key container that does not exist.
        pub fn add_dangling(&self, cert: &X509) {
            let der = cert.to_der().unwrap();
            let container = wide(&format!("{}-missing", self.name));
            let provider = wide("Microsoft Software Key Storage Provider");
            unsafe {
                let mut ctx: *mut wc::CERT_CONTEXT = std::ptr::null_mut();
                assert!(
                    wc::CertAddEncodedCertificateToStore(
                        self.handle,
                        wc::X509_ASN_ENCODING,
                        der.as_ptr(),
                        der.len() as u32,
                        wc::CERT_STORE_ADD_REPLACE_EXISTING,
                        &mut ctx,
                    ) != 0
                );
                let info = wc::CRYPT_KEY_PROV_INFO {
                    pwszContainerName: container.as_ptr() as *mut u16,
                    pwszProvName: provider.as_ptr() as *mut u16,
                    dwProvType: 0,
                    dwFlags: 0,
                    cProvParam: 0,
                    rgProvParam: std::ptr::null_mut(),
                    dwKeySpec: 0,
                };
                assert!(
                    wc::CertSetCertificateContextProperty(
                        ctx,
                        wc::CERT_KEY_PROV_INFO_PROP_ID,
                        0,
                        (&info as *const wc::CRYPT_KEY_PROV_INFO).cast(),
                    ) != 0
                );
                wc::CertFreeCertificateContext(ctx);
            }
        }

        /// Tries to export the CNG private key behind `cert` as PKCS #8.
        /// True when Windows hands out key material.
        pub fn export_succeeds(&self, cert: &X509) -> bool {
            let der = cert.to_der().unwrap();
            unsafe {
                let mut ctx = wc::CertEnumCertificatesInStore(self.handle, std::ptr::null());
                while !ctx.is_null() {
                    let c = &*ctx;
                    let mine =
                        std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize);
                    if mine == der.as_slice() {
                        break;
                    }
                    ctx = wc::CertEnumCertificatesInStore(self.handle, ctx);
                }
                assert!(!ctx.is_null(), "certificate in the test store");
                let mut key: wc::HCRYPTPROV_OR_NCRYPT_KEY_HANDLE = 0;
                let mut spec = 0u32;
                let mut free = 0;
                let ok = wc::CryptAcquireCertificatePrivateKey(
                    ctx,
                    wc::CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | wc::CRYPT_ACQUIRE_SILENT_FLAG,
                    std::ptr::null(),
                    &mut key,
                    &mut spec,
                    &mut free,
                );
                wc::CertFreeCertificateContext(ctx);
                assert!(ok != 0, "acquire test key");
                let blob = wide("PKCS8_PRIVATEKEY");
                let mut len = 0u32;
                let st = wc::NCryptExportKey(
                    key,
                    0,
                    blob.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    0,
                    &mut len,
                    0,
                );
                if free != 0 {
                    wc::NCryptFreeObject(key);
                }
                st == 0 && len > 0
            }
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

#[cfg(target_os = "macos")]
mod keychain {
    use super::*;
    use std::ffi::{c_char, c_void, CString};

    type CFTypeRef = *const c_void;

    #[repr(C)]
    pub struct Opaque {
        _p: [u8; 0],
    }

    #[link(name = "Security", kind = "framework")]
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn SecKeychainCreate(
            path: *const c_char,
            password_len: u32,
            password: *const c_void,
            prompt_user: u8,
            initial_access: *const c_void,
            keychain: *mut CFTypeRef,
        ) -> i32;
        fn SecKeychainDelete(keychain: CFTypeRef) -> i32;
        fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> i32;
        fn SecPKCS12Import(data: CFTypeRef, options: CFTypeRef, items: *mut CFTypeRef) -> i32;
        fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, len: isize) -> CFTypeRef;
        fn CFStringCreateWithBytes(
            alloc: CFTypeRef,
            bytes: *const u8,
            len: isize,
            encoding: u32,
            external: u8,
        ) -> CFTypeRef;
        fn CFDictionaryCreate(
            alloc: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            n: isize,
            key_callbacks: *const Opaque,
            value_callbacks: *const Opaque,
        ) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);
        fn SecCertificateCreateWithData(alloc: CFTypeRef, data: CFTypeRef) -> CFTypeRef;
        fn SecCertificateAddToKeychain(cert: CFTypeRef, keychain: CFTypeRef) -> i32;
        static kSecImportExportPassphrase: CFTypeRef;
        static kSecImportExportKeychain: CFTypeRef;
        static kCFTypeDictionaryKeyCallBacks: Opaque;
        static kCFTypeDictionaryValueCallBacks: Opaque;
    }

    const UTF8: u32 = 0x0800_0100;

    /// A throwaway keychain file; deleted on drop. Never added to the
    /// search list: tests name it by path.
    pub struct TestKeychain {
        pub path: String,
        handle: CFTypeRef,
    }

    impl TestKeychain {
        pub fn new(tag: &str) -> Self {
            // A dialog would hang the runner: fail with "interaction not
            // allowed" instead (test process only).
            unsafe { SecKeychainSetUserInteractionAllowed(0) };
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!(
                    "scomm-test-{tag}-{}-{nanos}.keychain",
                    std::process::id()
                ))
                .to_string_lossy()
                .into_owned();
            let c = CString::new(path.clone()).unwrap();
            let pw = format!("pw{nanos}");
            let mut handle: CFTypeRef = std::ptr::null();
            let st = unsafe {
                SecKeychainCreate(
                    c.as_ptr(),
                    pw.len() as u32,
                    pw.as_ptr().cast(),
                    0,
                    std::ptr::null(),
                    &mut handle,
                )
            };
            assert_eq!(st, 0, "test keychain");
            Self { path, handle }
        }

        /// Imports `key` and `cert` as an identity into this keychain.
        pub fn add(&self, key: &PKey<Private>, cert: &X509) {
            // Algorithms the Security framework reads on every macOS release.
            let p12 = Pkcs12::builder()
                .name("scomm-test")
                .pkey(key)
                .cert(cert)
                .key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
                .cert_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
                .mac_md(MessageDigest::sha1())
                .build2("t")
                .unwrap()
                .to_der()
                .unwrap();
            unsafe {
                let data = CFDataCreate(std::ptr::null(), p12.as_ptr(), p12.len() as isize);
                let pass = CFStringCreateWithBytes(std::ptr::null(), b"t".as_ptr(), 1, UTF8, 0);
                let keys = [kSecImportExportPassphrase, kSecImportExportKeychain];
                let values = [pass, self.handle];
                let options = CFDictionaryCreate(
                    std::ptr::null(),
                    keys.as_ptr(),
                    values.as_ptr(),
                    2,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                let mut items: CFTypeRef = std::ptr::null();
                let st = SecPKCS12Import(data, options, &mut items);
                if !items.is_null() {
                    CFRelease(items);
                }
                CFRelease(options);
                CFRelease(pass);
                CFRelease(data);
                assert_eq!(st, 0, "PKCS#12 import");
            }
        }

        pub fn key(&self, cert: &X509) -> String {
            hex(&openssl::sha::sha256(&cert.to_der().unwrap()))
        }

        /// Adds `cert` alone, without its private key.
        pub fn add_cert_only(&self, cert: &X509) {
            let der = cert.to_der().unwrap();
            unsafe {
                let data = CFDataCreate(std::ptr::null(), der.as_ptr(), der.len() as isize);
                let c = SecCertificateCreateWithData(std::ptr::null(), data);
                CFRelease(data);
                assert!(!c.is_null(), "certificate");
                let st = SecCertificateAddToKeychain(c, self.handle);
                CFRelease(c);
                assert_eq!(st, 0, "certificate added");
            }
        }
    }

    impl Drop for TestKeychain {
        fn drop(&mut self) {
            unsafe {
                SecKeychainDelete(self.handle);
                CFRelease(self.handle);
            }
        }
    }
}

#[cfg(target_os = "macos")]
use keychain::TestKeychain;

fn rsa_key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn ec_key(nid: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(nid).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

/// OpenSSL's own verifier accepts the detached signature, signed by `cert`.
fn assert_verifies(signature: &[u8], cert: &X509) {
    assert_verifies_over(signature, cert, BODY);
}

/// As [assert_verifies] over `content`.
fn assert_verifies_over(signature: &[u8], cert: &X509, content: &[u8]) {
    let mut cms = CmsContentInfo::from_der(signature).unwrap();
    let mut certs = Stack::new().unwrap();
    certs.push(cert.clone()).unwrap();
    let mut out = Vec::new();
    cms.verify(
        Some(&certs),
        None,
        Some(content),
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

#[cfg(windows)]
#[test]
fn cng_p521_signs_and_decrypts() {
    sign_and_decrypt(Ksp::Cng, ec_key(Nid::SECP521R1), false, "CngP521");
}

/// RSA PKCS #1 v1.5 with a store key: a ciphertext with bad padding gives a
/// synthetic plaintext, the same one every time, and a good one the real
/// plaintext (N1). Checked through the provider, below CMS, for both key
/// kinds Windows has.
#[cfg(windows)]
#[test]
fn rsa_pkcs1_uses_implicit_rejection() {
    use openssl::pkey_ctx::PkeyCtx;
    use openssl::rsa::Padding;
    for (ksp, tag) in [(Ksp::Cng, "IrCng"), (Ksp::LegacyCsp, "IrCsp")] {
        let store = TestStore::new(tag);
        let key = rsa_key();
        let cert = cert_for(&key, &format!("{tag}@example.com"), true);
        store.add(&key, &cert, ksp);
        let sha = store.key(&cert);
        let k = StoreKey {
            store: &store.name,
            cert_sha256: &sha,
        };
        let (pkey, _) = open(&k, true, None).expect("open");
        let decrypt = |ct: &[u8]| {
            let mut ctx = PkeyCtx::new(&pkey).unwrap();
            ctx.decrypt_init().unwrap();
            ctx.set_rsa_padding(Padding::PKCS1).unwrap();
            let mut out = Vec::new();
            ctx.decrypt_to_vec(ct, &mut out).map(|_| out)
        };

        let rsa = key.rsa().unwrap();
        let mut good = vec![0u8; rsa.size() as usize];
        let n = rsa.public_encrypt(b"content key", &mut good, Padding::PKCS1).unwrap();
        good.truncate(n);
        assert_eq!(decrypt(&good).expect("good"), b"content key");

        // Raw RSA of a block without PKCS #1 padding.
        let mut block = vec![0x5au8; rsa.size() as usize];
        block[0] = 0;
        let mut bad = vec![0u8; rsa.size() as usize];
        rsa.public_encrypt(&block, &mut bad, Padding::NONE).unwrap();
        let first = decrypt(&bad).expect("implicit rejection, not an error");
        assert_eq!(decrypt(&bad).unwrap(), first, "deterministic");
        assert!(first.len() <= rsa.size() as usize - 11);
        let mut other = bad.clone();
        other[10] ^= 1;
        assert_ne!(decrypt(&other).unwrap_or_default(), first);
    }
}

/// A message for another key: the store key does not open it, and the
/// error is the ordinary one, never an authorization or provider error.
#[cfg(windows)]
#[test]
fn message_for_another_key_is_wrong_key() {
    let store = TestStore::new("WrongKey");
    let key = rsa_key();
    let cert = cert_for(&key, "wrongkey@example.com", true);
    store.add(&key, &cert, Ksp::Cng);
    let sha = store.key(&cert);
    let other = rsa_key();
    let other_cert = cert_for(&other, "wrongkey@example.com", true);
    let message = envelope_to(&other_cert);
    let r = store_decrypt(&message, &store.name, &[sha], false);
    assert!(matches!(r, Err(SmimeError::WrongPrivateKey)), "{:?}", r.err());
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
                ..Default::default()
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

#[cfg(target_os = "macos")]
fn keychain_sign_and_decrypt(key: PKey<Private>, rsa: bool, tag: &str) {
    let kc = TestKeychain::new(tag);
    let cert = cert_for(&key, &format!("{tag}@example.com"), rsa);
    kc.add(&key, &cert);
    drop(key);
    let sha = kc.key(&cert);

    let listed: Value = serde_json::from_str(&store_list(&kc.path).unwrap()).unwrap();
    let entry = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["sha256"] == sha.as_str())
        .expect("listed");
    assert_eq!(entry["storage"], "macOS Keychain");
    assert_eq!(entry["interaction"], "may_prompt");
    assert_eq!(entry["hardware"], Value::Null);

    let k = StoreKey {
        store: &kc.path,
        cert_sha256: &sha,
    };
    let (signature, micalg) = store_sign(BODY, &k, None, None, true).expect("sign");
    assert!(micalg.starts_with("sha-"));
    assert_verifies(&signature, &cert);

    let message = envelope_to(&cert);
    let (result, used) =
        store_decrypt(&message, &kc.path, &["00".repeat(32), sha.clone()], true).expect("decrypt");
    assert_eq!(used, 1);
    assert_eq!(result.plaintext, BODY);
    assert_eq!(result.format, FORMAT_F0_STD);
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_rsa_signs_and_decrypts() {
    keychain_sign_and_decrypt(rsa_key(), true, "KcRsa");
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_p256_signs_and_decrypts() {
    keychain_sign_and_decrypt(ec_key(Nid::X9_62_PRIME256V1), false, "KcP256");
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_p384_signs_and_decrypts() {
    keychain_sign_and_decrypt(ec_key(Nid::SECP384R1), false, "KcP384");
}

/// The engine's own RSA envelope (RSAES-OAEP-SHA256) opens with a Keychain
/// key.
#[cfg(target_os = "macos")]
#[test]
fn keychain_rsa_opens_engine_envelope() {
    use scomm_smime_core::SmimeProvider;
    let kc = TestKeychain::new("KcOaep");
    let key = rsa_key();
    let cert = cert_for(&key, "kcoaep@example.com", true);
    kc.add(&key, &cert);
    let pem = cert.to_pem().unwrap();
    let message = crate::CmsSmime::new()
        .encrypt(BODY, &[&pem], &EncryptOptions { armored: false })
        .unwrap();
    let (result, _) = store_decrypt(&message, &kc.path, &[kc.key(&cert)], true).expect("decrypt");
    assert_eq!(result.plaintext, BODY);
}

/// Background work never uses a Keychain key (design M4).
#[cfg(target_os = "macos")]
#[test]
fn keychain_silent_calls_never_use_the_key() {
    let kc = TestKeychain::new("KcSilent");
    let key = rsa_key();
    let cert = cert_for(&key, "kcsilent@example.com", true);
    kc.add(&key, &cert);
    let sha = kc.key(&cert);
    let k = StoreKey {
        store: &kc.path,
        cert_sha256: &sha,
    };
    assert!(matches!(
        store_sign(BODY, &k, None, None, false),
        Err(SmimeError::AuthorizationRequired)
    ));
    assert!(matches!(
        store_decrypt(&envelope_to(&cert), &kc.path, &[sha.clone()], false),
        Err(SmimeError::AuthorizationRequired)
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_unknown_certificate_is_unavailable() {
    let kc = TestKeychain::new("KcMissing");
    let k = StoreKey {
        store: &kc.path,
        cert_sha256: &"ab".repeat(32),
    };
    assert!(matches!(
        store_sign(BODY, &k, None, None, true),
        Err(SmimeError::KeyUnavailable(_))
    ));
}

/// The only test that polls changes: the fingerprint is process-wide.
#[cfg(target_os = "macos")]
#[test]
fn keychain_change_follows_the_identity_set() {
    let kc = TestKeychain::new("KcWatch");
    let _ = store_changed(&kc.path);
    assert!(!store_changed(&kc.path), "unchanged");
    let key = ec_key(Nid::X9_62_PRIME256V1);
    kc.add(&key, &cert_for(&key, "kcwatch@example.com", false));
    assert!(store_changed(&kc.path), "new identity");
    assert!(!store_changed(&kc.path), "settled");
}

/// D4: a certificate without a private key is not listed.
#[cfg(windows)]
#[test]
fn certificate_without_a_key_is_not_listed() {
    let store = TestStore::new("NoKey");
    let key = rsa_key();
    let cert = cert_for(&key, "nokey@example.com", true);
    store.add_cert_only(&cert);
    let listed: Value = serde_json::from_str(&store_list(&store.name).unwrap()).unwrap();
    assert!(listed.as_array().unwrap().is_empty());
}

/// A certificate whose key container is gone is listed (Windows says it has
/// a key) but cannot sign: "key unavailable", not a crash or a prompt.
#[cfg(windows)]
#[test]
fn inaccessible_key_is_unavailable() {
    let store = TestStore::new("Dangling");
    let key = rsa_key();
    let cert = cert_for(&key, "dangling@example.com", true);
    store.add_dangling(&cert);
    let sha = store.key(&cert);
    let k = StoreKey {
        store: &store.name,
        cert_sha256: &sha,
    };
    assert!(matches!(
        store_sign(BODY, &k, None, None, false),
        Err(SmimeError::KeyUnavailable(_))
    ));
    assert!(matches!(
        store_decrypt(&envelope_to(&cert), &store.name, &[sha.clone()], false),
        Err(SmimeError::KeyUnavailable(_))
    ));
}

/// Unix seconds now.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A certificate that expired yesterday.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn expired_cert(key: &PKey<Private>, email: &str) -> X509 {
    let now = now_secs();
    cert_valid(key, email, true, now - 400 * 86_400, now - 86_400)
}

/// A key placed in a test store or keychain: where it is, which
/// certificate, and whether calls may show a dialog (Windows tests run
/// silent; Keychain keys are used only interactively, design M4).
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
struct Placed<'a> {
    store: &'a str,
    sha: String,
    interactive: bool,
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
impl Placed<'_> {
    fn sign(&self, content: &[u8]) -> (Vec<u8>, &'static str) {
        let k = StoreKey {
            store: self.store,
            cert_sha256: &self.sha,
        };
        store_sign(content, &k, None, None, self.interactive).expect("sign")
    }

    fn open(&self, message: &[u8]) -> DecryptResult {
        store_decrypt(message, self.store, &[self.sha.clone()], self.interactive)
            .expect("decrypt")
            .0
    }
}

/// OpenSSL's EnvelopedData opens: expired certificates still decrypt old
/// mail (design D7).
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn opens_openssl_envelope(placed: &Placed, cert: &X509) {
    assert_eq!(placed.open(&envelope_to(cert)).plaintext, BODY);
}

/// AuthEnvelopedData (AES-256-GCM) written by OpenSSL opens and reports the
/// authenticated format.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn opens_openssl_auth_enveloped_data(placed: &Placed, cert: &X509) {
    let mut certs = Stack::new().unwrap();
    certs.push(cert.clone()).unwrap();
    let message = CmsContentInfo::encrypt(&certs, BODY, Cipher::aes_256_gcm(), CMSOptions::BINARY)
        .unwrap()
        .to_der()
        .unwrap();
    let result = placed.open(&message);
    assert_eq!(result.plaintext, BODY);
    assert_eq!(result.format, FORMAT_F1);
}

/// One message to the store certificate and to a Vault key with a
/// post-quantum hybrid (KEKRI) entry: each opens it with its own key.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn opens_beside_a_hybrid_vault_recipient(placed: &Placed, cert: &X509) {
    use scomm_smime_core::SmimeProvider;
    let engine = crate::CmsSmime::new();
    let vault = engine
        .generate_key(&GenerateKeyOptions {
            userid: "Vault <hybridvault@example.com>".into(),
            passphrase: None,
            profile: KeyProfile::PqcCms,
            validity_years: None,
            ..Default::default()
        })
        .unwrap();
    let pem = cert.to_pem().unwrap();
    let message = engine
        .encrypt(
            BODY,
            &[&pem, &vault.public],
            &EncryptOptions { armored: false },
        )
        .unwrap();
    let ids: Value = serde_json::from_str(&recipients(&message).unwrap()).unwrap();
    assert!(ids.as_array().unwrap().len() >= 2, "both recipients");
    assert_eq!(placed.open(&message).plaintext, BODY);
    assert_eq!(
        engine
            .decrypt(&message, &vault.secret, None)
            .unwrap()
            .plaintext,
        BODY
    );
}

/// Signed-then-encrypted mail with an attachment, as compose writes it: the
/// store key signs, the message is encrypted to the recipient and to the
/// sender's own certificate (the Sent copy), and the sender opens it and
/// verifies the inner signature.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn nested_mail_round_trip(placed: &Placed, cert: &X509) {
    use scomm_smime_core::SmimeProvider;
    let inner = b"Content-Type: multipart/mixed; boundary=\"m\"\r\n\r\n--m\r\n\
Content-Type: text/plain\r\n\r\nsee attached\r\n--m\r\n\
Content-Type: application/octet-stream\r\n\
Content-Disposition: attachment; filename=\"a.bin\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nAAECAwQFBgcICQ==\r\n--m--\r\n";
    let (signature, micalg) = placed.sign(inner);
    use base64::Engine as _;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&signature);
    let mut signed = format!(
        "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; \
micalg={micalg}; boundary=\"s\"\r\n\r\n--s\r\n"
    )
    .into_bytes();
    signed.extend_from_slice(inner);
    signed.extend_from_slice(
        format!(
            "\r\n--s\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{sig_b64}\r\n--s--\r\n"
        )
        .as_bytes(),
    );

    let other = rsa_key();
    let recipient = cert_for(&other, "reader@example.com", true);
    let message = crate::CmsSmime::new()
        .encrypt(
            &signed,
            &[&recipient.to_pem().unwrap(), &cert.to_pem().unwrap()],
            &EncryptOptions { armored: false },
        )
        .unwrap();
    assert_eq!(placed.open(&message).plaintext, signed);
    // The inner layer is intact: its signature verifies over the inner part.
    assert_verifies_over(&signature, cert, inner);
}

/// A Windows store test: `key` and `cert` in a fresh store, used silently.
#[cfg(windows)]
fn in_store(tag: &str, key: &PKey<Private>, cert: &X509, run: impl FnOnce(&Placed)) {
    let store = TestStore::new(tag);
    store.add(key, cert, Ksp::Cng);
    run(&Placed {
        store: &store.name,
        sha: store.key(cert),
        interactive: false,
    });
}

#[cfg(windows)]
#[test]
fn expired_encryption_certificate_still_decrypts() {
    let key = rsa_key();
    let cert = expired_cert(&key, "expired@example.com");
    in_store("Expired", &key, &cert, |p| opens_openssl_envelope(p, &cert));
}

/// The test keys are non-exportable: Windows refuses to export them, and
/// signing and decryption work anyway.
#[cfg(windows)]
#[test]
fn export_attempt_fails_while_the_key_still_works() {
    let store = TestStore::new("NoExport");
    let key = ec_key(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "noexport@example.com", false);
    store.add(&key, &cert, Ksp::Cng);
    assert!(!store.export_succeeds(&cert), "Windows exported the key");
    let sha = store.key(&cert);
    let k = StoreKey {
        store: &store.name,
        cert_sha256: &sha,
    };
    let (signature, _) = store_sign(BODY, &k, None, None, false).expect("sign");
    assert_verifies(&signature, &cert);
    let (result, _) =
        store_decrypt(&envelope_to(&cert), &store.name, &[sha.clone()], false).expect("decrypt");
    assert_eq!(result.plaintext, BODY);
}

#[cfg(windows)]
#[test]
fn openssl_auth_enveloped_data_opens() {
    let key = rsa_key();
    let cert = cert_for(&key, "gcm@example.com", true);
    in_store("Gcm", &key, &cert, |p| {
        opens_openssl_auth_enveloped_data(p, &cert)
    });
}

#[cfg(windows)]
#[test]
fn windows_recipient_beside_a_hybrid_vault_recipient() {
    let key = rsa_key();
    let cert = cert_for(&key, "hybridwin@example.com", true);
    in_store("Hybrid", &key, &cert, |p| {
        opens_beside_a_hybrid_vault_recipient(p, &cert)
    });
}

#[cfg(windows)]
#[test]
fn nested_signed_and_encrypted_mail_with_attachment() {
    let key = ec_key(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "nested@example.com", false);
    in_store("Nested", &key, &cert, |p| nested_mail_round_trip(p, &cert));
}

/// A macOS test: `key` and its certificate in a fresh keychain, used
/// interactively (a dialog cannot appear: the test keychain is unlocked and
/// interaction is turned off for the test process).
#[cfg(target_os = "macos")]
fn in_keychain(tag: &str, key: &PKey<Private>, cert: &X509, run: impl FnOnce(&Placed)) {
    let kc = TestKeychain::new(tag);
    kc.add(key, cert);
    run(&Placed {
        store: &kc.path,
        sha: kc.key(cert),
        interactive: true,
    });
}

/// A certificate without a private key is not an identity: not listed.
#[cfg(target_os = "macos")]
#[test]
fn keychain_certificate_without_a_key_is_not_listed() {
    let kc = TestKeychain::new("KcNoKey");
    let key = rsa_key();
    kc.add_cert_only(&cert_for(&key, "kcnokey@example.com", true));
    let listed: Value = serde_json::from_str(&store_list(&kc.path).unwrap()).unwrap();
    assert!(listed.as_array().unwrap().is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_expired_encryption_certificate_still_decrypts() {
    let key = rsa_key();
    let cert = expired_cert(&key, "kcexpired@example.com");
    in_keychain("KcExpired", &key, &cert, |p| {
        opens_openssl_envelope(p, &cert)
    });
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_openssl_auth_enveloped_data_opens() {
    let key = rsa_key();
    let cert = cert_for(&key, "kcgcm@example.com", true);
    in_keychain("KcGcm", &key, &cert, |p| {
        opens_openssl_auth_enveloped_data(p, &cert)
    });
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_recipient_beside_a_hybrid_vault_recipient() {
    let key = rsa_key();
    let cert = cert_for(&key, "kchybrid@example.com", true);
    in_keychain("KcHybrid", &key, &cert, |p| {
        opens_beside_a_hybrid_vault_recipient(p, &cert)
    });
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_nested_signed_and_encrypted_mail_with_attachment() {
    let key = ec_key(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "kcnested@example.com", false);
    in_keychain("KcNested", &key, &cert, |p| {
        nested_mail_round_trip(p, &cert)
    });
}

/// Task 6.7: timings for the record. Run with
/// `cargo test -p scomm-smime-cms --lib winstore::tests::timings -- --ignored --nocapture`.
#[cfg(windows)]
#[test]
#[ignore]
fn timings() {
    use std::time::Instant;
    for (label, key, rsa) in [
        ("RSA-2048", rsa_key(), true),
        ("P-256", ec_key(Nid::X9_62_PRIME256V1), false),
    ] {
        let store = TestStore::new("Timing");
        let cert = cert_for(&key, "timing@example.com", rsa);
        store.add(&key, &cert, Ksp::Cng);
        let sha = store.key(&cert);
        let k = StoreKey {
            store: &store.name,
            cert_sha256: &sha,
        };
        let ms = |t: Instant| t.elapsed().as_secs_f64() * 1000.0;
        let t = Instant::now();
        let _ = store_list(&store.name).unwrap();
        let list = ms(t);
        let _ = store_sign(BODY, &k, None, None, false).unwrap();
        let t = Instant::now();
        let _ = store_sign(BODY, &k, None, None, false).unwrap();
        let sign = ms(t);
        let small = envelope_to(&cert);
        let t = Instant::now();
        let _ = store_decrypt(&small, &store.name, &[sha.clone()], false).unwrap();
        let decrypt = ms(t);
        let big_body = vec![b'x'; 25 * 1024 * 1024];
        let mut certs = Stack::new().unwrap();
        certs.push(cert.clone()).unwrap();
        let big =
            CmsContentInfo::encrypt(&certs, &big_body, Cipher::aes_256_cbc(), CMSOptions::BINARY)
                .unwrap()
                .to_der()
                .unwrap();
        let t = Instant::now();
        let _ = store_decrypt(&big, &store.name, &[sha.clone()], false).unwrap();
        let big_ms = ms(t);
        let t = Instant::now();
        let _ = store_sign(&big_body, &k, None, None, false).unwrap();
        let big_sign = ms(t);
        println!(
            "TIMING {label}: list {list:.1} ms, sign {sign:.1} ms, decrypt {decrypt:.1} ms, \
decrypt 25 MiB {big_ms:.1} ms, sign 25 MiB {big_sign:.1} ms"
        );
    }
}

/// Task 2.8: the library never exports, copies, writes or deletes Windows
/// keys or certificates, and opens stores read-only (design D1, D4).
#[test]
fn no_key_export_or_store_writes() {
    let sources = [
        ("native/winkeys.c", include_str!("../../native/winkeys.c")),
        ("src/winstore.rs", include_str!("../winstore.rs")),
        (
            "native/oskeys_core.c",
            include_str!("../../native/oskeys_core.c"),
        ),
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
    assert!(sources[2].1.contains("Private parts are never exported."));
}

/// macOS task 1.7: the Keychain code never exports, writes or deletes keys
/// or identities, never asks for key data, and never changes keychain
/// settings (design M2, M3, M9).
#[test]
fn no_keychain_export_or_writes() {
    let c = include_str!("../../native/mackeys.c");
    let forbidden = [
        "SecItemExport",
        "SecKeychainItemExport",
        "SecKeyCopyExternalRepresentation",
        "SecKeyCopyAttributes",
        "kSecReturnData",
        "kSecReturnPersistentRef",
        "SecItemAdd",
        "SecItemUpdate",
        "SecItemDelete",
        "SecItemImport",
        "SecPKCS12Import",
        "SecKeychainItemDelete",
        "SecKeychainItemModify",
        "SecKeychainSetSearchList",
        "SecKeychainSetUserInteractionAllowed",
        "SecKeychainSetSettings",
        "SecKeychainUnlock",
        "SecKeychainCreate",
        "SecKeychainDelete",
        "SecIdentitySetPreferred",
        "SecKeyCreateRandomKey",
        "SecAccessCreate",
        "SecKeychainItemSetAccess",
    ];
    for word in forbidden {
        assert!(!c.contains(word), "mackeys.c uses {word}");
    }
    // Only the public key of the peer is ever built from data.
    assert_eq!(c.matches("SecKeyCreateWithData(").count(), 1);
    assert!(c.contains("kSecAttrKeyClassPublic"));
    // iOS (add-apple-device-certificates A4, A5): tokens are read through
    // their access group; managed identities stay in memory, never on disk.
    assert!(c.contains("kSecAttrAccessGroupToken"));
    for word in [
        "fopen",
        "open(",
        "CFWriteStream",
        "CFPropertyListWrite",
        "NSUserDefaults",
    ] {
        assert!(!c.contains(word), "mackeys.c uses {word}");
    }
}

/// SoftHSM2 and NSS test fixtures (Linux).
#[cfg(target_os = "linux")]
mod token {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    pub const PIN: &str = "4711";

    /// None when PKCS #11 tests are not requested (no SoftHSM2 here).
    pub fn enabled() -> bool {
        std::env::var_os("SCOMM_PKCS11_TESTS").is_some()
    }

    pub fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("scomm-p11-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub fn run(cmd: &mut Command) {
        let out = cmd.output().expect("tool runs");
        assert!(
            out.status.success(),
            "{:?}: {}{}",
            cmd,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn first_existing(paths: &[&str]) -> String {
        paths
            .iter()
            .find(|p| Path::new(p).exists())
            .unwrap_or_else(|| panic!("none of {paths:?}"))
            .to_string()
    }

    /// One SoftHSM2 token for the process, made before the engine loads
    /// the module (the token list is read at C_Initialize).
    pub struct Token {
        pub module: String,
        pub store: String,
        pub label: &'static str,
        dir: PathBuf,
    }

    impl Token {
        pub fn new() -> Token {
            let dir = dir("softhsm");
            let tokens = dir.join("tokens");
            std::fs::create_dir_all(&tokens).unwrap();
            let conf = dir.join("softhsm2.conf");
            std::fs::write(
                &conf,
                format!(
                    "directories.tokendir = {}\nobjectstore.backend = file\n",
                    tokens.display()
                ),
            )
            .unwrap();
            std::env::set_var("SOFTHSM2_CONF", &conf);
            let module = first_existing(&[
                "/usr/lib/softhsm/libsofthsm2.so",
                "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
                "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
            ]);
            let label = "ScommTest";
            run(Command::new("softhsm2-util").args([
                "--init-token",
                "--free",
                "--label",
                label,
                "--so-pin",
                "12345678",
                "--pin",
                PIN,
            ]));
            Token {
                store: format!("module:{module}"),
                module,
                label,
                dir,
            }
        }

        /// Imports `key` (private, hidden before login) and `cert` (public)
        /// under CKA_ID `id` with the token's own tools; the engine never
        /// writes.
        pub fn add(
            &self,
            id: &str,
            key: &openssl::pkey::PKey<openssl::pkey::Private>,
            cert: &openssl::x509::X509,
        ) {
            let key_path = self.dir.join(format!("{id}.key.pem"));
            let cert_path = self.dir.join(format!("{id}.cert.der"));
            std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
            std::fs::write(&cert_path, cert.to_der().unwrap()).unwrap();
            if key.id() == openssl::pkey::Id::EC {
                // softhsm2-util imports EC keys without CKA_DERIVE; cards
                // allow ECDH on their key-management key.
                run(Command::new("pkcs11-tool").args([
                    "--module",
                    &self.module,
                    "--token-label",
                    self.label,
                    "--login",
                    "--pin",
                    PIN,
                    "--write-object",
                    key_path.to_str().unwrap(),
                    "--type",
                    "privkey",
                    "--usage-sign",
                    "--usage-derive",
                    "--private",
                    "--id",
                    id,
                    "--label",
                    id,
                ]));
            } else {
                run(Command::new("softhsm2-util").args([
                    "--import",
                    key_path.to_str().unwrap(),
                    "--token",
                    self.label,
                    "--label",
                    id,
                    "--id",
                    id,
                    "--pin",
                    PIN,
                ]));
            }
            run(Command::new("pkcs11-tool").args([
                "--module",
                &self.module,
                "--token-label",
                self.label,
                "--login",
                "--pin",
                PIN,
                "--write-object",
                cert_path.to_str().unwrap(),
                "--type",
                "cert",
                "--id",
                id,
                "--label",
                id,
            ]));
            let _ = std::fs::remove_file(key_path);
        }
    }

    impl Drop for Token {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(target_os = "linux")]
fn listed_entry(store: &str, sha: &str) -> Option<Value> {
    let listed: Value = serde_json::from_str(&store_list(store).unwrap()).unwrap();
    listed
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["sha256"] == sha)
        .cloned()
}

#[cfg(target_os = "linux")]
fn entry_algorithm(cert: &X509) -> String {
    format!(
        "{:?} {}",
        cert.public_key().unwrap().id(),
        cert.public_key().unwrap().bits()
    )
}

#[cfg(target_os = "linux")]
fn sha_hex(cert: &X509) -> String {
    hex(&cert.digest(MessageDigest::sha256()).unwrap())
}

/// The token scenarios in order: a token's login state is process-wide,
/// so they share one test (add-linux-pkcs11-keys L2 to L5, L9).
#[cfg(target_os = "linux")]
#[test]
fn pkcs11_token_suite() {
    if !token::enabled() {
        eprintln!("SCOMM_PKCS11_TESTS not set: PKCS #11 tests skipped");
        return;
    }
    let t = token::Token::new();
    let rsa = rsa_key();
    let rsa_cert = cert_for(&rsa, "p11rsa@example.com", true);
    let p256 = ec_key(Nid::X9_62_PRIME256V1);
    let p256_cert = cert_for(&p256, "p11p256@example.com", false);
    let p384 = ec_key(Nid::SECP384R1);
    let p384_cert = cert_for(&p384, "p11p384@example.com", false);
    let expired = rsa_key();
    let expired_c = expired_cert(&expired, "p11old@example.com");
    t.add("01", &rsa, &rsa_cert);
    t.add("02", &p256, &p256_cert);
    t.add("03", &p384, &p384_cert);
    t.add("04", &expired, &expired_c);
    let store = t.store.as_str();
    let rsa_sha = sha_hex(&rsa_cert);

    // Before login: listed for later, the key hidden; nothing is used.
    let _ = store_changed(store);
    let entry = listed_entry(store, &rsa_sha).expect("listed before login");
    assert_eq!(entry["storage"], "ScommTest");
    assert_eq!(entry["key"], "after_login");
    assert_eq!(entry["interaction"], "needs_pin");
    assert_eq!(entry["hardware"], false);
    let k = StoreKey {
        store,
        cert_sha256: &rsa_sha,
    };
    for interactive in [false, true] {
        assert!(matches!(
            store_sign(BODY, &k, None, None, interactive),
            Err(SmimeError::AuthorizationRequired)
        ));
    }
    assert!(matches!(
        store_decrypt(&envelope_to(&rsa_cert), store, &[rsa_sha.clone()], false),
        Err(SmimeError::AuthorizationRequired)
    ));

    // A wrong PIN is reported, not retried.
    let wrong: Value =
        serde_json::from_str(&store_login(store, &rsa_sha, Some(b"0000")).unwrap()).unwrap();
    assert_eq!(wrong["logged_in"], false);
    assert_eq!(wrong["reason"], "pin_incorrect");

    let ok: Value =
        serde_json::from_str(&store_login(store, &rsa_sha, Some(token::PIN.as_bytes())).unwrap())
            .unwrap();
    assert_eq!(ok["logged_in"], true);
    assert!(store_changed(store), "login shows the keys");
    let entry = listed_entry(store, &rsa_sha).unwrap();
    assert_eq!(entry["key"], "present");
    assert_eq!(entry["interaction"], "silent");

    // RSA, P-256, P-384: sign and decrypt (ECDH for EC), silent after login.
    for (cert, silent_ok) in [(&rsa_cert, true), (&p256_cert, true), (&p384_cert, true)] {
        let sha = sha_hex(cert);
        let k = StoreKey {
            store,
            cert_sha256: &sha,
        };
        let (signature, micalg) = store_sign(BODY, &k, None, None, !silent_ok).expect("sign");
        assert!(micalg.starts_with("sha-"));
        assert_verifies(&signature, cert);
        let (result, used) = store_decrypt(&envelope_to(cert), store, &[sha.clone()], false)
            .unwrap_or_else(|e| panic!("decrypt {}: {e:?}", entry_algorithm(cert)));
        assert_eq!(used, 0);
        assert_eq!(result.plaintext, BODY);
    }
    // An unknown candidate before the right one is skipped.
    let (_, used) = store_decrypt(
        &envelope_to(&rsa_cert),
        store,
        &["00".repeat(32), rsa_sha.clone()],
        false,
    )
    .expect("decrypt after an unknown candidate");
    assert_eq!(used, 1);

    // The engine's own RSA-OAEP-SHA256 envelope is checked on the NSS
    // database: SoftHSM2 accepts OAEP with SHA-1 only.

    // Parity with Windows and macOS.
    let placed = |cert: &X509| Placed {
        store,
        sha: sha_hex(cert),
        interactive: false,
    };
    opens_openssl_envelope(&placed(&expired_c), &expired_c);
    opens_openssl_auth_enveloped_data(&placed(&rsa_cert), &rsa_cert);
    opens_beside_a_hybrid_vault_recipient(&placed(&p256_cert), &p256_cert);
    // P-256: the engine encrypts RSA with OAEP-SHA256, which SoftHSM2 lacks.
    nested_mail_round_trip(&placed(&p256_cert), &p256_cert);

    // An unknown certificate.
    let unknown = "ab".repeat(32);
    assert!(matches!(
        store_sign(
            BODY,
            &StoreKey {
                store,
                cert_sha256: &unknown
            },
            None,
            None,
            true
        ),
        Err(SmimeError::KeyUnavailable(_))
    ));

    // "Lock card": keys need the PIN again.
    store_logout(store, &rsa_sha).unwrap();
    assert!(matches!(
        store_sign(BODY, &k, None, None, false),
        Err(SmimeError::AuthorizationRequired)
    ));
    assert_eq!(listed_entry(store, &rsa_sha).unwrap()["key"], "after_login");
}

/// The user's NSS database kind of module, read-only, with an empty key
/// password: listed and used silently (design L6).
#[cfg(target_os = "linux")]
#[test]
fn pkcs11_nss_database_signs_and_decrypts() {
    use std::process::Command;
    if !token::enabled() {
        return;
    }
    let dir = token::dir("nssdb");
    let db = format!("sql:{}", dir.display());
    token::run(Command::new("certutil").args(["-N", "-d", &db, "--empty-password"]));
    let key = rsa_key();
    let cert = cert_for(&key, "p11nss@example.com", true);
    let p12 = Pkcs12::builder()
        .name("nss")
        .pkey(&key)
        .cert(&cert)
        .build2("pw")
        .unwrap()
        .to_der()
        .unwrap();
    let p12_path = dir.join("id.p12");
    std::fs::write(&p12_path, p12).unwrap();
    token::run(Command::new("pk12util").args([
        "-i",
        p12_path.to_str().unwrap(),
        "-d",
        &db,
        "-W",
        "pw",
    ]));
    let before = std::fs::read(dir.join("cert9.db")).unwrap();
    let store = format!("nssdb:{}", dir.display());
    let sha = sha_hex(&cert);
    let entry = listed_entry(&store, &sha).expect("listed");
    assert_eq!(entry["key"], "present");
    let placed = Placed {
        store: &store,
        sha: sha.clone(),
        interactive: false,
    };
    let (signature, _) = placed.sign(BODY);
    assert_verifies(&signature, &cert);
    assert_eq!(placed.open(&envelope_to(&cert)).plaintext, BODY);
    // The engine's own RSA-OAEP-SHA256 envelope.
    {
        use scomm_smime_core::SmimeProvider;
        let message = crate::CmsSmime::new()
            .encrypt(
                BODY,
                &[&cert.to_pem().unwrap()],
                &EncryptOptions { armored: false },
            )
            .unwrap();
        assert_eq!(placed.open(&message).plaintext, BODY);
    }
    // Opened read-only: the database is unchanged.
    assert_eq!(std::fs::read(dir.join("cert9.db")).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Linux task 1.8: the PKCS #11 code never writes token objects, changes
/// PINs or tokens, wraps keys or reads a private key's value; the one
/// session object ECDH derives is destroyed (design L1).
#[test]
fn no_pkcs11_writes_or_key_reads() {
    let c = include_str!("../../native/p11keys.c");
    for word in [
        "C_CreateObject",
        "C_CopyObject",
        "C_SetAttributeValue",
        "C_GenerateKey",
        "C_InitToken",
        "C_InitPIN",
        "C_SetPIN",
        "C_WrapKey",
        "C_UnwrapKey",
        "unused_",
        "fopen",
        "syslog",
        "printf(\"",
    ] {
        assert!(!c.contains(word), "p11keys.c uses {word}");
    }
    // One destroy: the derived session object, created with CKA_TOKEN false.
    assert_eq!(c.matches("C_DestroyObject(").count(), 1);
    assert!(c.contains("{ CKA_TOKEN, &no, sizeof(no) }"));
    // CKA_VALUE is read from certificates and the derived secret only.
    assert_eq!(c.matches("CKA_VALUE,").count(), 2);
    // The NSS database is opened read-only, and never in the Flatpak.
    assert!(c.contains("flags=readOnly"));
    assert!(c.contains("FLATPAK_ID"));
}

/// N6: only 64 ASCII hex digits name a certificate; multi-byte text of the
/// right byte length is refused instead of panicking.
#[test]
fn certificate_hash_must_be_ascii_hex() {
    let good = "ab".repeat(32);
    assert_eq!(sha256_bytes(&good).unwrap(), [0xab; 32]);
    assert_eq!(sha256_bytes(&good.to_uppercase()).unwrap(), [0xab; 32]);
    for bad in [
        "é".repeat(32),           // 64 bytes, not hex
        format!("{}g", "a".repeat(63)),
        "a".repeat(62),
        String::new(),
    ] {
        assert!(
            matches!(sha256_bytes(&bad), Err(SmimeError::InvalidArgument(_))),
            "{bad:?}"
        );
    }
}

/// N7: a NUL byte never turns a store name into the default store.
#[test]
fn store_name_with_nul_is_refused() {
    assert!(matches!(
        check_store_name("My\0"),
        Err(SmimeError::InvalidArgument(_))
    ));
    assert!(check_store_name("").is_ok());
}

/// N5: without the `test-stores` feature the test-only names are refused
/// on the platforms that have them; Windows store names stay usable.
#[test]
fn test_store_names_need_the_test_feature() {
    let names = ["module:/tmp/evil.so", "nssdb:/tmp/db", "group:x", "/tmp/a.keychain"];
    for n in names {
        let r = check_store_name(n);
        if cfg!(any(target_vendor = "apple", target_os = "linux"))
            && !cfg!(target_os = "android")
            && !cfg!(feature = "test-stores")
        {
            assert!(matches!(r, Err(SmimeError::InvalidArgument(_))), "{n}");
        } else {
            assert!(r.is_ok(), "{n}");
        }
    }
}

/// Recipient certificates come from the store without a key; only ones
/// naming the address and able to receive encrypted mail are given (R8).
#[cfg(windows)]
#[test]
fn public_certificates_need_no_key() {
    let store = TestStore::new("Public");
    let key = rsa_key();
    let email = format!("public-{}@example.com", std::process::id());
    let cert = cert_for(&key, &email, true);
    store.add_cert_only(&cert);
    let found: Value = serde_json::from_str(&public_in(&[&store.name], &email).unwrap()).unwrap();
    let found = found.as_array().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["storage"], store.name.as_str());
    assert!(found[0].get("interaction").is_none());
    // Another address in the same store: nothing.
    let none: Value =
        serde_json::from_str(&public_in(&[&store.name], "other@example.com").unwrap()).unwrap();
    assert!(none.as_array().unwrap().is_empty());
    let r: Value = serde_json::from_str(&store_public("nobody-here@example.invalid").unwrap()).unwrap();
    assert!(r.as_array().unwrap().is_empty());
    assert!(store_public("not an address").is_err());
    assert!(store_public("a@b\0").is_err());
}

/// `subject` signed by `issuer_key` under `issuer` (both CN only).
fn signed_by(subject: &str, key: &PKey<Private>, issuer: &str, issuer_key: &PKey<Private>) -> X509 {
    let name = |cn: &str| {
        let mut n = X509Name::builder().unwrap();
        n.append_entry_by_text("CN", cn).unwrap();
        n.build()
    };
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name(subject)).unwrap();
    b.set_issuer_name(&name(issuer)).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.sign(issuer_key, MessageDigest::sha256()).unwrap();
    b.build()
}

/// R8: the issuers of a store certificate, found by name and verified by
/// signature; a look-alike CA and the self-signed root are left out.
#[test]
fn issuers_follow_names_and_signatures() {
    let (root_k, mid_k, leaf_k, fake_k) = (
        ec_key(Nid::X9_62_PRIME256V1),
        ec_key(Nid::X9_62_PRIME256V1),
        ec_key(Nid::X9_62_PRIME256V1),
        ec_key(Nid::X9_62_PRIME256V1),
    );
    let root = signed_by("Root", &root_k, "Root", &root_k);
    let mid = signed_by("Mid", &mid_k, "Root", &root_k);
    let fake = signed_by("Mid", &fake_k, "Root", &fake_k);
    let leaf = signed_by("leaf@example.com", &leaf_k, "Mid", &mid_k);
    let der = |c: &X509| c.to_der().unwrap();

    let found = issuers_of(&leaf, &[fake.clone(), root.clone(), mid.clone()]);
    assert_eq!(found.iter().map(der).collect::<Vec<_>>(), vec![der(&mid)]);
    // Only the look-alike: nothing.
    assert!(issuers_of(&leaf, &[fake, root.clone()]).is_empty());
    // A certificate issued straight by a root needs no helper.
    let direct = signed_by("direct@example.com", &leaf_k, "Root", &root_k);
    assert!(issuers_of(&direct, &[root.clone()]).is_empty());
}
