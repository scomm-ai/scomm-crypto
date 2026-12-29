//! Mail to another person's ML-KEM certificate (RFC 9935, RFC 9936): OpenSSL
//! opens it with the private key, as any standard program would. Scomm itself
//! holds no such private key.

use std::ffi::{c_char, c_void};
use std::ptr;

use foreign_types::ForeignType;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::cms::CmsContentInfo;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509Name, X509};
use scomm_smime_cms::{cert_info, CmsSmime, DecryptEnvelope};
use scomm_smime_core::*;

const MSG: &[u8] = b"for the ML-KEM recipient";

extern "C" {
    fn EVP_PKEY_Q_keygen(
        ctx: *mut c_void,
        propq: *const c_char,
        name: *const c_char,
        ...
    ) -> *mut openssl_sys::EVP_PKEY;
}

fn mlkem_key(name: &std::ffi::CStr) -> PKey<Private> {
    openssl::init();
    unsafe {
        let key = EVP_PKEY_Q_keygen(ptr::null_mut(), ptr::null(), name.as_ptr());
        assert!(!key.is_null());
        PKey::from_ptr(key)
    }
}

/// A certificate for `key`, issued by a throwaway CA key: an ML-KEM key cannot
/// sign its own.
fn certificate(key: &PKey<Private>, usage: Option<&mut KeyUsage>, mail: bool) -> X509 {
    let ca = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let name = |cn: &str| {
        let mut n = X509Name::builder().unwrap();
        n.append_entry_by_text("CN", cn).unwrap();
        n.build()
    };
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
    b.set_serial_number(&serial).unwrap();
    b.set_subject_name(&name("Sara")).unwrap();
    b.set_issuer_name(&name("Test CA")).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap()).unwrap();
    b.set_pubkey(key).unwrap();
    if let Some(usage) = usage {
        b.append_extension(usage.critical().build().unwrap()).unwrap();
    }
    let mut eku = ExtendedKeyUsage::new();
    let eku = if mail { eku.email_protection() } else { eku.server_auth() };
    b.append_extension(eku.build().unwrap()).unwrap();
    let san = SubjectAlternativeName::new()
        .email("sara@example.com")
        .build(&b.x509v3_context(None, None))
        .unwrap();
    b.append_extension(san).unwrap();
    b.sign(&ca, MessageDigest::sha256()).unwrap();
    b.build()
}

fn pem(cert: &X509) -> Vec<u8> {
    cert.to_pem().unwrap()
}

fn encrypt(keys: &[&[u8]]) -> Result<Vec<u8>> {
    CmsSmime::new().encrypt(MSG, keys, &EncryptOptions { armored: false })
}

fn contains(der: &[u8], oid: &[u8]) -> bool {
    der.windows(oid.len()).any(|w| w == oid)
}

#[test]
fn a_standard_reader_opens_mail_to_an_mlkem_certificate() {
    for (name, shown, bits) in [
        (c"ML-KEM-768", "ml-kem-768", 768),
        (c"ML-KEM-1024", "ml-kem-1024", 1024),
    ] {
        let key = mlkem_key(name);
        for usage in [Some(KeyUsage::new().key_encipherment()), None] {
            let cert = certificate(&key, usage, true);
            let info = cert_info(&pem(&cert)).unwrap();
            assert_eq!((info.public_key_algorithm.as_str(), info.key_bits), (shown, bits));
            assert!(info.can_encrypt && !info.can_sign);

            let der = encrypt(&[&pem(&cert)]).unwrap();
            let cms = CmsContentInfo::from_der(&der).unwrap();
            assert_eq!(cms.decrypt(&key, &cert).unwrap(), MSG);
            // RFC 9936: id-ori-kem, HKDF with SHA-256, AES-256 key wrap.
            assert!(contains(&der, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 13, 3]));
            assert!(contains(&der, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 3, 28]));
            assert!(contains(&der, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 45]));
        }
    }
}

#[test]
fn every_kind_of_recipient_opens_the_same_message() {
    let key = mlkem_key(c"ML-KEM-768");
    let cert = certificate(&key, Some(KeyUsage::new().key_encipherment()), true);
    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let rsa_cert = certificate(&rsa, Some(KeyUsage::new().key_encipherment()), true);
    let p = CmsSmime::new();
    let own: Vec<GeneratedKey> = [
        KeyProfile::Classical,
        KeyProfile::ClassicalP256,
        KeyProfile::PqcEncryption,
        KeyProfile::PqcEncryptionHigh,
    ]
    .into_iter()
    .map(|profile| {
        p.generate_key(&GenerateKeyOptions {
            userid: "Alice <alice@example.com>".into(),
            passphrase: None,
            profile,
            ..Default::default()
        })
        .unwrap()
    })
    .collect();
    let (cert_pem, rsa_pem) = (pem(&cert), pem(&rsa_cert));
    let mut keys: Vec<&[u8]> = vec![&cert_pem, &rsa_pem];
    keys.extend(own.iter().map(|k| &k.public[..]));

    let der = encrypt(&keys).unwrap();
    for k in &own {
        assert_eq!(p.decrypt(&der, &k.secret, None).unwrap().plaintext, MSG);
    }
    let cms = CmsContentInfo::from_der(&der).unwrap();
    assert_eq!(cms.decrypt(&key, &cert).unwrap(), MSG);
    let cms = CmsContentInfo::from_der(&der).unwrap();
    assert_eq!(cms.decrypt(&rsa, &rsa_cert).unwrap(), MSG);

    let mut envelope = DecryptEnvelope::default();
    p.decrypt_with_details(&der, &own[0].secret, &mut envelope).unwrap();
    let kinds: Vec<_> = envelope.details.unwrap().recipients.iter().map(|r| r.kind).collect();
    assert_eq!(kinds.iter().filter(|k| **k == "kemri").count(), 1, "{kinds:?}");
}

#[test]
fn certificates_that_must_not_be_encrypted_to() {
    let small = certificate(
        &mlkem_key(c"ML-KEM-512"),
        Some(KeyUsage::new().key_encipherment()),
        true,
    );
    let info = cert_info(&pem(&small)).unwrap();
    assert_eq!(info.public_key_algorithm, "ml-kem-512");
    assert!(!info.can_encrypt);
    assert_eq!(
        encrypt(&[&pem(&small)]).unwrap_err(),
        SmimeError::RecipientWithoutEncryptionKey { index: 0 }
    );
    // Nor when a key bundle calls it something else.
    for alg in [ALG_MLKEM768, ALG_RSA_OAEP] {
        let bundle = serde_json::json!({"v": 1, "entries": [{
            "alg": alg, "purpose": "encryption", "spki_b64": "",
            "cert_pem": String::from_utf8(pem(&small)).unwrap(),
        }]});
        let refused = encrypt(&[&serde_json::to_vec(&bundle).unwrap()]).unwrap_err();
        assert_eq!(refused, SmimeError::InvalidKey("ML-KEM-512 recipient".into()));
    }

    let key = mlkem_key(c"ML-KEM-768");
    let wrong_usage = certificate(&key, Some(KeyUsage::new().key_agreement()), true);
    assert!(!cert_info(&pem(&wrong_usage)).unwrap().can_encrypt);
    let not_mail = certificate(&key, Some(KeyUsage::new().key_encipherment()), false);
    assert!(!cert_info(&pem(&not_mail)).unwrap().can_encrypt);
}
