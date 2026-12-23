//! `fix-e2ee-audit-phase-1` design 1 and 2 (audit S1, S2): a message with a
//! standard (RSA or EC) recipient is AES-256-CBC EnvelopedData; only
//! all-Scomm-KEM messages are AES-256-GCM AuthEnvelopedData. Within a bundle
//! EC is chosen before X25519.

use scomm_smime_cms::{inspect_public_envelope, CmsSmime};
use scomm_smime_core::*;
use serde_json::Value;

const MSG: &[u8] = b"Content-Type: text/plain\r\n\r\nhello";

fn generate(profile: KeyProfile, who: &str) -> GeneratedKey {
    CmsSmime::new()
        .generate_key(&GenerateKeyOptions {
            userid: format!("{who} <{who}@example.com>"),
            profile,
            validity_years: Some(3),
            ..Default::default()
        })
        .unwrap()
}

fn encrypt(keys: &[&[u8]]) -> Vec<u8> {
    CmsSmime::new()
        .encrypt(MSG, keys, &EncryptOptions { armored: false })
        .unwrap()
}

fn format(der: &[u8]) -> &'static str {
    inspect_public_envelope(der).unwrap().0
}

fn opens(der: &[u8], key: &GeneratedKey) -> DecryptResult {
    let r = CmsSmime::new().decrypt(der, &key.secret, None).unwrap();
    assert_eq!(r.plaintext, MSG);
    r
}

/// One bundle holding every entry of [a] and [b].
fn merged(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut x: Value = serde_json::from_slice(a).unwrap();
    let y: Value = serde_json::from_slice(b).unwrap();
    x["entries"]
        .as_array_mut()
        .unwrap()
        .extend(y["entries"].as_array().unwrap().iter().cloned());
    serde_json::to_vec(&x).unwrap()
}

#[test]
fn ec_recipient_gets_cbc_enveloped_data() {
    for profile in [KeyProfile::ClassicalP256, KeyProfile::ClassicalP384] {
        let bob = generate(profile, "bob");
        let der = encrypt(&[&bob.public]);
        assert_eq!(format(&der), "enveloped_data", "{profile:?}");
        assert_eq!(opens(&der, &bob).format, FORMAT_F0_STD);
    }
}

#[test]
fn scomm_only_recipients_keep_gcm() {
    let high = generate(KeyProfile::PqcEncryptionHigh, "high");
    let pqc = generate(KeyProfile::PqcEncryption, "pqc");
    let der = encrypt(&[&high.public, &pqc.public]);
    assert_eq!(format(&der), "auth_enveloped_data");
    assert_eq!(opens(&der, &high).format, FORMAT_F1);
    assert_eq!(opens(&der, &pqc).format, FORMAT_F1);
}

/// RFC 8418: an X25519 key with a certificate is a standard recipient.
#[test]
fn x25519_recipient_gets_cbc_enveloped_data() {
    let x = generate(KeyProfile::Classical, "x");
    let pqc = generate(KeyProfile::PqcEncryption, "pqc");
    let der = encrypt(&[&x.public, &pqc.public]);
    assert_eq!(format(&der), "enveloped_data");
    assert_eq!(opens(&der, &x).format, FORMAT_F0_STD);
    assert_eq!(opens(&der, &pqc).format, FORMAT_F0_STD);
}

#[test]
fn mixed_recipients_are_cbc_and_both_open() {
    let ec = generate(KeyProfile::ClassicalP256, "ec");
    let pqc = generate(KeyProfile::PqcEncryption, "pqc");
    let der = encrypt(&[&ec.public, &pqc.public]);
    assert_eq!(format(&der), "enveloped_data");
    assert_eq!(opens(&der, &ec).format, FORMAT_F0_STD);
    assert_eq!(opens(&der, &pqc).format, FORMAT_F0_STD);
}

#[test]
fn ec_is_chosen_before_x25519() {
    let x = generate(KeyProfile::Classical, "carol");
    let ec = generate(KeyProfile::ClassicalP256, "carol");
    let public = merged(&x.public, &ec.public);
    let secret = merged(&x.secret, &ec.secret);
    let der = encrypt(&[&public]);
    assert_eq!(format(&der), "enveloped_data");
    let r = CmsSmime::new().decrypt(&der, &secret, None).unwrap();
    assert_eq!(r.plaintext, MSG);
}
