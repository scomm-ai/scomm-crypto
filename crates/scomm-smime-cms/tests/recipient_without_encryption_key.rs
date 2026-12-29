//! CMS-01: a supplied recipient bundle that yields no encryption entry must
//! refuse the whole envelope, naming that recipient, instead of being dropped
//! while the other recipients (often the sender's own copy) are still wrapped.
use scomm_smime_cms::{cert_info, CmsSmime};
use scomm_smime_core::*;

fn gen(profile: KeyProfile, uid: &str) -> GeneratedKey {
    CmsSmime::new()
        .generate_key(&GenerateKeyOptions {
            userid: uid.into(),
            passphrase: None,
            profile,
            ..Default::default()
        })
        .unwrap()
}

// Parses (v=1, non-empty entries) but no supported encryption algorithm.
const UNSUPPORTED: &[u8] =
    br#"{"v":1,"entries":[{"alg":"smime-p256-ecdh","purpose":"encryption","spki_b64":"AAAA"}]}"#;
// Signing-only bundle: no encryption entry at all.
const SIGN_ONLY: &[u8] =
    br#"{"v":1,"entries":[{"alg":"smime-ed25519","purpose":"signing","spki_b64":"AAAA"}]}"#;

#[test]
fn unusable_bundle_refuses_and_names_its_index() {
    let p = CmsSmime::new();
    let alice = gen(KeyProfile::Classical, "Alice <alice@example.com>");
    let pat = gen(KeyProfile::PqcCms, "Pat <pat@example.com>");
    for bad in [UNSUPPORTED, SIGN_ONLY] {
        for (keys, index) in [
            (vec![&alice.public[..], bad], 1),
            (vec![bad, &alice.public[..]], 0),
            (vec![&alice.public[..], &pat.public[..], bad], 2),
            (vec![bad], 0),
        ] {
            let err = p
                .encrypt(b"hi", &keys, &EncryptOptions { armored: false })
                .unwrap_err();
            assert_eq!(err, SmimeError::RecipientWithoutEncryptionKey { index });
            assert_eq!(err.code(), SmimeError::NoSuitableEncryptionKey.code());
            assert_eq!(
                err.to_string(),
                format!("no suitable encryption key for recipient {index}")
            );
        }
    }
}

#[test]
fn usable_classical_and_pqc_recipients_still_encrypt() {
    let p = CmsSmime::new();
    let alice = gen(KeyProfile::Classical, "Alice <alice@example.com>");
    let pat = gen(KeyProfile::PqcCms, "Pat <pat@example.com>");
    let der = p
        .encrypt(
            b"hi",
            &[&alice.public, &pat.public],
            &EncryptOptions::default(),
        )
        .unwrap();
    assert_eq!(
        p.decrypt(&der, &alice.secret, None).unwrap().plaintext,
        b"hi"
    );
    assert_eq!(p.decrypt(&der, &pat.secret, None).unwrap().plaintext, b"hi");
}

#[test]
fn no_recipients_is_still_no_suitable_key() {
    let err = CmsSmime::new()
        .encrypt(b"hi", &[], &EncryptOptions::default())
        .unwrap_err();
    assert_eq!(err, SmimeError::NoSuitableEncryptionKey);
}

/// The certificate of the entry with `purpose`, as another mail program sends
/// it: plain PEM, without Scomm's own labels.
fn plain_certificate(public: &[u8], purpose: &str) -> String {
    let bundle: serde_json::Value = serde_json::from_slice(public).unwrap();
    bundle["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["purpose"] == purpose && e["cert_pem"].as_str().is_some_and(|c| !c.is_empty()))
        .unwrap()["cert_pem"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn a_plain_certificate_is_encrypted_to_by_its_own_key_type() {
    let p = CmsSmime::new();
    for profile in [
        KeyProfile::Classical,
        KeyProfile::ClassicalP256,
        KeyProfile::ClassicalP384,
        KeyProfile::ClassicalP521,
    ] {
        let key = gen(profile, "Alice <alice@example.com>");
        let cert = plain_certificate(&key.public, "encryption");
        assert!(cert_info(cert.as_bytes()).unwrap().can_encrypt);
        let der = p
            .encrypt(b"hi", &[cert.as_bytes()], &EncryptOptions::default())
            .unwrap();
        assert_eq!(p.decrypt(&der, &key.secret, None).unwrap().plaintext, b"hi");
    }
}

#[test]
fn a_plain_signing_certificate_is_refused_as_a_recipient() {
    let p = CmsSmime::new();
    let alice = gen(KeyProfile::Classical, "Alice <alice@example.com>");
    let cert = plain_certificate(&alice.public, "signing");
    assert!(!cert_info(cert.as_bytes()).unwrap().can_encrypt);
    let err = p
        .encrypt(
            b"hi",
            &[&alice.public, cert.as_bytes()],
            &EncryptOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err, SmimeError::RecipientWithoutEncryptionKey { index: 1 });
}
