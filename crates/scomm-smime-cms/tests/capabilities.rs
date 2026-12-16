//! S/MIME ABI 24: classical profiles keep only the chosen entries, each its
//! own key pair and certificate.

use scomm_smime_cms::CmsSmime;
use scomm_smime_core::*;
use serde_json::Value;

fn gen(profile: KeyProfile, sign: bool, encrypt: bool) -> Result<GeneratedKey> {
    CmsSmime::new().generate_key(&GenerateKeyOptions {
        userid: "Cap <cap@example.com>".into(),
        profile,
        sign,
        encrypt,
        ..Default::default()
    })
}

fn purposes(secret: &[u8]) -> Vec<String> {
    let json: Value = serde_json::from_slice(secret).unwrap();
    json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            assert!(e["pkcs8_b64"].is_string(), "each entry keeps its own key");
            assert!(
                !e["cert_pem"].as_str().unwrap().is_empty(),
                "each entry has a certificate"
            );
            e["purpose"].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn nist_profiles_keep_only_the_chosen_entries() {
    for profile in [
        KeyProfile::ClassicalP256,
        KeyProfile::ClassicalP384,
        KeyProfile::ClassicalP521,
    ] {
        assert_eq!(
            purposes(&gen(profile, true, false).unwrap().secret),
            ["signing"]
        );
        assert_eq!(
            purposes(&gen(profile, false, true).unwrap().secret),
            ["encryption"]
        );
        let both = gen(profile, true, true).unwrap();
        assert_eq!(purposes(&both.secret), ["signing", "encryption"]);
        let json: Value = serde_json::from_slice(&both.secret).unwrap();
        let e = json["entries"].as_array().unwrap();
        assert_ne!(e[0]["spki_b64"], e[1]["spki_b64"], "two key pairs");
    }
}

#[test]
fn curve25519_signing_only_and_no_hidden_issuer_for_encryption() {
    assert_eq!(
        purposes(&gen(KeyProfile::Classical, true, false).unwrap().secret),
        ["signing"]
    );
    assert!(matches!(
        gen(KeyProfile::Classical, false, true),
        Err(SmimeError::InvalidArgument(_))
    ));
    assert!(matches!(
        gen(KeyProfile::ClassicalP256, false, false),
        Err(SmimeError::InvalidArgument(_))
    ));
}
