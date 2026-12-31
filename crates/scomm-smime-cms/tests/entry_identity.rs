//! ABI 28: the public key and fingerprint `inspect_key` gives for each entry.
//! OpenSSL's own SubjectPublicKeyInfo is the reference where it has the
//! algorithm.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use openssl::sha::sha256;
use openssl::x509::X509;
use scomm_smime_cms::{cert_info, CmsSmime};
use scomm_smime_core::*;
use serde_json::{json, Value};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn entries(profile: KeyProfile) -> Vec<Value> {
    let key = CmsSmime::new()
        .generate_key(&GenerateKeyOptions {
            userid: "Alice <alice@example.com>".into(),
            profile,
            ..Default::default()
        })
        .unwrap();
    let json: Value = serde_json::from_slice(&key.public).unwrap();
    json["entries"].as_array().unwrap().clone()
}

fn inspect(entry: &Value) -> SmimeCertInfo {
    let bundle = serde_json::to_vec(&json!({ "v": 1, "entries": [entry] })).unwrap();
    CmsSmime::new()
        .inspect_key(&bundle)
        .unwrap()
        .identities
        .remove(0)
}

fn certificate_spki(entry: &Value) -> Vec<u8> {
    X509::from_pem(entry["cert_pem"].as_str().unwrap().as_bytes())
        .unwrap()
        .public_key()
        .unwrap()
        .public_key_to_der()
        .unwrap()
}

#[test]
fn a_certified_key_is_named_by_its_certificates_public_key() {
    let mut seen = Vec::new();
    for profile in [KeyProfile::Classical, KeyProfile::PqcCms, KeyProfile::PqcSigningHigh] {
        for entry in entries(profile) {
            if entry["cert_pem"] == "" {
                continue;
            }
            let spki = certificate_spki(&entry);
            let mut bare = entry.clone();
            bare["cert_pem"] = "".into();
            let mut certificate_only = entry.clone();
            certificate_only["spki_b64"] = "".into();
            for e in [&entry, &bare, &certificate_only] {
                let i = inspect(e);
                assert_eq!(i.spki_b64, B64.encode(&spki), "{}", entry["alg"]);
                assert_eq!(i.key_fingerprint, hex(&sha256(&spki)), "{}", entry["alg"]);
                assert!(i.certificate_matches);
            }
            let info = cert_info(entry["cert_pem"].as_str().unwrap().as_bytes()).unwrap();
            assert_eq!(info.spki_b64, B64.encode(&spki));
            seen.push(entry["alg"].as_str().unwrap().to_string());
        }
    }
    for alg in [ALG_ED25519, ALG_MLDSA65, ALG_MLDSA87] {
        assert!(seen.iter().any(|a| a == alg), "{alg} in {seen:?}");
    }
}

#[test]
fn composite_kem_keys_hash_their_stored_bytes() {
    for (alg, len, head) in [
        (ALG_MLKEM_HYBRID, 1216, "308204D1300A06082B0601050507063A038204C100"),
        (ALG_MLKEM1024_X448, 1624, "30820669300A06082B060105050706410382065900"),
    ] {
        let raw = vec![0x30u8; len];
        let i = inspect(&json!({"alg": alg, "purpose": "encryption", "spki_b64": B64.encode(&raw)}));
        assert_eq!(i.key_fingerprint, hex(&sha256(&raw)));
        let spki = B64.decode(&i.spki_b64).unwrap();
        assert_eq!(hex(&spki[..spki.len() - len]), head);
        assert_eq!(&spki[spki.len() - len..], raw);
    }
}

#[test]
fn a_certificate_for_another_key_does_not_match() {
    let find = || {
        entries(KeyProfile::Classical)
            .into_iter()
            .find(|e| e["alg"] == ALG_ED25519)
            .unwrap()
    };
    let (mut a, b) = (find(), find());
    // The bare 32 bytes, as older bundles store them, still match.
    let raw = B64.decode(a["spki_b64"].as_str().unwrap()).unwrap()[12..].to_vec();
    let mut old = a.clone();
    old["spki_b64"] = B64.encode(raw).into();
    assert!(inspect(&old).certificate_matches);
    assert_eq!(inspect(&old).spki_b64, "");

    a["cert_pem"] = b["cert_pem"].clone();
    assert!(!inspect(&a).certificate_matches);
    a["cert_pem"] = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into();
    assert!(!inspect(&a).certificate_matches);
    a["cert_pem"] = "".into();
    a["spki_b64"] = "not base64!".into();
    let broken = inspect(&a);
    assert_eq!((broken.spki_b64, broken.key_fingerprint), (String::new(), String::new()));
    assert!(!broken.certificate_matches);
}
