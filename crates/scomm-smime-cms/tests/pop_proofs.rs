//! Directory proofs of possession for the keys the app now publishes:
//! ECDSA and NIST ECDH identities, and imported RSA certificates.

use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::Verifier;
use scomm_smime_cms::CmsSmime;
use scomm_smime_core::*;
use serde_json::{json, Value};

fn generate(profile: KeyProfile) -> GeneratedKey {
    CmsSmime::new()
        .generate_key(&GenerateKeyOptions {
            userid: "Alice <alice@example.com>".into(),
            profile,
            validity_years: Some(3),
            ..Default::default()
        })
        .unwrap()
}

fn entry<'a>(bundle: &'a Value, alg: &str) -> &'a Value {
    bundle["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["alg"] == alg)
        .unwrap()
}

fn spki(entry: &Value) -> Vec<u8> {
    base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        entry["spki_b64"].as_str().unwrap(),
    )
    .unwrap()
}

#[test]
fn ecdsa_signs_and_ecdh_derives_on_every_nist_curve() {
    let engine = CmsSmime::new();
    for (profile, sign, ecdh, digest, nid) in [
        (
            KeyProfile::ClassicalP256,
            ALG_ECDSA_P256,
            ALG_ECDH_P256,
            MessageDigest::sha256(),
            Nid::X9_62_PRIME256V1,
        ),
        (
            KeyProfile::ClassicalP384,
            ALG_ECDSA_P384,
            ALG_ECDH_P384,
            MessageDigest::sha384(),
            Nid::SECP384R1,
        ),
        (
            KeyProfile::ClassicalP521,
            ALG_ECDSA_P521,
            ALG_ECDH_P521,
            MessageDigest::sha512(),
            Nid::SECP521R1,
        ),
    ] {
        let key = generate(profile);
        let public: Value = serde_json::from_slice(&key.public).unwrap();

        let data = b"artifact_pop";
        let sig = engine.pop_sign_raw(data, &key.secret, sign, None).unwrap();
        let signer = PKey::public_key_from_der(&spki(entry(&public, sign))).unwrap();
        let mut verifier = Verifier::new(digest, &signer).unwrap();
        verifier.update(data).unwrap();
        assert!(verifier.verify(&sig).unwrap(), "{sign}");

        // The directory's side: a one-time key on the same curve.
        let group = EcGroup::from_curve_name(nid).unwrap();
        let ephemeral = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let recipient = PKey::public_key_from_der(&spki(entry(&public, ecdh))).unwrap();
        let mut deriver = Deriver::new(&ephemeral).unwrap();
        deriver.set_peer(&recipient).unwrap();
        let expected = deriver.derive_to_vec().unwrap();

        let shared = engine
            .pop_ecdh_shared(
                &key.secret,
                ecdh,
                &ephemeral.public_key_to_der().unwrap(),
                None,
            )
            .unwrap();
        assert_eq!(shared, expected, "{ecdh}");
    }
}

#[test]
fn x25519_derives_from_the_default_profile() {
    let engine = CmsSmime::new();
    let key = generate(KeyProfile::Classical);
    let public: Value = serde_json::from_slice(&key.public).unwrap();
    let ephemeral = PKey::generate_x25519().unwrap();
    let recipient = PKey::public_key_from_der(&spki(entry(&public, ALG_X25519))).unwrap();
    let mut deriver = Deriver::new(&ephemeral).unwrap();
    deriver.set_peer(&recipient).unwrap();
    let shared = engine
        .pop_ecdh_shared(
            &key.secret,
            ALG_X25519,
            &ephemeral.public_key_to_der().unwrap(),
            None,
        )
        .unwrap();
    assert_eq!(shared, deriver.derive_to_vec().unwrap());
}

#[test]
fn rsa_pkcs1_signs_for_an_imported_certificate() {
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let pkcs8 = pkey.private_key_to_pkcs8().unwrap();
    let b64 = |b: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b);
    let secret = serde_json::to_vec(&json!({
        "v": 1,
        "entries": [{
            "alg": ALG_RSA_PKCS1,
            "purpose": "signing",
            "spki_b64": b64(&pkey.public_key_to_der().unwrap()),
            "pkcs8_b64": b64(&pkcs8),
        }],
    }))
    .unwrap();
    let data = b"artifact_pop";
    let sig = CmsSmime::new()
        .pop_sign_raw(data, &secret, ALG_RSA_PKCS1, None)
        .unwrap();
    let mut verifier = Verifier::new(MessageDigest::sha256(), &pkey).unwrap();
    verifier.set_rsa_padding(Padding::PKCS1).unwrap();
    verifier.update(data).unwrap();
    assert!(verifier.verify(&sig).unwrap());
}

/// Audit 2026-12-08 S4: an RSA decrypt challenge opens only under the proof
/// OAEP label, so a mail content key (empty label) sent as a "challenge"
/// returns nothing.
#[test]
fn rsa_challenge_decrypts_only_under_the_proof_label() {
    use openssl::encrypt::Encrypter;
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let b64 = |b: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b);
    let secret = serde_json::to_vec(&json!({
        "v": 1,
        "entries": [{
            "alg": ALG_RSA_OAEP,
            "purpose": "encryption",
            "spki_b64": b64(&pkey.public_key_to_der().unwrap()),
            "pkcs8_b64": b64(&pkey.private_key_to_pkcs8().unwrap()),
        }],
    }))
    .unwrap();
    let encrypt = |label: Option<&[u8]>, data: &[u8]| {
        let mut enc = Encrypter::new(&pkey).unwrap();
        enc.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
        enc.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
        enc.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
        if let Some(label) = label {
            enc.set_rsa_oaep_label(label).unwrap();
        }
        let mut out = vec![0u8; enc.encrypt_len(data).unwrap()];
        let n = enc.encrypt(data, &mut out).unwrap();
        out.truncate(n);
        out
    };
    let engine = CmsSmime::new();
    let nonce = [5u8; 32];
    let challenge = encrypt(Some(b"SComm/Pubkey/1/decrypt_pop"), &nonce);
    assert_eq!(
        engine.pop_rsa_decrypt(&challenge, &secret, None).unwrap(),
        nonce
    );
    let content_key = encrypt(None, &[9u8; 32]);
    assert!(engine.pop_rsa_decrypt(&content_key, &secret, None).is_err());
}

#[test]
fn an_unknown_entry_is_refused() {
    let key = generate(KeyProfile::ClassicalP256);
    let engine = CmsSmime::new();
    assert!(engine
        .pop_sign_raw(b"x", &key.secret, ALG_RSA_PKCS1, None)
        .is_err());
    assert!(engine
        .pop_ecdh_shared(&key.secret, ALG_ECDH_P384, b"not a key", None)
        .is_err());
}
