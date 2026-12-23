//! Reading and signing mail by key id, for every kind of key the
//! application makes, and from many threads.

mod common;

use common::*;
use scomm_openpgp_core::{OpenPgpProvider, SignatureValidity};
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use scomm_smime_cms::CmsSmime;
use scomm_smime_core::SmimeProvider;
use scomm_vault::ops::{self, Plaintext};
use serde_json::json;

fn openpgp_signature_is_valid(data: &[u8], signature: &[u8], public: &str) -> bool {
    let checked = SequoiaOpenPgp::new().verify(data, signature, public.as_bytes());
    checked.unwrap().validity == SignatureValidity::CryptographicallyValid
}

fn smime_signature_is_valid(data: &[u8], signature: &[u8], public: &str) -> bool {
    let engine = CmsSmime::new();
    let checked = engine.verify_detached(data, signature, Some(public.as_bytes()), None);
    checked.unwrap().validity == scomm_smime_core::SignatureValidity::CryptographicallyValid
}

#[test]
fn every_openpgp_profile_reads_and_signs() {
    for profile in 0..10 {
        for passphrase in ["", "correct horse"] {
            let mut vault = Vault::new();
            let key = vault.openpgp(profile, passphrase);
            let vault = vault.reopened();
            let message = encrypt_openpgp(&[&key.public], PLAIN);
            let opened = vault.decrypt(json!({"family": "openpgp"}), &message).unwrap();
            assert_eq!(plain(&opened), PLAIN, "profile {profile}");
            assert_eq!(opened.key_id, key.id);
            let signed = vault.sign(json!({"key": key.id}), PLAIN).unwrap();
            assert!(openpgp_signature_is_valid(PLAIN, &signed.signature, &key.public));
            assert!(!openpgp_signature_is_valid(b"other", &signed.signature, &key.public));
        }
    }
}

#[test]
fn every_smime_profile_reads_and_signs() {
    for profile in 0..9 {
        let mut vault = Vault::new();
        let made = generate(
            json!({"kind": "smime_generate", "userid": EMAIL, "profile": profile}),
            "",
        );
        let public = text(&made["public_key"]);
        let bundle: serde_json::Value = serde_json::from_str(&public).unwrap();
        let has = |purpose: &str| {
            let entries = bundle["entries"].as_array().unwrap();
            entries.iter().any(|e| e["purpose"] == purpose)
        };
        let (signs, encrypts) = (has("signing"), has("encryption"));
        assert!(signs || encrypts);
        let mut ops = Vec::new();
        for purpose in ["signing", "encryption"].into_iter().filter(|p| has(p)) {
            ops.push(smime_import_op(&made["staged"], &public, purpose));
        }
        let info = vault.apply(ops.into()).unwrap();
        let vault = vault.reopened();
        if encrypts {
            let message = encrypt_smime(&[&public], PLAIN);
            let opened = vault.decrypt(json!({"family": "smime"}), &message).unwrap();
            assert_eq!(plain(&opened), PLAIN, "profile {profile}");
        }
        if signs {
            let key = &info["results"][0]["key"];
            for pqc in [false, true] {
                let signed = match vault.sign(json!({"key": key, "pqc": pqc}), PLAIN) {
                    Ok(signed) => signed,
                    // A bundle without a post-quantum or a classical key.
                    Err(e) => {
                        assert_eq!(e.code(), 207, "profile {profile} pqc {pqc}: {e}");
                        continue;
                    }
                };
                assert!(smime_signature_is_valid(PLAIN, &signed.signature, &public));
                assert!(!smime_signature_is_valid(b"other", &signed.signature, &public));
                assert!(!text(&signed.details["micalg"]).is_empty());
            }
        }
    }
}

#[test]
fn a_post_quantum_key_borrows_a_classical_signer() {
    let mut vault = Vault::new();
    let (classical, encryption) = vault.smime(4);
    let made = generate(
        json!({"kind": "smime_generate", "userid": EMAIL, "profile": 3}),
        "",
    );
    let public = text(&made["public_key"]);
    let mut bundle: serde_json::Value = serde_json::from_str(&public).unwrap();
    let entries = bundle["entries"].as_array_mut().unwrap();
    entries.retain(|e| text(&e["alg"]).contains("mldsa"));
    let spkis: Vec<_> = serde_json::from_str::<serde_json::Value>(&public).unwrap()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| !text(&e["alg"]).contains("mldsa"))
        .map(|e| e["spki_b64"].clone())
        .collect();
    let mut op = smime_import_op(&made["staged"], &bundle.to_string(), "signing");
    op["meta"] = json!({});
    let info = vault.apply(json!([op])).unwrap();
    let key = info["results"][0]["key"].clone();
    if !spkis.is_empty() {
        vault
            .apply(json!([{"op": "remove_entries", "key": key, "spkis": spkis}]))
            .unwrap();
    }

    let alone = vault.sign(json!({"key": key, "pqc": true}), PLAIN);
    assert_eq!(alone.map(|_| ()).unwrap_err().code(), 207);
    let pair = json!({"key": key, "pqc": true, "classical_key": classical.id});
    let signed = vault.sign(pair, PLAIN).unwrap();
    assert_eq!(signed.details["micalg"], "sha-256,sha-512");
    assert!(smime_signature_is_valid(PLAIN, &signed.signature, &classical.public));
    // The lending key must be one that may sign.
    for (id, code) in [(json!(encryption.id), 9), (json!("nope"), 6)] {
        let refused = vault.sign(json!({"key": key, "pqc": true, "classical_key": id}), PLAIN);
        assert_eq!(refused.map(|_| ()).unwrap_err().code(), code);
    }
}

#[test]
fn the_right_key_opens_a_message_whatever_its_status() {
    let mut vault = Vault::new();
    let keys: Vec<Key> = (0..4).map(|_| vault.openpgp(0, "")).collect();
    vault
        .apply(json!([
            {"op": "retire", "key": keys[1].id},
            {"op": "revoke", "key": keys[2].id},
        ]))
        .unwrap();
    for key in &keys {
        let message = encrypt_openpgp(&[&key.public], PLAIN);
        let opened = vault.decrypt(json!({"family": "openpgp"}), &message).unwrap();
        assert_eq!((plain(&opened), &opened.key_id), (PLAIN, &key.id));
        // Only the named keys are tried when the caller names some.
        let other = keys.iter().find(|k| k.id != key.id).unwrap();
        let failed = vault.decrypt(json!({"family": "openpgp", "keys": [other.id]}), &message);
        assert_eq!(code(failed), 5);
        let named = json!({"family": "openpgp", "keys": [other.id, key.id]});
        assert_eq!(vault.decrypt(named, &message).unwrap().key_id, key.id);
    }
}

#[test]
fn a_message_for_someone_else_is_told_apart_from_a_damaged_one() {
    let (mut vault, mut other) = (Vault::new(), Vault::new());
    let (mine, theirs) = (vault.openpgp(0, ""), other.openpgp(0, ""));
    let (_, my_smime) = vault.smime(0);
    let (_, their_smime) = other.smime(0);
    let openpgp = json!({"family": "openpgp"});
    let smime = json!({"family": "smime"});

    let message = encrypt_openpgp(&[&theirs.public], PLAIN);
    assert_eq!(code(vault.decrypt(openpgp.clone(), &message)), 5);
    let message = encrypt_smime(&[&their_smime.public], PLAIN);
    assert_eq!(code(vault.decrypt(smime.clone(), &message)), 5);

    for (request, mut message) in [
        (openpgp.clone(), encrypt_openpgp(&[&mine.public], PLAIN)),
        (smime.clone(), encrypt_smime(&[&my_smime.public], PLAIN)),
    ] {
        let last = message.len() - 8;
        message[last] ^= 1;
        let failure = code(vault.decrypt(request, &message));
        assert!(failure > 100, "a damaged message gave {failure}");
    }
    for request in [openpgp, smime] {
        assert_ne!(code(vault.decrypt(request, b"not a message")), 0);
    }
}

#[test]
fn smime_evidence_is_there_also_when_no_key_fits() {
    let (mut vault, mut other) = (Vault::new(), Vault::new());
    vault.smime(0);
    let (_, theirs) = other.smime(0);
    let message = encrypt_smime(&[&theirs.public], PLAIN);
    let report = ops::decrypt(&vault.session(), &json!({"family": "smime"}), &message);
    assert_eq!(code(report.result), 5);
    assert!(report.envelope.recipient_records.is_some_and(|n| n > 0));
    let opened = other.decrypt(json!({"family": "smime"}), &message).unwrap();
    let Plaintext::Smime(result) = opened.plaintext else {
        panic!("S/MIME");
    };
    // An X25519 certificate gets a standard message, CBC unless the app
    // knows that the recipient reads GCM.
    assert_eq!(result.format, "f0-std");
}

#[test]
fn only_a_usable_signing_key_signs() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "");
    let (_, encryption) = vault.smime(0);
    assert_eq!(code(vault.sign(json!({"key": encryption.id}), PLAIN)), 9);
    assert_eq!(code(vault.sign(json!({"key": "nope"}), PLAIN)), 6);
    vault.apply(json!([{"op": "revoke", "key": key.id}])).unwrap();
    assert_eq!(code(vault.sign(json!({"key": key.id}), PLAIN)), 11);
}

#[test]
fn keys_are_tested_before_they_are_trusted() {
    let mut vault = Vault::new();
    let key = vault.openpgp(1, "pass");
    let (signing, encryption) = vault.smime(1);
    for (id, sign, encrypt) in [
        (&key.id, true, true),
        (&signing.id, true, false),
        (&encryption.id, false, true),
    ] {
        let request = json!({"key": id, "sign": sign, "encrypt": encrypt});
        let tested = ops::test_key(Some(&vault.session()), &request).unwrap();
        assert_eq!(tested, json!({"opened": true, "used": true}));
    }
}

#[test]
fn many_threads_share_one_session() {
    let mut vault = Vault::new();
    // More keys than the cache of parsed keys holds.
    let keys: Vec<Key> = (0..20).map(|_| vault.openpgp(0, "")).collect();
    let (smime_sign, smime_encrypt) = vault.smime(4);
    let messages: Vec<Vec<u8>> = keys
        .iter()
        .map(|k| encrypt_openpgp(&[&k.public], PLAIN))
        .collect();
    let smime = encrypt_smime(&[&smime_encrypt.public], PLAIN);
    std::thread::scope(|scope| {
        for t in 0..8 {
            let (vault, keys, messages, smime, smime_sign) =
                (&vault, &keys, &messages, &smime, &smime_sign);
            scope.spawn(move || {
                for i in 0..40 {
                    let n = (i * 7 + t) % keys.len();
                    let request = json!({"family": "openpgp"});
                    let opened = vault.decrypt(request, &messages[n]).unwrap();
                    assert_eq!(opened.key_id, keys[n].id);
                    vault.sign(json!({"key": keys[n].id}), PLAIN).unwrap();
                    vault.sign(json!({"key": smime_sign.id}), PLAIN).unwrap();
                    let opened = vault.decrypt(json!({"family": "smime"}), smime).unwrap();
                    assert_eq!(plain(&opened), PLAIN);
                }
            });
        }
    });
}
