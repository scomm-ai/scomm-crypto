//! What goes in and out of a vault: key files, certificate requests,
//! single-key exports and backups.

mod common;

use common::*;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509Req, X509};
use scomm_openpgp_core::OpenPgpProvider;
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use scomm_vault::ckvf::b64;
use scomm_vault::export::export;
use scomm_vault::stage::stage;
use scomm_vault::{change, Result};
use serde_json::{json, Value};

const PASSWORD: &[u8] = b"correct horse";

/// What a CA does with a request.
fn issue(csr: &X509Req) -> X509 {
    issue_for(csr, 9, 0, 365)
}

/// Valid from the day `from` to the day `to`, counted from today.
fn issue_for(csr: &X509Req, serial: u32, from: i64, to: i64) -> X509 {
    let ca_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let serial = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    b.set_serial_number(&serial).unwrap();
    b.set_subject_name(csr.subject_name()).unwrap();
    b.set_issuer_name(csr.subject_name()).unwrap();
    b.set_pubkey(&csr.public_key().unwrap()).unwrap();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    let day = |n: i64| Asn1Time::from_unix(now + n * 86_400).unwrap();
    b.set_not_before(&day(from)).unwrap();
    b.set_not_after(&day(to)).unwrap();
    for extension in csr.extensions().unwrap() {
        b.append_extension(extension).unwrap();
    }
    b.sign(&ca_key, MessageDigest::sha256()).unwrap();
    b.build()
}

/// The user's files as the application passes them.
fn framed(files: &[&[u8]]) -> Vec<u8> {
    let mut out = (files.len() as u32).to_be_bytes().to_vec();
    for file in files {
        out.extend((file.len() as u32).to_be_bytes());
        out.extend_from_slice(file);
    }
    out
}

/// A certificate for both uses, joined into a bundle as the application does.
fn bundle_of(certificate: &Value) -> Value {
    let entry = |alg: &str, purpose: &str| {
        json!({"staged": certificate["staged"], "alg": alg, "purpose": purpose})
    };
    let request = json!({"kind": "smime_bundle", "entries": [
        entry("smime-rsa-pss-sha256", "signing"),
        entry("smime-rsa-oaep-sha256", "encryption"),
    ]});
    stage(None, &request, b"", b"").unwrap()
}

fn import_bundle(vault: &mut Vault, made: &Value) -> Key {
    let public = text(&made["public_key"]);
    let mut op = smime_import_op(&made["staged"], &public, "signing");
    op["purpose"] = json!(["sign", "encrypt"]);
    op["prefer_as"] = json!(["sign", "encrypt"]);
    let info = vault.apply(json!([op])).unwrap();
    Key {
        id: text(&info["results"][0]["key"]),
        public,
    }
}

fn reads_and_signs(vault: &Vault, key: &Key, family: &str) {
    let message = match family {
        "openpgp" => encrypt_openpgp(&[&key.public], PLAIN),
        _ => encrypt_smime(&[&key.public], PLAIN),
    };
    let opened = vault.decrypt(json!({"family": family}), &message).unwrap();
    assert_eq!(plain(&opened), PLAIN);
    vault.sign(json!({"key": key.id}), PLAIN).unwrap();
}

/// No private key appears in what leaves the vault, in any encoding used.
fn holds_no_key(output: &[u8]) {
    let shown = String::from_utf8_lossy(output);
    assert!(!shown.contains("BEGIN PRIVATE KEY"), "{shown:.400}");
    assert!(!shown.contains("BEGIN RSA PRIVATE KEY"));
    assert!(!shown.contains("pkcs8_b64"), "{shown:.400}");
    assert!(!shown.contains("\"private_key\""), "{shown:.400}");
}

fn certificate_request(vault: &mut Vault) -> (Value, X509) {
    let request = json!({"kind": "smime_csr", "email": EMAIL, "key_bits": 2048,
                         "sign": true, "encrypt": true});
    let made = stage(None, &request, b"", b"").unwrap();
    holds_no_key(made.to_string().as_bytes());
    let id = &text(&made["spki_sha256"]).to_lowercase()[..16];
    vault
        .apply(json!([{"op": "store_pending_csr", "staged": made["staged"], "id": id}]))
        .unwrap();
    let csr = X509Req::from_pem(text(&made["csr_pem"]).as_bytes()).unwrap();
    assert!(csr.verify(&csr.public_key().unwrap()).unwrap());
    (json!(id), issue(&csr))
}

#[test]
fn a_certificate_finds_the_key_of_its_request() {
    let mut vault = Vault::new();
    let (id, certificate) = certificate_request(&mut vault);
    // The request waits for days, so over a restart.
    let mut vault = vault.reopened();
    assert_eq!(vault.list()["pending_csr"], json!([id]));
    let files = framed(&[&certificate.to_pem().unwrap()]);
    let without = stage(None, &json!({"kind": "smime_import"}), &files, b"").unwrap();
    assert_eq!(without["certificates"][0]["staged"], Value::Null);

    let request = json!({"kind": "smime_import", "pending_csr": [id, "unknown"]});
    assert_eq!(code(stage(None, &request, &files, b"")), 2);
    let found = stage(Some(&vault.session()), &request, &files, b"").unwrap();
    holds_no_key(found.to_string().as_bytes());
    let made = bundle_of(&found["certificates"][0]);
    let key = import_bundle(&mut vault, &made);
    vault.apply(json!([{"op": "remove_pending_csr", "id": id}])).unwrap();
    let vault = vault.reopened();
    assert_eq!(vault.list()["pending_csr"], json!([]));
    reads_and_signs(&vault, &key, "smime");
}

/// A request made by an earlier version left its key outside the vault.
#[test]
fn the_key_of_an_older_request_moves_into_the_vault() {
    let older = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let kind = json!({"kind": "smime_csr_key"});
    let made = stage(None, &kind, &older.private_key_to_pkcs8().unwrap(), b"").unwrap();
    holds_no_key(made.to_string().as_bytes());
    let mut vault = Vault::new();
    vault
        .apply(json!([{"op": "store_pending_csr", "staged": made["staged"], "id": "old"}]))
        .unwrap();
    assert_eq!(vault.reopened().list()["pending_csr"], json!(["old"]));
    assert_eq!(code(stage(None, &kind, b"not a key", b"")), 202);
}

fn rsa_certificate() -> (PKey<Private>, X509) {
    let (key, csr) = rsa_request();
    let certificate = issue(&csr);
    (key, certificate)
}

fn rsa_request() -> (PKey<Private>, X509Req) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = openssl::x509::X509Name::builder().unwrap();
    name.append_entry_by_text("CN", EMAIL).unwrap();
    let mut csr = X509Req::builder().unwrap();
    csr.set_subject_name(&name.build()).unwrap();
    csr.set_pubkey(&key).unwrap();
    csr.add_extensions(&openssl::stack::Stack::new().unwrap()).unwrap();
    csr.sign(&key, MessageDigest::sha256()).unwrap();
    (key, csr.build())
}

/// The certificate a message names must stay with its key, and a renewed one
/// must be used from now on, whichever arrives first and however.
#[test]
fn a_renewed_certificate_joins_the_key_it_was_issued_for() {
    let (key, csr) = rsa_request();
    let pem = key.private_key_to_pem_pkcs8().unwrap();
    let read = |certificate: &X509| {
        let files = framed(&[&pem, &certificate.to_pem().unwrap()]);
        let found = stage(None, &json!({"kind": "smime_import"}), &files, b"").unwrap();
        bundle_of(&found["certificates"][0])
    };
    let expired = issue_for(&csr, 1, -800, -400);
    let old = issue_for(&csr, 2, -300, 60);
    let renewed = issue_for(&csr, 3, -1, 364);
    let publics: Vec<String> = [&expired, &old, &renewed]
        .map(|c| text(&read(c)["public_key"]))
        .to_vec();
    let messages: Vec<Vec<u8>> =
        publics.iter().map(|public| encrypt_smime(&[public], PLAIN)).collect();
    let signs_with_renewed = |vault: &Vault, id: &str| {
        let request = json!({"kind": "pkcs12", "key": id});
        let file = export(&vault.session(), &request, PASSWORD).unwrap();
        let file = Pkcs12::from_der(&file).unwrap();
        let held = file.parse2(std::str::from_utf8(PASSWORD).unwrap()).unwrap();
        assert_eq!(held.cert.unwrap().to_der().unwrap(), renewed.to_der().unwrap());
        for message in &messages {
            let opened = vault.decrypt(json!({"family": "smime"}), message).unwrap();
            assert_eq!(plain(&opened), PLAIN);
        }
    };

    for order in [[&old, &renewed, &expired], [&renewed, &expired, &old]] {
        let mut vault = Vault::new();
        let mut id = String::new();
        for certificate in order {
            id = import_bundle(&mut vault, &read(certificate)).id;
        }
        let vault = vault.reopened();
        assert_eq!(vault.list()["keys"].as_array().unwrap().len(), 1);
        signs_with_renewed(&vault, &id);

        // Again: nothing is new.
        let mut vault = vault;
        let made = read(&old);
        let mut op = smime_import_op(&made["staged"], &publics[1], "signing");
        op["purpose"] = json!(["sign", "encrypt"]);
        assert_eq!(vault.apply(json!([op])).unwrap()["changed"], false);
    }

    // Renewed on another device, and brought over with a backup.
    let mut other = Vault::new();
    import_bundle(&mut other, &read(&renewed));
    let file = export(&other.session(), &json!({"kind": "backup"}), PASSWORD).unwrap();
    let mut vault = Vault::new();
    let id = import_bundle(&mut vault, &read(&old)).id;
    import_bundle(&mut vault, &read(&expired));
    let staged = stage(None, &json!({"kind": "backup"}), &file, PASSWORD).unwrap();
    vault
        .apply(json!([{"op": "merge_backup", "staged": staged["staged"]}]))
        .unwrap();
    signs_with_renewed(&vault.reopened(), &id);
}

#[test]
fn an_smime_key_travels_as_pkcs12() {
    let (key, certificate) = rsa_certificate();
    let mut p12 = Pkcs12::builder();
    p12.pkey(&key).cert(&certificate);
    let file = p12.build2("from outlook").unwrap().to_der().unwrap();
    let request = json!({"kind": "smime_import"});
    assert_ne!(code(stage(None, &request, &framed(&[&file]), b"wrong")), 0);
    let found = stage(None, &request, &framed(&[&file]), b"from outlook").unwrap();
    holds_no_key(found.to_string().as_bytes());
    let made = bundle_of(&found["certificates"][0]);
    let mut vault = Vault::new();
    let imported = import_bundle(&mut vault, &made);
    reads_and_signs(&vault, &imported, "smime");

    let request = json!({"kind": "pkcs12", "key": imported.id});
    let exported = export(&vault.session(), &request, PASSWORD).unwrap();
    holds_no_key(&exported);
    let opened = Pkcs12::from_der(&exported).unwrap();
    assert!(opened.parse2("wrong").is_err());
    let opened = opened.parse2(std::str::from_utf8(PASSWORD).unwrap()).unwrap();
    assert!(opened.pkey.unwrap().public_eq(&key));
    assert_eq!(opened.cert.unwrap().to_der().unwrap(), certificate.to_der().unwrap());
}

#[test]
fn files_that_make_no_sense_are_refused() {
    let request = json!({"kind": "smime_import"});
    let huge = [&2u32.to_be_bytes()[..], &u32::MAX.to_be_bytes(), b"x"].concat();
    for data in [b"".to_vec(), vec![0; 4], vec![0xff; 4], huge, framed(&[]), {
        let mut extra = framed(&[b"x"]);
        extra.push(0);
        extra
    }] {
        assert_eq!(code(stage(None, &request, &data, b"")), 1);
    }
    for kind in ["openpgp_import", "key_package", "backup"] {
        for file in [&b""[..], b"{}", b"[]", &[0xff; 40], b"-----BEGIN PGP"] {
            let failed = stage(None, &json!({"kind": kind}), file, PASSWORD);
            assert_ne!(code(failed), 0, "{kind} {file:?}");
        }
    }
}

#[test]
fn a_key_package_moves_one_key() {
    let mut vault = Vault::new();
    let openpgp = vault.openpgp(0, "");
    let (sign, encrypt) = vault.smime(1);
    let locked = vault.openpgp(0, "words");
    vault.apply(json!([{"op": "retire", "key": encrypt.id}])).unwrap();
    let request = |key: &str| {
        json!({"kind": "package", "key": key, "locator": "l1", "fingerprint": "f1"})
    };
    let session = vault.session();
    assert_eq!(code(export(&session, &request(&locked.id), PASSWORD)), 10);
    for (key, family, status) in [
        (&openpgp, "openpgp", "active"),
        (&encrypt, "smime", "retired"),
    ] {
        let file = export(&session, &request(&key.id), PASSWORD).unwrap();
        holds_no_key(&file);
        let open = |password: &[u8]| stage(None, &json!({"kind": "key_package"}), &file, password);
        assert_eq!(code(open(b"wrong")), 13);
        let opened = open(PASSWORD).unwrap();
        holds_no_key(opened.to_string().as_bytes());
        assert_eq!(opened["family"], family);
        assert_eq!(opened["status"], status);
        assert_eq!(opened["locator"], "l1");
        assert_eq!(opened["needs_passphrase"], false);

        let mut other = Vault::new();
        let public = text(&opened["public_key"]);
        let ops = match family {
            "openpgp" => json!([openpgp_import_op(&opened["staged"])]),
            _ => json!([
                smime_import_op(&opened["staged"], &public, "signing"),
                smime_import_op(&opened["staged"], &public, "encryption"),
            ]),
        };
        let info = other.apply(ops).unwrap();
        let id = text(&info["results"][0]["key"]);
        assert_eq!(id, if family == "openpgp" { &key.id } else { &sign.id }.as_str());
        reads_and_signs(&other.reopened(), &Key { id, public }, family);
    }

    // The file names its own cost: one that would take all memory is refused.
    let file = export(&session, &request(&openpgp.id), PASSWORD).unwrap();
    let mut costly: Value = serde_json::from_slice(&file).unwrap();
    costly["kdf"]["memory"] = 4_000_000.into();
    let costly = costly.to_string();
    let opened = stage(None, &json!({"kind": "key_package"}), costly.as_bytes(), PASSWORD);
    assert_eq!(code(opened), 1);
}

/// A device that restored a backup has only the vault to take it from.
#[test]
fn the_whole_public_key_comes_from_the_vault() {
    let mut vault = Vault::new();
    let openpgp = [vault.openpgp(0, ""), vault.openpgp(1, "words")];
    let (_, smime) = vault.smime(0);
    let session = vault.session();
    let public = |id: &str| {
        let file = export(&session, &json!({"kind": "public", "key": id}), b"").unwrap();
        let text = String::from_utf8(file).unwrap();
        assert!(!text.contains("PRIVATE"));
        text
    };
    for key in &openpgp {
        let message = encrypt_openpgp(&[&public(&key.id)], PLAIN);
        let opened = vault.decrypt(json!({"family": "openpgp"}), &message).unwrap();
        assert_eq!(plain(&opened), PLAIN);
    }
    let message = encrypt_smime(&[&public(&smime.id)], PLAIN);
    let opened = vault.decrypt(json!({"family": "smime"}), &message).unwrap();
    assert_eq!(plain(&opened), PLAIN);
}

#[test]
fn an_openpgp_export_is_locked_with_the_new_password() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "words");
    let request = json!({"kind": "openpgp", "key": key.id});
    let file = export(&vault.session(), &request, PASSWORD).unwrap();
    assert!(file.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"));
    let import = |password: &[u8]| {
        stage(None, &json!({"kind": "openpgp_import"}), &file, password)
    };
    assert_eq!(import(b"").unwrap()["needs_passphrase"], true);
    // The passphrase it had in the vault no longer opens it.
    assert_eq!(code(import(b"words")), 13);
    let opened = import(PASSWORD).unwrap();
    let mut other = Vault::new();
    other
        .apply(json!([openpgp_import_op(&opened["staged"])]))
        .unwrap();
    reads_and_signs(&other.reopened(), &key, "openpgp");
}

#[test]
fn a_key_with_a_removed_algorithm_only_moves_in_from_the_app() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "");
    let request = json!({"kind": "openpgp", "key": key.id});
    let file = export(&vault.session(), &request, PASSWORD).unwrap();
    let mut old = SequoiaOpenPgp::new().dearmor(&file).unwrap();
    // A version 4 RSA certification with RIPEMD-160.
    old.extend([0xc2, 13, 4, 0x10, 1, 3, 0, 0, 0, 0, 1, 2, 0, 8, 0xab]);

    let import = |request: Value| stage(None, &request, &old, PASSWORD);
    assert_eq!(code(import(json!({"kind": "openpgp_import"}))), 105);
    let moved = import(json!({"kind": "openpgp_import", "allow_removed": true}));
    assert!(moved.unwrap()["staged"].is_string());
}

#[test]
fn nothing_is_exported_without_a_password() {
    let mut vault = Vault::new();
    let openpgp = vault.openpgp(0, "");
    let (smime, _) = vault.smime(0);
    for request in [
        json!({"kind": "backup"}),
        json!({"kind": "openpgp", "key": openpgp.id}),
        json!({"kind": "package", "key": openpgp.id}),
        json!({"kind": "pkcs12", "key": smime.id}),
        json!({"kind": "package", "key": smime.id}),
    ] {
        assert_eq!(code(export(&vault.session(), &request, b"")), 1, "{request}");
    }
    // An unknown kind, or one of the other family.
    for request in [
        json!({"kind": "raw", "key": openpgp.id}),
        json!({"kind": "pkcs12", "key": openpgp.id}),
        json!({"kind": "openpgp", "key": smime.id}),
    ] {
        assert_eq!(code(export(&vault.session(), &request, PASSWORD)), 1, "{request}");
    }
}

fn open_backup(file: &[u8], password: &[u8]) -> Result<Value> {
    stage(None, &json!({"kind": "backup"}), file, password)
}

#[test]
fn a_backup_becomes_the_vault_of_a_new_device() {
    let mut vault = Vault::with(json!({"msk": "hybrid"}));
    let openpgp = vault.openpgp(1, "words");
    let (smime, _) = vault.smime(1);
    vault.apply(json!([{"op": "retire", "key": openpgp.id}])).unwrap();
    let file = export(&vault.session(), &json!({"kind": "backup"}), PASSWORD).unwrap();
    holds_no_key(&file);
    // The device's own key does not open the file.
    let as_vault = scomm_vault::open(std::str::from_utf8(&file).unwrap(), &vault.device_key);
    assert_ne!(code(as_vault), 0);

    assert_ne!(code(open_backup(&file, b"wrong")), 0);
    let opened = open_backup(&file, PASSWORD).unwrap();
    holds_no_key(opened.to_string().as_bytes());
    assert_eq!(opened["identity"]["value"], EMAIL);
    let create = |email: &str| {
        change::create(&json!({"email": email, "device_id": "d2", "device_name": "Phone",
                               "staged_backup": opened["staged"]}))
    };
    assert_eq!(code(create("mallory@example.com")), 14);
    let made = create(EMAIL).unwrap();
    let phone = Vault::open(made.container, made.device_key);
    let (old, new) = (vault.list(), phone.list());
    assert_eq!(new["msk"], old["msk"]);
    assert_eq!(new["keys"], old["keys"]);
    assert_eq!(new["preferred_keys"], old["preferred_keys"]);
    let slot = text(&new["device_slot"]);
    assert_eq!(new["devices"][&slot]["name"], "Phone");
    reads_and_signs(&phone, &openpgp, "openpgp");
    let message = encrypt_smime(&[&smime.public], PLAIN);
    let opened = phone.decrypt(json!({"family": "smime"}), &message).unwrap();
    assert_eq!(plain(&opened), PLAIN);
}

#[test]
fn a_backup_adds_what_is_missing_and_changes_nothing_else() {
    let mut vault = Vault::new();
    let (kept, lost, revoked) = (vault.openpgp(0, "a"), vault.openpgp(0, "b"), vault.openpgp(0, ""));
    vault.apply(json!([{"op": "revoke", "key": revoked.id}])).unwrap();
    let file = export(&vault.session(), &json!({"kind": "backup"}), PASSWORD).unwrap();
    let early = export(&vault.session(), &json!({"kind": "backup"}), PASSWORD).unwrap();

    vault
        .apply(json!([
            {"op": "retire", "key": kept.id},
            {"op": "delete_private", "key": lost.id},
        ]))
        .unwrap();
    let after = vault.openpgp(0, "");
    let before = vault.list();
    let staged = open_backup(&file, PASSWORD).unwrap()["staged"].clone();
    let info = vault.apply(json!([{"op": "merge_backup", "staged": staged}])).unwrap();
    assert_eq!(info["results"][0]["conflicts"], json!([]));
    assert_eq!(info["results"][0]["deleted"], json!([lost.id]));
    // A deleted key stays deleted, a retired one retired, a revoked one
    // revoked, and the newer key is still there and preferred.
    assert_eq!(vault.listed(&lost.id)["has_private"], false);
    assert_eq!(vault.listed(&kept.id)["status"], "retired");
    assert_eq!(vault.listed(&revoked.id)["status"], "revoked");
    assert_eq!(vault.list()["preferred_keys"], before["preferred_keys"]);
    assert_eq!(vault.list()["devices"], before["devices"]);
    assert_eq!(vault.list()["msk"], before["msk"]);
    let vault = vault.reopened();
    vault.sign(json!({"key": after.id}), PLAIN).unwrap();
    vault.sign(json!({"key": kept.id}), PLAIN).unwrap();

    // Into a vault of the same mailbox that has none of the keys.
    let mut other = Vault::new();
    let staged = open_backup(&early, PASSWORD).unwrap()["staged"].clone();
    other.apply(json!([{"op": "merge_backup", "staged": staged}])).unwrap();
    let other = other.reopened();
    reads_and_signs(&other, &kept, "openpgp");
    reads_and_signs(&other, &lost, "openpgp");
    assert_eq!(other.listed(&revoked.id)["status"], "revoked");

    // Someone else's backup.
    let staged = open_backup(&early, PASSWORD).unwrap()["staged"].clone();
    keystore_of_another_mailbox(staged);
}

fn keystore_of_another_mailbox(staged: Value) {
    let made = change::create(&json!({"email": "bob@example.com", "device_id": "d3"})).unwrap();
    let mut bob = Vault::open(made.container, made.device_key);
    let merged = bob.apply(json!([{"op": "merge_backup", "staged": staged}]));
    assert_eq!(code(merged), 14);
    assert_eq!(bob.list()["keys"], json!([]));
}

#[test]
fn a_deleted_key_comes_back_only_on_request_and_retired() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "words");
    let (smime, _) = vault.smime(0);
    let backup = export(&vault.session(), &json!({"kind": "backup"}), PASSWORD).unwrap();
    let file = export(&vault.session(), &json!({"kind": "openpgp", "key": key.id}), PASSWORD);
    let file = file.unwrap();
    let delete = json!([
        {"op": "delete_private", "key": key.id},
        {"op": "delete_private", "key": smime.id},
        {"op": "set_preferred", "family": "openpgp", "purpose": "sign", "key": null},
    ]);
    vault.apply(delete.clone()).unwrap();
    let before = vault.list();

    // One key, from its own file.
    let staged = stage(None, &json!({"kind": "openpgp_import"}), &file, PASSWORD).unwrap();
    let mut op = openpgp_import_op(&staged["staged"]);
    op["reactivate"] = true.into();
    assert_eq!(code(vault.apply(json!([op]))), 16);
    assert_eq!(vault.list(), before);
    op["restore_deleted"] = true.into();
    let info = vault.apply(json!([op])).unwrap();
    assert_eq!(info["results"][0]["restored"], true);
    let retired_and_not_default = |vault: &Vault, id: &str| {
        assert_eq!(vault.listed(id)["has_private"], true);
        assert_eq!(vault.listed(id)["status"], "retired");
        assert!(!vault.list()["preferred_keys"]["openpgp"].to_string().contains(id)
            || vault.list()["preferred_keys"]["openpgp"]["sign"].is_null());
        assert!(!vault.list()["tombstones"].to_string().contains(id));
    };
    retired_and_not_default(&vault, &key.id);
    let message = encrypt_openpgp(&[&key.public], PLAIN);
    vault.decrypt(json!({"family": "openpgp"}), &message).unwrap();

    // All of them, from a backup, with the passphrase of the OpenPGP key.
    vault.apply(delete).unwrap();
    let staged = open_backup(&backup, PASSWORD).unwrap()["staged"].clone();
    let info = vault
        .apply(json!([{"op": "merge_backup", "staged": staged, "restore_deleted": true}]))
        .unwrap();
    assert_eq!(info["results"][0]["deleted"].as_array().unwrap().len(), 2);
    let vault = vault.reopened();
    retired_and_not_default(&vault, &key.id);
    retired_and_not_default(&vault, &smime.id);
    vault.decrypt(json!({"family": "openpgp"}), &message).unwrap();
}

#[test]
fn the_defaults_of_a_backup_count_only_in_an_empty_vault_or_on_request() {
    let mut vault = Vault::new();
    let old = vault.openpgp(0, "");
    let file = export(&vault.session(), &json!({"kind": "backup"}), PASSWORD).unwrap();
    let staged = || open_backup(&file, PASSWORD).unwrap()["staged"].clone();
    let merge = |vault: &mut Vault, take: bool| {
        let op = json!({"op": "merge_backup", "staged": staged(), "take_defaults": take});
        vault.apply(json!([op])).unwrap();
        vault.list()["preferred_keys"]["openpgp"]["sign"].clone()
    };
    let mut empty = Vault::new();
    assert!(merge(&mut empty, false).to_string().contains(&old.id));

    let mut other = Vault::new();
    let key = other.openpgp(0, "");
    let own = other.list()["preferred_keys"]["openpgp"]["sign"].clone();
    other.apply(json!([
        {"op": "set_preferred", "family": "openpgp", "purpose": "sign", "key": null}
    ])).unwrap();
    assert!(merge(&mut other, false).is_null());
    other.apply(json!([
        {"op": "set_preferred", "family": "openpgp", "purpose": "sign", "key": key.id}
    ])).unwrap();
    assert_eq!(merge(&mut other, false), own);
    assert!(merge(&mut other, true).to_string().contains(&old.id));
}

#[test]
fn a_backup_of_chosen_keys_names_no_other() {
    let mut vault = Vault::new();
    let (a, b) = (vault.openpgp(0, "a"), vault.openpgp(0, "b"));
    let request = json!({"kind": "backup", "keys": [a.id]});
    let file = export(&vault.session(), &request, PASSWORD).unwrap();
    let opened = open_backup(&file, PASSWORD).unwrap();
    assert_eq!(opened["keys"].as_array().unwrap().len(), 1);
    assert!(!opened.to_string().contains(&b.id), "{opened}");
    let unknown = json!({"kind": "backup", "keys": ["nope"]});
    assert_eq!(code(export(&vault.session(), &unknown, PASSWORD)), 6);
}

#[test]
fn an_smime_bundle_can_be_rewritten_in_place() {
    let mut vault = Vault::new();
    let (sign, encrypt) = vault.smime(4);
    let userid = "Alice <alice@example.com>";
    let ops = json!([{"op": "reissue_self_signed", "key": sign.id, "userid": userid}]);
    let info = vault.apply(ops).unwrap();
    holds_no_key(info.to_string().as_bytes());
    let vault_after = vault.reopened();
    let public = match info["results"][0]["changed"].as_bool().unwrap() {
        true => text(&info["results"][0]["public_key"]),
        false => sign.public.clone(),
    };
    let key = |id: &str| Key { id: id.into(), public: public.clone() };
    reads_and_signs(&vault_after, &key(&sign.id), "smime");

    // Both records hold one bundle: an entry removed is gone from both.
    let signing = b64::encode_standard(&spki(&sign.public, "signing"));
    let ops = json!([{"op": "remove_entries", "key": encrypt.id, "spkis": [signing]}]);
    let info = vault.apply(ops).unwrap();
    assert_eq!(info["results"][0]["changed"], true);
    assert!(!text(&info["results"][0]["public_key"]).contains(&signing));
    assert_ne!(code(vault.reopened().sign(json!({"key": sign.id}), PLAIN)), 0);
    let message = encrypt_smime(&[&sign.public], PLAIN);
    let opened = vault.decrypt(json!({"family": "smime"}), &message).unwrap();
    assert_eq!(plain(&opened), PLAIN);
}

#[test]
fn an_older_bundle_is_replaced_only_by_one_that_covers_it() {
    let mut vault = Vault::new();
    let made = generate(
        json!({"kind": "smime_generate", "userid": EMAIL, "profile": 4}),
        "",
    );
    let public = text(&made["public_key"]);
    let mut op = smime_import_op(&made["staged"], &public, "signing");
    op["purpose"] = json!(["sign", "encrypt"]);
    let info = vault.apply(json!([op.clone()])).unwrap();
    let id = text(&info["results"][0]["key"]);

    // The same bundle with one more key, as an earlier version left it
    // outside the vault.
    let package = json!({"kind": "package", "key": id});
    let file = export(&vault.session(), &package, PASSWORD).unwrap();
    let mut copy = |vault: &mut Vault, replace: bool, staged: &Value| {
        op["staged"] = staged.clone();
        op["replace"] = replace.into();
        vault.apply(json!([op.clone()])).unwrap()
    };
    let same = stage(None, &json!({"kind": "key_package"}), &file, PASSWORD).unwrap();
    let info = copy(&mut vault, true, &same["staged"]);
    assert_eq!(info["changed"], false);
    vault.sign(json!({"key": id}), PLAIN).unwrap();

    // One that lacks a key the vault holds is not taken.
    let mut smaller = Vault::new();
    let staged = stage(None, &json!({"kind": "key_package"}), &file, PASSWORD).unwrap();
    let mut first = smime_import_op(&staged["staged"], &public, "signing");
    first["replace"] = true.into();
    smaller.apply(json!([first])).unwrap();
    let encryption = b64::encode_standard(&spki(&public, "encryption"));
    smaller
        .apply(json!([{"op": "remove_entries", "key": id, "spkis": [encryption]}]))
        .unwrap();
    let file = export(&smaller.session(), &package, PASSWORD).unwrap();
    let less = stage(None, &json!({"kind": "key_package"}), &file, PASSWORD).unwrap();
    let info = copy(&mut vault, true, &less["staged"]);
    assert_eq!(info["changed"], false);
    let message = encrypt_smime(&[&public], PLAIN);
    vault.decrypt(json!({"family": "smime"}), &message).unwrap();
}
