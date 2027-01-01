//! Creating, opening and changing a vault, and what survives a failure.

mod common;

use common::*;
use scomm_vault::ckvf::crypto::random_bytes;
use scomm_vault::ckvf::slots::{add_device_slot, open_vault_with_device_kek, wrap_device_slot};
use scomm_vault::ckvf::vault::{create_vault, serialize_container, NewMsk};
use scomm_vault::{change, stage};
use serde_json::{json, Value};

#[test]
fn a_new_vault_opens_with_its_device_key_only() {
    let vault = Vault::new();
    let other = Vault::new();
    let list = vault.list();
    assert_eq!(list["vault"]["generation"], 1);
    assert_eq!(list["keys"], json!([]));
    let slot = text(&list["device_slot"]);
    assert_eq!(list["devices"][&slot]["name"], "Laptop");
    assert_eq!(list["identity"]["value"], EMAIL);
    let failed = scomm_vault::open(&vault.container, &other.device_key);
    assert_eq!(code(failed), 15);
}

#[test]
fn a_change_counts_only_once_it_is_committed() {
    let mut vault = Vault::new();
    let made = generate(
        json!({"kind": "openpgp_generate", "userid": EMAIL, "profile": 0}),
        "",
    );
    let session = vault.session();
    let ops = json!({"ops": [openpgp_import_op(&made["staged"])]});
    let applied = change::apply(&session, &ops).unwrap();
    assert!(applied.container.is_some());
    assert_eq!(vault.list()["keys"], json!([]));
    assert_eq!(code(change::apply(&session, &ops)), 8);

    // The disk was full: the staged key is still there for another try.
    change::abort(&session);
    assert_eq!(vault.reopened().list()["keys"], json!([]));
    let info = vault.apply(ops["ops"].clone()).unwrap();
    assert_eq!(info["generation"], 2);
    assert_eq!(info["results"][0]["created"], true);
    assert_eq!(vault.list()["keys"].as_array().unwrap().len(), 1);
    assert_eq!(vault.list(), vault.reopened().list());
    // Stored, so no longer staged.
    assert_eq!(code(vault.apply(ops["ops"].clone())), 6);
    assert_eq!(code(change::commit(&session)), 1);
}

#[test]
fn a_change_to_another_generation_is_refused() {
    let mut vault = Vault::new();
    let first = vault.list()["vault"]["generation_hash"].clone();
    vault.openpgp(0, "");
    let request = json!({"expect_generation_hash": first, "ops": []});
    assert_eq!(code(change::apply(&vault.session(), &request)), 7);
}

#[test]
fn nothing_is_written_when_nothing_changes() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "");
    let before = vault.container.clone();
    let info = vault
        .apply(json!([
            {"op": "reactivate", "key": key.id},
            {"op": "set_preferred", "family": "openpgp", "purpose": "sign", "key": key.id},
        ]))
        .unwrap();
    assert_eq!(info["changed"], false);
    assert_eq!(vault.container, before);
    // No change is left waiting.
    vault.openpgp(0, "");
}

#[test]
fn a_failed_operation_leaves_the_vault_as_it_was() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "");
    let before = vault.list();
    let ops = json!([{"op": "retire", "key": key.id}, {"op": "retire", "key": "nope"}]);
    assert_eq!(code(vault.apply(ops)), 6);
    assert_eq!(vault.list(), before);
}

#[test]
fn status_changes_follow_the_rules() {
    let mut vault = Vault::new();
    let (a, b) = (vault.openpgp(0, ""), vault.openpgp(0, ""));
    vault
        .apply(json!([{"op": "rotate_signing_key", "key": a.id, "new_preferred": b.id,
                       "family": "openpgp"}]))
        .unwrap();
    assert_eq!(vault.listed(&a.id)["status"], "retired");
    assert_eq!(vault.list()["preferred_keys"]["openpgp"]["sign"], json!(b.id));
    vault.apply(json!([{"op": "reactivate", "key": a.id}])).unwrap();
    assert_eq!(vault.listed(&a.id)["status"], "active");
    vault.apply(json!([{"op": "revoke", "key": a.id}])).unwrap();
    assert_eq!(code(vault.apply(json!([{"op": "reactivate", "key": a.id}]))), 11);

    vault.apply(json!([{"op": "delete_private", "key": a.id}])).unwrap();
    assert_eq!(vault.listed(&a.id)["has_private"], false);
    assert_eq!(code(vault.sign(json!({"key": a.id}), PLAIN)), 6);
    let message = encrypt_openpgp(&[&a.public], PLAIN);
    assert_eq!(code(vault.decrypt(json!({"family": "openpgp"}), &message)), 5);
}

#[test]
fn a_revoked_key_never_becomes_active_again() {
    let mut vault = Vault::new();
    let (a, b) = (vault.openpgp(0, ""), vault.openpgp(0, ""));
    vault.apply(json!([{"op": "revoke", "key": a.id}])).unwrap();
    // A restore may send this for a key its backup has as revoked.
    vault.apply(json!([{"op": "retire", "key": a.id}])).unwrap();
    assert_eq!(vault.listed(&a.id)["status"], "revoked");
    vault
        .apply(json!([{"op": "rotate_signing_key", "key": a.id, "new_preferred": b.id,
                       "family": "openpgp"}]))
        .unwrap();
    assert_eq!(vault.listed(&a.id)["status"], "revoked");
    assert_eq!(code(vault.apply(json!([{"op": "reactivate", "key": a.id}]))), 11);
    assert_eq!(vault.reopened().listed(&a.id)["status"], "revoked");
}

#[test]
fn metadata_can_be_changed_and_removed() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "");
    vault
        .apply(json!([{"op": "set_metadata", "key": key.id,
                       "meta": {"key_id": "abc", "locator": null, "fingerprint": "f1"}}]))
        .unwrap();
    let extensions = vault.reopened().list()["extensions"].clone();
    let metadata = extensions.as_array().unwrap().iter().find_map(|e| e["data"].get(&key.id));
    assert_eq!(metadata, Some(&json!({"key_id": "abc", "fingerprint": "f1"})));
    let unknown = json!([{"op": "set_metadata", "key": "nobody", "meta": {}}]);
    assert_eq!(code(vault.apply(unknown)), 6);
}

#[test]
fn importing_a_key_again_never_loses_the_one_that_is_there() {
    let mut vault = Vault::new();
    let made = generate(
        json!({"kind": "openpgp_generate", "userid": EMAIL, "profile": 0}),
        "secret words",
    );
    let info = vault
        .apply(json!([openpgp_import_op(&made["staged"])]))
        .unwrap();
    let key = text(&info["results"][0]["key"]);
    let file = scomm_vault::export::export(
        &vault.session(),
        &json!({"kind": "openpgp", "key": key}),
        b"file password",
    )
    .unwrap();
    vault.apply(json!([{"op": "retire", "key": key}])).unwrap();

    let import = |password: &str| {
        let request = json!({"kind": "openpgp_import"});
        stage::stage(None, &request, &file, password.as_bytes()).unwrap()
    };
    assert_eq!(import("")["needs_passphrase"], true);
    let wrong = stage::stage(None, &json!({"kind": "openpgp_import"}), &file, b"wrong");
    assert_eq!(code(wrong), 13);

    let staged = import("file password");
    let mut op = openpgp_import_op(&staged["staged"]);
    op["meta"] = json!({"locator": "changed", "key_id": "abcd"});
    let info = vault.apply(json!([op])).unwrap();
    assert_eq!(info["results"][0], json!({"key": key, "created": false, "restored": false}));
    assert_eq!(vault.listed(&key)["status"], "retired");
    let extensions = vault.list()["extensions"].to_string();
    assert!(extensions.contains("\"locator\":\"l1\""), "{extensions}");
    assert!(extensions.contains("\"key_id\":\"abcd\""), "{extensions}");
    vault.reopened().sign(json!({"key": key}), PLAIN).unwrap();

    // A deleted key can be brought back from the file, for old mail.
    vault.apply(json!([{"op": "delete_private", "key": key}])).unwrap();
    let staged = import("file password");
    let mut op = openpgp_import_op(&staged["staged"]);
    op["reactivate"] = true.into();
    op["restore_deleted"] = true.into();
    vault.apply(json!([op])).unwrap();
    assert_eq!(vault.listed(&key)["status"], "retired");
    vault.reopened().sign(json!({"key": key}), PLAIN).unwrap();
}

#[test]
fn a_key_imported_for_signing_and_then_for_decryption_does_both() {
    let mut vault = Vault::new();
    let made = generate(
        json!({"kind": "openpgp_generate", "userid": EMAIL, "profile": 0}),
        "",
    );
    let op = |purpose: &str| {
        let mut op = openpgp_import_op(&made["staged"]);
        op["purpose"] = json!([purpose]);
        op["prefer_as"] = json!([purpose]);
        op
    };
    let info = vault.apply(json!([op("sign"), op("encrypt")])).unwrap();
    let key = text(&info["results"][0]["key"]);
    assert_eq!(info["results"][1], json!({"key": key, "created": false, "restored": false}));
    assert_eq!(vault.listed(&key)["purpose"], json!(["sign", "encrypt"]));
    assert_eq!(vault.list()["preferred_keys"]["openpgp"], json!({"sign": key, "encrypt": key}));
    let message = encrypt_openpgp(&[&text(&made["public_key"])], PLAIN);
    vault.decrypt(json!({"family": "openpgp"}), &message).unwrap();
    vault.sign(json!({"key": key}), PLAIN).unwrap();
}

#[test]
fn a_public_key_that_does_not_match_is_refused() {
    let mut vault = Vault::new();
    let make = || {
        generate(
            json!({"kind": "smime_generate", "userid": EMAIL, "profile": 4}),
            "",
        )
    };
    let (a, b) = (make(), make());
    let op = smime_import_op(&a["staged"], &text(&b["public_key"]), "signing");
    assert_eq!(code(vault.apply(json!([op]))), 1);
    assert_eq!(vault.list()["keys"], json!([]));
}

/// A container as version 1.0.118 writes it: one device slot whose key the
/// application keeps.
fn legacy_vault() -> (String, String, Vec<u8>) {
    let kek = random_bytes(32);
    let slots = |id: &str, vek: &[u8]| Ok(vec![wrap_device_slot(id, vek, &kek, None, None)?]);
    let msk = NewMsk::ed25519(&random_bytes(32)).unwrap();
    let made = create_vault("email", EMAIL, msk, Box::new(slots), None).unwrap();
    let slot = made.container.unlock_slots[0].slot_id.clone();
    (serialize_container(&made.container).unwrap(), slot, kek)
}

#[test]
fn an_older_vault_gets_a_slot_and_still_opens_the_old_way() {
    let (container, slot, kek) = legacy_vault();
    let request = json!({"slot_id": slot});
    let enrolled = change::enroll(&request, &container, &kek).unwrap();
    let mut vault = Vault::open(enrolled.container, enrolled.device_key);
    let key = vault.openpgp(0, "words");

    // The older version opens what the engine wrote, and keeps it.
    let raw: Value = serde_json::from_str(&vault.container).unwrap();
    let old = open_vault_with_device_kek(&raw, &slot, &kek, None).unwrap();
    assert_eq!(old.payload.keys.len(), 1);
    assert_eq!(old.container.unlock_slots.len(), 2);

    // When the older version replaced the vault key and dropped the engine's
    // slot, enrolling again brings it back.
    let slots = |id: &str, vek: &[u8]| {
        Ok(vec![wrap_device_slot(id, vek, &kek, Some(&slot), None)?])
    };
    let rotated = scomm_vault::ckvf::vault::rotate_vek(&old, Box::new(slots), None).unwrap();
    let rotated = serialize_container(&rotated.container).unwrap();
    assert_ne!(code(scomm_vault::open(&rotated, &vault.device_key)), 0);
    let again = change::enroll(&request, &rotated, &kek).unwrap();
    let vault = Vault::open(again.container, again.device_key);
    vault.sign(json!({"key": key.id}), PLAIN).unwrap();

    let wrong = change::enroll(&request, &vault.container, &random_bytes(32));
    assert_ne!(code(wrong), 0);
}

#[test]
fn replacing_a_slot_removes_the_lost_one() {
    let (container, slot, kek) = legacy_vault();
    let first = change::enroll(&json!({"slot_id": slot}), &container, &kek).unwrap();
    let lost = Vault::open(first.container.clone(), first.device_key);
    let request = json!({"slot_id": slot, "replace_slot": lost.list()["device_slot"]});
    let second = change::enroll(&request, &first.container, &kek).unwrap();
    let vault = Vault::open(second.container, second.device_key);
    assert_eq!(vault.list()["vault"]["slots"].as_array().unwrap().len(), 2);
}

#[test]
fn rotating_the_vault_key_leaves_this_device_only() {
    let (container, slot, kek) = legacy_vault();
    let made = change::enroll(&json!({"slot_id": slot}), &container, &kek).unwrap();
    let mut vault = Vault::open(made.container, made.device_key);
    let key = vault.openpgp(0, "");
    let session = vault.session();
    let applied = change::apply(&session, &json!({"rotate_vek": true})).unwrap();
    vault.container = applied.container.unwrap();
    change::commit(&session).unwrap();
    vault.reopened().sign(json!({"key": key.id}), PLAIN).unwrap();
    let raw: Value = serde_json::from_str(&vault.container).unwrap();
    assert!(open_vault_with_device_kek(&raw, &slot, &kek, None).is_err());
    // The session goes on with the new key.
    vault.openpgp(0, "");
    vault.reopened();
}

#[test]
fn a_slot_another_device_adds_is_kept() {
    let (container, slot, kek) = legacy_vault();
    let raw: Value = serde_json::from_str(&container).unwrap();
    let old = open_vault_with_device_kek(&raw, &slot, &kek, None).unwrap();
    let other = random_bytes(32);
    let two = add_device_slot(&old, &other, None, None).unwrap();
    let container = serialize_container(&two.container).unwrap();
    let made = change::enroll(&json!({"slot_id": slot}), &container, &kek).unwrap();
    let mut vault = Vault::open(made.container, made.device_key);
    vault.openpgp(0, "");
    assert_eq!(vault.list()["vault"]["slots"].as_array().unwrap().len(), 3);
}
