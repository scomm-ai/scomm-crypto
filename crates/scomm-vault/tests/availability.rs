//! A key store that is locked, or that lost its key, and a locked session.
//! These change the whole process, so they are one test.

mod common;

use common::*;
use scomm_vault::{change, keystore, stage};
use serde_json::json;

#[test]
fn a_vault_that_cannot_open_says_why() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "words");
    keystore::memory::set_unavailable(true);
    // An open session goes on; nothing new opens or is made.
    vault.sign(json!({"key": key.id}), PLAIN).unwrap();
    let open = || scomm_vault::open(&vault.container, &vault.device_key);
    assert_eq!(code(open()), 3);
    let made = change::create(&json!({"email": EMAIL, "device_id": "d"}));
    assert_eq!(code(made), 3);
    keystore::memory::set_unavailable(false);
    scomm_vault::close(open().unwrap());

    // Locking ends one session, or all of them with the staged keys.
    let other = vault.reopened();
    let held = other.session();
    scomm_vault::close(other.id);
    assert_eq!(code(scomm_vault::session(other.id)), 2);
    // An operation that had begun finishes.
    scomm_vault::ops::sign(&held, &json!({"key": key.id}), PLAIN).unwrap();
    vault.sign(json!({"key": key.id}), PLAIN).unwrap();
    let staged = generate(
        json!({"kind": "openpgp_generate", "userid": EMAIL, "profile": 0}),
        "",
    );
    scomm_vault::close(0);
    assert_eq!(code(scomm_vault::session(vault.id)), 2);
    let mut again = vault.reopened();
    assert_eq!(code(again.apply(json!([openpgp_import_op(&staged["staged"])]))), 6);
    let discard = json!({"kind": "discard", "staged": [staged["staged"]]});
    stage::stage(None, &discard, b"", b"").unwrap();

    let kept = Vault::new();
    let device_key = keystore::DeviceKey::parse(&again.device_key).unwrap();
    device_key.forget().unwrap();
    device_key.forget().unwrap();
    assert_eq!(code(scomm_vault::open(&again.container, &again.device_key)), 4);
    kept.reopened();
    keystore::forget_all().unwrap();
    assert_eq!(code(scomm_vault::open(&kept.container, &kept.device_key)), 4);
}
