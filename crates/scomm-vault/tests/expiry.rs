//! Extending an OpenPGP key.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use scomm_openpgp_core::{OpenPgpProvider, SignatureValidity};
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use scomm_vault::stage::stage;
use sequoia_openpgp::cert::{CertBuilder, CipherSuite};
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::serialize::SerializeInto;
use sequoia_openpgp::types::{KeyFlags, ReasonForRevocation};
use sequoia_openpgp::{Cert, Profile};
use serde_json::{json, Value};

const DAY: u64 = 24 * 60 * 60;

/// A key made two years ago that expired one year ago, and its passphrase.
fn expired(suite: CipherSuite, profile: Profile, passphrase: Option<&str>) -> Vec<u8> {
    let encrypts = KeyFlags::empty().set_transport_encryption().set_storage_encryption();
    let year = Duration::from_secs(365 * DAY);
    let (cert, _) = CertBuilder::new()
        .set_profile(profile)
        .unwrap()
        .set_cipher_suite(suite)
        .set_creation_time(SystemTime::now() - 2 * year)
        .set_validity_period(year)
        .set_primary_key_flags(KeyFlags::empty().set_certification())
        .add_userid("Alice <alice@example.com>")
        .add_signing_subkey()
        .add_subkey(encrypts, year, None)
        .set_password(passphrase.map(Into::into))
        .generate()
        .unwrap();
    let file = cert.as_tsk().armored().to_vec();
    file.unwrap()
}

fn imported(vault: &mut Vault, file: &[u8], passphrase: &str) -> String {
    let request = json!({"kind": "openpgp_import"});
    let staged = stage(None, &request, file, passphrase.as_bytes()).unwrap();
    let info = vault.apply(json!([openpgp_import_op(&staged["staged"])])).unwrap();
    text(&info["results"][0]["key"])
}

fn public(vault: &Vault, id: &str) -> String {
    let request = json!({"kind": "public", "key": id});
    String::from_utf8(scomm_vault::export::export(&vault.session(), &request, b"").unwrap()).unwrap()
}

fn extend(id: &str, at: Value) -> Value {
    json!([{"op": "extend_expiration", "key": id, "expires_at": at}])
}

fn in_days(days: u64) -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + days * DAY
}

#[test]
fn an_expired_key_works_again_with_its_secrets_and_status_unchanged() {
    for (suite, profile, passphrase) in [
        (CipherSuite::Cv25519, Profile::RFC4880, Some("words")),
        (CipherSuite::RSA2k, Profile::RFC4880, None),
        (CipherSuite::P256, Profile::RFC4880, None),
        (CipherSuite::Cv25519, Profile::RFC9580, Some("words")),
        (CipherSuite::MLDSA65_Ed25519, Profile::RFC9580, None),
        (CipherSuite::MLDSA87_Ed448, Profile::RFC9580, Some("words")),
    ] {
        let mut vault = Vault::new();
        let id = imported(&mut vault, &expired(suite, profile, passphrase), passphrase.unwrap_or(""));
        assert_ne!(code(vault.sign(json!({"key": id}), PLAIN)), 0, "{suite:?}");
        vault.apply(json!([{"op": "retire", "key": id}])).unwrap();

        let until = in_days(400);
        vault.apply(extend(&id, until.into())).unwrap();
        let vault = vault.reopened();
        assert_eq!(vault.listed(&id)["status"], "retired");
        let public = public(&vault, &id);
        let info = SequoiaOpenPgp::new().inspect_key(public.as_bytes()).unwrap();
        assert_eq!(info.expires_at, Some(until as i64), "{suite:?}");
        assert_eq!(info.subkeys.len(), 2);

        let signed = vault.sign(json!({"key": id}), PLAIN).unwrap();
        let checked = SequoiaOpenPgp::new()
            .verify(PLAIN, &signed.signature, public.as_bytes())
            .unwrap();
        assert_eq!(checked.validity, SignatureValidity::CryptographicallyValid, "{suite:?}");
        let message = encrypt_openpgp(&[&public], PLAIN);
        let opened = vault.decrypt(json!({"family": "openpgp"}), &message).unwrap();
        assert_eq!(plain(&opened), PLAIN);
    }
}

#[test]
fn a_key_can_lose_its_end_but_not_be_given_a_past_one() {
    let mut vault = Vault::new();
    let id = imported(&mut vault, &expired(CipherSuite::Cv25519, Profile::RFC4880, None), "");
    let before = vault.list();
    for at in [json!(1_000), json!("soon"), json!(-1), json!(u64::MAX)] {
        assert_ne!(code(vault.apply(extend(&id, at))), 0);
    }
    assert_ne!(code(vault.apply(json!([{"op": "extend_expiration", "key": id}]))), 0);
    assert_eq!(vault.list(), before);
    vault.apply(extend(&id, Value::Null)).unwrap();
    let info = SequoiaOpenPgp::new().inspect_key(public(&vault, &id).as_bytes()).unwrap();
    assert_eq!(info.expires_at, None);

    vault.apply(json!([{"op": "revoke", "key": id}])).unwrap();
    assert_eq!(code(vault.apply(extend(&id, in_days(9).into()))), 11);
    let (smime, _) = vault.smime(0);
    assert_eq!(code(vault.apply(extend(&smime.id, in_days(9).into()))), 1);
}

#[test]
fn the_last_of_several_changes_in_one_second_counts() {
    let mut vault = Vault::new();
    let id = imported(&mut vault, &expired(CipherSuite::Cv25519, Profile::RFC4880, None), "");
    for days in [400, 30, 90, 10] {
        let until = in_days(days);
        vault.apply(extend(&id, until.into())).unwrap();
        let info = SequoiaOpenPgp::new().inspect_key(public(&vault, &id).as_bytes()).unwrap();
        assert_eq!(info.expires_at, Some(until as i64));
    }
}

#[test]
fn a_copy_with_a_later_expiry_brings_it_along() {
    let file = expired(CipherSuite::Cv25519, Profile::RFC4880, None);
    let (mut first, mut second) = (Vault::new(), Vault::new());
    let id = imported(&mut first, &file, "");
    imported(&mut second, &file, "");
    first.apply(extend(&id, in_days(400).into())).unwrap();
    let request = json!({"kind": "openpgp", "key": id});
    let newer = scomm_vault::export::export(&first.session(), &request, b"pw").unwrap();
    let mut third = second.reopened();
    imported(&mut second, &newer, "pw");
    second.sign(json!({"key": id}), PLAIN).unwrap();

    let request = json!({"kind": "backup"});
    let backup = scomm_vault::export::export(&first.session(), &request, b"pw").unwrap();
    let staged = stage(None, &request, &backup, b"pw").unwrap();
    third.apply(json!([{"op": "merge_backup", "staged": staged["staged"]}])).unwrap();
    third.sign(json!({"key": id}), PLAIN).unwrap();
    // The older copy takes nothing back.
    imported(&mut third, &file, "");
    third.sign(json!({"key": id}), PLAIN).unwrap();
}

/// The application tests a key before it imports it. One kept only for old
/// mail must open, even if nobody may encrypt to it any more.
#[test]
fn an_expired_or_revoked_key_opens_but_cannot_be_used() {
    let old = expired(CipherSuite::Cv25519, Profile::RFC4880, None);
    let (cert, _) = CertBuilder::general_purpose(Some("Alice <alice@example.com>"))
        .generate()
        .unwrap();
    let mut signer = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .unwrap()
        .into_keypair()
        .unwrap();
    let revocation = cert
        .revoke(&mut signer, ReasonForRevocation::KeyCompromised, b"test")
        .unwrap();
    let (cert, _) = cert.clone().insert_packets(revocation).unwrap();
    let revoked = cert.as_tsk().armored().to_vec().unwrap();
    assert!(Cert::from_bytes(&revoked).unwrap().is_tsk());
    for file in [old, revoked] {
        for (sign, encrypt) in [(true, false), (false, true), (true, true)] {
            let staged = stage(None, &json!({"kind": "openpgp_import"}), &file, b"").unwrap();
            let request = json!({"staged": staged["staged"], "sign": sign, "encrypt": encrypt});
            let tested = scomm_vault::ops::test_key(None, &request).unwrap();
            assert_eq!(tested, json!({"opened": true, "used": false}));
        }
    }
}
