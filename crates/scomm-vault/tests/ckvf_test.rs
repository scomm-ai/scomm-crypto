//! CKVF container behaviour and the official conformance vectors.

use scomm_vault::ckvf::{
    aad::aad_object, custody::KEY_CUSTODY_EXTENSION_ID, errors::CkvfError, generation::assert_generation_hash,
    identity::*, jcs::canonicalize, keyid::*, limits::Argon2idParams, merge::merge_payloads,
    openpgp::*, slots::*, types::*, vault::*, version::*,
};
use serde_json::{json, Map, Value};

const PASSWORD: &str = "CKVF-TEST-PASSWORD";
const NOW: &str = "2026-08-17T00:00:00Z";
/// The weakest parameters the format allows; real slots use the recommended.
const KDF: Argon2idParams = Argon2idParams {
    alg: "Argon2id",
    m: 16384,
    t: 2,
    p: 1,
    key_length: 32,
};

fn create(identity: &str, msk: NewMsk) -> UnlockedVault {
    create_vault(
        "email",
        identity,
        msk,
        Box::new(|vault_id, vek| {
            Ok(vec![wrap_password_slot(
                vault_id,
                vek,
                PASSWORD,
                KDF,
                Some(NOW),
            )?])
        }),
        Some(NOW),
    )
    .unwrap()
}

fn vault() -> UnlockedVault {
    create("alice@example.com", NewMsk::ed25519(&[7; 32]).unwrap())
}

fn reopen(vault: &UnlockedVault) -> UnlockedVault {
    let text = serialize_container(&vault.container).unwrap();
    open_vault(&serde_json::from_str(&text).unwrap(), PASSWORD).unwrap()
}

fn change(
    vault: &UnlockedVault,
    edit: impl FnOnce(&mut VaultPayload) -> Result<(), CkvfError>,
) -> Result<UnlockedVault, CkvfError> {
    let mut payload = vault.payload.clone();
    edit(&mut payload)?;
    commit_payload(vault, payload, NOW)
}

fn with_key(vault: &UnlockedVault, public: &[u8], private: &[u8]) -> UnlockedVault {
    change(vault, |payload| {
        let key = NewKey {
            family: "smime",
            encoding: "pkcs8",
            algorithm: "Ed25519",
            algorithm_suite: Some("ecc"),
            purpose: &["sign"],
            private_key: private,
            public_key: public,
        };
        import_key(payload, &key, NOW).map(drop)
    })
    .unwrap()
}

#[test]
fn official_vectors() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");
    let read = |name: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{name}.json")).unwrap())
            .unwrap()
    };
    let mut opened = 0;
    for entry in read("manifest")["vectors"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap();
        let vector = read(id);
        let (Some(container), Some(password)) =
            (vector.get("container"), vector["password"].as_str())
        else {
            continue;
        };
        opened += 1;
        match open_vault(container, password) {
            Ok(vault) => {
                assert_eq!(entry["expect"], "pass", "{id}");
                assert!(!vault.payload.identity.r#type.is_empty(), "{id}");
            }
            Err(e) => {
                assert_eq!(entry["expect"], "fail", "{id}: {e}");
                let expected = entry["error"].as_str().unwrap();
                // Damage can be noticed by more than one check.
                let also: &[&str] = match id {
                    "tampered-ciphertext" => &["ERR_WRAP_DECRYPT", "ERR_GENERATION_HASH"],
                    "tampered-authenticated-header" => &["ERR_AEAD_DECRYPT", "ERR_FORMAT"],
                    "invalid-aead-tag" => &["ERR_GENERATION_HASH"],
                    "unknown-optional-extension" => &["ERR_GENERATION_HASH", "ERR_AEAD_DECRYPT"],
                    _ => &[],
                };
                assert!(
                    e.code() == expected || also.contains(&e.code()),
                    "{id}: {e}"
                );
            }
        }
    }
    assert!(opened >= 15, "only {opened} vectors were tried");
}

#[test]
fn create_and_reopen() {
    let created = create("Alice@Example.COM", NewMsk::ed25519(&[7; 32]).unwrap());
    assert_eq!(created.payload.identity.value, "alice@example.com");
    assert_eq!(created.container.generation, 1);
    assert_eq!(created.container.version, "1.0");
    assert!(created.container.previous_generation_hash.is_none());
    let text = serialize_container(&created.container).unwrap();
    assert!(!text.contains("alice"));
    let opened = reopen(&created);
    assert_eq!(
        opened.payload.identity.identity_id,
        created.payload.identity.identity_id
    );
    assert_eq!(&*opened.payload.msk.current.seed().unwrap(), &[7; 32]);
}

#[test]
fn hybrid_identity_key() {
    let vault = create(
        "alice@example.com",
        NewMsk::hybrid(&[1; 32], &[2; 32]).unwrap(),
    );
    assert_eq!(vault.container.version, "1.1");
    let opened = reopen(&vault);
    assert_eq!(
        &*opened.payload.msk.current.seed().unwrap(),
        &[[1u8; 32], [2; 32]].concat()[..]
    );
    // Later changes keep the version.
    assert_eq!(with_key(&opened, b"pub", b"priv").container.version, "1.1");
}

#[test]
fn wrong_password_and_wrong_device_key() {
    let vault = vault();
    let raw = vault.container.to_json();
    assert_eq!(
        open_vault(&raw, "wrong").unwrap_err().code(),
        "ERR_WRAP_DECRYPT"
    );
    let with_slot =
        add_device_slot(&vault, &[9; 32], Some("AAAAAAAAAAAAAAAAAAAAAA"), Some(NOW)).unwrap();
    let raw = with_slot.container.to_json();
    let open = |kek: &[u8]| open_vault_with_device_kek(&raw, "AAAAAAAAAAAAAAAAAAAAAA", kek, None);
    assert!(open(&[9; 32]).is_ok());
    assert_eq!(open(&[8; 32]).unwrap_err().code(), "ERR_WRAP_DECRYPT");
    // The slot added last does not disturb the first one.
    reopen(&with_slot);
}

#[test]
fn changed_generation_hash_is_refused() {
    let mut container = vault().container;
    assert_generation_hash(&container).unwrap();
    container.generation_hash = "A".repeat(43);
    assert_eq!(
        assert_generation_hash(&container).unwrap_err().code(),
        "ERR_GENERATION_HASH"
    );
}

#[test]
fn key_life_cycle() {
    let vault = with_key(&vault(), b"public one", b"private one");
    let id = vault.payload.keys[0].absolute_key_id.clone();
    let prefer = |p: &mut VaultPayload| set_preferred_key(p, "smime", "sign", &id);
    let preferred = change(&vault, prefer).unwrap();
    assert_eq!(preferred.payload.preferred_keys["smime"]["sign"], id);
    let retired = change(&preferred, |p| {
        get_key_mut(p, &id)?.status = "retired".into();
        Ok(())
    })
    .unwrap();
    assert_eq!(change(&retired, prefer).unwrap_err().code(), "ERR_STATUS");
    let deleted = reopen(
        &change(&retired, |p| {
            delete_private_key(p, &id, "user-requested", NOW)
        })
        .unwrap(),
    );
    assert!(deleted.payload.keys[0].private_key.is_none());
    assert_eq!(deleted.payload.tombstones.len(), 1);
    assert_eq!(deleted.container.generation, 5);
    // The source generation is untouched.
    assert!(retired.payload.keys[0].private_key.is_some());
}

#[test]
fn merge_keeps_keys_of_both_sides() {
    let base = vault();
    let left = with_key(&base, b"left", b"l");
    let right = with_key(&base, b"right", b"r");
    let merge = |a: &UnlockedVault, b: &UnlockedVault| {
        let merged = merge_payloads(&a.payload, &b.payload, &[], &[], 2, 2).unwrap();
        assert!(merged.conflicts.is_empty());
        merged.payload
    };
    let merged = merge(&left, &right);
    assert_eq!(merged.keys.len(), 2);
    // Same content whichever side comes first.
    assert_eq!(merge(&right, &left).to_json(), merged.to_json());
}

#[test]
fn a_new_vault_key_shuts_out_the_old_slots() {
    let base = with_key(&vault(), b"k", b"p");
    let rotated = rotate_vek(
        &base,
        Box::new(|vault_id, vek| {
            Ok(vec![wrap_device_slot(
                vault_id,
                vek,
                &[3; 32],
                Some("BBBBBBBBBBBBBBBBBBBBBA"),
                None,
            )?])
        }),
        Some(NOW),
    )
    .unwrap();
    assert!(*rotated.vek != *base.vek);
    let raw = rotated.container.to_json();
    assert_eq!(open_vault(&raw, PASSWORD).unwrap_err().code(), "ERR_UNLOCK");
    let opened =
        open_vault_with_device_kek(&raw, "BBBBBBBBBBBBBBBBBBBBBA", &[3; 32], None).unwrap();
    assert_eq!(opened.payload.keys.len(), 1);
}

#[test]
fn damaged_entries_are_errors_not_dropped() {
    let vault = with_key(&vault(), b"public", b"private");
    let good = vault.payload.to_json();
    assert!(VaultPayload::from_json(&good).is_some());
    for (list, entry) in [
        ("keys", json!({"absolute_key_id": "x"})),
        ("tombstones", json!({})),
        ("extensions", json!("text")),
    ] {
        let mut bad = good.clone();
        bad[list].as_array_mut().unwrap().push(entry);
        assert!(VaultPayload::from_json(&bad).is_none(), "{list}");
    }
    let mut bad = good.clone();
    bad["msk"]["history"] = json!([{}]);
    assert!(VaultPayload::from_json(&bad).is_none());
    let mut bad = good;
    bad["preferred_keys"] = json!({"smime": {"sign": 1}});
    assert!(VaultPayload::from_json(&bad).is_none());
}

#[test]
fn an_oversized_kdf_parameter_does_not_wrap() {
    let mut raw = vault().container.to_json();
    // 2^32 + 16384 is 16384 when cut to 32 bits.
    raw["unlock_slots"][0]["kdf"]["m"] = json!(4_294_983_680u64);
    assert_eq!(open_vault(&raw, PASSWORD).unwrap_err().code(), "ERR_KDF");
}

#[test]
fn secrets_are_not_printed() {
    let vault = with_key(&vault(), b"public", b"private");
    let seed = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    let text = format!("{vault:?}");
    assert!(!text.contains(seed) && text.contains("[secret]"));
    let key = scomm_vault::ckvf::b64::encode(b"private");
    assert!(!text.contains(&key));
}

#[test]
fn base64url_round_trip() {
    use scomm_vault::ckvf::b64::{decode, encode};
    let data: Vec<u8> = (0..=255).collect();
    for len in 0..=data.len() {
        let text = encode(&data[..len]);
        assert_eq!(decode(&text).unwrap(), &data[..len]);
    }
    assert_eq!(encode(&[0xfb, 0xff]), "-_8");
    for bad in ["A", "AA==", "+/+/", "AA A"] {
        assert!(decode(bad).is_err(), "{bad}");
    }
}

#[test]
fn canonical_json_edge_cases() {
    let value =
        json!({"\u{10000}": 1, "\u{ffff}": 2, "a": "\u{7f}\n\u{1}\"\\/é", "n": [1.0, -0.0, 1.5]});
    assert_eq!(
        canonicalize(&value).unwrap(),
        "{\"a\":\"\u{7f}\\n\\u0001\\\"\\\\/é\",\"n\":[1,0,1.5],\"\u{10000}\":1,\"\u{ffff}\":2}"
    );
}

#[test]
fn versions() {
    assert!(can_read_version("1.0") && can_read_version("1.1"));
    assert!(!can_read_version("2.0") && !can_read_version("1.2"));
}

#[test]
fn jcs_and_aad_match_dart() {
    assert_eq!(
        canonicalize(&json!({"b": 1, "a": 2})).unwrap(),
        r#"{"a":2,"b":1}"#
    );
    let container = VaultContainer {
        format: "CKVF".into(),
        version: "1.0".into(),
        vault_id: "ASNFZ4mrze8BI0VniavN7w".into(),
        generation: 1,
        previous_generation_hash: None,
        generation_hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        crypto: CryptoParams {
            aead: "A256GCM".into(),
            iv: "AAECAwQFBgcICQoL".into(),
        },
        unlock_slots: vec![],
        ciphertext: String::new(),
        tag: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        extensions: vec![],
        critical_extensions: vec![],
    };
    assert_eq!(
        canonicalize(&aad_object(&container)).unwrap(),
        r#"{"critical_extensions":[],"crypto":{"aead":"A256GCM","iv":"AAECAwQFBgcICQoL"},"extensions":[],"format":"CKVF","generation":1,"previous_generation_hash":null,"unlock_slots":[],"vault_id":"ASNFZ4mrze8BI0VniavN7w","version":"1.0"}"#
    );
}

#[test]
fn email_dns_and_identity_id() {
    assert_eq!(
        canonicalize_email("User@Example.COM").unwrap(),
        "user@example.com"
    );
    assert_eq!(
        canonicalize_email("  alice@EXAMPLE.com  ").unwrap(),
        "alice@example.com"
    );
    for refused in [
        "b\u{fc}ro@example.com",
        "a@b\u{fc}ro.example",
        "no-at.example",
    ] {
        assert!(canonicalize_email(refused).is_err(), "{refused}");
    }
    assert_eq!(canonicalize_dns("Example.COM.").unwrap(), "example.com");
    assert_eq!(
        identity_id("email", "user@example.com"),
        "tmwIJmeStJDSo9giG47rc8MKlVNxXPBKhG1GIcReptA"
    );
    assert_eq!(
        identity_id("dns", "example.com"),
        "LpMoG_ozO2qxNonqsDwgJUBJEvma97aY8Z9q1njrZ-M"
    );
}

#[test]
fn openpgp_alg30_public_material_length() {
    let mut signing = vec![0u8; 6 + 32 + 1952];
    signing[0] = 4;
    signing[5] = 30;
    let tsk = encode_new_format_packet(5, &signing);
    assert!(canonical_openpgp_public_key(&[], Some(&tsk)).is_err());
    let mut kem = vec![0u8; 6 + 32 + 1184];
    kem[0] = 4;
    kem[5] = 35;
    let pub_key =
        canonical_openpgp_public_key(&[], Some(&encode_new_format_packet(5, &kem))).unwrap();
    assert_eq!(pub_key[0] & 0x3f, 6);
}

fn key(id: &str, status: &str, private_key: Option<&str>) -> KeyRecord {
    KeyRecord {
        absolute_key_id: id.into(),
        short_key_id: "0000-0000".into(),
        family: "openpgp".into(),
        algorithm: "Ed25519".into(),
        algorithm_suite: None,
        encoding: "openpgp-tsk".into(),
        purpose: vec!["sign".into()],
        public_key: "AA".into(),
        private_key: private_key.map(Into::into),
        created_at: NOW.into(),
        status: status.into(),
        metadata: Map::new(),
    }
}
fn payload(keys: Vec<KeyRecord>, critical_extensions: Vec<Extension>) -> VaultPayload {
    VaultPayload {
        identity: Identity {
            r#type: "email".into(),
            value: "a@example.com".into(),
            identity_id: "x".into(),
        },
        msk: MskState {
            current: MskCurrent {
                msk_id: "m".into(),
                algorithm: "Ed25519".into(),
                public_key: "p".into(),
                private_key: MskPrivate::Ed25519("s".into()),
                activated_at: NOW.into(),
            },
            history: vec![],
        },
        keys,
        preferred_keys: Map::new(),
        metadata: VaultMetadata {
            created_at: NOW.into(),
            updated_at: NOW.into(),
        },
        tombstones: vec![],
        extensions: vec![],
        critical_extensions,
    }
}

#[test]
fn merge_unions_keys_and_escalates_status() {
    let merged = merge_payloads(
        &payload(
            vec![
                key("K1", "active", Some("BB")),
                key("K2", "active", Some("BB")),
                key("K3", "active", Some("BB")),
            ],
            vec![],
        ),
        &payload(
            vec![
                key("K1", "retired", Some("BB")),
                key("K2", "active", Some("BB")),
                key("K4", "active", Some("BB")),
            ],
            vec![],
        ),
        &[],
        &[],
        0,
        0,
    )
    .unwrap();
    let mut ids: Vec<_> = merged
        .payload
        .keys
        .iter()
        .map(|k| k.absolute_key_id.clone())
        .collect();
    ids.sort();
    assert_eq!(ids, vec!["K1", "K2", "K3", "K4"]);
    assert_eq!(
        merged
            .payload
            .keys
            .iter()
            .find(|k| k.absolute_key_id == "K1")
            .unwrap()
            .status,
        "retired"
    );
}

#[test]
fn device_bound_custody_is_not_filled_from_another_generation() {
    let custody = Extension {
        id: KEY_CUSTODY_EXTENSION_ID.into(),
        critical: true,
        data: json!({
            "absolute_key_id": "K1",
            "custody": "device-bound",
            "key_ref": "keystore:1"
        }),
    };
    let merged = merge_payloads(
        &payload(vec![key("K1", "active", Some("BB"))], vec![]),
        &payload(vec![key("K1", "revoked", None)], vec![custody]),
        &[],
        &[],
        1,
        1,
    )
    .unwrap();
    assert_eq!(merged.payload.keys[0].status, "revoked");
    assert!(merged.payload.keys[0].private_key.is_none());
    assert_eq!(
        merged.payload.critical_extensions[0].id,
        KEY_CUSTODY_EXTENSION_ID
    );
}

#[test]
fn short_key_ids() {
    let digest = [0x64, 0x8a, 0xa5, 0xc5, 0, 0, 0, 0];
    assert_eq!(short_key_id_from_digest(&digest).unwrap(), "648A-A5C5");
}
