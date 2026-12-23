//! Damaged input: an error, never a crash, and never a vault that opens.

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};

use common::*;
use scomm_vault::ckvf::crypto::random_bytes;
use scomm_vault::stage::stage;
use scomm_vault::{change, export, ops, prove, request, Result, VaultError};
use serde_json::{json, Value};

/// As the C layer does: Sequoia panics on some damaged messages.
fn caught<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(VaultError::Internal(String::new())))
}

/// xorshift: the same changes on every run.
struct Changes(u64);

impl Changes {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below.max(1) as u64) as usize
    }

    fn damage(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        for _ in 0..=self.next(3) {
            let at = self.next(out.len());
            match self.next(5) {
                0 => out.truncate(at),
                1 => out.insert(at, self.next(256) as u8),
                2 if !out.is_empty() => drop(out.remove(at)),
                3 => {
                    let part = out[at..out.len().min(at + 40)].to_vec();
                    out.splice(at..at, part);
                }
                _ if !out.is_empty() => out[at] ^= 1 << self.next(8),
                _ => {}
            }
        }
        out
    }
}

#[test]
fn a_damaged_container_never_opens() {
    let mut vault = Vault::new();
    vault.openpgp(0, "words");
    vault.smime(0);
    let good: Value = serde_json::from_str(&vault.container).unwrap();
    let mut changes = Changes(0x5eed);
    let mut opened = 0;
    for _ in 0..3000 {
        let bad = changes.damage(vault.container.as_bytes());
        let Ok(bad) = String::from_utf8(bad) else {
            continue;
        };
        // The same document written differently is still the same.
        if serde_json::from_str::<Value>(&bad).is_ok_and(|v| v == good) {
            opened += 1;
            continue;
        }
        let result = scomm_vault::open(&bad, &vault.device_key);
        assert_ne!(code(result), 0, "{bad}");
    }
    assert!(opened < 100);
    for _ in 0..1000 {
        let bad = changes.damage(vault.device_key.as_bytes());
        let bad = String::from_utf8_lossy(&bad);
        let _ = scomm_vault::open(&vault.container, &bad);
    }
    vault.reopened();
}

#[test]
fn a_damaged_file_or_message_is_an_error() {
    let mut vault = Vault::new();
    let openpgp = vault.openpgp(0, "");
    // Post-quantum: its mail is always authenticated.
    let (smime, _) = vault.smime(1);
    let session = vault.session();
    let exported = |request: Value| export::export(&session, &request, b"pw").unwrap();
    let mut changes = Changes(0xbad);
    let locked = exported(json!({"kind": "openpgp", "key": openpgp.id}));
    let package = exported(json!({"kind": "package", "key": openpgp.id}));
    let bundle = exported(json!({"kind": "package", "key": smime.id}));
    for _ in 0..60 {
        for (kind, file) in [
            ("openpgp_import", &locked),
            ("key_package", &package),
            ("key_package", &bundle),
            ("smime_import", &locked),
            ("smime_bundle", &smime.public.clone().into_bytes()),
        ] {
            let bad = changes.damage(file);
            let _ = caught(|| stage(None, &json!({"kind": kind}), &bad, b"pw"));
        }
    }
    let _ = stage(None, &json!({"kind": "smime_import"}), &random_bytes(300), b"");
    let secret = b"the plaintext of this message";
    for (family, message) in [
        ("openpgp", encrypt_openpgp(&[&openpgp.public], secret)),
        ("smime", encrypt_smime(&[&smime.public], secret)),
    ] {
        for _ in 0..400 {
            let bad = changes.damage(&message);
            let request = json!({"family": family});
            if let Ok(opened) = caught(|| ops::decrypt(&session, &request, &bad).result) {
                assert_eq!(plain(&opened), secret);
            }
        }
    }
    // The session is as good as before.
    vault.sign(json!({"key": openpgp.id}), PLAIN).unwrap();
}

/// Every request a caller can send, with fields changed at random.
#[test]
fn a_damaged_request_is_an_error() {
    let mut vault = Vault::new();
    let key = vault.openpgp(0, "words");
    let session = vault.session();
    let requests = [
        json!({"family": "openpgp", "keys": [key.id]}),
        json!({"key": key.id, "pqc": false}),
        json!({"key": key.id, "sign": true, "encrypt": true}),
        json!({"key": key.id, "method": "x25519", "ephemeral_public": "AAAA", "ciphertext": "AAAA"}),
        json!({"kind": "smime_csr", "email": EMAIL, "key_bits": 0, "sign": true, "encrypt": true}),
        json!({"kind": "openpgp", "key": key.id}),
        json!({"rotate_vek": false, "ops": [{"op": "retire", "key": key.id},
               {"op": "set_preferred", "family": "openpgp", "purpose": "sign", "key": null}]}),
        json!({"email": EMAIL, "device_id": "d", "msk": "ed25519"}),
    ];
    let mut changes = Changes(0xf0f0);
    for _ in 0..80 {
        for good in &requests {
            let bad = changes.damage(good.to_string().as_bytes());
            let Ok(bad) = request::parse(&String::from_utf8_lossy(&bad)) else {
                continue;
            };
            let _ = ops::decrypt(&session, &bad, b"x").result;
            let _ = ops::sign(&session, &bad, b"x");
            let _ = ops::test_key(Some(&session), &bad);
            let _ = prove::prove(Some(&session), &bad, b"SComm/Pubkey/1/artifact_pop\n");
            if change::apply(&session, &bad).is_ok() {
                change::abort(&session);
            }
        }
    }
    vault.sign(json!({"key": key.id}), PLAIN).unwrap();
}
