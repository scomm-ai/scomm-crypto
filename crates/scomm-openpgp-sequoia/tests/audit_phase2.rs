//! Audit 2026-12-08 Phase 2 (secMail0 `fix-e2ee-audit-phase-2`): signatures
//! from decryption (O2), unknown signers (O5), unprotected keys (O4) and
//! standard private-key export (A12). No tools needed; the live GnuPG cases
//! are in `interop_gnupg.rs`.

use std::fs;
use std::path::PathBuf;

use scomm_openpgp_core::*;
use scomm_openpgp_sequoia::{
    decrypt, export_secret, verify_detached_with_details, SequoiaOpenPgp,
};

fn file(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/gnupg")
        .join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn pgp() -> SequoiaOpenPgp {
    SequoiaOpenPgp::new()
}

fn generate() -> GeneratedKey {
    pgp()
        .generate_key(&GenerateKeyOptions {
            userid: "Scomm <scomm@example.com>".into(),
            passphrase: None,
            profile: KeyProfile::ClassicalCv25519,
            ..Default::default()
        })
        .expect("generate")
}

#[test]
fn signatures_of_a_gnupg_signed_message_verify_detached() {
    let out = decrypt(
        &file("nistp256.signed.pgp"),
        &file("nistp256.sec"),
        None,
        &[],
    )
    .unwrap();
    assert!(!out.signature_packets.is_empty());
    let verdict = pgp()
        .verify(
            &out.plaintext,
            &out.signature_packets,
            &file("nistp256.pub"),
        )
        .unwrap();
    assert_eq!(verdict.validity, SignatureValidity::CryptographicallyValid);
}

/// TSP-05.08: two signers, one key at hand; one signature is then broken.
#[test]
fn every_signature_of_a_file_has_its_own_outcome() {
    use SignatureValidity::*;
    let (a, b) = (generate(), generate());
    let sign = |k: &GeneratedKey, data: &[u8]| {
        let options = SignOptions {
            armored: false,
            detached: true,
        };
        pgp().sign(data, &k.secret, None, &options).unwrap().bytes
    };
    let mut both = sign(&a, b"hello");
    both.extend(sign(&b, b"hello"));
    let v = verify_detached_with_details(b"hello", &both, &a.public).unwrap();
    assert_eq!(v.result.validity, CryptographicallyValid);
    let outcomes: Vec<_> = v.signatures.iter().map(|s| s.validity).collect();
    assert_eq!(outcomes, [CryptographicallyValid, UnknownSigner]);
    assert!(v.signatures.iter().all(|s| s.key_id.is_some() && s.created_at.is_some()));
    assert_ne!(v.signatures[0].key_id, v.signatures[1].key_id);

    // A broken one by the known key counts before an unknown signer.
    let mut broken = sign(&a, b"other text");
    broken.extend(sign(&b, b"hello"));
    let v = verify_detached_with_details(b"hello", &broken, &a.public).unwrap();
    assert_eq!(v.result.validity, CryptographicallyInvalid);
}

/// ECO-10.10: a damaged message is told apart from one for another key.
#[test]
fn damage_is_not_a_missing_key() {
    let key = file("nistp256.sec");
    let mut damaged = file("nistp256.default.pgp");
    let end = damaged.len() - 30;
    damaged[end] ^= 1;
    assert_eq!(
        decrypt(&damaged, &key, None, &[]).err(),
        Some(OpenPgpError::IntegrityFailed)
    );
    assert_eq!(
        decrypt(&file("nistp256.default.pgp"), &generate().secret, None, &[]).err(),
        Some(OpenPgpError::DecryptionFailed)
    );
}

#[test]
fn an_unsigned_message_has_no_signature_packets() {
    let out = decrypt(
        &file("nistp256.default.pgp"),
        &file("nistp256.sec"),
        None,
        &[],
    )
    .unwrap();
    assert!(out.signature_packets.is_empty());
}

#[test]
fn a_signer_without_its_key_is_unknown_not_invalid() {
    let out = decrypt(
        &file("nistp256.signed.pgp"),
        &file("nistp256.sec"),
        None,
        &[],
    )
    .unwrap();
    let sig = out.signatures.first().expect("one signature");
    assert_eq!(sig.validity, SignatureValidity::UnknownSigner);
    assert!(sig.key_id.is_some(), "the issuer is named for a lookup");

    let verdict = pgp()
        .verify(
            &file("plaintext.bin"),
            &file("nistp256.sig"),
            &file("ed25519.pub"),
        )
        .unwrap();
    assert_eq!(verdict.validity, SignatureValidity::UnknownSigner);
}

#[test]
fn a_signature_that_fails_with_its_key_is_still_invalid() {
    let mut data = file("plaintext.bin");
    data.push(b'!');
    let verdict = pgp()
        .verify(&data, &file("nistp256.sig"), &file("nistp256.pub"))
        .map(|v| v.validity)
        .unwrap_or(SignatureValidity::CryptographicallyInvalid);
    assert_eq!(verdict, SignatureValidity::CryptographicallyInvalid);
}

#[test]
fn an_unprotected_key_works_with_a_passphrase_given() {
    let key = generate();
    let ct = pgp()
        .encrypt(b"hello", &[&key.public], &EncryptOptions::default())
        .unwrap();
    let out = pgp().decrypt(&ct, &key.secret, Some("not used")).unwrap();
    assert_eq!(out.plaintext, b"hello");
    let sig = pgp()
        .sign(
            b"hello",
            &key.secret,
            Some("not used"),
            &SignOptions::default(),
        )
        .unwrap();
    let verdict = pgp().verify(b"hello", &sig.bytes, &key.public).unwrap();
    assert_eq!(verdict.validity, SignatureValidity::CryptographicallyValid);
}

#[test]
fn export_is_an_armored_key_locked_with_the_export_password() {
    let key = generate();
    let armored = export_secret(&key.secret, None, "transfer password 1").unwrap();
    let text = String::from_utf8(armored.clone()).unwrap();
    assert!(
        text.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        "{text}"
    );

    pgp()
        .test_passphrase(&armored, Some("transfer password 1"))
        .expect("the export password unlocks it");
    assert!(pgp().test_passphrase(&armored, None).is_err());
    assert!(pgp().test_passphrase(&armored, Some("wrong")).is_err());

    let ct = pgp()
        .encrypt(b"moved", &[&key.public], &EncryptOptions::default())
        .unwrap();
    let out = pgp()
        .decrypt(&ct, &armored, Some("transfer password 1"))
        .unwrap();
    assert_eq!(out.plaintext, b"moved");
    let info = pgp().inspect_key(&armored).unwrap();
    assert_eq!(info.fingerprint, key.info.fingerprint);
}

#[test]
fn export_needs_a_password_and_the_current_passphrase() {
    let key = generate();
    assert!(export_secret(&key.secret, None, "").is_err());
    let locked = export_secret(&key.secret, None, "first").unwrap();
    assert!(export_secret(&locked, None, "second").is_err());
    let again = export_secret(&locked, Some("first"), "second").unwrap();
    pgp().test_passphrase(&again, Some("second")).unwrap();
}
