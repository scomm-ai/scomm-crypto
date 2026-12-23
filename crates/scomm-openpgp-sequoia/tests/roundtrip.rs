use std::io::Write;

use scomm_openpgp_core::*;
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use sequoia_openpgp::cert::prelude::*;
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::policy::StandardPolicy;
use sequoia_openpgp::serialize::stream::{Compressor, Encryptor, LiteralWriter, Message};
use sequoia_openpgp::serialize::SerializeInto;
use sequoia_openpgp::types::CompressionAlgorithm;

fn pgp() -> SequoiaOpenPgp {
    SequoiaOpenPgp::new()
}

fn gen(userid: &str) -> GeneratedKey {
    pgp()
        .generate_key(&GenerateKeyOptions {
            userid: userid.into(),
            passphrase: None,
            profile: KeyProfile::ClassicalCv25519,
            ..Default::default()
        })
        .expect("generate")
}

#[test]
fn generate_inspect_export() {
    let key = gen("Alice <alice@example.com>");
    assert!(!key.public.is_empty());
    assert!(!key.secret.is_empty());
    assert!(key.info.has_secret);
    assert!(!key.info.fingerprint.0.is_empty());
    assert!(key.info.identities.iter().any(|i| {
        i.email.as_deref() == Some("alice@example.com")
    }));
    assert!(!key.info.is_pqc());
    assert!(key
        .info
        .capabilities
        .contains(&OpenPgpKeyUsage::Encryption));
    assert!(key.info.capabilities.contains(&OpenPgpKeyUsage::Signing));

    let pub_info = pgp().inspect_key(&key.public).unwrap();
    assert!(!pub_info.has_secret);
    assert!(!pub_info.subkeys.is_empty());
    assert_eq!(pub_info.fingerprint, key.info.fingerprint);

    let exported = pgp().export_public_key(&key.secret).unwrap();
    let again = pgp().inspect_key(&exported).unwrap();
    assert_eq!(again.fingerprint, key.info.fingerprint);
}

#[test]
fn encrypt_decrypt_roundtrip() {
    let alice = gen("Alice <alice@example.com>");
    let bob = gen("Bob <bob@example.com>");
    let p = pgp();
    let ct = p
        .encrypt(
            b"hello scomm",
            &[&alice.public, &bob.public],
            &EncryptOptions { armored: false },
        )
        .unwrap();
    let info = p.inspect_message(&ct).unwrap();
    assert!(info.encrypted);
    assert!(!info.recipient_key_ids.is_empty());

    let pt_a = p.decrypt(&ct, &alice.secret, None).unwrap();
    let pt_b = p.decrypt(&ct, &bob.secret, None).unwrap();
    assert_eq!(pt_a.plaintext, b"hello scomm");
    assert_eq!(pt_b.plaintext, b"hello scomm");
}

#[test]
fn wrong_recipient_fails() {
    let alice = gen("Alice <alice@example.com>");
    let mallory = gen("Mallory <mallory@example.com>");
    let p = pgp();
    let ct = p
        .encrypt(b"secret", &[&alice.public], &EncryptOptions::default())
        .unwrap();
    let err = p.decrypt(&ct, &mallory.secret, None).unwrap_err();
    assert!(
        matches!(
            err,
            OpenPgpError::DecryptionFailed | OpenPgpError::WrongPrivateKey
        ),
        "{err:?}"
    );
}

#[test]
fn detached_sign_verify() {
    let alice = gen("Alice <alice@example.com>");
    let p = pgp();
    let data = b"signed body";
    let sig = p
        .sign(
            data,
            &alice.secret,
            None,
            &SignOptions {
                armored: false,
                detached: true,
            },
        )
        .unwrap();
    let v = p.verify(data, &sig.bytes, &alice.public).unwrap();
    assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
    assert_eq!(v.signer_fingerprint.as_ref(), Some(&sig.fingerprint));

    let mut bad = data.to_vec();
    bad[0] ^= 1;
    let v2 = p.verify(&bad, &sig.bytes, &alice.public).unwrap();
    assert_ne!(v2.validity, SignatureValidity::CryptographicallyValid);
}

#[test]
fn encrypt_and_sign_decrypt_and_verify() {
    let alice = gen("Alice <alice@example.com>");
    let bob = gen("Bob <bob@example.com>");
    let p = pgp();
    let ct = p
        .encrypt_and_sign(
            b"from alice",
            &[&bob.public],
            &alice.secret,
            None,
            &EncryptOptions::default(),
        )
        .unwrap();
    let out = p
        .decrypt_and_verify(&ct, &bob.secret, None, &[&alice.public])
        .unwrap();
    assert_eq!(out.plaintext, b"from alice");
    assert!(out
        .signatures
        .iter()
        .any(|s| s.validity == SignatureValidity::CryptographicallyValid));
}

#[test]
fn armor_roundtrip_public_key() {
    let alice = gen("Alice <alice@example.com>");
    let p = pgp();
    let armored = p.armor(ArmorKind::PublicKey, &alice.public).unwrap();
    assert!(std::str::from_utf8(&armored)
        .unwrap()
        .contains("BEGIN PGP PUBLIC KEY"));
    let bin = p.dearmor(&armored).unwrap();
    assert_eq!(
        p.inspect_key(&bin).unwrap().fingerprint,
        alice.info.fingerprint
    );
}

#[test]
fn passphrase_protected_decrypt() {
    let p = pgp();
    let key = p
        .generate_key(&GenerateKeyOptions {
            userid: "Locked <locked@example.com>".into(),
            passphrase: Some("correct-horse".into()),
            profile: KeyProfile::ClassicalCv25519,
            ..Default::default()
        })
        .unwrap();
    let ct = p
        .encrypt(b"locked", &[&key.public], &EncryptOptions::default())
        .unwrap();
    assert!(p.decrypt(&ct, &key.secret, None).is_err());
    let pt = p.decrypt(&ct, &key.secret, Some("correct-horse")).unwrap();
    assert_eq!(pt.plaintext, b"locked");
    assert!(p.test_passphrase(&key.secret, None).is_err());
    p.test_passphrase(&key.secret, Some("correct-horse"))
        .unwrap();
}

#[test]
fn rfc9980_generate_encrypt_sign_when_supported() {
    let p = pgp();
    if !p.rfc9980_ready() {
        return;
    }
    let key = p
        .generate_key(&GenerateKeyOptions {
            userid: "Pqc <pqc@example.com>".into(),
            passphrase: None,
            profile: KeyProfile::Rfc9980MlDsa65,
            ..Default::default()
        })
        .expect("rfc9980 generate");
    assert!(key.info.is_pqc(), "expected PQC catalog/ids: {:?}", key.info);
    assert!(key.info.is_pqc_signing());
    assert_eq!(key.info.algorithm_id, 30);
    assert!(
        key.info
            .subkeys
            .iter()
            .any(|s| s.algorithm_id == 35 || s.algorithm.contains("mlkem")),
        "expected ML-KEM subkey: {:?}",
        key.info.subkeys
    );

    let ct = p
        .encrypt(b"pqc hello", &[&key.public], &EncryptOptions::default())
        .unwrap();
    let pt = p.decrypt(&ct, &key.secret, None).unwrap();
    assert_eq!(pt.plaintext, b"pqc hello");

    let sig = p
        .sign(
            b"pqc signed",
            &key.secret,
            None,
            &SignOptions {
                armored: false,
                detached: true,
            },
        )
        .unwrap();
    let v = p.verify(b"pqc signed", &sig.bytes, &key.public).unwrap();
    assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
}

fn primary_key_version(bytes: &[u8]) -> u8 {
    assert_eq!(bytes[0] & 0xC0, 0xC0, "expected a new-format packet");
    let mut i = 1usize;
    let len = bytes[i];
    i += 1;
    if len < 192 {
    } else if len < 224 {
        i += 1;
    } else if len == 255 {
        i += 4;
    } else {
        panic!("partial body length");
    }
    bytes[i]
}

#[test]
fn rfc9580_classical_roundtrip_and_v4_still_decrypts() {
    let p = pgp();
    let v6 = p
        .generate_key(&GenerateKeyOptions {
            userid: "Ada <ada@example.com>".into(),
            passphrase: None,
            profile: KeyProfile::Rfc9580Cv25519,
            ..Default::default()
        })
        .expect("v6 generate");
    assert_eq!(primary_key_version(&v6.public), 6);
    assert!(!v6.info.is_pqc());

    let ct = p
        .encrypt(b"v6 hello", &[&v6.public], &EncryptOptions::default())
        .unwrap();
    let pt = p.decrypt(&ct, &v6.secret, None).unwrap();
    assert_eq!(pt.plaintext, b"v6 hello");

    let v4 = gen("Legacy <legacy@example.com>");
    assert_eq!(primary_key_version(&v4.public), 4);
    let legacy = p
        .encrypt(b"v4 hello", &[&v4.public], &EncryptOptions::default())
        .unwrap();
    assert_eq!(
        p.decrypt(&legacy, &v4.secret, None).unwrap().plaintext,
        b"v4 hello"
    );

    let mixed = p
        .encrypt(
            b"mixed",
            &[&v6.public, &v4.public],
            &EncryptOptions::default(),
        )
        .unwrap();
    assert_eq!(p.decrypt(&mixed, &v6.secret, None).unwrap().plaintext, b"mixed");
    assert_eq!(p.decrypt(&mixed, &v4.secret, None).unwrap().plaintext, b"mixed");
}

#[test]
fn rfc9980_message_is_aes256_seipdv2_and_pop_signature_verifies() {
    use sequoia_openpgp::cert::Preferences;
    use sequoia_openpgp::packet::{Packet, Tag, SEIP};
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::policy::StandardPolicy;
    use sequoia_openpgp::types::{AEADAlgorithm, SymmetricAlgorithm};
    use sequoia_openpgp::{Cert, PacketPile};

    let p = pgp();
    if !p.rfc9980_ready() {
        return;
    }
    let key = p
        .generate_key(&GenerateKeyOptions {
            userid: "Pqc <pqc@example.com>".into(),
            passphrase: None,
            profile: KeyProfile::Rfc9980MlDsa65,
            ..Default::default()
        })
        .unwrap();
    let ct = p
        .encrypt(b"pqc hello", &[&key.public], &EncryptOptions::default())
        .unwrap();
    let pile = PacketPile::from_bytes(&ct).unwrap();
    let mut pkesks = 0;
    let mut saw_seip2 = false;
    for pkt in pile.children() {
        assert_ne!(pkt.tag(), Tag::SED, "obsolete SED packet");
        match pkt {
            Packet::SEIP(SEIP::V2(seip)) => {
                assert_eq!(seip.symmetric_algo(), SymmetricAlgorithm::AES256);
                assert_eq!(seip.aead(), AEADAlgorithm::OCB);
                saw_seip2 = true;
            }
            Packet::PKESK(_) => pkesks += 1,
            _ => {}
        }
    }
    assert_eq!(pkesks, 1);
    assert!(saw_seip2);

    let cert = Cert::from_bytes(&key.public).unwrap();
    let policy = StandardPolicy::new();
    let vc = cert.with_policy(&policy, None).unwrap();
    let sym = vc.preferred_symmetric_algorithms().unwrap();
    assert!(sym.contains(&SymmetricAlgorithm::AES256));
    let aead = vc.preferred_aead_ciphersuites().unwrap();
    assert!(aead.iter().any(|(sym, aead)| {
        *sym == SymmetricAlgorithm::AES256 && *aead == AEADAlgorithm::OCB
    }));

    let pop = p
        .sign_pop(b"artifact-pop", &key.secret, None, "scomm-pop@scomm.ai")
        .unwrap();
    assert_pop_signature(&pop, &key.public, b"artifact-pop");
    let rejected = p.verify(b"artifact-pop", &pop, &key.public).unwrap();
    assert_eq!(
        rejected.validity,
        SignatureValidity::CryptographicallyInvalid,
        "mail verification must reject the critical PoP notation"
    );
}

fn assert_pop_signature(sig_bytes: &[u8], _public: &[u8], _data: &[u8]) {
    use sequoia_openpgp::packet::Packet;
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::PacketPile;

    let pile = PacketPile::from_bytes(sig_bytes).unwrap();
    let signature = match pile.children().next() {
        Some(Packet::Signature(sig)) => sig,
        other => panic!("expected a signature packet, got {other:?}"),
    };
    assert_eq!(signature.version(), 6);
    assert!(
        sig_bytes
            .windows(b"scomm-pop@scomm.ai".len())
            .any(|w| w == b"scomm-pop@scomm.ai"),
        "missing PoP notation"
    );
}

/// GnuPG compresses by default. A build without Sequoia's compression features
/// reports this mail as malformed.
#[test]
fn decrypts_compressed_messages() {
    let key = gen("Alice <alice@example.com>");
    let cert = Cert::from_bytes(&key.public).unwrap();
    let policy = StandardPolicy::new();
    for algo in [
        CompressionAlgorithm::Zip,
        CompressionAlgorithm::Zlib,
        CompressionAlgorithm::BZip2,
    ] {
        let recipients = cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption();
        let mut sink = Vec::new();
        let message = Message::new(&mut sink);
        let message = Encryptor::for_recipients(message, recipients).build().unwrap();
        let message = Compressor::new(message).algo(algo).build().unwrap();
        let mut literal = LiteralWriter::new(message).build().unwrap();
        literal.write_all(b"compressed mail").unwrap();
        literal.finalize().unwrap();

        let out = pgp().decrypt(&sink, &key.secret, None).expect("decrypt");
        assert_eq!(out.plaintext, b"compressed mail", "{algo:?}");
    }
}

/// Audit 2026-12-08 O3: content that was never encrypted is not returned as
/// decrypted, whether it is a bare literal packet or compressed data.
#[test]
fn refuses_content_that_was_never_encrypted() {
    let key = gen("Alice <alice@example.com>");
    let mut literal_only = Vec::new();
    {
        let message = Message::new(&mut literal_only);
        let mut literal = LiteralWriter::new(message).build().unwrap();
        literal.write_all(b"looks decrypted").unwrap();
        literal.finalize().unwrap();
    }
    let mut compressed_only = Vec::new();
    {
        let message = Message::new(&mut compressed_only);
        let message = Compressor::new(message)
            .algo(CompressionAlgorithm::Zlib)
            .build()
            .unwrap();
        let mut literal = LiteralWriter::new(message).build().unwrap();
        literal.write_all(b"looks decrypted").unwrap();
        literal.finalize().unwrap();
    }
    for message in [&literal_only, &compressed_only] {
        assert!(matches!(
            pgp().decrypt(message, &key.secret, None),
            Err(OpenPgpError::DecryptionFailed)
        ));
    }
}

fn names_of(key: &[u8]) -> (String, Vec<String>) {
    let info = pgp().inspect_key(key).expect("inspect");
    let mut subs: Vec<String> = info.subkeys.iter().map(|s| s.algorithm.clone()).collect();
    subs.sort();
    (info.algorithm, subs)
}

#[test]
fn catalog_names_describe_the_real_algorithm() {
    for profile in [KeyProfile::ClassicalCv25519, KeyProfile::Rfc9580Cv25519] {
        let key = pgp()
            .generate_key(&GenerateKeyOptions {
                userid: "Alice <alice@example.com>".into(),
                passphrase: None,
                profile,
                ..Default::default()
            })
            .expect("generate");
        let (primary, subs) = names_of(&key.public);
        assert_eq!(primary, "openpgp-ed25519", "{profile:?}");
        assert_eq!(subs, ["openpgp-cv25519", "openpgp-ed25519"], "{profile:?}");
    }
    for (suite, primary, ecdh, ecdsa) in [
        (CipherSuite::P256, "openpgp-ecdsa-p256", "openpgp-ecdh-p256", "openpgp-ecdsa-p256"),
        (CipherSuite::P384, "openpgp-ecdsa-p384", "openpgp-ecdh-p384", "openpgp-ecdsa-p384"),
        (CipherSuite::P521, "openpgp-ecdsa-p521", "openpgp-ecdh-p521", "openpgp-ecdsa-p521"),
    ] {
        let (cert, _) = CertBuilder::general_purpose(Some("Nist <nist@example.com>"))
            .set_cipher_suite(suite)
            .generate()
            .unwrap();
        let (got, subs) = names_of(&cert.to_vec().unwrap());
        assert_eq!(got, primary);
        assert_eq!(subs, [ecdh, ecdsa]);
    }
    let (cert, _) = CertBuilder::general_purpose(Some("Rsa <rsa@example.com>"))
        .set_cipher_suite(CipherSuite::RSA2k)
        .generate()
        .unwrap();
    assert_eq!(names_of(&cert.to_vec().unwrap()).0, "openpgp-rsa2048");
}

/// The classical publish proof needs the raw Curve25519 scalars. v4 keys keep
/// them as legacy EdDSA / ECDH MPIs (the ECDH one byte-reversed); v6 keys as
/// native bytes. Either way the scalar must derive a public key in the cert.
#[test]
fn curve_secret_matches_cert_for_v4_and_v6() {
    use openssl::pkey::{Id, PKey};
    use sequoia_openpgp::crypto::mpi::PublicKey as P;
    use sequoia_openpgp::parse::Parse;

    for profile in [KeyProfile::ClassicalCv25519, KeyProfile::Rfc9580Cv25519] {
        let key = pgp()
            .generate_key(&GenerateKeyOptions {
                userid: "Alice <alice@example.com>".into(),
                passphrase: None,
                profile,
                ..Default::default()
            })
            .expect("generate");
        let cert = sequoia_openpgp::Cert::from_bytes(&key.public).unwrap();
        let want_version = if profile == KeyProfile::ClassicalCv25519 { 4 } else { 6 };
        assert_eq!(cert.primary_key().key().version(), want_version, "{profile:?}");
        let publics: Vec<Vec<u8>> = cert
            .keys()
            .map(|ka| match ka.key().mpis() {
                P::Ed25519 { a } => a.to_vec(),
                P::X25519 { u } => u.to_vec(),
                P::EdDSA { q, .. } | P::ECDH { q, .. } => q.value()[1..].to_vec(),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        for (signing, id) in [(true, Id::ED25519), (false, Id::X25519)] {
            let scalar = pgp()
                .export_curve_secret(&key.secret, None, signing)
                .unwrap_or_else(|e| panic!("{profile:?} signing={signing}: {e}"));
            let derived = PKey::private_key_from_raw_bytes(&scalar, id)
                .unwrap()
                .raw_public_key()
                .unwrap();
            assert!(publics.contains(&derived), "{profile:?} signing={signing}");
        }
    }
}

/// Thunderbird and GnuPG read only v3 PKESK + SEIPDv1. A v4 key from Scomm
/// must not advertise SEIPDv2, or Scomm itself would send it unreadable mail.
#[test]
fn mail_to_a_v4_key_is_seipdv1() {
    use sequoia_openpgp::{Packet, PacketPile};

    let key = pgp()
        .generate_key(&GenerateKeyOptions {
            userid: "Tb <tb@example.com>".into(),
            passphrase: None,
            profile: KeyProfile::ClassicalCv25519,
            ..Default::default()
        })
        .expect("generate");
    let ct = pgp()
        .encrypt(b"hi", &[&key.public], &EncryptOptions::default())
        .expect("encrypt");
    let pile = PacketPile::from_bytes(&ct).unwrap();
    let mut seen = (false, false);
    for p in pile.children() {
        match p {
            Packet::PKESK(k) => {
                assert_eq!(k.version(), 3);
                seen.0 = true;
            }
            Packet::SEIP(s) => {
                assert_eq!(s.version(), 1);
                seen.1 = true;
            }
            _ => {}
        }
    }
    assert_eq!(seen, (true, true));
    assert_eq!(pgp().decrypt(&ct, &key.secret, None).unwrap().plaintext, b"hi");
}

/// A message larger than the engine's hold-back buffer is checked while it
/// is read, so damage near the end must still fail and return nothing.
#[test]
fn a_large_damaged_message_fails() {
    let key = gen("Large <large@example.com>");
    let plaintext = vec![b'x'; 3 * 1024 * 1024 + 7];
    let message = pgp()
        .encrypt(&plaintext, &[&key.public], &EncryptOptions::default())
        .unwrap();
    let opened = pgp().decrypt(&message, &key.secret, None).unwrap();
    assert_eq!(opened.plaintext, plaintext);
    for from_end in [1, 10, 1000, message.len() / 2] {
        let mut damaged = message.clone();
        let at = damaged.len() - from_end;
        damaged[at] ^= 1;
        assert!(pgp().decrypt(&damaged, &key.secret, None).is_err(), "{from_end}");
    }
}
