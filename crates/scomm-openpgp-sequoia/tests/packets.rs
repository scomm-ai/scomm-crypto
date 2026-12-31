//! `inspect_packets`: the public facts of packets, for the host's own rules.

use scomm_openpgp_core::*;
use scomm_openpgp_sequoia::{
    inspect_packets, refuse_removed_algorithms, PacketHead, SequoiaOpenPgp,
};
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::Cert;

use KeyProfile::*;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/gnupg/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).unwrap()
}

fn key(profile: KeyProfile) -> GeneratedKey {
    SequoiaOpenPgp::new()
        .generate_key(&GenerateKeyOptions {
            userid: "a <a@example.com>".into(),
            profile,
            ..Default::default()
        })
        .unwrap()
}

fn encrypt(to: &[&GeneratedKey], armored: bool) -> Vec<u8> {
    let keys: Vec<&[u8]> = to.iter().map(|k| k.public.as_slice()).collect();
    SequoiaOpenPgp::new()
        .encrypt(b"text", &keys, &EncryptOptions { armored })
        .unwrap()
}

fn recipients(heads: &[PacketHead]) -> Vec<(u8, u8)> {
    heads
        .iter()
        .filter(|h| h.tag == 1)
        .map(|h| (h.version.unwrap(), h.algorithm.unwrap()))
        .collect()
}

/// Fingerprints of the encryption keys (algorithm 18, 35 or 36) of a key.
fn encryption_ids(key: &GeneratedKey) -> Vec<String> {
    Cert::from_bytes(&key.public)
        .unwrap()
        .keys()
        .subkeys()
        .map(|k| k.key().fingerprint().to_hex().to_lowercase())
        .collect()
}

#[test]
fn recipients_of_a_message() {
    let (v4, high, balanced) = (key(ClassicalCv25519), key(Rfc9980MlDsa87), key(Rfc9980MlDsa65));

    // To v6 keys only: version 6 records, named by fingerprint.
    let heads = inspect_packets(&encrypt(&[&high, &balanced], false));
    assert_eq!(recipients(&heads), [(6, 36), (6, 35)]);
    assert!(encryption_ids(&high).contains(heads[0].id.as_ref().unwrap()));
    assert_eq!(heads.last().unwrap().tag, 18, "the encrypted data is last");

    // With a v4 key: version 3 records, named by key id. 36 keeps its number.
    for armored in [false, true] {
        let heads = inspect_packets(&encrypt(&[&high, &v4], armored));
        assert_eq!(recipients(&heads), [(3, 36), (3, 18)]);
        let id = heads[1].id.as_ref().unwrap();
        assert!(encryption_ids(&v4).iter().any(|f| f.ends_with(id)), "{id}");
    }
}

#[test]
fn armor_in_text_and_cut_short() {
    let armored = String::from_utf8(encrypt(&[&key(ClassicalCv25519)], true)).unwrap();
    let whole = inspect_packets(armored.as_bytes());
    assert_eq!(recipients(&whole), [(3, 18)]);

    let head = "-----BEGIN PGP MESSAGE-----\n";
    let with_headers = armored.replacen(head, &format!("{head}Version: x\nComment: a: b\n"), 1);
    for text in [
        with_headers.clone(),
        with_headers.replace('\n', "\r\n"),
        format!("\u{feff}{armored}"),
        format!("é, see below\n\n{armored}\nbye"),
        // A key before the message: the message is what counts.
        format!("{}\n{armored}", String::from_utf8_lossy(&fixture("nistp256.armored-sig.asc"))),
    ] {
        assert_eq!(inspect_packets(text.as_bytes()), whole, "{text}");
    }
    let cut = &armored.as_bytes()[..armored.len() - 60];
    assert_eq!(recipients(&inspect_packets(cut)), [(3, 18)]);
}

#[test]
fn a_hidden_recipient_has_no_id() {
    let mut message = encrypt(&[&key(ClassicalCv25519)], false);
    // New-format header, one length octet, version, then the key id.
    assert_eq!((message[0], message[2]), (0xc1, 3));
    message[3..11].fill(0);
    let heads = inspect_packets(&message);
    assert_eq!((heads[0].algorithm, &heads[0].id), (Some(18), &None));
}

#[test]
fn signatures_and_certificates() {
    let signer = Cert::from_bytes(&fixture("nistp256.pub")).unwrap();
    for name in ["nistp256.sig", "nistp256.armored-sig.asc"] {
        let heads = inspect_packets(&fixture(name));
        assert_eq!(heads.len(), 1);
        assert_eq!((heads[0].tag, heads[0].version, heads[0].algorithm), (2, Some(4), Some(19)));
        assert!(heads[0].hash.unwrap() >= 8, "SHA-2");
        let id = heads[0].id.as_ref().unwrap();
        assert!(signer.keys().any(|k| k.key().fingerprint().to_hex().to_lowercase() == *id));
    }

    let keys = |bytes: &[u8]| -> Vec<(u8, u8, u8)> {
        inspect_packets(bytes)
            .iter()
            .filter(|h| matches!(h.tag, 5 | 6 | 7 | 14))
            .map(|h| (h.tag, h.version.unwrap(), h.algorithm.unwrap()))
            .collect()
    };
    let high = key(Rfc9980MlDsa87);
    assert_eq!(keys(&high.public), [(6, 6, 31), (14, 6, 31), (14, 6, 36)]);
    assert_eq!(keys(&high.secret), [(5, 6, 31), (7, 6, 31), (7, 6, 36)]);
}

#[test]
fn what_an_old_program_used_is_named() {
    // SKESK version 4: CAST5 (3), simple S2K with RIPEMD-160.
    assert_eq!(
        inspect_packets(&[0xc3, 4, 4, 3, 0, 3]),
        [PacketHead { tag: 3, version: Some(4), cipher: Some(3), ..Default::default() }]
    );
    // A LibrePGP Kyber (105) version 4 public key.
    let heads = inspect_packets(&[0xc6, 8, 4, 0, 0, 0, 1, 105, 1, 2]);
    assert_eq!((heads[0].tag, heads[0].algorithm), (6, Some(105)));
}

#[test]
fn anything_else_gives_nothing_or_what_was_read() {
    for data in [&b""[..], b"not a message", b"\xff", b"\xc1\xff\xff\xff\xff\xff", "é".as_bytes()] {
        assert!(inspect_packets(data).iter().all(|h| h.algorithm.is_none()), "{data:?}");
    }
}

#[test]
fn removed_algorithms_are_refused() {
    let refused = |data: &[u8]| {
        matches!(refuse_removed_algorithms(data), Err(OpenPgpError::UnsupportedAlgorithm(_)))
    };
    // A password-encrypted session key: version 4, cipher, simple S2K, SHA-256.
    let skesk = |cipher: u8| vec![0xc3, 4, 4, cipher, 0, 8];
    // A version 4 RSA signature with no subpackets.
    let signature =
        |hash: u8| vec![0xc2, 13, 4, 0, 1, hash, 0, 0, 0, 0, 1, 2, 0, 8, 0xab];
    for cipher in [1, 3, 4, 10] {
        assert!(refused(&skesk(cipher)), "{cipher}");
    }
    assert!(refused(&signature(3)));
    assert!(!refused(&skesk(9)) && !refused(&signature(8)));
    assert!(!refused(b"") && !refused(b"hello"));

    let engine = SequoiaOpenPgp::new();
    let armored = engine.armor(ArmorKind::Signature, &signature(3)).unwrap();
    assert!(refused(&armored));

    // Decryption asks before it looks for a key.
    let owner = key(ClassicalCv25519);
    let message = encrypt(&[&owner], false);
    assert!(engine.decrypt(&message, &owner.secret, None).is_ok());
    let old = [skesk(3), message].concat();
    assert!(matches!(
        engine.decrypt(&old, &owner.secret, None),
        Err(OpenPgpError::UnsupportedAlgorithm(_))
    ));
}
