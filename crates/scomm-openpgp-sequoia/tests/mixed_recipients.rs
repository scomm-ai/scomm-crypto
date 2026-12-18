//! Audit FUN-01: one message to keys of every profile, the sender's own key
//! included as the Sent copy does. A High key (ML-KEM-1024+X448) next to a
//! v4 key used to fail with "Unsupported public key algorithm".

use scomm_openpgp_core::*;
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use sequoia_openpgp::crypto::mpi::Ciphertext;
use sequoia_openpgp::packet::{Packet, PKESK};
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::PacketPile;

use KeyProfile::*;

fn pgp() -> SequoiaOpenPgp {
    SequoiaOpenPgp::new()
}

fn gen(profile: KeyProfile, name: &str) -> GeneratedKey {
    pgp()
        .generate_key(&GenerateKeyOptions {
            userid: format!("{name} <{name}@example.com>"),
            passphrase: None,
            profile,
            ..Default::default()
        })
        .unwrap_or_else(|e| panic!("generate {profile:?}: {e:?}"))
}

fn is_v4(p: KeyProfile) -> bool {
    matches!(p, ClassicalCv25519 | ClassicalP256 | ClassicalP384 | ClassicalP521)
}

/// Sender signs and encrypts to [recipients] plus their own key; every key
/// opens it and sees a valid signature. Returns the binary message.
fn send(sender: KeyProfile, recipients: &[KeyProfile], armored: bool) -> Vec<u8> {
    let from = gen(sender, "sender");
    let to: Vec<_> = recipients
        .iter()
        .enumerate()
        .map(|(i, p)| gen(*p, &format!("r{i}")))
        .collect();
    let mut keys: Vec<&[u8]> = to.iter().map(|k| k.public.as_slice()).collect();
    keys.push(&from.public); // the Sent copy
    let ct = pgp()
        .encrypt_and_sign(b"FUN-01", &keys, &from.secret, None, &EncryptOptions { armored })
        .unwrap_or_else(|e| panic!("{sender:?} -> {recipients:?}: {e:?}"));
    for (who, key) in to.iter().map(|k| ("recipient", k)).chain([("sender", &from)]) {
        let out = pgp()
            .decrypt_and_verify(&ct, &key.secret, None, &[&from.public])
            .unwrap_or_else(|e| panic!("{who} {sender:?} -> {recipients:?}: {e:?}"));
        assert_eq!(out.plaintext, b"FUN-01");
        assert!(
            out.signatures
                .iter()
                .any(|s| s.validity == SignatureValidity::CryptographicallyValid),
            "{who}: signature {sender:?} -> {recipients:?}"
        );
    }
    ct // PacketPile::from_bytes reads armor too
}

/// (SEIPD version, PKESK (version, algorithm) list).
fn shape(ct: &[u8]) -> (u8, Vec<(u8, u8)>) {
    let pile = PacketPile::from_bytes(ct).unwrap();
    let mut seipd = 0;
    let mut pkesks = Vec::new();
    for p in pile.children() {
        match p {
            Packet::PKESK(k) => pkesks.push((k.version(), u8::from(k.pk_algo()))),
            Packet::SEIP(s) => seipd = s.version(),
            _ => {}
        }
    }
    (seipd, pkesks)
}

#[test]
fn fun01_matrix() {
    assert!(pgp().rfc9980_ready(), "this test needs OpenSSL 3.5 PQC");
    let cases: &[(KeyProfile, &[KeyProfile])] = &[
        (Rfc9980MlDsa87, &[ClassicalCv25519]),
        (ClassicalCv25519, &[Rfc9980MlDsa87]),
        (Rfc9980MlDsa87, &[Rfc9980MlDsa65]),
        (Rfc9980MlDsa87, &[Rfc9580Cv25519]),
        (Rfc9980MlDsa87, &[Rfc9980MlDsa87]),
        (ClassicalCv25519, &[Rfc9980MlDsa87, ClassicalCv25519]),
        (
            Rfc9980MlDsa87,
            &[ClassicalCv25519, ClassicalP256, Rfc9580Cv25519, Rfc9580P384, Rfc9980MlDsa65, Rfc9980MlDsa87],
        ),
        (ClassicalP521, &[Rfc9980MlDsa87]),
        // Balanced with v4 keeps going through Sequoia's own path.
        (Rfc9980MlDsa65, &[ClassicalCv25519]),
    ];
    for &(sender, recipients) in cases {
        for armored in [false, true] {
            let ct = send(sender, recipients, armored);
            let (seipd, pkesks) = shape(&ct);
            let any_v4 = is_v4(sender) || recipients.iter().any(|p| is_v4(*p));
            assert_eq!(seipd, if any_v4 { 1 } else { 2 }, "{sender:?} -> {recipients:?}");
            // No downgrade: each High key still gets an ML-KEM-1024+X448 PKESK.
            let high = recipients.iter().filter(|p| **p == Rfc9980MlDsa87).count()
                + usize::from(sender == Rfc9980MlDsa87);
            assert_eq!(pkesks.iter().filter(|(_, a)| *a == 36).count(), high);
            assert_eq!(pkesks.len(), recipients.len() + 1);
            let want_version = if any_v4 { 3 } else { 6 };
            assert!(pkesks.iter().all(|(v, _)| *v == want_version), "{pkesks:?}");
        }
    }
}

const ALL: [KeyProfile; 10] = [
    ClassicalCv25519,
    ClassicalP256,
    ClassicalP384,
    ClassicalP521,
    Rfc9580Cv25519,
    Rfc9580P256,
    Rfc9580P384,
    Rfc9580P521,
    Rfc9980MlDsa65,
    Rfc9980MlDsa87,
];

/// Every sender profile to every recipient profile, one recipient, Sent
/// copy included; a key outside the message cannot open it.
#[test]
fn fun01_every_sender_every_recipient() {
    assert!(pgp().rfc9980_ready(), "this test needs OpenSSL 3.5 PQC");
    let outsider = gen(Rfc9980MlDsa87, "outsider");
    for sender in ALL {
        for recipient in ALL {
            send(sender, &[recipient], true);
        }
    }
    let a = gen(ClassicalCv25519, "a");
    let b = gen(Rfc9980MlDsa87, "b");
    let ct = pgp()
        .encrypt(b"x", &[&a.public, &b.public], &EncryptOptions { armored: false })
        .unwrap();
    assert!(pgp().decrypt(&ct, &outsider.secret, None).is_err());
    assert!(pgp()
        .decrypt(&ct, &gen(ClassicalCv25519, "o2").secret, None)
        .is_err());
}

/// Keys made by GnuPG (RSA, NIST, Brainpool, Ed25519; its Ed448 key is v5
/// LibrePGP, which the engine refuses by design), as a user
/// imports them, next to a High key and the sender's key.
#[test]
fn fun01_imported_gnupg_keys_with_high() {
    assert!(pgp().rfc9980_ready(), "this test needs OpenSSL 3.5 PQC");
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gnupg");
    let names = [
        "rsa3072", "ed25519", "nistp256", "nistp384", "nistp521",
        "brainpoolP256r1", "brainpoolP384r1",
    ];
    let imported: Vec<(Vec<u8>, Vec<u8>)> = names
        .iter()
        .map(|n| {
            (
                std::fs::read(dir.join(format!("{n}.pub"))).unwrap(),
                std::fs::read(dir.join(format!("{n}.sec"))).unwrap(),
            )
        })
        .collect();
    let high = gen(Rfc9980MlDsa87, "high");
    let sender = gen(ClassicalCv25519, "sender");
    let mut keys: Vec<&[u8]> = imported.iter().map(|(p, _)| p.as_slice()).collect();
    keys.push(&high.public);
    keys.push(&sender.public);
    let ct = pgp()
        .encrypt_and_sign(b"imported", &keys, &sender.secret, None, &EncryptOptions { armored: true })
        .unwrap();
    for (i, (_, sec)) in imported.iter().enumerate() {
        let out = pgp().decrypt(&ct, sec, None).unwrap_or_else(|e| panic!("{}: {e:?}", names[i]));
        assert_eq!(out.plaintext, b"imported", "{}", names[i]);
    }
    for k in [&high, &sender] {
        assert_eq!(pgp().decrypt(&ct, &k.secret, None).unwrap().plaintext, b"imported");
    }
    let (seipd, pkesks) = shape(&ct);
    assert_eq!(seipd, 1);
    assert_eq!(pkesks.iter().filter(|(_, a)| *a == 36).count(), 1);
}

/// Edits the one algorithm 36 PKESK of a High + v4 message.
fn tamper(ct: &[u8], edit: impl Fn(&mut Vec<u8>, &mut Vec<u8>, &mut Vec<u8>)) -> Vec<u8> {
    let packets: Vec<Packet> = PacketPile::from_bytes(ct)
        .unwrap()
        .into_children()
        .map(|mut p| {
            if let Packet::PKESK(PKESK::V3(ref mut k)) = p {
                if let Ciphertext::MLKEM1024_X448 { ecdh, mlkem, esk } = k.esk().clone() {
                    let (mut e, mut m, mut s) = (ecdh.to_vec(), mlkem.to_vec(), esk.to_vec());
                    edit(&mut e, &mut m, &mut s);
                    k.set_esk(Ciphertext::MLKEM1024_X448 {
                        ecdh: Box::new(e.try_into().unwrap()),
                        mlkem: Box::new(m.try_into().unwrap()),
                        esk: s.into(),
                    });
                }
            }
            p
        })
        .collect();
    sequoia_openpgp::serialize::SerializeInto::to_vec(&PacketPile::from(packets)).unwrap()
}

/// Both halves of the hybrid are needed, lengths are checked, and the
/// content stays protected: a manipulated message never opens for High,
/// and the v4 recipient's own PKESK is not affected.
#[test]
fn fun01_manipulated_packets_are_refused() {
    assert!(pgp().rfc9980_ready(), "this test needs OpenSSL 3.5 PQC");
    let high = gen(Rfc9980MlDsa87, "high");
    let v4 = gen(ClassicalCv25519, "v4");
    let ct = pgp()
        .encrypt(b"secret", &[&high.public, &v4.public], &EncryptOptions { armored: false })
        .unwrap();
    assert_eq!(pgp().decrypt(&ct, &high.secret, None).unwrap().plaintext, b"secret");

    type Edit = fn(&mut Vec<u8>, &mut Vec<u8>, &mut Vec<u8>);
    let cases: [(&str, Edit); 8] = [
        ("X448 share changed", |e, _, _| e[0] ^= 1),
        ("ML-KEM share changed", |_, m, _| m[0] ^= 1),
        ("wrapped key changed", |_, _, s| *s.last_mut().unwrap() ^= 1),
        ("wrapped key truncated", |_, _, s| { s.pop(); }),
        ("wrapped key cut by 8", |_, _, s| s.truncate(s.len() - 8)),
        ("only the algorithm octet", |_, _, s| s.truncate(1)),
        ("empty", |_, _, s| s.clear()),
        // 32-byte key under an AES-128 label: length must match (4.3.1).
        ("AES-128 label on a 256-bit key", |_, _, s| s[0] = 7),
    ];
    for (name, edit) in cases {
        let bad = tamper(&ct, edit);
        assert!(pgp().decrypt(&bad, &high.secret, None).is_err(), "{name}");
        assert_eq!(pgp().decrypt(&bad, &v4.secret, None).unwrap().plaintext, b"secret", "{name}");
    }

    // Integrity: a changed encrypted payload fails for every recipient.
    let mut body = ct.clone();
    let n = body.len();
    body[n - 30] ^= 1;
    for k in [&high, &v4] {
        assert!(pgp().decrypt(&body, &k.secret, None).is_err());
    }
}

/// Timing of the three ways a message is built (run with --ignored, release).
#[test]
#[ignore]
fn fun01_timing() {
    let k = |p, n| gen(p, n);
    let (h, v4, v6, b) = (
        k(Rfc9980MlDsa87, "h"),
        k(ClassicalCv25519, "v4"),
        k(Rfc9580Cv25519, "v6"),
        k(Rfc9980MlDsa65, "b"),
    );
    let msg = vec![7u8; 1 << 20];
    for (name, keys, sk) in [
        ("High+v4 (own v3 PKESK)", [&h, &v4], &h),
        ("High+v6 (Sequoia, SEIPDv2)", [&h, &v6], &h),
        ("Balanced+v4 (Sequoia, SEIPDv1)", [&b, &v4], &b),
    ] {
        let pubs: Vec<&[u8]> = keys.iter().map(|k| k.public.as_slice()).collect();
        let t = std::time::Instant::now();
        let mut ct = Vec::new();
        for _ in 0..20 {
            ct = pgp().encrypt(&msg, &pubs, &EncryptOptions { armored: false }).unwrap();
        }
        let enc = t.elapsed() / 20;
        let t = std::time::Instant::now();
        for _ in 0..20 {
            pgp().decrypt(&ct, &sk.secret, None).unwrap();
        }
        println!("{name}: encrypt 1 MiB {enc:?}, decrypt {:?}", t.elapsed() / 20);
    }
}

/// RFC 9980 4.3.1: the plaintext octet in a v3 PKESK names AES-256, and a
/// receiver refuses one that names anything else.
#[test]
fn fun01_v3_pkesk_names_aes_and_rejects_others() {
    assert!(pgp().rfc9980_ready(), "this test needs OpenSSL 3.5 PQC");
    let high = gen(Rfc9980MlDsa87, "high");
    let v4 = gen(ClassicalCv25519, "v4");
    let ct = pgp()
        .encrypt(b"x", &[&high.public, &v4.public], &EncryptOptions { armored: false })
        .unwrap();
    let pile = PacketPile::from_bytes(&ct).unwrap();
    let mut seen = false;
    for p in pile.descendants() {
        if let Packet::PKESK(PKESK::V3(k)) = p {
            if let Ciphertext::MLKEM1024_X448 { esk, .. } = k.esk() {
                assert_eq!(esk[0], 9, "AES-256");
                seen = true;
            }
        }
    }
    assert!(seen);

    // Same message with the octet changed to Twofish (10): High cannot open it.
    let packets: Vec<Packet> = pile
        .into_children()
        .map(|mut p| {
            if let Packet::PKESK(PKESK::V3(ref mut k)) = p {
                if let Ciphertext::MLKEM1024_X448 { ecdh, mlkem, esk } = k.esk().clone() {
                    let mut bad = esk.to_vec();
                    bad[0] = 10;
                    k.set_esk(Ciphertext::MLKEM1024_X448 { ecdh, mlkem, esk: bad.into() });
                }
            }
            p
        })
        .collect();
    let tampered =
        sequoia_openpgp::serialize::SerializeInto::to_vec(&PacketPile::from(packets)).unwrap();
    assert!(pgp().decrypt(&tampered, &high.secret, None).is_err());
    // The v4 recipient is untouched.
    assert_eq!(pgp().decrypt(&tampered, &v4.secret, None).unwrap().plaintext, b"x");
}
