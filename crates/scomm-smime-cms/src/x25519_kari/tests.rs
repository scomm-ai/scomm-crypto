use openssl::x509::X509;

use super::*;
use crate::bundle::KeyEntry;
use crate::cert::{ed25519_sign_entry, rsa_encrypt_entry, x25519_encrypt_entry_for};
use crate::kekri::encrypt_entries;
use crate::CmsSmime;

const TEXT: &[u8] = b"Content-Type: text/plain\r\n\r\nhello\r\n";

fn key(email: &str) -> KeyEntry {
    let signing = ed25519_sign_entry(email, None).unwrap();
    x25519_encrypt_entry_for(email, Some(&signing)).unwrap()
}

fn open(der: &[u8], entry: &KeyEntry) -> Result<DecryptResult> {
    let bundle = KeyBundle { v: 1, entries: vec![entry.clone()] };
    CmsSmime::new().decrypt(der, &bundle.to_secret_json()?, None)
}

/// What an independent reader does with the message, step by step from the
/// text of RFC 8418, without this module's reader.
#[test]
fn written_as_rfc_8418_says() {
    let bob = key("bob@example.com");
    let der = encrypt_entries(TEXT, &[&bob]).unwrap();
    let cms = CmsContentInfo::from_der(&der).unwrap();
    assert_eq!(cms.to_der().unwrap(), der, "the splice is canonical DER");
    let message = Envelope::parse(&der).unwrap();
    let infos = message.infos().unwrap();
    assert_eq!(infos.len(), 1, "the carrier is gone");
    // Version 2 (RFC 5652 section 6.1) and the certificate's identifier.
    assert_eq!(message.head, [2, 1, 2]);
    let cert = X509::from_pem(bob.cert_pem.as_bytes()).unwrap();
    let issuer = cert.issuer_name().to_der().unwrap();
    assert!(infos[0].windows(issuer.len()).any(|w| w == issuer));

    let a = Agreement::parse(infos[0]).unwrap();
    assert!(a.ukm.is_none());
    let secret = b64_decode(bob.pkcs8_b64.as_ref().unwrap()).unwrap();
    let shared = x25519_dh(&secret, &a.ephemeral).unwrap();
    // SEQUENCE { SEQUENCE { id-aes256-wrap }, [2] { OCTET STRING 00000100 } }
    let info = [
        &[0x30, 0x15, 0x30, 0x0b, 0x06, 0x09][..],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d],
        &[0xa2, 0x06, 0x04, 0x04, 0x00, 0x00, 0x01, 0x00],
    ]
    .concat();
    let hmac = |key: &[u8], data: &[u8]| {
        openssl::pkey::PKey::hmac(key)
            .and_then(|k| {
                openssl::sign::Signer::new(MessageDigest::sha256(), &k)?.sign_oneshot_to_vec(data)
            })
            .unwrap()
    };
    let prk = hmac(&[0u8; 32], &shared);
    let kek = hmac(&prk, &[&info[..], &[1]].concat());
    assert_eq!(unwrap(&kek, &a.wrapped[0]).unwrap().0.len(), 32);
}

#[test]
fn opens_for_every_recipient_beside_other_kinds() {
    let (bob, carol) = (key("bob@example.com"), key("carol@example.com"));
    let rsa = rsa_encrypt_entry("dave@example.com").unwrap();
    let der = encrypt_entries(TEXT, &[&bob, &rsa, &carol]).unwrap();
    for k in [&bob, &rsa, &carol] {
        let opened = open(&der, k).unwrap();
        assert_eq!(opened.plaintext, TEXT, "{}", k.alg);
        assert_eq!(opened.format, FORMAT_F0_STD);
    }
    assert_eq!(open(&der, &key("eve@example.com")).err(), Some(SmimeError::WrongPrivateKey));
    // Large enough for every length encoding the splice writes.
    let large = vec![b'x'; 70_000];
    assert_eq!(open(&encrypt_entries(&large, &[&bob]).unwrap(), &bob).unwrap().plaintext, large);
}

/// The other derivations, key sizes and a `ukm`, as other clients may use.
#[test]
fn reads_what_other_writers_may_choose() {
    let (secret, public, _) = x25519_pair().unwrap();
    let cek = [7u8; 32];
    for (kdf_oid, wrap_oid, len) in [
        ("1.3.132.1.11.1", &[2, 16, 840, 1, 101, 3, 4, 1, 5][..], 16),
        ("1.3.132.1.11.2", &[2, 16, 840, 1, 101, 3, 4, 1, 25], 24),
        ("1.2.840.113549.1.9.16.3.20", OID_AES256_WRAP, 32),
        ("1.2.840.113549.1.9.16.3.21", OID_AES256_WRAP, 32),
    ] {
        for ukm in [None, Some(&b"0123456789abcdef"[..])] {
            let arcs: Vec<u64> = kdf_oid.split('.').map(|a| a.parse().unwrap()).collect();
            let kdf = Kdf::named(&oid(&arcs)).unwrap();
            let (mine, ephemeral, _) = x25519_pair().unwrap();
            let shared = x25519_dh(&mine, &public).unwrap();
            let kek = kdf.derive(&shared, ukm, &shared_info(wrap_oid, ukm, len), len).unwrap();
            let info = yasna::construct_der(|w| {
                w.write_tagged_implicit(Tag::context(1), |w| {
                    w.write_sequence(|w| {
                        w.next().write_u8(3);
                        w.next().write_tagged(Tag::context(0), |w| {
                            w.write_tagged_implicit(Tag::context(1), |w| {
                                w.write_sequence(|w| {
                                    write_algorithm(w.next(), OID_X25519);
                                    w.next().write_bitvec_bytes(&ephemeral, 256);
                                })
                            })
                        });
                        if let Some(ukm) = ukm {
                            w.next().write_tagged(Tag::context(1), |w| w.write_bytes(ukm));
                        }
                        w.next().write_sequence(|w| {
                            w.next().write_oid(&oid(&arcs));
                            write_algorithm(w.next(), wrap_oid);
                        });
                        w.next().write_sequence(|w| {
                            w.next().write_sequence(|w| {
                                w.next().write_tagged_implicit(Tag::context(0), |w| {
                                    w.write_sequence(|w| w.next().write_bytes(b"id"))
                                });
                                w.next().write_bytes(&wrap(&kek.0, &cek).unwrap());
                            })
                        });
                    })
                })
            });
            let read = Agreement::parse(&info).unwrap();
            assert_eq!(read.content_key(&secret).unwrap().0, cek, "{kdf_oid} {ukm:?}");
        }
    }
}

#[test]
fn damaged_input_never_opens() {
    let bob = key("bob@example.com");
    let der = encrypt_entries(TEXT, &[&bob]).unwrap();
    for n in 0..der.len() {
        assert!(open(&der[..n], &bob).is_err(), "cut at {n}");
        let mut changed = der.clone();
        changed[n] ^= 0x40;
        // CBC content is not authenticated; nothing may panic.
        let _ = open(&changed, &bob);
    }
}
