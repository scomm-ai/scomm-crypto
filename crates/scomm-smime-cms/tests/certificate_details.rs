//! ABI 17 (`add-smime-certificate-details`): what a decrypt reports about
//! its envelope, why an untrusted chain is untrusted, the signer's claimed
//! signing time and capabilities, and the per-message write options.
//!
//! One test, in its own binary, because roots and intermediates are
//! process-wide state.


use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Name, X509};
use scomm_smime_cms::{
    add_intermediates, signature_digest_oid, with_write_options, CmsSmime, DecryptEnvelope,
    WriteOptions,
};
use scomm_smime_core::*;
use serde_json::json;

/// `der` (ContentInfo with EnvelopedData) with `certs` in its
/// `originatorInfo`, as Outlook writes it. OpenSSL adds certificates only
/// to an envelope that already has one.
fn with_originator_certs(der: &[u8], certs: &[Vec<u8>]) -> Vec<u8> {
    use yasna::Tag;
    let (oid, rest) = yasna::parse_der(der, |r| {
        r.read_sequence(|r| {
            let oid = r.next().read_oid()?;
            let rest = r.next().read_tagged(Tag::context(0), |r| {
                r.read_sequence(|r| {
                    r.next().read_u8()?;
                    let mut rest = Vec::new();
                    while let Some(item) = r.read_optional(|r| r.read_der())? {
                        rest.push(item);
                    }
                    Ok(rest)
                })
            })?;
            Ok((oid, rest))
        })
    })
    .unwrap();
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_oid(&oid);
            w.next().write_tagged(Tag::context(0), |w| {
                w.write_sequence(|w| {
                    w.next().write_u8(2);
                    w.next().write_tagged_implicit(Tag::context(0), |w| {
                        w.write_sequence(|w| {
                            w.next().write_tagged_implicit(Tag::context(0), |w| {
                                w.write_set_of(|w| {
                                    for c in certs {
                                        w.next().write_der(c);
                                    }
                                })
                            })
                        })
                    });
                    for item in &rest {
                        w.next().write_der(item);
                    }
                })
            })
        })
    })
}

const DATA: &[u8] = b"Content-Type: text/plain\r\n\r\ncertificate details\r\n";
const OID_AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const OID_AES256_GCM: &str = "2.16.840.1.101.3.4.1.46";
const OID_AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_RSAES_OAEP: &str = "1.2.840.113549.1.1.7";

struct Issued {
    cert: X509,
    key: PKey<Private>,
}

fn issue(cn: &str, issuer: Option<&Issued>, ca: bool) -> Issued {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::ONE, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap()).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(issuer.map_or(&name, |i| i.cert.subject_name())).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap()).unwrap();
    if ca {
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
        b.append_extension(KeyUsage::new().critical().key_cert_sign().crl_sign().build().unwrap())
            .unwrap();
    } else {
        let san = SubjectAlternativeName::new()
            .email(cn)
            .build(&b.x509v3_context(issuer.map(|i| i.cert.as_ref()), None))
            .unwrap();
        b.append_extension(san).unwrap();
        b.append_extension(
            KeyUsage::new().critical().digital_signature().key_encipherment().build().unwrap(),
        )
        .unwrap();
        b.append_extension(ExtendedKeyUsage::new().email_protection().build().unwrap()).unwrap();
    }
    b.sign(issuer.map_or(&key, |i| &i.key), MessageDigest::sha256()).unwrap();
    Issued { cert: b.build(), key }
}

fn pem(cert: &X509) -> String {
    String::from_utf8(cert.to_pem().unwrap()).unwrap()
}

/// A secret bundle with one RSA entry for `purpose`.
fn bundle(leaf: &Issued, alg: &str, purpose: &str) -> Vec<u8> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    json!({"v": 1, "entries": [{
        "alg": alg,
        "purpose": purpose,
        "cert_pem": pem(&leaf.cert),
        "spki_b64": b64.encode(leaf.key.public_key_to_der().unwrap()),
        "pkcs8_b64": b64.encode(leaf.key.private_key_to_pkcs8().unwrap()),
    }]})
    .to_string()
    .into_bytes()
}

fn serial_hex(cert: &X509) -> String {
    cert.serial_number().to_bn().unwrap().to_hex_str().unwrap().trim_start_matches('0').to_string()
}

fn sign(leaf: &Issued) -> Vec<u8> {
    CmsSmime::new()
        .sign(
            DATA,
            &bundle(leaf, ALG_RSA_PKCS1, "signing"),
            None,
            &SignOptions {
                detached: true,
                algorithm: ALG_RSA_PKCS1,
            },
        )
        .unwrap()
}

#[test]
fn envelope_and_signer_details() {
    let engine = CmsSmime::new();
    let root = issue("Details Root", None, true);
    let inter = issue("Details Intermediate", Some(&root), true);
    let alice = issue("alice@example.com", Some(&inter), false);
    let bob = issue("bob@example.com", Some(&inter), false);
    let stranger = issue("carol@example.com", None, false);
    scomm_smime_cms::set_trust_roots(pem(&root.cert).as_bytes()).unwrap();

    // Signer details: the signature carries only the leaf, so the chain is
    // incomplete until the intermediate is known.
    let sig = sign(&alice);
    let (v, a) = engine
        .verify_detached_with_details(DATA, &sig, None, Some("alice@example.com"))
        .unwrap();
    assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
    assert_eq!(v.chain, ChainStatus::UntrustedRoot);
    assert_eq!(a.chain_detail, Some("chain_incomplete"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let signed_at = a.signing_time.expect("signingTime");
    assert!((signed_at - now).abs() < 300, "{signed_at} vs {now}");
    for oid in [OID_AES256_GCM, OID_AES256_CBC, OID_AES128_CBC] {
        assert!(a.capabilities.iter().any(|c| c == oid), "{oid} in {:?}", a.capabilities);
    }
    assert_eq!(signature_digest_oid(&sig).as_deref(), Some(OID_SHA256));

    let (v, a) = engine
        .verify_detached_with_details(DATA, &sign(&stranger), None, Some("carol@example.com"))
        .unwrap();
    assert_eq!(v.chain, ChainStatus::UntrustedRoot);
    assert_eq!(a.chain_detail, Some("self_signed"));

    // An Outlook-style envelope: AES-256-CBC, two key-transport recipients,
    // the chain in originatorInfo.
    let mut certs = Stack::new().unwrap();
    certs.push(alice.cert.clone()).unwrap();
    certs.push(bob.cert.clone()).unwrap();
    let cms = CmsContentInfo::encrypt(&certs, DATA, Cipher::aes_256_cbc(), CMSOptions::BINARY)
        .unwrap();
    let der = with_originator_certs(
        &cms.to_der().unwrap(),
        &[inter.cert.to_der().unwrap(), root.cert.to_der().unwrap()],
    );
    let mut envelope = DecryptEnvelope::default();
    let opened = engine
        .decrypt_with_details(&der, &bundle(&bob, ALG_RSA_OAEP, "encryption"), &mut envelope)
        .unwrap();
    assert_eq!(opened.plaintext, DATA);
    assert_eq!(envelope.format, Some("enveloped_data"));
    let d = envelope.details.expect("envelope details");
    assert_eq!(d.content_cipher_oid.as_deref(), Some(OID_AES256_CBC));
    assert_eq!(d.recipients.len(), 2);
    assert!(d.recipients.iter().all(|r| r.kind == "ktri"
        && r.issuer.as_deref() == Some("CN=Details Intermediate")
        && r.key_algorithm.as_deref() == Some(OID_RSA)));
    let mine: Vec<_> = d.recipients.iter().filter(|r| r.matched).collect();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].serial.as_deref(), Some(serial_hex(&bob.cert).as_str()));
    assert!(d.recipients.iter().any(|r| r.serial.as_deref() == Some(serial_hex(&alice.cert).as_str())));
    assert_eq!(d.ca_certs_pem.len(), 2);

    // The envelope's intermediate completes the signer's chain offline.
    add_intermediates(d.ca_certs_pem.concat().as_bytes()).unwrap();
    let (v, a) = engine
        .verify_detached_with_details(DATA, &sig, None, Some("alice@example.com"))
        .unwrap();
    assert_eq!(v.chain, ChainStatus::TrustedRoot);
    assert_eq!(a.chain_detail, None);

    // Write options: AES-256-GCM when every recipient reads it, and PKCS#1
    // v1.5 key transport for the RSA recipient that does not list OAEP.
    let recipients = [
        bundle(&alice, ALG_RSA_OAEP, "encryption"),
        bundle(&bob, ALG_RSA_OAEP, "encryption"),
    ];
    let refs: Vec<&[u8]> = recipients.iter().map(|r| r.as_slice()).collect();
    let options = || EncryptOptions { armored: false };
    let auto = engine.encrypt(DATA, &refs, &options()).unwrap();
    let written = with_write_options(
        WriteOptions {
            gcm: true,
            rsa_pkcs1_v15: vec![bob.cert.to_der().unwrap()],
        },
        || engine.encrypt(DATA, &refs, &options()),
    )
    .unwrap();
    let mut auto_env = DecryptEnvelope::default();
    engine
        .decrypt_with_details(&auto, &recipients[1], &mut auto_env)
        .unwrap();
    assert_eq!(auto_env.format, Some("enveloped_data"));
    let mut env = DecryptEnvelope::default();
    let opened = engine.decrypt_with_details(&written, &recipients[1], &mut env).unwrap();
    assert_eq!(opened.plaintext, DATA);
    assert_eq!(env.format, Some("auth_enveloped_data"));
    let d = env.details.unwrap();
    assert_eq!(d.content_cipher_oid.as_deref(), Some(OID_AES256_GCM));
    let alg_of = |cert: &X509| {
        d.recipients
            .iter()
            .find(|r| r.serial.as_deref() == Some(serial_hex(cert).as_str()))
            .and_then(|r| r.key_algorithm.clone())
    };
    assert_eq!(alg_of(&bob.cert).as_deref(), Some(OID_RSA));
    assert_eq!(alg_of(&alice.cert).as_deref(), Some(OID_RSAES_OAEP));
    // Alice's copy (OAEP) still opens.
    let opened = engine.decrypt(&written, &recipients[0], None).unwrap();
    assert_eq!(opened.plaintext, DATA);
}
