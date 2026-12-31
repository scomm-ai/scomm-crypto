//! External keys (secMail0 `add-android-keychain-keys` task 1.4): the
//! test plays Android's part and answers each request with OpenSSL and the
//! key it made; the engine never sees that key.

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, BigNumContext, MsbOption};
use openssl::cms::CmsContentInfo;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509Name, X509};

use super::*;

const BODY: &[u8] = b"Content-Type: text/plain\r\n\r\nhello from KeyChain\r\n";

fn cert_for(key: &PKey<Private>, email: &str) -> X509 {
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", email).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::ONE, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    let mut ku = KeyUsage::new();
    ku.critical().digital_signature();
    if key.id() == openssl::pkey::Id::RSA {
        ku.key_encipherment();
    } else {
        ku.key_agreement();
    }
    b.append_extension(ku.build().unwrap()).unwrap();
    b.append_extension(ExtendedKeyUsage::new().email_protection().build().unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .email(email)
        .build(&b.x509v3_context(None, None))
        .unwrap();
    b.append_extension(san).unwrap();
    b.sign(key, MessageDigest::sha256()).unwrap();
    b.build()
}

fn rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn ec(nid: Nid) -> PKey<Private> {
    PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(nid).unwrap()).unwrap()).unwrap()
}

/// What Android's Signature, Cipher and KeyAgreement would return.
fn perform(key: &PKey<Private>, r: &ExtRequest) -> Vec<u8> {
    match r.op {
        ExtOp::SignRsaPkcs1 => {
            let rsa = key.rsa().unwrap();
            let mut out = vec![0; rsa.size() as usize];
            let n = rsa
                .private_encrypt(&r.input, &mut out, Padding::PKCS1)
                .unwrap();
            out.truncate(n);
            out
        }
        ExtOp::SignEcdsa => EcdsaSig::sign(&r.input, &key.ec_key().unwrap())
            .unwrap()
            .to_der()
            .unwrap(),
        ExtOp::DecryptRsaPkcs1 => {
            let rsa = key.rsa().unwrap();
            let mut out = vec![0; rsa.size() as usize];
            let n = rsa
                .private_decrypt(&r.input, &mut out, Padding::PKCS1)
                .unwrap();
            out.truncate(n);
            out
        }
        ExtOp::DecryptRsaOaepSha256 => {
            let mut ctx = PkeyCtx::new(key).unwrap();
            ctx.decrypt_init().unwrap();
            ctx.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
            ctx.set_rsa_oaep_md(openssl::md::Md::sha256()).unwrap();
            ctx.set_rsa_mgf1_md(openssl::md::Md::sha256()).unwrap();
            let mut out = Vec::new();
            ctx.decrypt_to_vec(&r.input, &mut out).unwrap();
            out
        }
        ExtOp::Ecdh => {
            let ec = key.ec_key().unwrap();
            let group = ec.group();
            let mut bn = BigNumContext::new().unwrap();
            let point = EcPoint::from_bytes(group, &r.input, &mut bn).unwrap();
            let peer = PKey::from_ec_key(EcKey::from_public_key(group, &point).unwrap()).unwrap();
            let mut d = Deriver::new(key).unwrap();
            d.set_peer(&peer).unwrap();
            d.derive_to_vec().unwrap()
        }
    }
}

/// Runs `pass` until done, answering requests with `key`; returns the
/// result and the number of passes.
fn passes<T>(
    key: &PKey<Private>,
    mut pass: impl FnMut(&[ExtAnswer]) -> Result<ExtOutcome<T>>,
) -> (T, usize) {
    let mut answers = Vec::new();
    for n in 1..=3 {
        match pass(&answers).expect("pass") {
            ExtOutcome::Done(v) => return (v, n),
            ExtOutcome::Needs(reqs) => {
                assert!(!reqs.is_empty());
                for r in reqs {
                    answers.push(ExtAnswer {
                        output: perform(key, &r),
                        op: r.op,
                        input: r.input,
                    });
                }
            }
        }
    }
    panic!("not done after three passes");
}

fn verifies(signature: &[u8], cert: &X509) {
    let cms = CmsContentInfo::from_der(signature).unwrap();
    let mut certs = Stack::new().unwrap();
    certs.push(cert.clone()).unwrap();
    let mut cms = cms;
    cms.verify(
        Some(&certs),
        None,
        Some(BODY),
        None,
        openssl::cms::CMSOptions::NO_SIGNER_CERT_VERIFY | openssl::cms::CMSOptions::BINARY,
    )
    .expect("signature verifies");
}

fn envelope_to(cert: &X509) -> Vec<u8> {
    let mut certs = Stack::new().unwrap();
    certs.push(cert.clone()).unwrap();
    CmsContentInfo::encrypt(
        &certs,
        BODY,
        Cipher::aes_256_cbc(),
        openssl::cms::CMSOptions::BINARY,
    )
    .unwrap()
    .to_der()
    .unwrap()
}

fn round_trip(key: PKey<Private>, tag: &str) {
    let cert = cert_for(&key, &format!("{tag}@example.com"));
    let der = cert.to_der().unwrap();
    let ((signature, micalg), n) = passes(&key, |a| ext_sign(BODY, &der, 1_800_000_000, a));
    assert_eq!(n, 2, "one request, then done");
    assert!(micalg.starts_with("sha-"));
    verifies(&signature, &cert);

    let message = envelope_to(&cert);
    let (result, n) = passes(&key, |a| ext_decrypt(&message, &der, a));
    assert_eq!(n, 2);
    assert_eq!(result.plaintext, BODY);
    assert_eq!(result.format, FORMAT_F0_STD);
}

#[test]
fn rsa_signs_and_decrypts_in_two_passes() {
    round_trip(rsa(), "extrsa");
}

#[test]
fn p256_signs_and_decrypts_in_two_passes() {
    round_trip(ec(Nid::X9_62_PRIME256V1), "extp256");
}

#[test]
fn p384_signs_and_decrypts_in_two_passes() {
    round_trip(ec(Nid::SECP384R1), "extp384");
}

/// The engine's own envelope (RSAES-OAEP-SHA256) asks for OAEP.
#[test]
fn engine_oaep_envelope_opens() {
    use scomm_smime_core::SmimeProvider;
    let key = rsa();
    let cert = cert_for(&key, "extoaep@example.com");
    let der = cert.to_der().unwrap();
    let message = crate::CmsSmime::new()
        .encrypt(
            BODY,
            &[&cert.to_pem().unwrap()],
            &EncryptOptions { armored: false },
        )
        .unwrap();
    let mut asked = Vec::new();
    let (result, _) = passes(&key, |a| {
        let o = ext_decrypt(&message, &der, a);
        if let Ok(ExtOutcome::Needs(r)) = &o {
            asked.extend(r.iter().map(|r| r.op));
        }
        o
    });
    assert_eq!(asked, [ExtOp::DecryptRsaOaepSha256]);
    assert_eq!(result.plaintext, BODY);
}

/// Both passes sign the same attributes: the signing time is the given one.
#[test]
fn signing_time_is_fixed() {
    let key = ec(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "exttime@example.com");
    let der = cert.to_der().unwrap();
    let first = match ext_sign(BODY, &der, 1_800_000_000, &[]).unwrap() {
        ExtOutcome::Needs(r) => r,
        ExtOutcome::Done(_) => panic!("needs the key"),
    };
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let second = match ext_sign(BODY, &der, 1_800_000_000, &[]).unwrap() {
        ExtOutcome::Needs(r) => r,
        ExtOutcome::Done(_) => panic!("needs the key"),
    };
    assert_eq!(first, second, "same digest a second later");
    let ((signature, _), _) = passes(&key, |a| ext_sign(BODY, &der, 1_800_000_000, a));
    // 1 800 000 000 is 2027-01-15 08:00:00 UTC, as UTCTime.
    assert!(signature.windows(13).any(|w| w == b"270115080000Z"));
}

/// Without the key's answer OpenSSL opens the content with a random key, and
/// about 1 in 256 of those give valid AES-CBC padding. That garbage is never
/// the message: every pass must still ask the key.
#[test]
fn an_unanswered_request_never_gives_a_message() {
    let key = rsa();
    let cert = cert_for(&key, "extpending@example.com");
    let der = cert.to_der().unwrap();
    let message = envelope_to(&cert);
    for i in 0..4000 {
        match ext_decrypt(&message, &der, &[]).unwrap() {
            ExtOutcome::Needs(r) => assert_eq!(r.len(), 1),
            ExtOutcome::Done(_) => panic!("pass {i} did not ask the key"),
        }
    }
}

/// The key opened nothing. A wrong content key has valid AES-CBC padding about
/// 1 time in 256, and implicit rejection must not tell that apart (N1), so
/// the result is "wrong key" or, rarely, bytes that are not the message.
fn assert_not_opened(r: Result<ExtOutcome<DecryptResult>>) {
    match r {
        Err(SmimeError::WrongPrivateKey) => {}
        Ok(ExtOutcome::Done(r)) => assert_ne!(r.plaintext, BODY),
        other => panic!("{other:?}"),
    }
}

/// A wrong answer does not produce a message.
#[test]
fn a_wrong_answer_fails() {
    let key = rsa();
    let cert = cert_for(&key, "extwrong@example.com");
    let der = cert.to_der().unwrap();
    let message = envelope_to(&cert);
    let reqs = match ext_decrypt(&message, &der, &[]).unwrap() {
        ExtOutcome::Needs(r) => r,
        ExtOutcome::Done(_) => panic!("needs the key"),
    };
    let wrong: Vec<_> = reqs
        .into_iter()
        .map(|r| ExtAnswer {
            output: vec![1; 32],
            op: r.op,
            input: r.input,
        })
        .collect();
    assert_not_opened(ext_decrypt(&message, &der, &wrong));
}

/// The key refused the padding (an empty answer): the engine continues with
/// implicit rejection and reports the ordinary "wrong key", the same as for
/// a wrong plaintext, so nothing tells bad padding apart (N1, N4).
#[test]
fn bad_padding_answer_is_wrong_key() {
    let key = rsa();
    let cert = cert_for(&key, "extpad@example.com");
    let der = cert.to_der().unwrap();
    let message = envelope_to(&cert);
    let reqs = match ext_decrypt(&message, &der, &[]).unwrap() {
        ExtOutcome::Needs(r) => r,
        ExtOutcome::Done(_) => panic!("needs the key"),
    };
    assert_eq!(reqs[0].op, ExtOp::DecryptRsaPkcs1);
    let empty: Vec<_> = reqs
        .into_iter()
        .map(|r| ExtAnswer {
            output: Vec::new(),
            op: r.op,
            input: r.input,
        })
        .collect();
    assert_not_opened(ext_decrypt(&message, &der, &empty));
}

/// An empty answer is accepted only for an RSA PKCS #1 v1.5 decryption.
#[test]
fn empty_answer_for_a_signature_is_refused() {
    let key = ec(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "extempty@example.com");
    let der = cert.to_der().unwrap();
    let answers = [ExtAnswer {
        op: ExtOp::SignEcdsa,
        input: vec![1; 32],
        output: Vec::new(),
    }];
    assert!(matches!(
        ext_sign(b"x", &der, 1_800_000_000, &answers),
        Err(SmimeError::InvalidArgument(_))
    ));
}

/// A signature answer from the wrong key never leaves as a signature (N3).
#[test]
fn signature_from_another_key_is_refused() {
    let key = ec(Nid::X9_62_PRIME256V1);
    let other = ec(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "extother@example.com");
    let der = cert.to_der().unwrap();
    let reqs = match ext_sign(b"body", &der, 1_800_000_000, &[]).unwrap() {
        ExtOutcome::Needs(r) => r,
        ExtOutcome::Done(_) => panic!("needs the key"),
    };
    let answers: Vec<_> = reqs
        .iter()
        .map(|r| ExtAnswer {
            output: perform(&other, r),
            op: r.op,
            input: r.input.clone(),
        })
        .collect();
    assert!(ext_sign(b"body", &der, 1_800_000_000, &answers).is_err());
}

/// The external-key source never holds a private key (design K1).
#[test]
fn no_private_key_in_extkeys() {
    let c = include_str!("../../native/extkeys.c");
    for word in [
        "EVP_PKEY_get1",
        "i2d_PrivateKey",
        "PEM_write",
        "fopen",
        "printf(",
    ] {
        assert!(!c.contains(word), "extkeys.c uses {word}");
    }
}

/// Android descriptors are the store descriptors, picked by the user.
#[test]
fn describe_gives_the_store_fields() {
    let key = ec(Nid::X9_62_PRIME256V1);
    let cert = cert_for(&key, "extdesc@example.com");
    let v: serde_json::Value =
        serde_json::from_str(&ext_describe(&cert.to_der().unwrap(), "Android")).unwrap();
    assert_eq!(v["emails"][0], "extdesc@example.com");
    assert_eq!(v["storage"], "Android");
    assert_eq!(v["interaction"], "user_pick");
    assert!(v["sha256"].as_str().unwrap().len() == 64);
}
