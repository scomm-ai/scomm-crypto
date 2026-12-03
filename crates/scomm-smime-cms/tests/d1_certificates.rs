//! D1 (end-entity certificates for the user's own keys) and D2 (what a
//! signature gives a recipient to reply with).

use openssl::x509::X509;
use scomm_smime_cms::{reissue_self_signed, CmsSmime};
use scomm_smime_core::*;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

const DATA: &[u8] = b"Content-Type: text/plain\r\n\r\nD1\r\n";
const FROZEN: &[u8] = b"Content-Type: text/plain\r\n\r\nfrozen plaintext\r\n";
const USERID: &str = "Ada Lovelace <ada@example.com>";

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scomm").join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn generate(profile: KeyProfile) -> GeneratedKey {
    CmsSmime::new()
        .generate_key(&GenerateKeyOptions {
            userid: USERID.into(),
            profile,
            validity_years: Some(3),
            ..Default::default()
        })
        .unwrap()
}

fn entries(bundle: &[u8]) -> Vec<Value> {
    let v: Value = serde_json::from_slice(bundle).unwrap();
    v["entries"].as_array().unwrap().clone()
}

fn cert_of(entry: &Value) -> X509 {
    X509::from_pem(entry["cert_pem"].as_str().unwrap().as_bytes()).unwrap()
}

/// Every D1 extension, as `openssl x509 -text` names it.
fn assert_d1(cert: &X509, key_agreement: bool) {
    let text = String::from_utf8(cert.to_text().unwrap()).unwrap();
    for want in [
        "CA:FALSE",
        "E-mail Protection",
        "X509v3 Subject Key Identifier",
        "email:ada@example.com",
    ] {
        assert!(text.contains(want), "missing {want}\n{text}");
    }
    // The display name where the generator was given one, else the address.
    assert!(
        text.contains("CN=Ada Lovelace") || text.contains("CN=ada@example.com"),
        "{text}"
    );
    let usage = if key_agreement {
        "Key Agreement"
    } else {
        "Digital Signature, Non Repudiation"
    };
    assert!(text.contains(usage), "missing {usage}\n{text}");
    // Random, not the fixed serial 1 older builds wrote.
    assert!(cert.serial_number().to_bn().unwrap().num_bits() > 120);
}

#[test]
fn new_certificates_carry_the_d1_extensions() {
    for (profile, ka) in [
        (KeyProfile::Classical, &[ALG_X25519][..]),
        (KeyProfile::ClassicalP256, &[ALG_ECDH_P256][..]),
        (KeyProfile::PqcSigning, &[][..]),
    ] {
        for entry in entries(&generate(profile).secret) {
            if entry["cert_pem"].as_str().unwrap_or("").is_empty() {
                continue;
            }
            let alg = entry["alg"].as_str().unwrap();
            assert_d1(&cert_of(&entry), ka.contains(&alg));
        }
    }
}

#[test]
fn the_x25519_certificate_is_issued_by_the_signing_certificate() {
    let key = generate(KeyProfile::Classical);
    let all = entries(&key.secret);
    let signing = all.iter().find(|e| e["alg"] == ALG_ED25519).unwrap();
    let x25519 = all.iter().find(|e| e["alg"] == ALG_X25519).unwrap();
    let (issuer, leaf) = (cert_of(signing), cert_of(x25519));
    assert_eq!(
        leaf.issuer_name().to_der().unwrap(),
        issuer.subject_name().to_der().unwrap()
    );
    assert_eq!(
        leaf.authority_key_id().unwrap().as_slice(),
        issuer.subject_key_id().unwrap().as_slice()
    );
    assert!(leaf.verify(&issuer.public_key().unwrap()).unwrap());
    // The key is the entry's own: pins and directory records stay valid.
    let spki = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        x25519["spki_b64"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(leaf.public_key().unwrap().public_key_to_der().unwrap(), spki);
    // Recipients still encrypt to it as before.
    let engine = CmsSmime::new();
    let ct = engine
        .encrypt(DATA, &[&key.public], &EncryptOptions { armored: false })
        .unwrap();
    assert_eq!(engine.decrypt(&ct, &key.secret, None).unwrap().plaintext, DATA);
}

#[test]
fn reissue_keeps_old_messages_working_and_runs_once() {
    let old = fixture("classical.sec.json");
    let new = reissue_self_signed(&old, "frozen-classical@example.com")
        .unwrap()
        .expect("an old identity is reissued");
    assert!(reissue_self_signed(&new, "frozen-classical@example.com")
        .unwrap()
        .is_none());
    let (before, after) = (entries(&old), entries(&new));
    for (b, a) in before.iter().zip(&after) {
        // Same key.
        assert_eq!(b["spki_b64"], a["spki_b64"]);
        assert_eq!(b["pkcs8_b64"], a["pkcs8_b64"]);
        assert!(!a["legacy_key_ids"].as_array().unwrap().is_empty());
        let old_cert = b["cert_pem"].as_str().unwrap_or("");
        if !old_cert.is_empty() {
            assert_eq!(a["alias_certs"][0], old_cert);
        }
    }
    let engine = CmsSmime::new();
    let opened = engine.decrypt(&fixture("x25519.single.cms"), &new, None).unwrap();
    assert_eq!(opened.plaintext, FROZEN);
    let public = engine.export_public_key(&new).unwrap();
    let verdict = engine.verify(FROZEN, &fixture("ed25519.sig"), &public).unwrap();
    assert_eq!(verdict.validity, SignatureValidity::CryptographicallyValid);
    // A new signature carries the new certificate.
    let sig = engine
        .sign(
            DATA,
            &new,
            None,
            &SignOptions {
                detached: true,
                algorithm: ALG_ED25519,
            },
        )
        .unwrap();
    let verdict = engine.verify_detached(DATA, &sig, None, None).unwrap();
    assert_eq!(verdict.validity, SignatureValidity::CryptographicallyValid);
}

#[test]
fn reissue_leaves_current_and_ca_issued_certificates_alone() {
    let key = generate(KeyProfile::ClassicalP256);
    assert!(reissue_self_signed(&key.secret, USERID).unwrap().is_none());
}

#[test]
fn an_older_ec_certificate_still_decrypts_after_a_reissue() {
    // An ECDH entry whose certificate lacks the D1 extensions, as older
    // builds wrote it, and a message encrypted to that certificate.
    let key = generate(KeyProfile::ClassicalP256);
    let mut bundle: Value = serde_json::from_slice(&key.secret).unwrap();
    let entry = bundle["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e["alg"] == ALG_ECDH_P256)
        .unwrap();
    let private = openssl::pkey::PKey::private_key_from_der(
        &base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            entry["pkcs8_b64"].as_str().unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    entry["cert_pem"] = Value::String(bare_cert(&private));
    let old_secret = serde_json::to_vec(&bundle).unwrap();
    let engine = CmsSmime::new();
    let old_public = engine.export_public_key(&old_secret).unwrap();
    let ct = engine
        .encrypt(DATA, &[&old_public], &EncryptOptions { armored: false })
        .unwrap();

    let new = reissue_self_signed(&old_secret, USERID).unwrap().unwrap();
    let reissued = entries(&new);
    let ecdh = reissued.iter().find(|e| e["alg"] == ALG_ECDH_P256).unwrap();
    assert_d1(&cert_of(ecdh), true);
    assert_eq!(engine.decrypt(&ct, &new, None).unwrap().plaintext, DATA);
}

/// A self-signed certificate with only CN and validity.
fn bare_cert(key: &openssl::pkey::PKey<openssl::pkey::Private>) -> String {
    use openssl::asn1::Asn1Time;
    use openssl::x509::X509NameBuilder;
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "ada@example.com").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&openssl::bn::BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(365).unwrap()).unwrap();
    b.sign(key, openssl::hash::MessageDigest::sha256()).unwrap();
    String::from_utf8(b.build().to_pem().unwrap()).unwrap()
}

#[test]
fn a_signature_names_and_carries_the_encryption_certificate() {
    let engine = CmsSmime::new();
    for (profile, sign_alg, enc_alg) in [
        (KeyProfile::ClassicalP256, ALG_ECDSA_P256, ALG_ECDH_P256),
        (KeyProfile::Classical, ALG_ED25519, ALG_X25519),
    ] {
        let key = generate(profile);
        let sig = engine
            .sign(
                DATA,
                &key.secret,
                None,
                &SignOptions {
                    detached: true,
                    algorithm: sign_alg,
                },
            )
            .unwrap();
        let verdict = engine
            .verify_detached(DATA, &sig, None, Some("ada@example.com"))
            .unwrap();
        assert_eq!(verdict.validity, SignatureValidity::CryptographicallyValid);
        let enc = entries(&key.public)
            .into_iter()
            .find(|e| e["alg"] == enc_alg)
            .unwrap();
        let want = cert_of(&enc).to_der().unwrap();
        let got = X509::from_pem(verdict.encryption_cert_pem.expect("named").as_bytes())
            .unwrap()
            .to_der()
            .unwrap();
        assert_eq!(got, want, "{sign_alg}");
    }
}

/// 1.6: OpenSSL checks the signature with the S/MIME signing purpose (KU,
/// EKU), picks up the encryption certificate the signature names, and a reply
/// it encrypts to that certificate opens here. Skips without the CLI unless
/// SCOMM_INTEROP_REQUIRE_TOOLS is set.
#[test]
fn openssl_verifies_strictly_and_replies_to_the_named_certificate() {
    use std::process::Command;
    let cli = std::env::var("SCOMM_OPENSSL_CLI").unwrap_or_else(|_| "openssl".into());
    if Command::new(&cli).arg("version").output().is_err() {
        assert!(
            std::env::var_os("SCOMM_INTEROP_REQUIRE_TOOLS").is_none(),
            "OpenSSL CLI required"
        );
        eprintln!("skipped: OpenSSL CLI unavailable");
        return;
    }
    let dir = std::env::temp_dir().join(format!("scomm-d1-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("msg"), DATA).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(&cli).args(args).current_dir(&dir).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let engine = CmsSmime::new();
    // OpenSSL 3.6 verifies Ed25519 but cannot encrypt to an X25519
    // certificate (no RFC 8418 writer), so only P-256 is replied to.
    for (profile, sign_alg, reply) in [
        (KeyProfile::ClassicalP256, ALG_ECDSA_P256, true),
        (KeyProfile::Classical, ALG_ED25519, false),
    ] {
        let key = generate(profile);
        let signing = entries(&key.public)
            .into_iter()
            .find(|e| e["alg"] == sign_alg)
            .unwrap();
        fs::write(dir.join("sign.crt"), signing["cert_pem"].as_str().unwrap()).unwrap();
        let sig = engine
            .sign(
                DATA,
                &key.secret,
                None,
                &SignOptions {
                    detached: true,
                    algorithm: sign_alg,
                },
            )
            .unwrap();
        fs::write(dir.join("sig.der"), &sig).unwrap();
        let verified = run(&[
            "cms", "-verify", "-binary", "-inform", "DER", "-in", "sig.der", "-content", "msg",
            "-CAfile", "sign.crt", "-purpose", "smimesign",
        ]);
        assert_eq!(verified, DATA, "{sign_alg}");
        let printed = String::from_utf8(run(&[
            "cms", "-cmsout", "-print", "-inform", "DER", "-in", "sig.der",
        ]))
        .unwrap();
        assert!(printed.contains("S/MIME Capabilities") || printed.contains("SMIMECapabilities"));

        if !reply {
            continue;
        }
        let verdict = engine
            .verify_detached(DATA, &sig, None, Some("ada@example.com"))
            .unwrap();
        fs::write(dir.join("enc.crt"), verdict.encryption_cert_pem.unwrap()).unwrap();
        run(&[
            "cms", "-encrypt", "-binary", "-aes256", "-in", "msg", "-outform", "DER", "-out",
            "reply.der", "enc.crt",
        ]);
        let reply = fs::read(dir.join("reply.der")).unwrap();
        assert_eq!(
            engine.decrypt(&reply, &key.secret, None).unwrap().plaintext,
            DATA,
            "{sign_alg}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}
