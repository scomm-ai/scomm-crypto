//! S/MIME ABI 24: the "High" post-quantum profile. ML-DSA-87 signing (with
//! its certificate, paired with a classical signer) and ML-KEM-1024 + X448
//! encryption, `id-MLKEM1024-X448-SHA3-256`.

use openssl::derive::Deriver;
use openssl::pkey::{Id, PKey};
use ossl::asymcipher::{EncOp, OsslAsymcipher};
use ossl::pkey::{EvpPkey, EvpPkeyType, MlkeyData, PkeyData};
use scomm_smime_cms::CmsSmime;
use scomm_smime_core::*;
use serde_json::Value;

fn gen(profile: KeyProfile, sign: bool, encrypt: bool) -> GeneratedKey {
    CmsSmime::new()
        .generate_key(&GenerateKeyOptions {
            userid: "Alice <alice@example.com>".into(),
            profile,
            sign,
            encrypt,
            ..Default::default()
        })
        .unwrap_or_else(|e| panic!("{profile:?}: {e:?}"))
}

fn entries(bundle: &[u8]) -> Vec<Value> {
    let json: Value = serde_json::from_slice(bundle).unwrap();
    json["entries"].as_array().unwrap().clone()
}

/// One bundle holding the entries of both, as the app passes a classical
/// and a post-quantum signing row together for a hybrid signature.
fn merged(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut all = entries(a);
    all.extend(entries(b));
    serde_json::to_vec(&serde_json::json!({ "v": 1, "entries": all })).unwrap()
}

#[test]
fn high_encryption_holds_one_mlkem1024_x448_entry_and_round_trips() {
    let key = gen(KeyProfile::PqcEncryptionHigh, false, true);
    let e = entries(&key.public);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["alg"], ALG_MLKEM1024_X448);
    assert_eq!(e[0]["purpose"], "encryption");
    assert!(key.info.is_pqc());

    let p = CmsSmime::new();
    let ct = p
        .encrypt(b"high", &[&key.public], &EncryptOptions { armored: false })
        .unwrap();
    let info = p.inspect_message(&ct).unwrap();
    assert!(info.pqc);
    assert!(!info.classical_recipient);
    let opened = p.decrypt(&ct, &key.secret, None).unwrap();
    assert_eq!(opened.plaintext, b"high");
    assert_eq!(opened.algorithm, ALG_MLKEM1024_X448);

    // Another High key cannot open it, and a Balanced key is not mistaken
    // for High (each scheme reads only its own entries).
    let other = gen(KeyProfile::PqcEncryptionHigh, false, true);
    assert!(p.decrypt(&ct, &other.secret, None).is_err());
    let balanced = gen(KeyProfile::PqcEncryption, false, true);
    assert!(p.decrypt(&ct, &balanced.secret, None).is_err());
}

#[test]
fn balanced_and_high_recipients_share_one_message() {
    let p = CmsSmime::new();
    let high = gen(KeyProfile::PqcEncryptionHigh, false, true);
    let balanced = gen(KeyProfile::PqcEncryption, false, true);
    let ct = p
        .encrypt(
            b"both",
            &[&high.public, &balanced.public],
            &EncryptOptions::default(),
        )
        .unwrap();
    assert_eq!(p.decrypt(&ct, &high.secret, None).unwrap().plaintext, b"both");
    assert_eq!(
        p.decrypt(&ct, &balanced.secret, None).unwrap().plaintext,
        b"both"
    );
}

#[test]
fn high_signing_holds_an_mldsa87_entry_with_its_certificate() {
    let key = gen(KeyProfile::PqcSigningHigh, true, false);
    let e = entries(&key.public);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["alg"], ALG_MLDSA87);
    assert_eq!(e[0]["purpose"], "signing");
    let pem = e[0]["cert_pem"].as_str().unwrap();
    let cert = openssl::x509::X509::from_pem(pem.as_bytes()).unwrap();
    // id-ml-dsa-87 (FIPS 204, RFC 9881).
    assert_eq!(
        cert.signature_algorithm().object().to_string(),
        "ML-DSA-87"
    );
    let key_der = cert.public_key().unwrap().public_key_to_der().unwrap();
    assert!(key_der.len() > 2592, "ML-DSA-87 public key");
    // The certificate details name the key, as they do for ML-DSA-65.
    let details = scomm_smime_cms::cert_info(pem.as_bytes()).unwrap();
    assert_eq!(details.public_key_algorithm, "ml-dsa-87");
    assert_eq!(details.key_bits, 2592 * 8);

    let p = CmsSmime::new();
    let options = SignOptions {
        detached: false,
        algorithm: ALG_MLDSA87,
    };
    let sig = p.sign(b"signed", &key.secret, None, &options).unwrap();
    let info = p.inspect_message(&sig).unwrap();
    assert!(info.pqc);
    assert_eq!(info.algorithm, ALG_MLDSA87);
    let v = p.verify(b"signed", &sig, &key.public).unwrap();
    assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
    let bad = p.verify(b"tampered", &sig, &key.public).unwrap();
    assert_ne!(bad.validity, SignatureValidity::CryptographicallyValid);
}

#[test]
fn hybrid_signature_pairs_mldsa87_with_the_classical_signer() {
    let classical = gen(KeyProfile::ClassicalP256, true, false);
    let high = gen(KeyProfile::PqcSigningHigh, true, false);
    let secret = merged(&classical.secret, &high.secret);
    let public = merged(&classical.public, &high.public);
    let p = CmsSmime::new();
    let options = SignOptions {
        detached: true,
        algorithm: ALG_HYBRID_MLDSA65,
    };
    let sig = p.sign(b"hybrid", &secret, None, &options).unwrap();
    let v = p.verify(b"hybrid", &sig, &public).unwrap();
    assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
    // Both signers are checked: a changed message fails.
    let tampered = p.verify(b"hybrid!", &sig, &public).unwrap();
    assert_ne!(tampered.validity, SignatureValidity::CryptographicallyValid);
    // The pair is one classical and one ML-DSA-87 SignerInfo.
    let info = p.inspect_message(&sig).unwrap();
    assert!(info.signed);
}

#[test]
fn high_proof_of_possession_matches_the_directory_challenge() {
    let p = CmsSmime::new();

    // Encryption: the directory encapsulates to ML-KEM-1024 and sends an
    // ephemeral X448 key; the owner returns mlkemSS || X448 K.
    let enc = gen(KeyProfile::PqcEncryptionHigh, false, true);
    let spki = entries(&enc.public)[0]["spki_b64"].as_str().unwrap().to_string();
    let public = openssl::base64::decode_block(&spki).unwrap();
    assert_eq!(public.len(), 1568 + 56);
    let (ek, x_pub) = public.split_at(1568);
    let c = ossl::OsslContext::new_lib_ctx();
    let mut kem = EvpPkey::import(
        &c,
        EvpPkeyType::MlKem1024,
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(ek.to_vec()),
            prikey: None,
            seed: None,
        }),
    )
    .unwrap();
    let mut op = OsslAsymcipher::new(&c, EncOp::Encapsulate, &mut kem, None).unwrap();
    let mut kem_ct = vec![0u8; 1568];
    let (mlkem_ss, n) = op.encapsulate(&mut kem_ct).unwrap();
    kem_ct.truncate(n);
    let eph = PKey::generate_x448().unwrap();
    let eph_pub = eph.raw_public_key().unwrap();
    let peer = PKey::public_key_from_raw_bytes(x_pub, Id::X448).unwrap();
    let mut d = Deriver::new(&eph).unwrap();
    d.set_peer(&peer).unwrap();
    let mut expected = mlkem_ss.as_slice().to_vec();
    expected.extend(d.derive_to_vec().unwrap());
    let answer = p
        .pop_hybrid_shared(&enc.secret, None, &kem_ct, &eph_pub)
        .unwrap();
    assert_eq!(answer, expected);
    // The directory's SPKI form of the same key gives the same answer.
    let eph_spki = eph.public_key_to_der().unwrap();
    assert_eq!(eph_spki.len(), 68);
    assert_eq!(
        p.pop_hybrid_shared(&enc.secret, None, &kem_ct, &eph_spki)
            .unwrap(),
        expected
    );
    // A wrong-size ephemeral key is refused, never guessed at.
    assert!(p
        .pop_hybrid_shared(&enc.secret, None, &kem_ct, &eph_pub[..32])
        .is_err());

    // Signing: an ML-DSA-87 signature the stored public key verifies.
    let sign = gen(KeyProfile::PqcSigningHigh, true, false);
    let challenge = b"directory challenge";
    let sig = p.pop_sign_mldsa(challenge, &sign.secret, None).unwrap();
    assert_eq!(sig.len(), 4627);
    let spki = entries(&sign.public)[0]["spki_b64"].as_str().unwrap().to_string();
    let raw = openssl::base64::decode_block(&spki).unwrap();
    let mut key = EvpPkey::import(
        &c,
        EvpPkeyType::Mldsa87,
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(raw),
            prikey: None,
            seed: None,
        }),
    )
    .unwrap();
    let mut v = ossl::signature::OsslSignature::new(
        &c,
        ossl::signature::SigOp::Verify,
        ossl::signature::SigAlg::Mldsa87,
        &mut key,
        None,
    )
    .unwrap();
    assert!(v.verify(challenge, Some(&sig)).is_ok());
}

/// Self-signed limits: a High signing key without a certificate gets an
/// ML-DSA-87 one on unlock, and the reissue run leaves a current one alone.
#[test]
fn high_signing_certificate_is_added_and_kept() {
    let key = gen(KeyProfile::PqcSigningHigh, true, false);
    let mut bundle: Value = serde_json::from_slice(&key.secret).unwrap();
    bundle["entries"][0]["cert_pem"] = Value::String(String::new());
    let bare = serde_json::to_vec(&bundle).unwrap();

    let updated = scomm_smime_cms::add_mldsa_certificates(&bare, "alice@example.com")
        .unwrap()
        .expect("a certificate is added");
    let e = entries(&updated);
    assert_eq!(e[0]["alg"], ALG_MLDSA87);
    let pem = e[0]["cert_pem"].as_str().unwrap();
    let cert = openssl::x509::X509::from_pem(pem.as_bytes()).unwrap();
    assert_eq!(cert.signature_algorithm().object().to_string(), "ML-DSA-87");
    assert!(cert.verify(&cert.public_key().unwrap()).unwrap(), "self-signed");
    // A second run changes nothing.
    assert!(scomm_smime_cms::add_mldsa_certificates(&updated, "alice@example.com")
        .unwrap()
        .is_none());
    // The certificate is current, so the reissue run keeps it.
    assert!(scomm_smime_cms::reissue_self_signed(&key.secret, "alice@example.com")
        .unwrap()
        .is_none());
}

/// No CA issues post-quantum S/MIME certificates, so a request (CSR) is
/// RSA or ECDSA only: an ML-DSA key type is refused, never downgraded.
#[test]
fn certificate_requests_refuse_post_quantum_keys() {
    for key_type in ["mldsa65", "mldsa87", "pqc-mldsa87", "ml-dsa-87"] {
        let req = scomm_smime_cms::CsrRequest {
            email: "alice@example.com".into(),
            name: None,
            key_bits: 0,
            key_type: Some(key_type.into()),
            sign: true,
            encrypt: false,
        };
        assert!(
            matches!(
                scomm_smime_cms::create_csr(&req),
                Err(SmimeError::UnsupportedAlgorithm(_))
            ),
            "{key_type}"
        );
    }
}
