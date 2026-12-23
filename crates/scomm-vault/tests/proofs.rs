//! Proofs for the key directory. Signatures and challenges are checked with
//! OpenSSL from the public key only, as the directory does.

mod common;

use common::*;
use openssl::bn::BigNumContext;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::encrypt::Encrypter;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Verifier};
use ossl::asymcipher::{EncOp, OsslAsymcipher};
use ossl::pkey::{EvpPkey, EvpPkeyType, MlkeyData, PkeyData};
use scomm_openpgp_core::{OpenPgpProvider, SignatureValidity};
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use scomm_vault::ckvf::b64;
use scomm_vault::{msk, prove, Session};
use sequoia_openpgp::crypto::mpi::PublicKey as Mpi;
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::Cert;
use sequoia_openpgp::packet::Packet;
use sequoia_openpgp::policy::StandardPolicy;
use serde_json::{json, Value};

const PROOF: &[u8] = b"SComm/Pubkey/1/artifact_pop\nemail=alice@example.com\n";
const TAG: &[u8] = b"SComm/Pubkey/1/decrypt_pop";
const NONCE: [u8; 32] = [7; 32];

const CURVES: [(&str, Nid); 3] = [
    ("p256", Nid::X9_62_PRIME256V1),
    ("p384", Nid::SECP384R1),
    ("p521", Nid::SECP521R1),
];

fn digest(curve: usize) -> MessageDigest {
    [
        MessageDigest::sha256(),
        MessageDigest::sha384(),
        MessageDigest::sha512(),
    ][curve]
}

fn verifies(key: &PKey<Public>, digest: Option<MessageDigest>, signature: &[u8]) -> bool {
    let mut verifier = match digest {
        Some(digest) => Verifier::new(digest, key),
        None => Verifier::new_without_digest(key),
    }
    .unwrap();
    verifier.verify_oneshot(signature, PROOF).unwrap()
}

/// A request with the challenge fields, as the application sends it.
fn request(key: &str, method: &str, fields: &[(&str, &[u8])]) -> Value {
    let mut request = json!({"key": key, "method": method});
    for (name, value) in fields {
        request[*name] = b64::encode(value).into();
    }
    request
}

fn prove(session: &Session, request: &Value) -> scomm_vault::Result<Vec<u8>> {
    prove::prove(Some(session), request, PROOF)
}

/// The nonce as the directory wraps it under a shared secret.
fn wrap(shared: &[u8], nonce: &[u8]) -> Vec<u8> {
    let key = scomm_prims::sha256(shared).unwrap();
    let iv = [3u8; 12];
    let (ciphertext, tag) = scomm_prims::aes256gcm_encrypt(&key, &iv, &[], nonce).unwrap();
    [&iv[..], &tag, &ciphertext].concat()
}

fn agree(ours: &PKey<Private>, theirs: &PKey<Public>) -> Vec<u8> {
    let mut deriver = Deriver::new(ours).unwrap();
    deriver.set_peer(theirs).unwrap();
    deriver.derive_to_vec().unwrap()
}

/// The raw key material of an OpenPGP certificate's signing or encryption key.
fn openpgp_point(armored: &str, signing: bool) -> Vec<u8> {
    let cert = Cert::from_bytes(armored.as_bytes()).unwrap();
    let found = cert.keys().find_map(|k| match (k.key().mpis(), signing) {
        (Mpi::EdDSA { q, .. } | Mpi::ECDSA { q, .. }, true) | (Mpi::ECDH { q, .. }, false) => {
            Some(q.value().to_vec())
        }
        (Mpi::Ed25519 { a }, true) => Some(a.to_vec()),
        (Mpi::X25519 { u }, false) => Some(u.to_vec()),
        _ => None,
    });
    let mut point = found.unwrap();
    // The older format marks a native curve point with 0x40.
    if point.len() == 33 && point[0] == 0x40 {
        point.remove(0);
    }
    point
}

fn ec_public(point: &[u8], nid: Nid) -> PKey<Public> {
    let group = EcGroup::from_curve_name(nid).unwrap();
    let mut ctx = BigNumContext::new().unwrap();
    let point = EcPoint::from_bytes(&group, point, &mut ctx).unwrap();
    PKey::from_ec_key(EcKey::from_public_key(&group, &point).unwrap()).unwrap()
}

fn ec_private(nid: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(nid).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn proof_signature_verifies(signature: &[u8], public: &str) {
    let cert = Cert::from_bytes(public).unwrap();
    let policy = StandardPolicy::new();
    let signer = cert.keys().with_policy(&policy, None).for_signing().next().unwrap();
    let Packet::Signature(signature) = Packet::from_bytes(signature).unwrap() else {
        panic!("not a signature");
    };
    signature.verify_message(signer.key(), PROOF).unwrap();
}

#[test]
fn openpgp_keys_prove_themselves() {
    let mut vault = Vault::new();
    let session = vault.session();
    // Curve25519 in both formats, with and without a passphrase.
    for (profile, passphrase) in [(0, "words"), (2, "")] {
        let key = vault.openpgp(profile, passphrase);
        let signature = prove(&session, &request(&key.id, "ed25519", &[])).unwrap();
        let public = openpgp_point(&key.public, true);
        let public = PKey::public_key_from_raw_bytes(&public, Id::ED25519).unwrap();
        assert!(verifies(&public, None, &signature), "{profile}");

        let theirs = openpgp_point(&key.public, false);
        let theirs = PKey::public_key_from_raw_bytes(&theirs, Id::X25519).unwrap();
        let ours = PKey::generate_x25519().unwrap();
        let challenge = wrap(&agree(&ours, &theirs), &NONCE);
        let spki = ours.public_key_to_der().unwrap();
        let fields = [("ephemeral_public", &spki[..]), ("ciphertext", &challenge)];
        let opened = prove(&session, &request(&key.id, "x25519", &fields));
        assert_eq!(opened.unwrap(), NONCE, "{profile}");
    }
    for (i, (curve, nid)) in CURVES.into_iter().enumerate() {
        let key = vault.openpgp(3 + i as u32, "words");
        let mut sign = request(&key.id, "raw", &[]);
        sign["algorithm"] = format!("openpgp-ecdsa-{curve}").into();
        let signature = prove(&session, &sign).unwrap();
        let public = ec_public(&openpgp_point(&key.public, true), nid);
        assert!(verifies(&public, Some(digest(i)), &signature), "{curve}");

        let ours = ec_private(nid);
        let theirs = ec_public(&openpgp_point(&key.public, false), nid);
        let challenge = wrap(&agree(&ours, &theirs), &NONCE);
        let spki = ours.public_key_to_der().unwrap();
        let fields = [("ephemeral_public", &spki[..]), ("ciphertext", &challenge)];
        let mut open = request(&key.id, "ecdh", &fields);
        open["algorithm"] = format!("openpgp-ecdh-{curve}").into();
        assert_eq!(prove(&session, &open).unwrap(), NONCE, "{curve}");
    }
    // Post-quantum keys sign an OpenPGP signature and read a message.
    for profile in [1, 9] {
        let key = vault.openpgp(profile, "words");
        let mut sign = request(&key.id, "openpgp-signature", &[]);
        sign["notation"] = "pop@scomm.ai".into();
        let signature = prove(&session, &sign).unwrap();
        // The notation is critical, so no mail program takes it for a
        // signed mail.
        let verdict = SequoiaOpenPgp::new()
            .verify(PROOF, &signature, key.public.as_bytes())
            .unwrap();
        assert_eq!(verdict.validity, SignatureValidity::CryptographicallyInvalid, "{profile}");
        proof_signature_verifies(&signature, &key.public);

        let message = encrypt_openpgp(&[&key.public], &[TAG, &[0], &NONCE].concat());
        let open = request(&key.id, "openpgp-message", &[("message", &message)]);
        assert_eq!(prove(&session, &open).unwrap(), NONCE, "{profile}");
    }
}

#[test]
fn smime_keys_prove_themselves() {
    let mut vault = Vault::new();
    let session = vault.session();
    let (sign, encrypt) = vault.smime(0);
    let public = PKey::public_key_from_der(&spki(&sign.public, "signing")).unwrap();
    let signature = prove(&session, &request(&sign.id, "ed25519", &[])).unwrap();
    assert!(verifies(&public, None, &signature));
    let theirs = PKey::public_key_from_der(&spki(&encrypt.public, "encryption")).unwrap();
    let ours = PKey::generate_x25519().unwrap();
    let challenge = wrap(&agree(&ours, &theirs), &NONCE);
    let peer = ours.public_key_to_der().unwrap();
    let fields = [("ephemeral_public", &peer[..]), ("ciphertext", &challenge)];
    let opened = prove(&session, &request(&encrypt.id, "x25519", &fields));
    assert_eq!(opened.unwrap(), NONCE);

    for (i, (curve, nid)) in CURVES.into_iter().enumerate() {
        let (sign, encrypt) = vault.smime(4 + i as u32);
        let mut proof = request(&sign.id, "raw", &[]);
        proof["algorithm"] = algorithm(&sign.public, "signing").into();
        let signature = prove(&session, &proof).unwrap();
        let public = PKey::public_key_from_der(&spki(&sign.public, "signing")).unwrap();
        assert!(verifies(&public, Some(digest(i)), &signature), "{curve}");

        let theirs = PKey::public_key_from_der(&spki(&encrypt.public, "encryption")).unwrap();
        let ours = ec_private(nid);
        let challenge = wrap(&agree(&ours, &theirs), &NONCE);
        let peer = ours.public_key_to_der().unwrap();
        let fields = [("ephemeral_public", &peer[..]), ("ciphertext", &challenge)];
        let mut open = request(&encrypt.id, "ecdh", &fields);
        open["algorithm"] = algorithm(&encrypt.public, "encryption").into();
        assert_eq!(prove(&session, &open).unwrap(), NONCE, "{curve}");
    }
}

fn algorithm(public_bundle: &str, purpose: &str) -> String {
    let bundle: Value = serde_json::from_str(public_bundle).unwrap();
    let mut entries = bundle["entries"].as_array().unwrap().iter();
    text(&entries.find(|e| e["purpose"] == purpose).unwrap()["alg"])
}

fn verifies_pss(key: &PKey<Public>, signature: &[u8]) -> bool {
    let mut verifier = Verifier::new(MessageDigest::sha256(), key).unwrap();
    verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    verifier.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    verifier
        .set_rsa_pss_saltlen(RsaPssSaltlen::custom(32))
        .unwrap();
    verifier.update(PROOF).unwrap();
    verifier.verify(signature).unwrap()
}

/// An S/MIME bundle with one RSA key for both purposes, as an import makes.
fn rsa_bundle(vault: &mut Vault) -> (Key, Key, PKey<Private>) {
    let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let spki = b64::encode_standard(&rsa.public_key_to_der().unwrap());
    let pkcs8 = b64::encode_standard(&rsa.private_key_to_pkcs8().unwrap());
    let entry = |alg: &str, purpose: &str| {
        json!({"alg": alg, "purpose": purpose, "spki_b64": spki, "pkcs8_b64": pkcs8})
    };
    let bundle = json!({"v": 1, "entries": [
        entry("smime-rsa-pss-sha256", "signing"),
        entry("smime-rsa-oaep-sha256", "encryption"),
    ]});
    let made = scomm_vault::stage::stage(
        None,
        &json!({"kind": "smime_bundle"}),
        bundle.to_string().as_bytes(),
        b"",
    )
    .unwrap();
    let public = text(&made["public_key"]);
    // One key for two purposes is one record.
    let mut op = smime_import_op(&made["staged"], &public, "signing");
    op["purpose"] = json!(["sign", "encrypt"]);
    let info = vault.apply(json!([op])).unwrap();
    let id = text(&info["results"][0]["key"]);
    let key = || Key {
        id: id.clone(),
        public: public.clone(),
    };
    (key(), key(), rsa)
}

#[test]
fn rsa_opens_only_a_challenge_and_never_a_mail_key() {
    let mut vault = Vault::new();
    let (sign, encrypt, rsa) = rsa_bundle(&mut vault);
    let session = vault.session();
    let signature = prove(&session, &request(&sign.id, "rsa-pss", &[])).unwrap();
    let public = PKey::public_key_from_der(&rsa.public_key_to_der().unwrap()).unwrap();
    assert!(verifies_pss(&public, &signature));

    let seal = |label: Option<&[u8]>| {
        let mut encrypter = Encrypter::new(&rsa).unwrap();
        encrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
        encrypter.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
        encrypter.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
        if let Some(label) = label {
            encrypter.set_rsa_oaep_label(label).unwrap();
        }
        let mut out = vec![0; encrypter.encrypt_len(&NONCE).unwrap()];
        let n = encrypter.encrypt(&NONCE, &mut out).unwrap();
        out.truncate(n);
        out
    };
    let open = |sealed: Vec<u8>| {
        prove(
            &session,
            &request(&encrypt.id, "rsa-oaep", &[("ciphertext", &sealed)]),
        )
    };
    assert_eq!(open(seal(Some(TAG))).unwrap(), NONCE);
    // The content key of a message has no label.
    assert_ne!(code(open(seal(None))), 0);
}

#[test]
fn post_quantum_smime_keys_prove_themselves() {
    for (profile, sign_level, kem, x, kem_len) in [
        (1, 1952, EvpPkeyType::MlKem768, Id::X25519, 1184),
        (7, 0, EvpPkeyType::MlKem1024, Id::X448, 1568),
        (8, 2592, EvpPkeyType::MlKem1024, Id::X448, 0),
    ] {
        let made = generate(
            json!({"kind": "smime_generate", "userid": EMAIL, "profile": profile,
                   "sign": sign_level != 0, "encrypt": kem_len != 0}),
            "",
        );
        let public = text(&made["public_key"]);
        // Before the key is in the vault, as when it is first published.
        let staged = |method: &str, fields: &[(&str, &[u8])]| {
            let mut request = request("", method, fields);
            request.as_object_mut().unwrap().remove("key");
            request["staged"] = made["staged"].clone();
            prove::prove(None, &request, PROOF)
        };
        if sign_level != 0 {
            let signature = staged("mldsa", &[]).unwrap();
            let public = PKey::public_key_from_der(&spki(&public, "signing")).unwrap();
            assert!(verifies(&public, None, &signature), "{profile}");
        }
        if kem_len != 0 {
            let spki = spki(&public, "encryption");
            let raw = &spki[spki.len() - kem_len - if x == Id::X448 { 56 } else { 32 }..];
            let (kem_public, x_public) = raw.split_at(kem_len);
            let c = ossl::OsslContext::new_lib_ctx_checked().unwrap();
            let data = PkeyData::Mlkey(MlkeyData {
                pubkey: Some(kem_public.to_vec()),
                prikey: None,
                seed: None,
            });
            let mut kem = EvpPkey::import(&c, kem, data).unwrap();
            let mut encapsulate =
                OsslAsymcipher::new(&c, EncOp::Encapsulate, &mut kem, None).unwrap();
            let mut kem_ct = vec![0u8; 1568];
            let (shared, n) = encapsulate.encapsulate(&mut kem_ct).unwrap();
            kem_ct.truncate(n);
            let ours = match x {
                Id::X448 => PKey::generate_x448(),
                _ => PKey::generate_x25519(),
            }
            .unwrap();
            let theirs = PKey::public_key_from_raw_bytes(x_public, x).unwrap();
            let secret = [shared.as_slice(), &agree(&ours, &theirs)].concat();
            let peer = ours.public_key_to_der().unwrap();
            let challenge = wrap(&secret, &NONCE);
            let fields = [
                ("kem_ciphertext", &kem_ct[..]),
                ("ephemeral_public", &peer),
                ("ciphertext", &challenge),
            ];
            assert_eq!(staged("hybrid", &fields).unwrap(), NONCE, "{profile}");
        }
    }
}

#[test]
fn a_proof_cannot_sign_or_read_anything_else() {
    let mut vault = Vault::new();
    let session = vault.session();
    let key = vault.openpgp(0, "");
    let mail = request(&key.id, "ed25519", &[]);
    for data in [&b"Pay 100 to Mallory"[..], b"", b"SComm/Pubkey/1/set_keys\n"] {
        let refused = prove::prove(Some(&session), &mail, data);
        assert_eq!(code(refused), 9);
    }
    // A message to the user sent back as a challenge.
    for plain in [
        PLAIN.to_vec(),
        [TAG, &[0], PLAIN].concat(),
        [TAG, &NONCE].concat(),
        NONCE.to_vec(),
    ] {
        let message = encrypt_openpgp(&[&key.public], &plain);
        let open = request(&key.id, "openpgp-message", &[("message", &message)]);
        assert_eq!(code(prove(&session, &open)), 9);
    }
    // A wrapped value of another length, or none at all.
    let theirs = openpgp_point(&key.public, false);
    let theirs = PKey::public_key_from_raw_bytes(&theirs, Id::X25519).unwrap();
    let ours = PKey::generate_x25519().unwrap();
    let peer = ours.public_key_to_der().unwrap();
    let shared = agree(&ours, &theirs);
    for challenge in [wrap(&shared, PLAIN), wrap(b"other", &NONCE), vec![0; 20]] {
        let fields = [("ephemeral_public", &peer[..]), ("ciphertext", &challenge)];
        assert_eq!(code(prove(&session, &request(&key.id, "x25519", &fields))), 9);
    }
    assert_eq!(code(prove(&session, &request(&key.id, "decrypt", &[]))), 1);
}

#[test]
fn the_identity_key_signs_directory_requests_only() {
    for kind in ["ed25519", "hybrid"] {
        let vault = Vault::with(json!({ "msk": kind }));
        let session = vault.session();
        let request = format!(
            "SComm/Pubkey/1/set_keys\nprincipal=0b9c-1f\ntimestamp=1790000000000\n\
             nonce=AbC_-9\npayload_sha256={}\n",
            "0a".repeat(32)
        );
        let signature = msk::sign(&session, "set_keys", request.as_bytes()).unwrap();
        let public = b64::decode(&text(&vault.list()["msk"]["public_key"])).unwrap();
        let valid = if kind == "hybrid" {
            scomm_prims::msk_verify(&public, request.as_bytes(), &signature)
        } else {
            scomm_prims::ed25519_verify(&public, request.as_bytes(), &signature)
        };
        assert!(valid.unwrap(), "{kind}");
        // The operations the application sends for its own keys.
        for operation in ["retire_key", "activate_key", "withdraw_key", "get_key_location"] {
            let request = request.replace("set_keys", operation);
            msk::sign(&session, operation, request.as_bytes()).unwrap();
        }
        for (operation, payload) in [
            ("get_me", request.as_str()),
            ("set_keys", "anything"),
            ("artifact_pop", std::str::from_utf8(PROOF).unwrap()),
        ] {
            assert_eq!(code(msk::sign(&session, operation, payload.as_bytes())), 9);
        }
    }
}
