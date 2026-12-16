//! Directory proofs for NIST P-curve keys, checked against OpenSSL from the
//! public side only: the signature verifies with the certificate's ECDSA
//! point, and the ECDH secret equals the one the peer derives.

use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Public},
    sign::Verifier,
};
use scomm_openpgp_core::*;
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use sequoia_openpgp::{crypto::mpi::PublicKey as Mpi, parse::Parse, Cert};

const PASS: &str = "pop-test";

fn generate(pgp: &SequoiaOpenPgp, profile: KeyProfile) -> GeneratedKey {
    pgp.generate_key(&GenerateKeyOptions {
        userid: "Pop Test <pop@example.com>".into(),
        profile,
        passphrase: Some(PASS.into()),
        validity_years: Some(1),
        ..Default::default()
    })
    .unwrap()
}

/// The certificate's ECDSA (`signing`) or ECDH point as an OpenSSL key.
fn public_point(public: &[u8], nid: Nid, signing: bool) -> PKey<Public> {
    let cert = Cert::from_bytes(public).unwrap();
    let q = cert
        .keys()
        .find_map(|ka| match (ka.key().mpis(), signing) {
            (Mpi::ECDSA { q, .. }, true) | (Mpi::ECDH { q, .. }, false) => {
                Some(q.value().to_vec())
            }
            _ => None,
        })
        .unwrap();
    let group = EcGroup::from_curve_name(nid).unwrap();
    let point = EcPoint::from_bytes(&group, &q, &mut BigNumContext::new().unwrap()).unwrap();
    PKey::from_ec_key(EcKey::from_public_key(&group, &point).unwrap()).unwrap()
}

#[test]
fn nist_proofs_match_openssl() {
    let pgp = SequoiaOpenPgp::new();
    for (profile, curve, nid, md) in [
        (KeyProfile::ClassicalP256, "p256", Nid::X9_62_PRIME256V1, MessageDigest::sha256()),
        (KeyProfile::ClassicalP384, "p384", Nid::SECP384R1, MessageDigest::sha384()),
        (KeyProfile::ClassicalP521, "p521", Nid::SECP521R1, MessageDigest::sha512()),
        (KeyProfile::Rfc9580P256, "p256", Nid::X9_62_PRIME256V1, MessageDigest::sha256()),
        (KeyProfile::Rfc9580P384, "p384", Nid::SECP384R1, MessageDigest::sha384()),
        (KeyProfile::Rfc9580P521, "p521", Nid::SECP521R1, MessageDigest::sha512()),
    ] {
        let key = generate(&pgp, profile);
        let data = b"artifact pop bytes";

        let sig = pgp
            .pop_sign_raw(data, &key.secret, Some(PASS), &format!("openpgp-ecdsa-{curve}"))
            .unwrap();
        let signer = public_point(&key.public, nid, true);
        let mut v = Verifier::new(md, &signer).unwrap();
        v.update(data).unwrap();
        assert!(v.verify(&sig).unwrap(), "{profile:?} signature");

        let peer = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(nid).unwrap()).unwrap(),
        )
        .unwrap();
        let shared = pgp
            .pop_ecdh_shared(
                &key.secret,
                Some(PASS),
                &format!("openpgp-ecdh-{curve}"),
                &peer.public_key_to_der().unwrap(),
            )
            .unwrap();
        let ours = public_point(&key.public, nid, false);
        let mut d = Deriver::new(&peer).unwrap();
        d.set_peer(&ours).unwrap();
        assert_eq!(shared, d.derive_to_vec().unwrap(), "{profile:?} ecdh");
    }
}

#[test]
fn nist_proofs_refuse_mismatches() {
    let pgp = SequoiaOpenPgp::new();
    let key = generate(&pgp, KeyProfile::ClassicalP384);
    let p384_peer = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
    )
    .unwrap()
    .public_key_to_der()
    .unwrap();
    let p256_peer = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap()
    .public_key_to_der()
    .unwrap();

    // Another curve than the key's.
    assert!(matches!(
        pgp.pop_sign_raw(b"x", &key.secret, Some(PASS), "openpgp-ecdsa-p256"),
        Err(OpenPgpError::NoSuitableSigningKey)
    ));
    assert!(matches!(
        pgp.pop_ecdh_shared(&key.secret, Some(PASS), "openpgp-ecdh-p256", &p256_peer),
        Err(OpenPgpError::NoSuitableEncryptionKey)
    ));
    // Peer on another curve than the algorithm.
    assert!(matches!(
        pgp.pop_ecdh_shared(&key.secret, Some(PASS), "openpgp-ecdh-p384", &p256_peer),
        Err(OpenPgpError::InvalidArgument(_))
    ));
    // Not a NIST name, or the wrong purpose.
    assert!(matches!(
        pgp.pop_sign_raw(b"x", &key.secret, Some(PASS), "openpgp-ecdh-p384"),
        Err(OpenPgpError::UnsupportedAlgorithm(_))
    ));
    assert!(matches!(
        pgp.pop_ecdh_shared(&key.secret, Some(PASS), "ed25519", &p384_peer),
        Err(OpenPgpError::UnsupportedAlgorithm(_))
    ));
    // Wrong or missing passphrase.
    assert!(matches!(
        pgp.pop_sign_raw(b"x", &key.secret, Some("wrong"), "openpgp-ecdsa-p384"),
        Err(OpenPgpError::DecryptionFailed)
    ));
    assert!(matches!(
        pgp.pop_ecdh_shared(&key.secret, None, "openpgp-ecdh-p384", &p384_peer),
        Err(OpenPgpError::InvalidArgument(_))
    ));
    // A Curve25519 key has no NIST key.
    let cv = generate(&pgp, KeyProfile::ClassicalCv25519);
    assert!(matches!(
        pgp.pop_sign_raw(b"x", &cv.secret, Some(PASS), "openpgp-ecdsa-p256"),
        Err(OpenPgpError::NoSuitableSigningKey)
    ));
}
