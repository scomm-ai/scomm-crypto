//! OpenPGP ABI 10: a generated certificate holds only the capabilities asked
//! for, on every profile, with a certification-only primary key.

use scomm_openpgp_core::*;
use scomm_openpgp_sequoia::SequoiaOpenPgp;
use sequoia_openpgp::cert::prelude::*;
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::policy::StandardPolicy;

const PROFILES: [KeyProfile; 7] = [
    KeyProfile::ClassicalCv25519,
    KeyProfile::Rfc9580Cv25519,
    KeyProfile::ClassicalP256,
    KeyProfile::Rfc9580P384,
    KeyProfile::ClassicalP521,
    KeyProfile::Rfc9980MlDsa65,
    KeyProfile::Rfc9980MlDsa87,
];

fn gen(profile: KeyProfile, sign: bool, encrypt: bool) -> GeneratedKey {
    SequoiaOpenPgp::new()
        .generate_key(&GenerateKeyOptions {
            userid: "Cap <cap@example.com>".into(),
            profile,
            sign,
            encrypt,
            ..Default::default()
        })
        .unwrap_or_else(|e| panic!("{profile:?} sign={sign} encrypt={encrypt}: {e:?}"))
}

#[test]
fn each_profile_holds_only_the_chosen_subkeys() {
    let p = StandardPolicy::new();
    for profile in PROFILES {
        if profile.is_pqc() && !SequoiaOpenPgp::new().rfc9980_ready() {
            continue;
        }
        for (sign, encrypt) in [(true, true), (true, false), (false, true)] {
            let key = gen(profile, sign, encrypt);
            let cert = Cert::from_bytes(&key.public).unwrap();
            let vc = cert.with_policy(&p, None).unwrap();
            let primary = vc.primary_key().key_flags().unwrap();
            assert!(primary.for_certification(), "{profile:?}");
            assert!(
                !primary.for_signing(),
                "{profile:?}: primary must not sign mail"
            );
            assert!(
                !primary.for_transport_encryption() && !primary.for_storage_encryption(),
                "{profile:?}"
            );
            let subs: Vec<_> = vc.keys().subkeys().collect();
            assert_eq!(subs.len(), sign as usize + encrypt as usize, "{profile:?}");
            assert_eq!(vc.keys().for_signing().count() > 0, sign, "{profile:?}");
            assert_eq!(
                vc.keys().for_transport_encryption().count() > 0,
                encrypt,
                "{profile:?}"
            );
            let caps = &key.info.capabilities;
            assert_eq!(
                caps.contains(&OpenPgpKeyUsage::Signing),
                sign,
                "{profile:?}"
            );
            assert_eq!(
                caps.contains(&OpenPgpKeyUsage::Encryption),
                encrypt,
                "{profile:?}"
            );
        }
    }
}

#[test]
fn operations_follow_the_capabilities() {
    let pgp = SequoiaOpenPgp::new();
    let data = b"capability check";
    for profile in [
        KeyProfile::ClassicalCv25519,
        KeyProfile::Rfc9580P384,
        KeyProfile::Rfc9980MlDsa65,
        KeyProfile::Rfc9980MlDsa87,
    ] {
        let sign_only = gen(profile, true, false);
        let enc_only = gen(profile, false, true);
        let both = gen(profile, true, true);

        for key in [&sign_only, &both] {
            let sig = pgp
                .sign(
                    data,
                    &key.secret,
                    None,
                    &SignOptions {
                        armored: false,
                        detached: true,
                    },
                )
                .unwrap();
            let v = pgp.verify(data, &sig.bytes, &key.public).unwrap();
            assert_eq!(
                v.validity,
                SignatureValidity::CryptographicallyValid,
                "{profile:?}"
            );
        }
        assert!(
            pgp.sign(
                data,
                &enc_only.secret,
                None,
                &SignOptions {
                    armored: false,
                    detached: true
                }
            )
            .is_err(),
            "{profile:?}: encryption-only must not sign"
        );

        for key in [&enc_only, &both] {
            let ct = pgp
                .encrypt(data, &[&key.public], &EncryptOptions { armored: false })
                .unwrap();
            assert_eq!(pgp.decrypt(&ct, &key.secret, None).unwrap().plaintext, data);
        }
        assert!(
            pgp.encrypt(
                data,
                &[&sign_only.public],
                &EncryptOptions { armored: false }
            )
            .is_err(),
            "{profile:?}: signing-only must not be an encryption recipient"
        );
    }
}

#[test]
fn neither_capability_is_refused() {
    let err = SequoiaOpenPgp::new()
        .generate_key(&GenerateKeyOptions {
            userid: "Cap <cap@example.com>".into(),
            sign: false,
            encrypt: false,
            ..Default::default()
        })
        .unwrap_err();
    assert!(matches!(err, OpenPgpError::InvalidArgument(_)));
}

/// The two PQC security profiles carry the algorithms the wizard names.
#[test]
fn pqc_profiles_use_their_algorithms() {
    let pgp = SequoiaOpenPgp::new();
    if !pgp.rfc9980_ready() {
        return;
    }
    for (profile, sign_alg, enc_alg) in [
        (
            KeyProfile::Rfc9980MlDsa65,
            "openpgp-mldsa65-ed25519",
            "openpgp-mlkem768-x25519",
        ),
        (
            KeyProfile::Rfc9980MlDsa87,
            "openpgp-mldsa87-ed448",
            "openpgp-mlkem1024-x448",
        ),
    ] {
        let key = gen(profile, true, true);
        let json = format!("{:?}", key.info);
        assert!(json.contains(sign_alg), "{profile:?}: {json}");
        assert!(json.contains(enc_alg), "{profile:?}: {json}");
        assert!(key.info.is_pqc(), "{profile:?}");
    }
}
