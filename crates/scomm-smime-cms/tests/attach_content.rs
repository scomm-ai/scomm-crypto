//! ABI 28: `attach_content`, the opaque form (`smime-type=signed-data`) of a
//! finished detached signature, and its inverse `split_attached`.

use scomm_smime_cms::{attach_content, split_attached, CmsSmime};
use scomm_smime_core::*;

fn signed(content: &[u8], profile: KeyProfile, algorithm: &'static str) -> (Vec<u8>, Vec<u8>) {
    let p = CmsSmime::new();
    let key = p
        .generate_key(&GenerateKeyOptions {
            userid: "Alice <alice@example.com>".into(),
            profile,
            ..Default::default()
        })
        .unwrap();
    let options = SignOptions {
        detached: true,
        algorithm,
    };
    let signature = p.sign(content, &key.secret, None, &options).unwrap();
    (signature, key.public)
}

#[test]
fn content_goes_in_and_comes_out_unchanged() {
    // Lengths around each DER length form, and bytes no text encoding keeps.
    for len in [0usize, 1, 127, 128, 255, 256, 65_535, 65_536, 300_000] {
        let content: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        for (profile, algorithm) in [
            (KeyProfile::Classical, ALG_ED25519),
            (KeyProfile::PqcCms, "smime-hybrid-mldsa65"),
        ] {
            let (detached, public) = signed(&content, profile, algorithm);
            let opaque = attach_content(&detached, &content).unwrap();
            let (out, signature) = split_attached(&opaque).unwrap();
            assert!(out == content, "{algorithm} {len}");
            assert!(signature == detached, "{algorithm} {len}");
            let v = CmsSmime::new().verify(&out, &signature, &public).unwrap();
            assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
        }
    }
}

#[test]
fn only_a_detached_signature_is_accepted() {
    let (detached, _) = signed(b"hi", KeyProfile::Classical, ALG_ED25519);
    let opaque = attach_content(&detached, b"hi").unwrap();
    // Bytes after the signature are dropped, as `split_attached` does.
    let mut trailing = detached.clone();
    trailing.push(0);
    assert!(attach_content(&trailing, b"hi").unwrap() == opaque);
    for (name, input) in [
        ("already has content", &opaque[..]),
        ("cut short", &detached[..detached.len() - 1]),
        ("not CMS", b"hello"),
        ("empty", b""),
    ] {
        assert!(
            matches!(
                attach_content(input, b"other"),
                Err(SmimeError::MalformedMessage)
            ),
            "{name}"
        );
    }
}
