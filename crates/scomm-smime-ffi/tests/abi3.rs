//! The C ABI: verdict JSON, certificate info, trust roots, certificate
//! check, public envelopes and import.

use std::ptr;

use scomm_smime::*;
use scomm_smime_cms::CmsSmime;
use scomm_smime_core::{GenerateKeyOptions, KeyProfile, SignOptions, SmimeProvider};
use serde_json::Value;

/// Calls `f(out, out_len)` and returns (code, bytes) with the buffer freed.
fn take(f: impl FnOnce(*mut *mut u8, *mut usize) -> i32) -> (i32, Vec<u8>) {
    let mut out = ptr::null_mut();
    let mut len = 0usize;
    let code = f(&mut out, &mut len);
    let bytes = if out.is_null() {
        Vec::new()
    } else {
        let v = unsafe { std::slice::from_raw_parts(out, len) }.to_vec();
        unsafe { scomm_smime_buffer_free(out, len) };
        v
    };
    (code, bytes)
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

/// A generated post-quantum key: Ed25519 and ML-DSA signing entries.
fn pqc_key() -> (Vec<u8>, Vec<u8>) {
    let key = CmsSmime::new()
        .generate_key(&GenerateKeyOptions {
            userid: "Dana <dana@example.com>".into(),
            passphrase: None,
            profile: KeyProfile::PqcCms,
            validity_years: None,
            sign: true,
            encrypt: true,
        })
        .unwrap();
    (key.public, key.secret)
}

fn sign(secret: &[u8], algorithm: &'static str) -> Vec<u8> {
    let options = SignOptions {
        detached: true,
        algorithm,
    };
    CmsSmime::new().sign(DATA, secret, None, &options).unwrap()
}

const DATA: &[u8] = b"abi 3 data";

#[test]
fn every_symbol_is_linked() {
    assert_eq!(scomm_smime_abi_version(), 25);
    assert_ne!(link_anchor(), 0);
}

#[test]
fn sign_detached_then_verify_detached() {
    let (public, secret) = pqc_key();
    let sig = sign(&secret, "smime-ed25519");
    let sender = b"dana@example.com";
    let (code, verdict) = take(|o, l| unsafe {
        scomm_smime_verify_detached(
            DATA.as_ptr(),
            DATA.len(),
            sig.as_ptr(),
            sig.len(),
            public.as_ptr(),
            public.len(),
            sender.as_ptr(),
            sender.len(),
            o,
            l,
        )
    });
    assert_eq!(code, 0);
    let v = json(&verdict);
    assert_eq!(v["validity"], "valid");
    // Ed25519 is S1 once the Release 2 switch is on, S0 before.
    let s1 = scomm_smime_cms::RELEASE_2_WRITERS;
    assert_eq!(v["format"], if s1 { "s1" } else { "s0" });
    // S1 carries its self-signed certificate; S0 carries none.
    assert_eq!(v["chain"], if s1 { "untrusted-root" } else { "no-chain" });
    assert_eq!(v["revocation"], "not-checked");
    assert_eq!(v["signer_fingerprint"].as_str().unwrap().len(), 64);

    let (mut details_ptr, mut details_len) = (ptr::null_mut(), 0);
    let (code, new_verdict) = take(|o, l| unsafe {
        scomm_smime_verify_detached_with_details_v1(
            DATA.as_ptr(),
            DATA.len(),
            sig.as_ptr(),
            sig.len(),
            public.as_ptr(),
            public.len(),
            sender.as_ptr(),
            sender.len(),
            o,
            l,
            &mut details_ptr,
            &mut details_len,
        )
    });
    assert_eq!(code, 0);
    // ABI 17 adds the signer fields; the rest is the plain verdict.
    let mut extended = json(&new_verdict);
    let fields = extended.as_object_mut().unwrap();
    assert_eq!(fields.remove("chain_detail").unwrap(), if s1 { serde_json::json!("self_signed") } else { serde_json::Value::Null });
    assert!(fields.remove("signing_time").is_some());
    assert!(fields.remove("smime_capabilities").unwrap().is_array());
    let signers = fields.remove("signers").unwrap();
    assert_eq!(signers.as_array().unwrap().len(), 1);
    assert_eq!(signers[0]["validity"], "valid");
    assert_eq!(signers[0]["emails"][0], "dana@example.com");
    assert_eq!(extended, v);
    assert!(!details_ptr.is_null());
    let details = unsafe {
        let result = json(std::slice::from_raw_parts(details_ptr, details_len));
        scomm_smime_buffer_free(details_ptr, details_len);
        result
    };
    assert_eq!(details["source"], "native_operation");
    assert_eq!(
        details["evidence"]["signatureValidity"]["state"],
        "verified"
    );
    assert!(details["evidence"].get("signer_cert_pem").is_none());
    if s1 {
        assert_eq!(
            details["evidence"]["signatureAlgorithm"]["value"]["id"],
            "1.3.101.112"
        );
    }

    // Without a key and sender: S1 is checked against the certificate it
    // carries; S0 cannot be checked, and nothing fails.
    let (code, verdict) = take(|o, l| unsafe {
        scomm_smime_verify_detached(
            DATA.as_ptr(),
            DATA.len(),
            sig.as_ptr(),
            sig.len(),
            ptr::null(),
            0,
            ptr::null(),
            0,
            o,
            l,
        )
    });
    assert_eq!(code, 0);
    let want = if s1 { "valid" } else { "unknown-signer" };
    assert_eq!(json(&verdict)["validity"], want);

    let bad = b"nonsense";
    let (code, verdict) = take(|o, l| unsafe {
        scomm_smime_verify_detached(
            DATA.as_ptr(),
            DATA.len(),
            bad.as_ptr(),
            bad.len(),
            ptr::null(),
            0,
            ptr::null(),
            0,
            o,
            l,
        )
    });
    assert_eq!(code, 0);
    assert_eq!(json(&verdict)["validity"], "malformed");
}

#[test]
fn cert_info_roots_check_and_migration() {
    let (public, _) = pqc_key();
    let pub_json = json(&public);
    let cert = pub_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|e| e["cert_pem"].as_str().filter(|s| !s.is_empty()))
        .unwrap()
        .to_string();

    let (code, info) =
        take(|o, l| unsafe { scomm_smime_cert_info(cert.as_ptr(), cert.len(), o, l) });
    assert_eq!(code, 0);
    let info = json(&info);
    assert_eq!(info["email_address"], "dana@example.com");
    assert_eq!(info["is_self_signed"], true);

    let email = b"dana@example.com";
    let (code, check) = take(|o, l| unsafe {
        scomm_smime_check_certificate(
            cert.as_ptr(),
            cert.len(),
            email.as_ptr(),
            email.len(),
            0,
            o,
            l,
        )
    });
    assert_eq!(code, 0);
    assert_eq!(
        json(&check),
        serde_json::json!({
            "chain": "untrusted-root",
            "trust_source": null,
            "org_anchor_id": null,
            "email_match": true,
            "revocation": "not-checked",
            "revocation_details": null,
            "issuer_cert_pem": null,
        })
    );
    let (code, _) = take(|o, l| unsafe {
        scomm_smime_check_certificate(cert.as_ptr(), cert.len(), ptr::null(), 0, 7, o, l)
    });
    assert_ne!(code, 0, "unknown purpose");

    // Its own certificate as a root: loading reports one.
    let mut count = 0usize;
    assert_eq!(
        unsafe { scomm_smime_set_trust_roots(cert.as_ptr(), cert.len(), &mut count) },
        0
    );
    assert_eq!(count, 1);
    assert_eq!(
        unsafe { scomm_smime_set_trust_roots(ptr::null(), 0, &mut count) },
        0
    );
    assert_eq!(count, 0);
}

#[test]
fn a_public_envelope_is_described() {
    let (public, _) = pqc_key();
    let mut recipients = (1u32).to_be_bytes().to_vec();
    recipients.extend_from_slice(&(public.len() as u32).to_be_bytes());
    recipients.extend_from_slice(&public);
    let (code, cms) = take(|o, l| unsafe {
        scomm_smime_encrypt(
            DATA.as_ptr(),
            DATA.len(),
            recipients.as_ptr(),
            recipients.len(),
            0,
            o,
            l,
        )
    });
    assert_eq!(code, 0);
    let (inspected, report) = take(|out, len| unsafe {
        scomm_smime_inspect_public_envelope_v1(cms.as_ptr(), cms.len(), 1, 1, out, len)
    });
    assert_eq!(inspected, 0);
    let report = json(&report);
    let f1 = scomm_smime_cms::RELEASE_2_WRITERS;
    assert_eq!(report["source"], "public_inspection");
    assert_eq!(report["state"], "complete");
    assert_eq!(report["evidence"]["contentCipher"]["state"], "declared");
    assert!(report["evidence"].get("integrity").is_none());
    if f1 {
        assert_eq!(
            report["evidence"]["contentCipher"]["value"]["id"],
            "2.16.840.1.101.3.4.1.46"
        );
    }
    let large = vec![0u8; 16 * 1024 + 1];
    let (_, limited) = take(|out, len| unsafe {
        scomm_smime_inspect_public_envelope_v1(large.as_ptr(), large.len(), 1, 1, out, len)
    });
    assert_eq!(json(&limited)["limit"], "input_bytes");
    let (_, truncated) = take(|out, len| unsafe {
        scomm_smime_inspect_public_envelope_v1(cms.as_ptr(), cms.len() - 1, 1, 1, out, len)
    });
    assert_eq!(json(&truncated)["state"], "malformed");
}

#[test]
fn the_plaintext_limit_is_the_engine_limit() {
    assert_eq!(
        scomm_smime_max_plaintext_len(),
        scomm_smime_cms::MAX_PLAINTEXT_LEN
    );
}

fn files_buffer(files: &[&[u8]]) -> Vec<u8> {
    let mut out = (files.len() as u32).to_be_bytes().to_vec();
    for f in files {
        out.extend((f.len() as u32).to_be_bytes());
        out.extend(*f);
    }
    out
}

/// ABI 6: `scomm_smime_import` returns the certificates as JSON and the
/// password errors as their own codes.
#[test]
fn import_reads_files_and_reports_password_errors() {
    let (public, _) = pqc_key();
    let bundle = json(&public);
    let pem = bundle["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|e| e["cert_pem"].as_str().filter(|p| !p.is_empty()))
        .unwrap()
        .to_string();
    let files = files_buffer(&[pem.as_bytes()]);
    let (code, out) = take(|o, l| unsafe {
        scomm_smime_import(files.as_ptr(), files.len(), ptr::null(), 0, o, l)
    });
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(v["certificates"].as_array().unwrap().len(), 1);
    assert_eq!(v["unmatched_keys"], 0);
    assert_eq!(v["certificates"][0]["has_private_key"], false);

    // An encrypted PKCS#8 key with no password: code 12; wrong one: 13.
    let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let enc = key
        .private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_128_cbc(), b"pw")
        .unwrap();
    let files = files_buffer(&[pem.as_bytes(), &enc]);
    let (code, _) = take(|o, l| unsafe {
        scomm_smime_import(files.as_ptr(), files.len(), ptr::null(), 0, o, l)
    });
    assert_eq!(code, 12);
    let (code, _) = take(|o, l| unsafe {
        scomm_smime_import(files.as_ptr(), files.len(), b"no".as_ptr(), 2, o, l)
    });
    assert_eq!(code, 13);

    // A private key in the file is reported, and stays in the engine.
    let mut b = openssl::x509::X509::builder().unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap()).unwrap();
    b.sign(&key, openssl::hash::MessageDigest::sha256()).unwrap();
    let files = files_buffer(&[&b.build().to_pem().unwrap(), &enc]);
    let (code, out) = take(|o, l| unsafe {
        scomm_smime_import(files.as_ptr(), files.len(), b"pw".as_ptr(), 2, o, l)
    });
    assert_eq!(code, 0);
    let certificate = &json(&out)["certificates"][0];
    assert_eq!(certificate["has_private_key"], true);
    assert!(certificate.get("pkcs8_b64").is_none());
}

/// ABI 16 (audit S3): the hybrid name signs with a classical and an
/// ML-DSA-65 SignerInfo, and the verdict names the post-quantum signer.
#[test]
fn hybrid_signature_through_the_abi() {
    let (public, secret) = pqc_key();
    let sig = sign(&secret, "smime-hybrid-mldsa65");
    let sender = b"dana@example.com";
    let (code, verdict) = take(|o, l| unsafe {
        scomm_smime_verify_detached(
            DATA.as_ptr(),
            DATA.len(),
            sig.as_ptr(),
            sig.len(),
            public.as_ptr(),
            public.len(),
            sender.as_ptr(),
            sender.len(),
            o,
            l,
        )
    });
    assert_eq!(code, 0);
    let v = json(&verdict);
    assert_eq!(v["validity"], "valid");
    assert_eq!(v["email_match"], true);
    assert!(v["pq_signer_cert_pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
}

/// ABI 18: a store that does not exist is "key unavailable" (16) on
/// Windows and "unsupported" (5) elsewhere; nothing is created.
#[test]
fn winstore_list_of_a_missing_store() {
    let store = b"ScommNoSuchStore-abi17";
    let (mut out, mut len) = (ptr::null_mut(), 0usize);
    let code = unsafe { scomm_smime_winstore_list_v1(store.as_ptr(), store.len(), &mut out, &mut len) };
    assert_eq!(code, if cfg!(windows) { 16 } else { 5 });
    assert!(out.is_null());
}

/// ABI 18: malformed requests are invalid arguments, not crashes.
#[test]
fn winstore_sign_rejects_a_bad_request() {
    let request = b"{not json";
    let (mut out, mut len, mut mic, mut mlen) = (ptr::null_mut(), 0usize, ptr::null_mut(), 0usize);
    let code = unsafe {
        scomm_smime_winstore_sign_v1(
            DATA.as_ptr(),
            DATA.len(),
            request.as_ptr(),
            request.len(),
            &mut out,
            &mut len,
            &mut mic,
            &mut mlen,
        )
    };
    assert_eq!(code, 1);
}

/// ABI 19: Keychain calls are "unsupported" (5) off macOS, and the Windows
/// store calls are "unsupported" on macOS.
#[test]
fn keychain_calls_answer_on_macos_only() {
    let (mut out, mut len) = (ptr::null_mut(), 0usize);
    let path = b"/nonexistent/scomm-abi19.keychain-db";
    let code = unsafe { scomm_smime_keychain_list_v1(path.as_ptr(), path.len(), &mut out, &mut len) };
    // A keychain file that does not exist is "key unavailable" (16).
    assert_eq!(code, if cfg!(target_os = "macos") { 16 } else { 5 });
    assert!(out.is_null());
    if cfg!(target_os = "macos") {
        let store = b"My";
        let code = unsafe { scomm_smime_winstore_list_v1(store.as_ptr(), store.len(), &mut out, &mut len) };
        assert_eq!(code, 5);
    } else {
        assert_eq!(unsafe { scomm_smime_keychain_changed_v1(path.as_ptr(), path.len()) }, 0);
    }
}

/// ABI 20: managed identities exist on iOS only; clearing them there is
/// allowed with null.
#[test]
fn managed_identities_are_ios_only() {
    let code = unsafe { scomm_smime_keychain_set_managed_v1(ptr::null()) };
    assert_eq!(code, if cfg!(target_os = "ios") { 0 } else { 5 });
}

/// ABI 21: PKCS #11 calls answer on Linux only; a store this backend does
/// not know is "key unavailable" (16) there. Without `test-stores` a named
/// store is refused first as an invalid argument (1).
#[test]
fn pkcs11_calls_answer_on_linux_only() {
    let linux = if cfg!(feature = "test-stores") { 16 } else { 1 };
    let (mut out, mut len) = (ptr::null_mut(), 0usize);
    let store = b"nowhere:abi21";
    let code = unsafe { scomm_smime_pkcs11_list_v1(store.as_ptr(), store.len(), &mut out, &mut len) };
    assert_eq!(code, if cfg!(target_os = "linux") { linux } else { 5 });
    assert!(out.is_null());
    let cert = "ab".repeat(32);
    let code = unsafe {
        scomm_smime_pkcs11_logout_v1(store.as_ptr(), store.len(), cert.as_ptr(), cert.len())
    };
    assert_eq!(code, if cfg!(target_os = "linux") { linux } else { 5 });
}

/// ABI 22: an external key's first pass asks for its signature; bad input
/// is refused before any work.
#[test]
fn extkey_first_pass_asks_for_the_signature() {
    use openssl::ec::{EcGroup, EcKey};
    use openssl::pkey::PKey;
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap())
            .unwrap(),
    )
    .unwrap();
    let mut b = openssl::x509::X509::builder().unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap()).unwrap();
    b.sign(&key, openssl::hash::MessageDigest::sha256()).unwrap();
    let der = b.build().to_der().unwrap();
    let data = b"hello";
    let (mut out, mut len) = (ptr::null_mut(), 0usize);
    let code = unsafe {
        scomm_smime_extkey_sign_v1(
            der.as_ptr(),
            der.len(),
            data.as_ptr(),
            data.len(),
            1_800_000_000,
            ptr::null(),
            0,
            &mut out,
            &mut len,
        )
    };
    assert_eq!(code, 0);
    let json: serde_json::Value =
        serde_json::from_slice(unsafe { std::slice::from_raw_parts(out, len) }).unwrap();
    unsafe { scomm_smime_buffer_free(out, len) };
    assert_eq!(json["done"], false);
    assert_eq!(json["requests"][0]["op"], "sign-ecdsa");

    // A certificate naming no address is not an e-mail identity.
    let storage = b"Android";
    let code = unsafe {
        scomm_smime_extkey_describe_v1(
            der.as_ptr(),
            der.len(),
            storage.as_ptr(),
            storage.len(),
            &mut out,
            &mut len,
        )
    };
    assert_eq!(code, 0);
    assert_eq!(unsafe { std::slice::from_raw_parts(out, len) }, b"null");
    unsafe { scomm_smime_buffer_free(out, len) };

    let bad = b"not json";
    let code = unsafe {
        scomm_smime_extkey_decrypt_v1(
            der.as_ptr(),
            der.len(),
            data.as_ptr(),
            data.len(),
            bad.as_ptr(),
            bad.len(),
            &mut out,
            &mut len,
        )
    };
    assert_ne!(code, 0);
}

/// ABI 23: the new entry points refuse bad input before any work, and the
/// PKCS #11 calls answer unsupported off Linux.
#[test]
fn abi23_inputs_are_checked() {
    let (mut out, mut len) = (ptr::null_mut(), 0usize);
    let (mut out2, mut len2) = (ptr::null_mut(), 0usize);
    let request = br#"{"store":"","cert":"abab","interactive":false}"#;
    let data = b"hello";

    // An unknown PIN mode.
    let code = unsafe {
        scomm_smime_pkcs11_sign_v2(
            data.as_ptr(), data.len(), request.as_ptr(), request.len(),
            ptr::null(), 0, 7, &mut out, &mut len, &mut out2, &mut len2,
        )
    };
    assert_eq!(code, 1);
    assert!(out.is_null() && out2.is_null());
    // Mode 1 without PIN bytes.
    let code = unsafe {
        scomm_smime_pkcs11_decrypt_v2(
            data.as_ptr(), data.len(), request.as_ptr(), request.len(),
            ptr::null(), 0, 1, &mut out, &mut len, &mut out2, &mut len2,
        )
    };
    assert_eq!(code, 1);

    // Binary answers cut short, or naming an unknown operation.
    let cert = b"not a certificate";
    for answers in [&[3u8, 0, 0][..], &[9u8, 0, 0, 0, 1, 7, 0, 0, 0, 0][..]] {
        let code = unsafe {
            scomm_smime_extkey_decrypt_v2(
                cert.as_ptr(), cert.len(), data.as_ptr(), data.len(),
                answers.as_ptr(), answers.len(), &mut out, &mut len, &mut out2, &mut len2,
            )
        };
        assert_eq!(code, 1, "{answers:?}");
        assert!(out.is_null() && out2.is_null());
    }

    let (code, bytes) = take(|o, l| unsafe {
        let e = b"nobody-abi23@example.invalid";
        scomm_smime_os_public_certificates_v1(e.as_ptr(), e.len(), o, l)
    });
    if cfg!(windows) {
        assert_eq!(code, 0);
        assert_eq!(json(&bytes), serde_json::json!([]));
    } else {
        assert_eq!(code, 5);
    }
    let (code, _) = take(|o, l| unsafe {
        let e = b"not an address";
        scomm_smime_os_public_certificates_v1(e.as_ptr(), e.len(), o, l)
    });
    assert_eq!(code, if cfg!(windows) { 1 } else { 5 });
}
