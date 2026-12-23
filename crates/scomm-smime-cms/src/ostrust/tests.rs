use std::fs;
use std::path::PathBuf;

use openssl::stack::Stack;

use super::lists::{Lists, Sources};
use super::*;
use crate::trust::tests::{issue, Leaf};

fn stack(certs: &[&X509]) -> Stack<X509> {
    let mut out = Stack::new().unwrap();
    certs.iter().for_each(|c| out.push((*c).clone()).unwrap());
    out
}

/// The lists Android and Linux keep: trusted, added on the device, removed.
#[test]
fn lists_say_trusted_added_refused_or_nothing() {
    let days = (-1, 100);
    let ca = |name| issue(name, None, true, None, days);
    let (shipped, added, removed, other) = (ca("shipped"), ca("added"), ca("removed"), ca("other"));
    let folder = std::env::temp_dir().join(format!("scomm-ostrust-{}", std::process::id()));
    let put = |name: &str, bytes: Vec<u8>| -> PathBuf {
        let dir = folder.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ca.0"), bytes).unwrap();
        dir
    };
    let both = [shipped.cert.to_pem().unwrap(), removed.cert.to_pem().unwrap()].concat();
    let sources = Sources {
        trusted: vec![put("trusted", both), folder.join("missing")],
        added: vec![put("added", added.cert.to_der().unwrap())],
        refused: vec![put("removed", removed.cert.to_pem().unwrap())],
    };
    let lists = Lists::load(&sources).unwrap();
    fs::remove_dir_all(&folder).unwrap();
    let judge = |ca, kind, purpose| {
        let leaf = issue("bob@example.com", Some(ca), false, Some(kind), days);
        lists.verdict(&leaf.cert, &stack(&[]), purpose)
    };
    let sign = |ca| judge(ca, Leaf::Sign, CertPurpose::SmimeSign);
    match sign(&shipped) {
        OsVerdict::Trusted { added_by_user, issuer, .. } => {
            assert!(!added_by_user);
            assert_eq!(issuer.unwrap().to_der().unwrap(), shipped.cert.to_der().unwrap());
        }
        _ => panic!("a shipped CA is trusted"),
    }
    assert!(matches!(sign(&added), OsVerdict::Trusted { added_by_user: true, .. }));
    assert!(matches!(
        sign(&removed),
        OsVerdict::Refused(ChainStatus::RefusedBySystem)
    ));
    assert!(matches!(sign(&other), OsVerdict::Unknown));
    assert!(matches!(
        judge(&shipped, Leaf::ServerOnly, CertPurpose::SmimeSign),
        OsVerdict::Refused(ChainStatus::WrongPurpose)
    ));
    assert!(Lists::load(&Sources::default()).is_none(), "no list, no word");
}

#[test]
fn the_system_does_not_know_a_new_ca() {
    let ca = issue("nobody", None, true, None, (-1, 100));
    let leaf = issue("bob@example.com", Some(&ca), false, Some(Leaf::Sign), (-1, 100));
    let asked = |cert, helpers: &[&X509]| verdict(cert, &stack(helpers), CertPurpose::SmimeSign, 0);
    assert!(matches!(asked(&leaf.cert, &[&ca.cert]), OsVerdict::Unknown));
    assert!(matches!(asked(&leaf.cert, &[]), OsVerdict::Unknown), "CA not sent");
    assert!(matches!(asked(&ca.cert, &[]), OsVerdict::Unknown), "self-signed");
    // What else is wrong with it is not for the system to say either.
    let server = issue("bob@example.com", Some(&ca), false, Some(Leaf::ServerOnly), (-1, 100));
    assert!(matches!(asked(&server.cert, &[&ca.cert]), OsVerdict::Unknown));
}

/// macOS trusts CAs of the list it ships for command-line tools, and none of
/// them counts as added by the user.
#[cfg(target_os = "macos")]
#[test]
fn macos_knows_its_own_cas() {
    let certs = X509::stack_from_pem(&fs::read("/etc/ssl/cert.pem").unwrap()).unwrap();
    let trusted = certs
        .iter()
        .filter(|c| match verdict(c, &stack(&[]), CertPurpose::SmimeSign, 0) {
            OsVerdict::Trusted { added_by_user, .. } => {
                assert!(!added_by_user);
                true
            }
            _ => false,
        })
        .count();
    println!("{trusted} of {} CAs are trusted for e-mail", certs.len());
    assert!(trusted > 0);
}

/// The CAs of this Windows are ones it trusts, and none of its own counts
/// as added by the user.
#[cfg(windows)]
#[test]
fn windows_knows_its_own_cas() {
    use windows_sys::Win32::Security::Cryptography as wc;
    let mut certs = Vec::new();
    unsafe {
        let name: Vec<u16> = "AuthRoot\0".encode_utf16().collect();
        let store = wc::CertOpenSystemStoreW(0, name.as_ptr());
        assert!(!store.is_null());
        let mut c = std::ptr::null_mut();
        loop {
            c = wc::CertEnumCertificatesInStore(store, c);
            if c.is_null() {
                break;
            }
            let der = std::slice::from_raw_parts((*c).pbCertEncoded, (*c).cbCertEncoded as usize);
            certs.extend(X509::from_der(der));
        }
        wc::CertCloseStore(store, 0);
    }
    let now = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
    certs.retain(|c| c.not_after() > now);
    let trusted = certs
        .iter()
        .filter(|c| match verdict(c, &stack(&[]), CertPurpose::SmimeSign, 0) {
            OsVerdict::Trusted { added_by_user, .. } => {
                assert!(!added_by_user);
                true
            }
            _ => false,
        })
        .count();
    println!("{trusted} of {} CAs are trusted for e-mail", certs.len());
    assert!(certs.is_empty() || trusted > 0);
}
