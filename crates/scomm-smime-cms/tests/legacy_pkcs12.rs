//! Audit S9: PKCS#12 files from older Windows and Outlook exports protect the
//! certificate bag with RC2-40 (`pbeWithSHA1And40BitRC2-CBC`). The fixture
//! was made with `openssl pkcs12 -export -legacy`, password `legacy`.

use scomm_smime_cms::import;

#[test]
fn rc2_40_pkcs12_imports_its_key_and_certificate() {
    let p12 = include_bytes!("fixtures/legacy-pkcs12/rc2-40.p12").to_vec();
    let out = import(&[p12], "legacy").expect("legacy PKCS#12 import");
    assert_eq!(out.certificates.len(), 1);
    let cert = &out.certificates[0];
    assert!(cert.pkcs8_b64.is_some(), "the key matches the certificate");
    assert!(cert.cert_pem.contains("BEGIN CERTIFICATE"));
}

#[test]
fn rc2_40_pkcs12_with_a_wrong_password_fails() {
    let p12 = include_bytes!("fixtures/legacy-pkcs12/rc2-40.p12").to_vec();
    assert!(import(&[p12], "wrong").is_err());
}
