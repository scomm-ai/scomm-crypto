//! Path B (task 3.3): roots passed at startup, S/MIME sign and encrypt
//! purposes, validity window and e-mail match, through a test CA.

use foreign_types::ForeignType;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Name, X509};

use super::*;
use crate::bundle::{b64_encode, KeyEntry};
use crate::cms_envelop::verify_detached;
use crate::signed::{sign, SignAlg};

pub(crate) struct Issued {
    pub cert: X509,
    key: PKey<Private>,
}

pub(crate) enum Leaf {
    Sign,
    Encrypt,
    ServerOnly,
}

fn key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn name(cn: &str) -> openssl::x509::X509Name {
    let mut n = X509Name::builder().unwrap();
    n.append_entry_by_text("CN", cn).unwrap();
    n.build()
}

/// A certificate for `cn`, signed by `issuer` (self-signed when `None`).
/// `days` is the validity window relative to now.
pub(crate) fn issue(
    cn: &str,
    issuer: Option<&Issued>,
    ca: bool,
    leaf: Option<Leaf>,
    days: (i64, i64),
) -> Issued {
    let key = key();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name(cn)).unwrap();
    b.set_issuer_name(issuer.map_or(&name(cn), |i| i.cert.subject_name()))
        .unwrap();
    b.set_pubkey(&key).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    b.set_not_before(&Asn1Time::from_unix(now + days.0 * 86_400).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(now + days.1 * 86_400).unwrap())
        .unwrap();
    if ca {
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    }
    if let Some(kind) = leaf {
        let san = SubjectAlternativeName::new()
            .email(cn)
            .build(&b.x509v3_context(issuer.map(|i| i.cert.as_ref()), None))
            .unwrap();
        b.append_extension(san).unwrap();
        let (ku, eku) = match kind {
            Leaf::Sign => (
                KeyUsage::new().critical().digital_signature().build(),
                ExtendedKeyUsage::new().email_protection().build(),
            ),
            Leaf::Encrypt => (
                KeyUsage::new().critical().key_encipherment().build(),
                ExtendedKeyUsage::new().email_protection().build(),
            ),
            Leaf::ServerOnly => (
                KeyUsage::new().critical().digital_signature().build(),
                ExtendedKeyUsage::new().server_auth().build(),
            ),
        };
        b.append_extension(ku.unwrap()).unwrap();
        b.append_extension(eku.unwrap()).unwrap();
    }
    b.sign(issuer.map_or(&key, |i| &i.key), MessageDigest::sha256())
        .unwrap();
    Issued {
        cert: b.build(),
        key,
    }
}

fn entry(leaf: &Issued) -> KeyEntry {
    KeyEntry {
        alg: ALG_RSA_PKCS1.into(),
        purpose: "signing".into(),
        cert_pem: String::from_utf8(leaf.cert.to_pem().unwrap()).unwrap(),
        spki_b64: String::new(),
        pkcs8_b64: Some(b64_encode(&leaf.key.private_key_to_pkcs8().unwrap())),
        legacy_key_ids: Vec::new(),
        alias_certs: Vec::new(),
        chain_pem: String::new(),
    }
}

fn pem(certs: &[&X509]) -> Vec<u8> {
    certs.iter().flat_map(|c| c.to_pem().unwrap()).collect()
}

const DATA: &[u8] = b"path b";

fn chain_of(leaf: &Issued, sender: &str) -> (ChainStatus, Option<bool>) {
    let sig = sign(DATA, &entry(leaf), SignAlg::RsaPkcs1).unwrap();
    let v = verify_detached(DATA, &sig, None, Some(sender)).unwrap();
    assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
    (v.chain, v.email_match)
}

/// One test, because the roots are process-wide state.
#[test]
fn path_b_judges_chain_purpose_validity_and_e_mail() {
    let root = issue("Test Root", None, true, None, (-10, 3650));
    let inter = issue("Test Intermediate", Some(&root), true, None, (-10, 3650));
    let good = issue(
        "bob@example.com",
        Some(&root),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    let expired = issue(
        "old@example.com",
        Some(&root),
        false,
        Some(Leaf::Sign),
        (-400, -1),
    );
    let future = issue(
        "new@example.com",
        Some(&root),
        false,
        Some(Leaf::Sign),
        (10, 365),
    );
    let server = issue(
        "web@example.com",
        Some(&root),
        false,
        Some(Leaf::ServerOnly),
        (-1, 365),
    );
    let enc = issue(
        "bob@example.com",
        Some(&root),
        false,
        Some(Leaf::Encrypt),
        (-1, 365),
    );
    let via_inter = issue(
        "carol@example.com",
        Some(&inter),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    let stranger_root = issue("Other Root", None, true, None, (-10, 3650));
    let stranger = issue(
        "eve@example.com",
        Some(&stranger_root),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );

    // Nothing loaded: nothing chains, but the window is still judged.
    clear_trust_roots();
    assert_eq!(
        chain_of(&good, "bob@example.com"),
        (ChainStatus::UntrustedRoot, Some(true))
    );
    assert_eq!(
        chain_of(&expired, "old@example.com").0,
        ChainStatus::Expired
    );

    assert_eq!(set_trust_roots(&pem(&[&root.cert])).unwrap(), 1);
    assert_eq!(
        chain_of(&good, "bob@example.com"),
        (ChainStatus::TrustedRoot, Some(true))
    );
    assert_eq!(
        chain_of(&good, "mallory@example.com"),
        (ChainStatus::TrustedRoot, Some(false))
    );
    assert_eq!(
        chain_of(&expired, "old@example.com").0,
        ChainStatus::Expired
    );
    assert_eq!(
        chain_of(&future, "new@example.com").0,
        ChainStatus::NotYetValid
    );
    assert_eq!(
        chain_of(&server, "web@example.com").0,
        ChainStatus::WrongPurpose
    );
    assert_eq!(
        chain_of(&stranger, "eve@example.com").0,
        ChainStatus::UntrustedRoot
    );
    // The signer certificate alone does not reach the root through an
    // intermediate the message does not carry.
    assert_eq!(
        chain_of(&via_inter, "carol@example.com").0,
        ChainStatus::UntrustedRoot
    );

    // Certificates the app holds: the chain may come with the PEM.
    let check =
        |certs: &[&X509], email, purpose| check_certificate(&pem(certs), email, purpose).unwrap();
    assert_eq!(
        check(
            &[&via_inter.cert, &inter.cert],
            Some("carol@example.com"),
            CertPurpose::SmimeSign
        ),
        CertCheck {
            trust_source: Some("built-in"),
            chain: ChainStatus::TrustedRoot,
            org_anchor_id: None,
            email_match: Some(true),
            revocation: Revocation::default(),
            issuer_cert_pem: Some(String::from_utf8(inter.cert.to_pem().unwrap()).unwrap()),
        }
    );
    assert_eq!(
        check(
            &[&enc.cert],
            Some("bob@example.com"),
            CertPurpose::SmimeEncrypt
        )
        .chain,
        ChainStatus::TrustedRoot
    );
    assert_eq!(
        check(&[&good.cert], None, CertPurpose::SmimeEncrypt),
        CertCheck {
            trust_source: None,
            chain: ChainStatus::WrongPurpose,
            org_anchor_id: None,
            email_match: None,
            revocation: Revocation::default(),
            issuer_cert_pem: None,
        }
    );
    assert_eq!(
        check(&[&enc.cert], None, CertPurpose::SmimeSign).chain,
        ChainStatus::WrongPurpose
    );

    // Bad input is refused and leaves the loaded roots alone.
    assert!(matches!(
        set_trust_roots(b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"),
        Err(SmimeError::InvalidArgument(_))
    ));
    assert_eq!(
        chain_of(&good, "bob@example.com").0,
        ChainStatus::TrustedRoot
    );
    // Empty input clears them.
    assert_eq!(set_trust_roots(b"").unwrap(), 0);
    assert_eq!(
        chain_of(&good, "bob@example.com").0,
        ChainStatus::UntrustedRoot
    );

    time_and_intermediates();
    org_anchors();
    clear_trust_roots();
    revocation();
    what_the_system_knows_about_revocation();
    clear_trust_roots();
}

/// Phase C (4.5, 4.6), inside the one test: roots and the intermediate
/// cache are process-wide.
fn time_and_intermediates() {
    clear_trust_roots();
    let root = issue("Time Root", None, true, None, (-1000, 3650));
    let inter = issue("Time Intermediate", Some(&root), true, None, (-1000, 3650));
    let leaf = issue(
        "dora@example.com",
        Some(&inter),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    let lapsed = issue(
        "erin@example.com",
        Some(&root),
        false,
        Some(Leaf::Sign),
        (-400, -100),
    );
    set_trust_roots(&pem(&[&root.cert])).unwrap();

    // The message carries only the signer; the cached intermediate fills
    // the gap, and a non-CA certificate is never cached.
    assert_eq!(chain_of(&leaf, "dora@example.com").0, ChainStatus::UntrustedRoot);
    assert_eq!(add_intermediates(&pem(&[&lapsed.cert])).unwrap(), 0);
    assert_eq!(add_intermediates(&pem(&[&inter.cert, &inter.cert])).unwrap(), 1);
    assert_eq!(chain_of(&leaf, "dora@example.com").0, ChainStatus::TrustedRoot);

    // Judged at a time inside its validity, an expired certificate chains,
    // and the verdict says it has since expired.
    let sig = sign(DATA, &entry(&lapsed), SignAlg::RsaPkcs1).unwrap();
    let now = verify_detached(DATA, &sig, None, Some("erin@example.com")).unwrap();
    assert_eq!(now.chain, ChainStatus::Expired);
    assert!(now.certificate_expired_now);
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 200 * 86_400;
    let then = with_verify_time(Some(at), || {
        verify_detached(DATA, &sig, None, Some("erin@example.com")).unwrap()
    });
    assert_eq!(then.chain, ChainStatus::TrustedRoot);
    assert!(then.certificate_expired_now);
    clear_trust_roots();
}

/// Phase B (3.8), run inside the one test above: the anchors are
/// process-wide too. No bundled roots are loaded here.
fn org_anchors() {
    let org = issue("Corp Root", None, true, None, (-10, 3650));
    let in_scope = issue(
        "alice@corp.example",
        Some(&org),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    let subdomain = issue(
        "bob@mail.corp.example",
        Some(&org),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    let out_of_scope = issue(
        "eve@other.example",
        Some(&org),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    let anchors = |list: &[(&str, &X509)]| {
        let json: Vec<_> = list
            .iter()
            .map(|(id, cert)| {
                serde_json::json!({
                    "id": id,
                    "cert_pem": String::from_utf8(cert.to_pem().unwrap()).unwrap(),
                    "scopes": ["corp.example"],
                })
            })
            .collect();
        set_org_anchors(serde_json::to_string(&json).unwrap().as_bytes())
    };
    let status = |leaf: &Issued| {
        let sig = sign(DATA, &entry(leaf), SignAlg::RsaPkcs1).unwrap();
        let v = verify_detached(DATA, &sig, None, None).unwrap();
        (v.chain, v.org_anchor_id)
    };

    assert_eq!(anchors(&[("corp", &org.cert)]).unwrap(), 1);
    let trusted = (ChainStatus::TrustedOrgAnchor, Some("corp".to_string()));
    assert_eq!(status(&in_scope), trusted);
    assert_eq!(status(&subdomain), trusted);
    assert_eq!(status(&out_of_scope), (ChainStatus::UntrustedRoot, None));
    assert_eq!(
        check_certificate(&pem(&[&in_scope.cert]), None, CertPurpose::SmimeSign)
            .unwrap()
            .org_anchor_id
            .as_deref(),
        Some("corp")
    );

    // A certificate that is not a CA is refused, and the list stays.
    assert!(matches!(
        anchors(&[("leaf", &in_scope.cert)]),
        Err(SmimeError::InvalidArgument(_))
    ));
    assert_eq!(status(&in_scope), trusted);
    // No scope at all is refused.
    assert!(matches!(
        set_org_anchors(
            serde_json::json!([{
                "id": "x",
                "cert_pem": String::from_utf8(org.cert.to_pem().unwrap()).unwrap(),
                "scopes": [],
            }])
            .to_string()
            .as_bytes()
        ),
        Err(SmimeError::InvalidArgument(_))
    ));

    // Removed: untrusted.
    assert_eq!(set_org_anchors(b"[]").unwrap(), 0);
    assert_eq!(status(&in_scope), (ChainStatus::UntrustedRoot, None));

    // Expired anchor: untrusted.
    let old = issue("Old Corp Root", None, true, None, (-400, -1));
    let under_old = issue(
        "carol@corp.example",
        Some(&old),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    assert_eq!(anchors(&[("old", &old.cert)]).unwrap(), 1);
    assert_eq!(status(&under_old), (ChainStatus::UntrustedRoot, None));

    // "Trust this organization": an untrusted chain names the top CA the
    // message carries, and that sub-CA can be anchored on its own.
    assert_eq!(set_org_anchors(b"[]").unwrap(), 0);
    let sub = issue("Corp Mail CA", Some(&org), true, None, (-10, 3650));
    let dave = issue(
        "dave@corp.example",
        Some(&sub),
        false,
        Some(Leaf::Sign),
        (-1, 365),
    );
    let mut with_chain = entry(&dave);
    with_chain.chain_pem = String::from_utf8(sub.cert.to_pem().unwrap()).unwrap();
    let signed = sign(DATA, &with_chain, SignAlg::RsaPkcs1).unwrap();
    let v = verify_detached(DATA, &signed, None, None).unwrap();
    assert_eq!(v.chain, ChainStatus::UntrustedRoot);
    assert_eq!(
        X509::from_pem(v.chain_top_ca_pem.expect("top CA").as_bytes())
            .unwrap()
            .to_der()
            .unwrap(),
        sub.cert.to_der().unwrap()
    );
    assert_eq!(anchors(&[("sub", &sub.cert)]).unwrap(), 1);
    let v = verify_detached(DATA, &signed, None, None).unwrap();
    assert_eq!(
        (v.chain, v.org_anchor_id, v.chain_top_ca_pem),
        (ChainStatus::TrustedOrgAnchor, Some("sub".into()), None)
    );
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn time(days: i64) -> Asn1Time {
    Asn1Time::from_unix(now() + days * 86_400).unwrap()
}

extern "C" {
    fn ASN1_ENUMERATED_new() -> *mut ffi::ASN1_ENUMERATED;
    fn ASN1_ENUMERATED_set(a: *mut ffi::ASN1_ENUMERATED, v: std::os::raw::c_long) -> i32;
    fn OCSP_basic_add1_status(
        rsp: *mut ffi::OCSP_BASICRESP,
        cid: *mut ffi::OCSP_CERTID,
        status: i32,
        reason: i32,
        revtime: *mut ffi::ASN1_TIME,
        thisupd: *mut ffi::ASN1_TIME,
        nextupd: *mut ffi::ASN1_TIME,
    ) -> *mut std::ffi::c_void;
    fn OCSP_basic_sign(
        brsp: *mut ffi::OCSP_BASICRESP,
        signer: *mut ffi::X509,
        key: *mut ffi::EVP_PKEY,
        dgst: *const ffi::EVP_MD,
        certs: *mut ffi::stack_st_X509,
        flags: std::os::raw::c_ulong,
    ) -> i32;
}

/// A CRL from `issuer` valid from `days.0` to `days.1` (relative to now),
/// listing `(certificate, revoked days ago, reason)`.
fn crl(issuer: &Issued, revoked: &[(&X509, i64, i64)], days: (i64, i64)) -> Vec<u8> {
    unsafe {
        let crl = ffi::X509_CRL_new();
        ffi::X509_CRL_set_version(crl, 1);
        ffi::X509_CRL_set_issuer_name(crl, issuer.cert.subject_name().as_ptr());
        ffi::X509_CRL_set1_lastUpdate(crl, time(days.0).as_ptr());
        ffi::X509_CRL_set1_nextUpdate(crl, time(days.1).as_ptr());
        for (cert, ago, reason) in revoked {
            let r = ffi::X509_REVOKED_new();
            ffi::X509_REVOKED_set_serialNumber(r, cert.serial_number().as_ptr());
            ffi::X509_REVOKED_set_revocationDate(r, time(-ago).as_ptr());
            let code = ASN1_ENUMERATED_new();
            ASN1_ENUMERATED_set(code, *reason as _);
            ffi::X509_REVOKED_add1_ext_i2d(r, ffi::NID_crl_reason, code.cast(), 0, 0);
            ffi::ASN1_ENUMERATED_free(code);
            ffi::X509_CRL_add0_revoked(crl, r);
        }
        ffi::X509_CRL_sort(crl);
        ffi::X509_CRL_sign(crl, issuer.key.as_ptr(), MessageDigest::sha256().as_ptr());
        let crl = openssl::x509::X509Crl::from_ptr(crl);
        crl.to_der().unwrap()
    }
}

/// An OCSP response signed by `signer` about `cert` (issued by `issuer`):
/// good, or revoked `ago` days back with `reason`.
fn ocsp(signer: &Issued, cert: &X509, issuer: &X509, revoked: Option<(i64, i32)>) -> Vec<u8> {
    use openssl::ocsp::{OcspBasicResponse, OcspCertId, OcspResponse, OcspResponseStatus};
    unsafe {
        let basic = ffi::OCSP_BASICRESP_new();
        let id = OcspCertId::from_cert(MessageDigest::sha1(), cert, issuer).unwrap();
        let (status, reason, at) = match revoked {
            Some((ago, reason)) => (1, reason, Some(time(-ago))),
            None => (0, -1, None),
        };
        OCSP_basic_add1_status(
            basic,
            id.as_ptr(),
            status,
            reason,
            at.as_ref().map_or(std::ptr::null_mut(), |t| t.as_ptr()),
            time(-1).as_ptr(),
            time(7).as_ptr(),
        );
        let none = Stack::<X509>::new().unwrap();
        OCSP_basic_sign(
            basic,
            signer.cert.as_ptr(),
            signer.key.as_ptr(),
            MessageDigest::sha256().as_ptr(),
            none.as_ptr(),
            0,
        );
        let basic = OcspBasicResponse::from_ptr(basic);
        OcspResponse::create(OcspResponseStatus::SUCCESSFUL, Some(&basic))
            .unwrap()
            .to_der()
            .unwrap()
    }
}

fn enc(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// `sig` with `crls` [1] holding `choices`, before signerInfos.
fn with_crls(sig: &[u8], choices: &[Vec<u8>]) -> Vec<u8> {
    use crate::revocation::tlv;
    let (_, info, _) = tlv(sig).unwrap();
    let (_, _, rest) = tlv(info).unwrap();
    let oid = &info[..info.len() - rest.len()];
    let (_, explicit, _) = tlv(rest).unwrap();
    let (_, mut signed_data, _) = tlv(explicit).unwrap();
    let mut fields = Vec::new();
    while !signed_data.is_empty() {
        let (_, _, rest) = tlv(signed_data).unwrap();
        fields.push(&signed_data[..signed_data.len() - rest.len()]);
        signed_data = rest;
    }
    let signer_infos = fields.pop().unwrap();
    let mut body: Vec<u8> = fields.concat();
    body.extend(enc(0xa1, &choices.concat()));
    body.extend_from_slice(signer_infos);
    let mut info = oid.to_vec();
    info.extend(enc(0xa0, &enc(0x30, &body)));
    enc(0x30, &info)
}

/// The OCSP response as an RFC 5940 OtherRevocationInfoFormat.
fn ocsp_choice(response: &[u8]) -> Vec<u8> {
    let mut body = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02];
    body.extend_from_slice(response);
    enc(0xa1, &body)
}

/// Phase D (5.1), inside the one test: roots and stored revocation data
/// are process-wide.
fn revocation() {
    use crate::revocation::{add_revocation, clear_revocation, ocsp_request};
    clear_trust_roots();
    clear_revocation();
    let root = issue("Rev Root", None, true, None, (-1000, 3650));
    let stranger = issue("Other Root", None, true, None, (-1000, 3650));
    let leaf = |cn: &str| issue(cn, Some(&root), false, Some(Leaf::Sign), (-100, 365));
    let (good, lost, moved, stapled) = (
        leaf("gus@example.com"),
        leaf("lou@example.com"),
        leaf("mo@example.com"),
        leaf("sam@example.com"),
    );
    set_trust_roots(&pem(&[&root.cert])).unwrap();
    // lou's key was compromised 10 days ago; mo moved on 10 days ago.
    let list = crl(&root, &[(&lost.cert, 10, 1), (&moved.cert, 10, 4)], (-1, 7));
    let verdict = |who: &Issued, sender: &str, choices: &[Vec<u8>], at: Option<i64>| {
        let sig = sign(DATA, &entry(who), SignAlg::RsaPkcs1).unwrap();
        let sig = if choices.is_empty() { sig } else { with_crls(&sig, choices) };
        with_verify_time(at, || verify_detached(DATA, &sig, None, Some(sender)).unwrap())
    };

    // Nothing carried or stored: not checked, but the issuer is named.
    let v = verdict(&lost, "lou@example.com", &[], None);
    assert_eq!(v.chain, ChainStatus::TrustedRoot);
    assert_eq!(v.revocation, Revocation::default());
    assert_eq!(
        v.issuer_cert_pem.as_deref(),
        Some(std::str::from_utf8(&root.cert.to_pem().unwrap()).unwrap())
    );

    // A CRL the message carries.
    let v = verdict(&lost, "lou@example.com", std::slice::from_ref(&list), None);
    assert_eq!(v.validity, SignatureValidity::CryptographicallyValid);
    assert_eq!(v.revocation.status, RevocationStatus::Revoked);
    assert_eq!(v.revocation.reason.as_deref(), Some("keyCompromise"));
    assert_eq!(v.revocation.source, Some(RevocationSource::Message));
    assert_eq!(v.revocation.kind, Some(RevocationKind::Crl));
    assert!(v.revocation.revoked_at.unwrap() < now() - 9 * 86_400);
    let v = verdict(&good, "gus@example.com", std::slice::from_ref(&list), None);
    assert_eq!(v.revocation.status, RevocationStatus::Good);

    // Signed before a revocation that was no compromise: still good then.
    let month_ago = Some(now() - 20 * 86_400);
    let v = verdict(&moved, "mo@example.com", std::slice::from_ref(&list), month_ago);
    assert_eq!(v.revocation.status, RevocationStatus::Good);
    let v = verdict(&lost, "lou@example.com", std::slice::from_ref(&list), month_ago);
    assert_eq!(v.revocation.status, RevocationStatus::Revoked);

    // Past its nextUpdate the CRL no longer counts.
    let later = Some(now() + 30 * 86_400);
    let v = verdict(&lost, "lou@example.com", std::slice::from_ref(&list), later);
    assert_eq!(v.revocation.status, RevocationStatus::NotChecked);

    // A CRL signed by another CA is ignored.
    let forged = crl(&stranger, &[(&good.cert, 1, 1)], (-1, 7));
    let v = verdict(&good, "gus@example.com", &[forged], None);
    assert_eq!(v.revocation.status, RevocationStatus::NotChecked);

    // OCSP responses carried in the message (RFC 5940).
    let revoked = ocsp(&root, &stapled.cert, &root.cert, Some((2, 1)));
    let v = verdict(&stapled, "sam@example.com", &[ocsp_choice(&revoked)], None);
    assert_eq!(v.revocation.status, RevocationStatus::Revoked);
    assert_eq!(v.revocation.kind, Some(RevocationKind::Ocsp));
    assert_eq!(v.revocation.reason.as_deref(), Some("keyCompromise"));
    let fine = ocsp(&root, &good.cert, &root.cert, None);
    let v = verdict(&good, "gus@example.com", &[ocsp_choice(&fine)], None);
    assert_eq!(v.revocation.status, RevocationStatus::Good);
    let forged = ocsp(&stranger, &stapled.cert, &root.cert, Some((2, 1)));
    let v = verdict(&stapled, "sam@example.com", &[ocsp_choice(&forged)], None);
    assert_eq!(v.revocation.status, RevocationStatus::NotChecked);

    // Imported data counts for later messages and certificate checks.
    let list_pem = pem::encode(&pem::Pem::new("X509 CRL", list.clone()));
    assert_eq!(add_revocation(list_pem.as_bytes(), RevocationSource::Imported).unwrap(), 1);
    assert_eq!(add_revocation(&list, RevocationSource::Imported).unwrap(), 1);
    assert_eq!(add_revocation(&revoked, RevocationSource::Fetched).unwrap(), 2);
    assert!(add_revocation(b"junk", RevocationSource::Imported).is_err());
    let v = verdict(&lost, "lou@example.com", &[], None);
    assert_eq!(v.revocation.status, RevocationStatus::Revoked);
    assert_eq!(v.revocation.source, Some(RevocationSource::Imported));
    let c = check_certificate(&pem(&[&stapled.cert]), None, CertPurpose::SmimeSign).unwrap();
    assert_eq!(c.revocation.status, RevocationStatus::Revoked);
    assert_eq!(c.revocation.source, Some(RevocationSource::Fetched));
    let c = check_certificate(&pem(&[&good.cert]), None, CertPurpose::SmimeSign).unwrap();
    assert_eq!(c.revocation.status, RevocationStatus::Good);

    // An untrusted chain is never checked.
    clear_trust_roots();
    let v = verdict(&lost, "lou@example.com", &[list], None);
    assert_eq!(v.revocation.status, RevocationStatus::NotChecked);
    assert_eq!(v.issuer_cert_pem, None);

    let request = ocsp_request(&pem(&[&good.cert]), &pem(&[&root.cert])).unwrap();
    assert_eq!(request[0], 0x30);
    clear_revocation();
}

/// A revocation wins over every "good"; an answer with a date wins over the
/// system's "good", which has none.
fn what_the_system_knows_about_revocation() {
    use RevocationStatus::*;
    let ca = issue("ca", None, true, None, (-10, 100));
    let leaf = issue("bob@example.com", Some(&ca), false, Some(Leaf::Sign), (-10, 100));
    let asked = |system, crl: Option<Vec<u8>>| {
        let judged = Judged {
            status: ChainStatus::TrustedRoot,
            org_anchor_id: None,
            issuer: Some(ca.cert.clone()),
            detail: None,
            source: Some("system"),
            system_revocation: system,
        };
        crate::revocation::clear_revocation();
        if let Some(crl) = crl {
            crate::add_revocation(&crl, RevocationSource::Imported).unwrap();
        }
        let r = judged.revocation(&leaf.cert, &[]);
        crate::revocation::clear_revocation();
        (r.status, r.source)
    };
    let good = || Some(crl(&ca, &[], (-1, 10)));
    let bad = || Some(crl(&ca, &[(&leaf.cert, 5, 1)], (-1, 10)));
    let (system, imported) = (Some(RevocationSource::System), Some(RevocationSource::Imported));
    assert_eq!(asked(NotChecked, None), (NotChecked, None));
    assert_eq!(asked(Good, None), (Good, system));
    assert_eq!(asked(Revoked, None), (Revoked, system));
    assert_eq!(asked(Good, good()), (Good, imported));
    assert_eq!(asked(Good, bad()), (Revoked, imported));
    assert_eq!(asked(Revoked, good()), (Revoked, system));
}

/// Mail ignores case, and the application always asks in lower case.
#[test]
fn e_mail_match_ignores_case() {
    let leaf = issue("John.Doe@Example.com", None, false, Some(Leaf::Sign), (-1, 365));
    for same in ["John.Doe@Example.com", "john.doe@example.com", "JOHN.DOE@EXAMPLE.COM"] {
        assert!(email_match(&leaf.cert, same), "{same}");
    }
    for other in ["jon.doe@example.com", "john.doe@example.co", "john.doe", "", "@example.com"] {
        assert!(!email_match(&leaf.cert, other), "{other}");
    }
}

/// An address in the subject alone does not count.
#[test]
fn e_mail_match_ignores_the_subject() {
    let key = key();
    let mut subject = X509Name::builder().unwrap();
    subject
        .append_entry_by_nid(openssl::nid::Nid::PKCS9_EMAILADDRESS, "bob@example.com")
        .unwrap();
    let mut b = X509::builder().unwrap();
    b.set_subject_name(&subject.build()).unwrap();
    b.set_pubkey(&key).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    assert!(!email_match(&b.build(), "bob@example.com"));
}
