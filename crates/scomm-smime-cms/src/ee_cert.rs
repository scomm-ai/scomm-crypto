//! D1: certificates for the user's own keys that look like normal end-entity
//! certificates, so Thunderbird/NSS and Outlook accept them. One builder for
//! every profile (Ed25519, X25519, ECDSA/ECDH, ML-DSA); the key never changes.

use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, PKey, PKeyRef, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use foreign_types::ForeignTypeRef;
use openssl::x509::{X509NameBuilder, X509Ref, X509};
use scomm_smime_core::*;

use crate::bundle::{b64_decode, KeyBundle, KeyEntry};
use crate::cert::{fingerprint_of, parse_email, validity_window};
use crate::reader::ossl_failed;

/// What the certified key is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Usage {
    /// digitalSignature and nonRepudiation.
    Signing,
    /// keyAgreement (ECDH, X25519; RFC 8410).
    KeyAgreement,
}

/// `notBefore`/`notAfter` for a new certificate.
pub(crate) fn new_validity(years: Option<u32>) -> Result<(Asn1Time, Asn1Time)> {
    let (start, end) = validity_window(years);
    let parse = |s: &str| {
        Asn1Time::from_str_x509(s).map_err(|_| SmimeError::Internal("validity".into()))
    };
    Ok((parse(&start)?, parse(&end)?))
}

/// The validity of [cert], for a reissue that keeps it.
fn validity_of(cert: &X509Ref) -> Result<(Asn1Time, Asn1Time)> {
    let copy = |t: &Asn1TimeRef| {
        // Asn1Time has no clone. Copy its UTCTime/GeneralizedTime text, not
        // a Unix time: time_t is 32 bits on some targets and the validity can
        // reach past 2038.
        let text = unsafe { openssl::asn1::Asn1StringRef::from_ptr(t.as_ptr().cast()) };
        let text = std::str::from_utf8(text.as_slice())
            .map_err(|_| SmimeError::Internal("time".into()))?;
        Asn1Time::from_str(text).map_err(|_| ossl_failed(SmimeError::Internal("time".into())))
    };
    Ok((copy(cert.not_before())?, copy(cert.not_after())?))
}

/// A certificate for [subject_key] with the D1 extensions:
/// - a random 159-bit serial;
/// - basicConstraints CA:FALSE (critical);
/// - keyUsage (critical) for [usage];
/// - extKeyUsage emailProtection;
/// - SubjectKeyIdentifier, plus AuthorityKeyIdentifier when [issuer] is set;
/// - SAN rfc822Name and subject CN.
///
/// Self-signed when [issuer] is `None`: [signer] must then be the subject
/// key. [digest] is `None` for Ed25519 and ML-DSA, which sign the body.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build<T: HasPublic>(
    userid: &str,
    subject_key: &PKeyRef<T>,
    usage: Usage,
    issuer: Option<&X509Ref>,
    signer: &PKeyRef<Private>,
    digest: Option<MessageDigest>,
    validity: (Asn1Time, Asn1Time),
) -> Result<X509> {
    let failed = |what: &str| ossl_failed(SmimeError::Internal(format!("certificate: {what}")));
    let email = parse_email(userid);
    let display = display_name(userid);
    let mut name = X509NameBuilder::new().map_err(|_| failed("name"))?;
    name.append_entry_by_nid(Nid::COMMONNAME, display.as_deref().unwrap_or(&email))
        .map_err(|_| failed("CN"))?;
    let name = name.build();
    let mut serial = BigNum::new().map_err(|_| failed("serial"))?;
    serial
        .rand(159, MsbOption::ONE, false)
        .map_err(|_| failed("serial"))?;
    let serial = serial.to_asn1_integer().map_err(|_| failed("serial"))?;
    let mut b = X509::builder().map_err(|_| failed("builder"))?;
    b.set_version(2).map_err(|_| failed("version"))?;
    b.set_serial_number(&serial).map_err(|_| failed("serial"))?;
    b.set_subject_name(&name).map_err(|_| failed("subject"))?;
    match issuer {
        Some(issuer) => b.set_issuer_name(issuer.subject_name()),
        None => b.set_issuer_name(&name),
    }
    .map_err(|_| failed("issuer"))?;
    b.set_pubkey(subject_key).map_err(|_| failed("key"))?;
    b.set_not_before(&validity.0)
        .map_err(|_| failed("validity"))?;
    b.set_not_after(&validity.1)
        .map_err(|_| failed("validity"))?;
    b.append_extension(
        BasicConstraints::new()
            .critical()
            .build()
            .map_err(|_| failed("basicConstraints"))?,
    )
    .map_err(|_| failed("basicConstraints"))?;
    let mut ku = KeyUsage::new();
    ku.critical();
    match usage {
        Usage::Signing => ku.digital_signature().non_repudiation(),
        Usage::KeyAgreement => ku.key_agreement(),
    };
    b.append_extension(ku.build().map_err(|_| failed("keyUsage"))?)
        .map_err(|_| failed("keyUsage"))?;
    b.append_extension(
        ExtendedKeyUsage::new()
            .email_protection()
            .build()
            .map_err(|_| failed("extKeyUsage"))?,
    )
    .map_err(|_| failed("extKeyUsage"))?;
    let ski = SubjectKeyIdentifier::new()
        .build(&b.x509v3_context(issuer, None))
        .map_err(|_| failed("SKI"))?;
    b.append_extension(ski).map_err(|_| failed("SKI"))?;
    if issuer.is_some() {
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&b.x509v3_context(issuer, None))
            .map_err(|_| failed("AKI"))?;
        b.append_extension(aki).map_err(|_| failed("AKI"))?;
    }
    let san = SubjectAlternativeName::new()
        .email(&email)
        .build(&b.x509v3_context(issuer, None))
        .map_err(|_| failed("SAN"))?;
    b.append_extension(san).map_err(|_| failed("SAN"))?;
    let md = digest.unwrap_or_else(|| unsafe { MessageDigest::from_ptr(std::ptr::null()) });
    b.sign(signer, md).map_err(|_| failed("sign"))?;
    Ok(b.build())
}

/// "Ada Lovelace" from "Ada Lovelace <ada@example.com>"; `None` for a bare
/// address.
fn display_name(userid: &str) -> Option<String> {
    let name = userid.split('<').next()?.trim().trim_matches('"').trim();
    (userid.contains('<') && !name.is_empty()).then(|| name.to_string())
}

pub(crate) fn pem(cert: &X509) -> Result<String> {
    let pem = cert
        .to_pem()
        .map_err(|_| SmimeError::Internal("certificate PEM".into()))?;
    String::from_utf8(pem).map_err(|_| SmimeError::Internal("certificate PEM".into()))
}

/// Whether [cert] already has every D1 extension, so a reissue would only
/// change its serial.
fn has_d1_extensions(cert: &X509Ref) -> bool {
    use openssl_sys as ffi;
    let has = |nid: Nid| unsafe { ffi::X509_get_ext_by_NID(cert.as_ptr(), nid.as_raw(), -1) >= 0 };
    cert.subject_key_id().is_some()
        && has(Nid::BASIC_CONSTRAINTS)
        && has(Nid::EXT_KEY_USAGE)
        && has(Nid::KEY_USAGE)
        && has(Nid::SUBJECT_ALT_NAME)
}

/// The X25519 encryption certificate, issued by the Ed25519 signing
/// certificate [signing] (RFC 8410 keyAgreement). [raw_public] is the
/// 32-byte X25519 public key.
pub(crate) fn x25519_cert(
    userid: &str,
    raw_public: &[u8],
    signing: &KeyEntry,
    validity: Option<(Asn1Time, Asn1Time)>,
) -> Result<String> {
    let issuer = X509::from_pem(signing.cert_pem.as_bytes())
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("signing certificate".into())))?;
    let seed = b64_decode(
        signing
            .pkcs8_b64
            .as_ref()
            .ok_or(SmimeError::NoSuitableSigningKey)?,
    )?;
    let signer = PKey::private_key_from_raw_bytes(&seed, openssl::pkey::Id::ED25519)
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("Ed25519 seed".into())))?;
    let subject = PKey::public_key_from_raw_bytes(raw_public, openssl::pkey::Id::X25519)
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("X25519 public key".into())))?;
    let validity = match validity {
        Some(v) => v,
        None => validity_of(&issuer)?,
    };
    let cert = build(
        userid,
        &subject,
        Usage::KeyAgreement,
        Some(&issuer),
        &signer,
        None,
        validity,
    )?;
    pem(&cert)
}

/// D1 reissue (`reissue_self_signed_v1`): every self-signed certificate of
/// [secret_bundle] that lacks a D1 extension is issued again for the same
/// key and validity, and an X25519 entry without a certificate gets one from
/// the Ed25519 signing certificate. Each replaced certificate is kept in
/// `alias_certs` and its key ID in `legacy_key_ids`, so older messages still
/// match. Returns the updated secret bundle, or `None` when nothing changed;
/// a second run is a no-op. CA-issued and legacy RSA certificates are left
/// alone.
pub fn reissue_self_signed(secret_bundle: &[u8], userid: &str) -> Result<Option<Vec<u8>>> {
    if !parse_email(userid).contains('@') {
        return Err(SmimeError::InvalidArgument("mailbox address".into()));
    }
    let mut bundle = KeyBundle::parse(secret_bundle)?;
    let mut changed = false;
    for i in 0..bundle.entries.len() {
        let entry = &bundle.entries[i];
        if entry.pkcs8_b64.is_none() || entry.cert_pem.is_empty() {
            continue;
        }
        let Ok(old) = X509::from_pem(entry.cert_pem.as_bytes()) else {
            continue;
        };
        if has_d1_extensions(&old) || !self_signed(&old) {
            continue;
        }
        let Some(new) = reissued(entry, userid, &old)? else {
            continue;
        };
        retire_certificate(&mut bundle.entries[i], new);
        changed = true;
    }
    // After the signing certificate is current, so the X25519 certificate
    // names it as issuer.
    let signing = bundle
        .entries
        .iter()
        .find(|e| e.alg == ALG_ED25519 && e.pkcs8_b64.is_some() && !e.cert_pem.is_empty())
        .cloned();
    if let Some(signing) = signing {
        for e in bundle.entries.iter_mut() {
            if e.alg != ALG_X25519 || !e.cert_pem.is_empty() || e.spki_b64.is_empty() {
                continue;
            }
            let raw = crate::cert::x25519_raw_from_spki_or_raw(&b64_decode(&e.spki_b64)?)?;
            let cert = x25519_cert(userid, &raw, &signing, None)?;
            retire_certificate(e, cert);
            changed = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    bundle.to_secret_json().map(Some)
}

fn self_signed(cert: &X509Ref) -> bool {
    let ok = cert
        .public_key()
        .and_then(|k| cert.verify(&k))
        .unwrap_or(false);
    let _ = openssl::error::ErrorStack::get();
    ok
}

/// The new certificate PEM for [entry], or `None` for an algorithm this
/// reissue does not handle.
fn reissued(entry: &KeyEntry, userid: &str, old: &X509Ref) -> Result<Option<String>> {
    let validity = validity_of(old)?;
    let (key, usage, digest) = match entry.alg.as_str() {
        ALG_ED25519 => {
            let seed = b64_decode(entry.pkcs8_b64.as_ref().unwrap())?;
            let key = PKey::private_key_from_raw_bytes(&seed, openssl::pkey::Id::ED25519)
                .map_err(|_| ossl_failed(SmimeError::InvalidKey("Ed25519 seed".into())))?;
            (key, Usage::Signing, None)
        }
        alg if is_pqc_catalog(alg) && entry.purpose == "signing" => {
            let seed = b64_decode(entry.pkcs8_b64.as_ref().unwrap())?;
            (
                crate::pqc::mldsa_pkey(&seed, crate::pqc::MlDsa::of(alg))?,
                Usage::Signing,
                None,
            )
        }
        alg => {
            if let Some(curve) = crate::ec::Curve::from_encryption(alg) {
                (
                    crate::ec::private_key(entry, curve)?,
                    Usage::KeyAgreement,
                    Some(curve.digest()),
                )
            } else if let Some(curve) = crate::ec::Curve::from_signing(alg) {
                (
                    crate::ec::private_key(entry, curve)?,
                    Usage::Signing,
                    Some(curve.digest()),
                )
            } else {
                return Ok(None);
            }
        }
    };
    let cert = build(userid, &key, usage, None, &key, digest, validity)?;
    pem(&cert).map(Some)
}

/// Makes [new_cert] the entry's certificate. The old certificate becomes an
/// alias and its key ID a legacy ID.
pub(crate) fn retire_certificate(entry: &mut KeyEntry, new_cert: String) {
    let old_material = if entry.cert_pem.is_empty() {
        entry.spki_b64.as_bytes()
    } else {
        entry.cert_pem.as_bytes()
    };
    let old_id = fingerprint_of(old_material);
    if !entry.legacy_key_ids.contains(&old_id) {
        entry.legacy_key_ids.push(old_id);
    }
    if !entry.cert_pem.is_empty() {
        let old = std::mem::take(&mut entry.cert_pem);
        if !entry.alias_certs.contains(&old) {
            entry.alias_certs.push(old);
        }
    }
    entry.cert_pem = new_cert;
}
