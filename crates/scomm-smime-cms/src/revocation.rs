//! Revocation (`design.md` D7, task 5.1): CRLs and OCSP responses that a
//! signed message carries (RFC 5940) or that the app added, checked offline
//! for a certificate whose chain is trusted. Nothing here contacts a server;
//! fetching (task 5.3) is the app's, opt-in, and hands its results to
//! [`add_revocation`].
//!
//! Freshness: a CRL or response counts for a time `at` only while `at` is
//! not past its nextUpdate (a response without one: seven days after its
//! thisUpdate). Data issued after `at` still counts: a certificate good
//! later was good then. A revocation counts when it came before `at`, or
//! at any time for a key or CA compromise.

use std::sync::RwLock;

use foreign_types::ForeignTypeRef;
use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::hash::MessageDigest;
use openssl::ocsp::{
    OcspCertId, OcspCertStatus, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus,
};
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{CrlStatus, ReasonCode, X509Crl, X509Ref, X509};
use scomm_smime_core::*;

use crate::reader::ossl_failed;
use crate::trust::to_time_t;

/// Clock skew allowed around thisUpdate and nextUpdate.
const SKEW: i64 = 300;

/// How long a response without nextUpdate counts after its thisUpdate.
const NO_NEXT_UPDATE: i64 = 7 * 86_400;

/// The most CRLs and responses kept; the oldest go first.
const MAX_STORED: usize = 500;

/// `id-ri-ocsp-response` (1.3.6.1.5.5.7.16.2), DER contents.
const OID_RI_OCSP_RESPONSE: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02];

/// One CRL or OCSP response, as DER.
#[derive(Clone)]
pub(crate) struct Item {
    kind: RevocationKind,
    der: Vec<u8>,
    source: RevocationSource,
}

/// CRLs and responses the app added (imported or fetched).
static STORED: RwLock<Vec<Item>> = RwLock::new(Vec::new());

/// Adds CRLs (PEM or DER) or one OCSP response (DER) from `source`
/// (`Imported` or `Fetched`). Returns how many the store holds; refuses
/// data that is neither.
pub fn add_revocation(data: &[u8], source: RevocationSource) -> Result<usize> {
    let refused = || {
        ossl_failed(SmimeError::InvalidArgument(
            "not a CRL or OCSP response".into(),
        ))
    };
    let mut items = Vec::new();
    if data.windows(14).any(|w| w == b"BEGIN X509 CRL") {
        for block in pem::parse_many(data).map_err(|_| refused())? {
            if block.tag() == "X509 CRL" && X509Crl::from_der(block.contents()).is_ok() {
                items.push((RevocationKind::Crl, block.contents().to_vec()));
            }
        }
    } else if X509Crl::from_der(data).is_ok() {
        items.push((RevocationKind::Crl, data.to_vec()));
    } else if OcspResponse::from_der(data).is_ok() {
        items.push((RevocationKind::Ocsp, data.to_vec()));
    }
    let _ = openssl::error::ErrorStack::get();
    if items.is_empty() {
        return Err(refused());
    }
    let mut stored = STORED.write().unwrap_or_else(|e| e.into_inner());
    for (kind, der) in items {
        if stored.iter().any(|i| i.der == der) {
            continue;
        }
        if stored.len() >= MAX_STORED {
            stored.remove(0);
        }
        stored.push(Item { kind, der, source });
    }
    Ok(stored.len())
}

#[cfg(test)]
pub(crate) fn clear_revocation() {
    STORED.write().unwrap_or_else(|e| e.into_inner()).clear();
}

/// The CRLs and OCSP responses in a SignedData's `crls` field.
pub(crate) fn carried(cms_der: &[u8]) -> Vec<Item> {
    carried_der(cms_der).unwrap_or_default()
}

fn carried_der(der: &[u8]) -> Option<Vec<Item>> {
    let (0x30, content_info, _) = tlv(der)? else {
        return None;
    };
    let (0x06, _, rest) = tlv(content_info)? else {
        return None;
    };
    let (0xa0, explicit, _) = tlv(rest)? else {
        return None;
    };
    let (0x30, mut signed_data, _) = tlv(explicit)? else {
        return None;
    };
    let mut out = Vec::new();
    while !signed_data.is_empty() {
        let (tag, crls, rest) = tlv(signed_data)?;
        signed_data = rest;
        if tag != 0xa1 {
            continue;
        }
        let mut choices = crls;
        while !choices.is_empty() {
            let (tag, body, rest) = tlv(choices)?;
            let whole = &choices[..choices.len() - rest.len()];
            choices = rest;
            match tag {
                0x30 => out.push(Item {
                    kind: RevocationKind::Crl,
                    der: whole.to_vec(),
                    source: RevocationSource::Message,
                }),
                // OtherRevocationInfoFormat, [1] IMPLICIT.
                0xa1 => {
                    let (0x06, oid, info) = tlv(body)? else {
                        continue;
                    };
                    if oid == OID_RI_OCSP_RESPONSE {
                        out.push(Item {
                            kind: RevocationKind::Ocsp,
                            der: info.to_vec(),
                            source: RevocationSource::Message,
                        });
                    }
                }
                _ => {}
            }
        }
    }
    Some(out)
}

/// One definite-length TLV with a one-byte tag: (tag, contents, rest).
pub(crate) fn tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |l, b| (l << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Unix seconds of an ASN.1 time.
fn unix(t: &Asn1TimeRef) -> Option<i64> {
    let epoch = Asn1Time::from_unix(0).ok()?;
    let d = epoch.diff(t).ok()?;
    Some(d.days as i64 * 86_400 + d.secs as i64)
}

/// RFC 5280 CRLReason names.
fn reason_name(code: i64) -> Option<String> {
    let name = match code {
        0 => "unspecified",
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        9 => "privilegeWithdrawn",
        10 => "aACompromise",
        _ => return None,
    };
    Some(name.to_owned())
}

/// A compromise makes every signature by the key suspect, whenever made.
fn compromise(code: Option<i64>) -> bool {
    matches!(code, Some(1 | 2 | 10))
}

fn counts_at(this_update: i64, next_update: Option<i64>, at: i64) -> bool {
    match next_update {
        Some(next) => at <= next + SKEW,
        None => at <= this_update + NO_NEXT_UPDATE,
    }
}

/// What one CRL or response says about `cert`, or `None` when it does not
/// cover it, is not fresh for `at`, or does not verify.
fn judge(item: &Item, cert: &X509Ref, issuer: &X509Ref, at: i64) -> Option<Revocation> {
    let found = match item.kind {
        RevocationKind::Crl => judge_crl(&item.der, cert, issuer, at),
        RevocationKind::Ocsp => judge_ocsp(&item.der, cert, issuer, at),
    };
    let _ = openssl::error::ErrorStack::get();
    let (status, reason, revoked_at, updated_at) = found?;
    let revoked = status == RevocationStatus::Revoked
        && (compromise(reason) || revoked_at.is_none_or(|r| r <= at));
    Some(Revocation {
        status: if revoked {
            RevocationStatus::Revoked
        } else {
            RevocationStatus::Good
        },
        reason: if revoked {
            reason.and_then(reason_name)
        } else {
            None
        },
        revoked_at: if revoked { revoked_at } else { None },
        source: Some(item.source),
        kind: Some(item.kind),
        updated_at: Some(updated_at),
    })
}

type Found = (RevocationStatus, Option<i64>, Option<i64>, i64);

fn judge_crl(der: &[u8], cert: &X509Ref, issuer: &X509Ref, at: i64) -> Option<Found> {
    let crl = X509Crl::from_der(der).ok()?;
    if crl.issuer_name().try_cmp(cert.issuer_name()).ok()? != std::cmp::Ordering::Equal {
        return None;
    }
    let key = issuer.public_key().ok()?;
    if !crl.verify(&key).ok()? {
        return None;
    }
    let this_update = unix(crl.last_update())?;
    // A CRL without nextUpdate gives no window, so it never counts.
    let next_update = unix(crl.next_update()?)?;
    if !counts_at(this_update, Some(next_update), at) {
        return None;
    }
    Some(match crl.get_by_serial(cert.serial_number()) {
        CrlStatus::Revoked(r) => {
            let reason = r
                .extension::<ReasonCode>()
                .ok()
                .flatten()
                .and_then(|(_, code)| code.get_i64().ok());
            (
                RevocationStatus::Revoked,
                reason,
                unix(r.revocation_date()),
                this_update,
            )
        }
        CrlStatus::NotRevoked | CrlStatus::RemoveFromCrl(_) => {
            (RevocationStatus::Good, None, None, this_update)
        }
    })
}

fn judge_ocsp(der: &[u8], cert: &X509Ref, issuer: &X509Ref, at: i64) -> Option<Found> {
    let response = OcspResponse::from_der(der).ok()?;
    if response.status() != OcspResponseStatus::SUCCESSFUL {
        return None;
    }
    let basic = response.basic().ok()?;
    // Signed by the issuer itself (found in `certs`, trusted as such), or
    // by a responder the issuer delegated to, which must chain to it at
    // `at` and carry OCSP signing.
    let mut certs = Stack::new().ok()?;
    certs.push(issuer.to_owned()).ok()?;
    let mut store = X509StoreBuilder::new().ok()?;
    store.add_cert(issuer.to_owned()).ok()?;
    let mut param = X509VerifyParam::new().ok()?;
    param.set_flags(X509VerifyFlags::PARTIAL_CHAIN).ok()?;
    param.set_time(to_time_t(at));
    store.set_param(&param).ok()?;
    let store = store.build();
    basic
        .verify(
            &certs,
            &store,
            OcspFlag::TRUST_OTHER | OcspFlag::NO_EXPLICIT,
        )
        .ok()?;
    let status = [MessageDigest::sha1(), MessageDigest::sha256()]
        .into_iter()
        .find_map(|digest| {
            let id = OcspCertId::from_cert(digest, cert, issuer).ok()?;
            let s = basic.find_status(&id)?;
            let this_update = unix(gt(s.this_update))?;
            let next_update = s.next_update().map(gt).and_then(unix);
            if !counts_at(this_update, next_update, at) {
                return None;
            }
            Some(if s.status == OcspCertStatus::REVOKED {
                let code = s.reason.as_raw();
                (
                    RevocationStatus::Revoked,
                    (code >= 0).then_some(code as i64),
                    s.revocation_time.map(gt).and_then(unix),
                    this_update,
                )
            } else if s.status == OcspCertStatus::GOOD {
                (RevocationStatus::Good, None, None, this_update)
            } else {
                return None;
            })
        });
    status
}

/// A GeneralizedTime is an ASN1_TIME to OpenSSL.
fn gt(t: &openssl::asn1::Asn1GeneralizedTimeRef) -> &Asn1TimeRef {
    unsafe { Asn1TimeRef::from_ptr(t.as_ptr() as *mut openssl_sys::ASN1_TIME) }
}

/// `cert`'s revocation status at `at` (Unix seconds) from `message` and the
/// stored data. A revocation wins over any good answer; with neither, it is
/// not checked.
pub(crate) fn revocation_of(
    cert: &X509Ref,
    issuer: &X509Ref,
    message: &[Item],
    at: i64,
) -> Revocation {
    let stored = STORED.read().unwrap_or_else(|e| e.into_inner());
    let mut good = None;
    for item in message.iter().chain(stored.iter()) {
        match judge(item, cert, issuer, at) {
            Some(r) if r.status == RevocationStatus::Revoked => return r,
            Some(r) if good.is_none() => good = Some(r),
            _ => {}
        }
    }
    good.unwrap_or_default()
}

/// A DER OCSP request for `cert` issued by `issuer` (task 5.3), with a
/// SHA-1 certificate id, which every responder accepts.
pub fn ocsp_request(cert_pem: &[u8], issuer_pem: &[u8]) -> Result<Vec<u8>> {
    let bad = |what: &str| ossl_failed(SmimeError::InvalidArgument(what.into()));
    let cert = X509::from_pem(cert_pem).map_err(|_| bad("certificate PEM"))?;
    let issuer = X509::from_pem(issuer_pem).map_err(|_| bad("issuer PEM"))?;
    let internal = |_| ossl_failed(SmimeError::Internal("OCSP request".into()));
    let id = OcspCertId::from_cert(MessageDigest::sha1(), &cert, &issuer).map_err(internal)?;
    let mut request = OcspRequest::new().map_err(internal)?;
    request.add_id(id).map_err(internal)?;
    request.to_der().map_err(internal)
}
