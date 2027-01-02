//! Path B (`design.md` "Trust model", R4): offline chain checks against the
//! bundled Mozilla e-mail roots, the S/MIME purposes, and the e-mail match.
//! Revocation is checked offline from CRLs and OCSP responses
//! (`revocation.rs`); the engine never contacts a server.
//!
//! Phase B adds organization anchors: CA certificates the user added, each
//! limited to the mail domains it may vouch for. They live in their own
//! stores, apart from the bundled roots, so an anchor never widens what the
//! public roots are trusted for.

use std::cell::Cell;
use std::sync::RwLock;

use foreign_types::ForeignTypeRef;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{HasPublic, PKeyRef};
use openssl::stack::{Stack, StackRef};
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509PurposeId, X509Ref, X509StoreContext, X509VerifyResult, X509};
use openssl_sys as ffi;
use scomm_smime_core::*;

use crate::ostrust::{self, OsVerdict};
use crate::reader::ossl_failed;
use crate::revocation;

/// `X509_V_ERR_*` from `openssl/x509_vfy.h`.
const ERR_CERT_NOT_YET_VALID: i32 = 9;
const ERR_CERT_HAS_EXPIRED: i32 = 10;
const ERR_INVALID_PURPOSE: i32 = 26;
const ERR_UNABLE_TO_GET_ISSUER_CERT: i32 = 2;
const ERR_DEPTH_ZERO_SELF_SIGNED_CERT: i32 = 18;
const ERR_SELF_SIGNED_CERT_IN_CHAIN: i32 = 19;
const ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: i32 = 20;
const ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: i32 = 21;

/// Why an untrusted chain is untrusted (ABI 17): `chain_incomplete` (an
/// issuer is missing), `self_signed` (the certificate is its own issuer) or
/// `unknown_ca` (the chain ends at a CA nobody trusts).
pub(crate) fn untrusted_detail(error: i32) -> Option<&'static str> {
    match error {
        ERR_UNABLE_TO_GET_ISSUER_CERT
        | ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE => Some("chain_incomplete"),
        ERR_DEPTH_ZERO_SELF_SIGNED_CERT => Some("self_signed"),
        ERR_SELF_SIGNED_CERT_IN_CHAIN => Some("unknown_ca"),
        _ => None,
    }
}

struct Roots {
    sign: X509Store,
    encrypt: X509Store,
}

/// Set once at startup by the app; replaced whole on every call.
static ROOTS: RwLock<Option<Roots>> = RwLock::new(None);

struct OrgAnchor {
    id: String,
    /// Lowercase mail domains; a subdomain is covered by its parent.
    scopes: Vec<String>,
    roots: Roots,
}

/// The user's organization anchors; replaced whole on every call.
static ANCHORS: RwLock<Vec<OrgAnchor>> = RwLock::new(Vec::new());

/// CA certificates seen in signed mail (task 4.6): untrusted helpers for
/// building chains, never anchors.
static INTERMEDIATES: RwLock<Vec<X509>> = RwLock::new(Vec::new());

/// The most intermediates kept; the oldest go first.
const MAX_INTERMEDIATES: usize = 1000;

thread_local! {
    /// The time chains are judged at (task 4.5), Unix seconds; `None` is
    /// now. Set only for the length of one call, on that call's thread.
    static VERIFY_AT: Cell<Option<i64>> = const { Cell::new(None) };
}

/// Runs `f` with chains judged at `at` (Unix seconds) instead of now.
pub fn with_verify_time<R>(at: Option<i64>, f: impl FnOnce() -> R) -> R {
    let previous = VERIFY_AT.replace(at);
    let result = f();
    VERIFY_AT.set(previous);
    result
}

/// The validation time as `time_t`.
fn verify_at() -> Option<libc::time_t> {
    VERIFY_AT.get().map(to_time_t)
}

/// Unix seconds as `time_t`, clamped where `time_t` is 32 bits.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn to_time_t(t: i64) -> libc::time_t {
    t.clamp(libc::time_t::MIN as i64, libc::time_t::MAX as i64) as libc::time_t
}

/// Adds CA certificates (PEM) to the intermediate cache. Anything that is
/// not a CA certificate is skipped. Returns how many the cache holds.
pub fn add_intermediates(pem: &[u8]) -> Result<usize> {
    let certs = if pem.iter().all(u8::is_ascii_whitespace) {
        Vec::new()
    } else {
        X509::stack_from_pem(pem)
            .map_err(|_| ossl_failed(SmimeError::InvalidArgument("intermediates PEM".into())))?
    };
    let mut cache = INTERMEDIATES.write().unwrap_or_else(|e| e.into_inner());
    for cert in certs {
        if unsafe { X509_check_ca(cert.as_ptr()) } != 1 {
            continue;
        }
        let der = cert.to_der().ok();
        if cache.iter().any(|c| c.to_der().ok() == der) {
            continue;
        }
        if cache.len() >= MAX_INTERMEDIATES {
            cache.remove(0);
        }
        cache.push(cert);
    }
    let _ = openssl::error::ErrorStack::get();
    Ok(cache.len())
}

/// `untrusted` plus the cached intermediates.
fn with_helpers(untrusted: &StackRef<X509>) -> Option<Stack<X509>> {
    let cache = INTERMEDIATES.read().unwrap_or_else(|e| e.into_inner());
    if cache.is_empty() {
        return None;
    }
    let mut all = Stack::new().ok()?;
    for c in untrusted.iter().chain(cache.iter().map(|c| c.as_ref())) {
        all.push(c.to_owned()).ok()?;
    }
    Some(all)
}

/// The CA certificates in `certs`, as PEM: what a message carries that the
/// app may add to the intermediate cache.
pub(crate) fn ca_certs_pem(certs: &StackRef<X509>) -> Vec<String> {
    let out = certs
        .iter()
        .filter(|c| unsafe { X509_check_ca(c.as_ptr()) } == 1)
        .filter_map(|c| c.to_pem().ok())
        .filter_map(|p| String::from_utf8(p).ok())
        .collect();
    let _ = openssl::error::ErrorStack::get();
    out
}

extern "C" {
    fn X509_check_ca(x: *mut ffi::X509) -> std::os::raw::c_int;
    fn X509_STORE_CTX_set_time(
        ctx: *mut ffi::X509_STORE_CTX,
        flags: std::os::raw::c_ulong,
        t: libc::time_t,
    );
}

#[derive(serde::Deserialize)]
struct AnchorInput {
    id: String,
    cert_pem: String,
    scopes: Vec<String>,
}

/// Loads the organization anchors, a JSON array of
/// `{id, cert_pem, scopes: [domain]}`, and returns how many were read.
/// Refuses the whole list when one is not a CA certificate (CA:TRUE, and
/// keyCertSign when it has a key usage) or has no scope, so a bad entry
/// never leaves the old list half replaced. An empty array clears them.
pub fn set_org_anchors(json: &[u8]) -> Result<usize> {
    let inputs: Vec<AnchorInput> = serde_json::from_slice(json)
        .map_err(|_| SmimeError::InvalidArgument("org anchors JSON".into()))?;
    let mut anchors = Vec::with_capacity(inputs.len());
    for a in inputs {
        let bad = |why: &str| SmimeError::InvalidArgument(format!("anchor {}: {why}", a.id));
        let cert = X509::from_pem(a.cert_pem.as_bytes())
            .map_err(|_| ossl_failed(bad("not a certificate")))?;
        if unsafe { X509_check_ca(cert.as_ptr()) } != 1 {
            return Err(bad("not a CA certificate"));
        }
        let scopes: Vec<String> = a
            .scopes
            .iter()
            .map(|s| s.trim().trim_start_matches('@').trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| s.contains('.'))
            .collect();
        if scopes.is_empty() {
            return Err(bad("no mail domain"));
        }
        let roots = Roots {
            sign: anchor_store(&cert, X509PurposeId::SMIME_SIGN)?,
            encrypt: anchor_store(&cert, X509PurposeId::SMIME_ENCRYPT)?,
        };
        anchors.push(OrgAnchor {
            id: a.id,
            scopes,
            roots,
        });
    }
    let n = anchors.len();
    *ANCHORS.write().unwrap_or_else(|e| e.into_inner()) = anchors;
    Ok(n)
}

/// One anchor's store. PARTIAL_CHAIN lets an organization hand out an
/// intermediate rather than its root.
fn anchor_store(cert: &X509, purpose: X509PurposeId) -> Result<X509Store> {
    let failed = |_| ossl_failed(SmimeError::Internal("X509_STORE".into()));
    let mut b = X509StoreBuilder::new().map_err(failed)?;
    b.add_cert(cert.clone()).map_err(failed)?;
    b.set_purpose(purpose).map_err(failed)?;
    b.set_flags(X509VerifyFlags::PARTIAL_CHAIN).map_err(failed)?;
    Ok(b.build())
}

/// Every address the certificate names (SAN rfc822Name, else the subject's
/// emailAddress), lowercase.
pub(crate) fn cert_emails(cert: &X509Ref) -> Vec<String> {
    let mut out: Vec<String> = cert
        .subject_alt_names()
        .map(|names| {
            names
                .iter()
                .filter_map(|n| n.email().map(str::to_ascii_lowercase))
                .collect()
        })
        .unwrap_or_default();
    if out.is_empty() {
        out = cert
            .subject_name()
            .entries_by_nid(openssl::nid::Nid::PKCS9_EMAILADDRESS)
            .filter_map(|e| e.data().to_string().ok().map(|s| s.to_ascii_lowercase()))
            .collect();
    }
    out
}

/// The topmost CA certificate in [untrusted] on the issuer path above
/// [cert]: what an organization would hand out as its root (or the highest
/// sub-CA the message carries).
pub(crate) fn top_ca(cert: &X509Ref, untrusted: &StackRef<X509>) -> Option<X509> {
    let mut current = cert.to_owned();
    let mut top = None;
    // A short, bounded walk: S/MIME chains are a few certificates deep.
    for _ in 0..8 {
        let Some(issuer) = untrusted.iter().find(|c| {
            c.issued(&current) == X509VerifyResult::OK
                && c.to_der().ok() != current.to_der().ok()
        }) else {
            break;
        };
        if unsafe { X509_check_ca(issuer.as_ptr()) } == 1 {
            top = Some(issuer.to_owned());
        }
        current = issuer.to_owned();
    }
    let _ = openssl::error::ErrorStack::get();
    top
}

fn in_scope(email: &str, scopes: &[String]) -> bool {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return false;
    };
    scopes
        .iter()
        .any(|s| domain == s || domain.ends_with(&format!(".{s}")))
}

/// The id of the first organization anchor whose scope covers every address
/// in `cert` and to which it chains for `purpose`, and the certificate that
/// issued `cert` on that chain.
fn org_anchor_for(
    cert: &X509Ref,
    untrusted: &StackRef<X509>,
    purpose: CertPurpose,
) -> Option<(String, Option<X509>)> {
    let emails = cert_emails(cert);
    if emails.is_empty() {
        return None;
    }
    let anchors = ANCHORS.read().unwrap_or_else(|e| e.into_inner());
    anchors.iter().find_map(|a| {
        if !emails.iter().all(|e| in_scope(e, &a.scopes)) {
            return None;
        }
        let store = match purpose {
            CertPurpose::SmimeSign => &a.roots.sign,
            CertPurpose::SmimeEncrypt => &a.roots.encrypt,
        };
        match verify(store, cert, untrusted) {
            Ok(chain) if chain.result == X509VerifyResult::OK => {
                Some((a.id.clone(), chain.issuer))
            }
            _ => None,
        }
    })
}

/// A chain OpenSSL built, with the certificate that issued the leaf when it
/// has one.
pub(crate) struct Chain {
    pub result: X509VerifyResult,
    pub issuer: Option<X509>,
    pub root: Option<X509>,
}

pub(crate) fn verify(
    store: &X509Store,
    cert: &X509Ref,
    untrusted: &StackRef<X509>,
) -> std::result::Result<Chain, ()> {
    let at = verify_at();
    let result = X509StoreContext::new().and_then(|mut ctx| {
        ctx.init(store, cert, untrusted, |c| {
            if let Some(t) = at {
                unsafe { X509_STORE_CTX_set_time(c.as_ptr(), 0, t) };
            }
            c.verify_cert()?;
            let chain = c.chain();
            Ok(Chain {
                result: c.error(),
                issuer: chain.and_then(|chain| chain.get(1)).map(|i| i.to_owned()),
                root: chain
                    .and_then(|chain| chain.get(chain.len().checked_sub(1)?))
                    .map(|i| i.to_owned()),
            })
        })
    });
    let _ = openssl::error::ErrorStack::get();
    result.map_err(|_| ())
}

pub(crate) fn store(roots: &[X509], purpose: X509PurposeId) -> Result<X509Store> {
    let failed = |_| ossl_failed(SmimeError::Internal("X509_STORE".into()));
    let mut b = X509StoreBuilder::new().map_err(failed)?;
    for cert in roots {
        b.add_cert(cert.clone()).map_err(failed)?;
    }
    b.set_purpose(purpose).map_err(failed)?;
    Ok(b.build())
}

/// Loads the bundled roots (a PEM file of certificates) and returns how many
/// were read. Empty input clears them, so nothing chains to a root.
pub fn set_trust_roots(pem: &[u8]) -> Result<usize> {
    let roots = if pem.iter().all(u8::is_ascii_whitespace) {
        Vec::new()
    } else {
        X509::stack_from_pem(pem)
            .map_err(|_| ossl_failed(SmimeError::InvalidArgument("trust roots PEM".into())))?
    };
    let built = Roots {
        sign: store(&roots, X509PurposeId::SMIME_SIGN)?,
        encrypt: store(&roots, X509PurposeId::SMIME_ENCRYPT)?,
    };
    *ROOTS.write().unwrap_or_else(|e| e.into_inner()) = Some(built);
    Ok(roots.len())
}

/// Lowercase hex SHA-256 of the SubjectPublicKeyInfo DER.
pub(crate) fn spki_fingerprint<T: HasPublic>(key: &PKeyRef<T>) -> Result<String> {
    let der = key
        .public_key_to_der()
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("public key".into())))?;
    let d = openssl::hash::hash(MessageDigest::sha256(), &der)
        .map_err(|e| SmimeError::Internal(e.to_string()))?;
    Ok(d.iter().map(|b| format!("{b:02x}")).collect())
}

/// Whether the certificate names `email`. OpenSSL's check knows international
/// addresses but compares the part before the @ with case; mail does not, so
/// an address that differs only in ASCII case matches too. Like OpenSSL's
/// check, it never takes an address from the subject.
pub(crate) fn email_match(cert: &X509Ref, email: &str) -> bool {
    // OpenSSL takes length 0 as "a C string" and would read past an empty one.
    if email.is_empty() {
        return false;
    }
    let ok = unsafe { ffi::X509_check_email(cert.as_ptr(), email.as_ptr().cast(), email.len(), 0) };
    ok == 1
        || cert.subject_alt_names().is_some_and(|names| {
            names
                .iter()
                .filter_map(|n| n.email())
                .any(|name| name.eq_ignore_ascii_case(email))
        })
}

/// A judged chain: its status, the anchor's id for `TrustedOrgAnchor`, and
/// the certificate that issued the leaf when the chain is trusted.
pub(crate) struct Judged {
    pub status: ChainStatus,
    pub org_anchor_id: Option<String>,
    pub issuer: Option<X509>,
    /// For [ChainStatus::UntrustedRoot]: [untrusted_detail].
    pub detail: Option<&'static str>,
    /// `SignatureVerdict::trust_source`.
    pub source: Option<&'static str>,
    /// What the system knows about the certificate's revocation.
    system_revocation: RevocationStatus,
}

impl Judged {
    /// The leaf's revocation status at the judged time from `message` and
    /// the stored data; not checked unless the chain is trusted.
    pub fn revocation(&self, cert: &X509Ref, message: &[revocation::Item]) -> Revocation {
        let known = match &self.issuer {
            Some(issuer) => revocation::revocation_of(cert, issuer, message, judged_at()),
            None => Revocation::default(),
        };
        // A revocation wins, then the answer that comes with its date.
        let system = self.system_revocation;
        if known.status != RevocationStatus::Revoked
            && (system == RevocationStatus::Revoked
                || system == RevocationStatus::Good
                    && known.status == RevocationStatus::NotChecked)
        {
            return Revocation {
                status: system,
                source: Some(RevocationSource::System),
                ..Revocation::default()
            };
        }
        known
    }

    pub fn issuer_pem(&self) -> Option<String> {
        self.issuer
            .as_ref()
            .and_then(|i| i.to_pem().ok())
            .and_then(|p| String::from_utf8(p).ok())
    }
}

/// The validation time in Unix seconds: the one set for this call, or now.
fn judged_at() -> i64 {
    VERIFY_AT.get().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    })
}

/// Validity window first, so a self-signed (path A) certificate still
/// reports expiry; then the operating system. Only when that does not know
/// the CA: the bundled roots for `purpose`, then the organization anchors.
pub(crate) fn chain_status(
    cert: &X509Ref,
    untrusted: &StackRef<X509>,
    purpose: CertPurpose,
) -> Judged {
    let helped = with_helpers(untrusted);
    let untrusted = helped.as_deref().unwrap_or(untrusted);
    let judged = |status| Judged {
        status,
        org_anchor_id: None,
        issuer: None,
        detail: None,
        source: None,
        system_revocation: RevocationStatus::NotChecked,
    };
    if let Some(outside) = outside_validity(cert) {
        return judged(outside);
    }
    match ostrust::verdict(cert, untrusted, purpose, VERIFY_AT.get().unwrap_or(0)) {
        OsVerdict::Trusted {
            added_by_user,
            revocation,
            issuer,
        } => {
            return Judged {
                issuer,
                source: Some(if added_by_user { "system-added" } else { "system" }),
                system_revocation: revocation,
                ..judged(ChainStatus::TrustedRoot)
            }
        }
        OsVerdict::Refused(status) => return judged(status),
        OsVerdict::Unknown => {}
    }
    let (status, issuer, detail) = root_status(cert, untrusted, purpose);
    if status != ChainStatus::UntrustedRoot {
        return Judged {
            issuer,
            source: (status == ChainStatus::TrustedRoot).then_some("built-in"),
            ..judged(status)
        };
    }
    match org_anchor_for(cert, untrusted, purpose) {
        Some((id, issuer)) => Judged {
            org_anchor_id: Some(id),
            issuer,
            source: Some("organization"),
            ..judged(ChainStatus::TrustedOrgAnchor)
        },
        None => Judged {
            detail,
            ..judged(status)
        },
    }
}

/// The status of a certificate judged before or after its validity.
fn outside_validity(cert: &X509Ref) -> Option<ChainStatus> {
    let now = match verify_at() {
        Some(t) => Asn1Time::from_unix(t),
        None => Asn1Time::days_from_now(0),
    };
    let Ok(now) = now else {
        return Some(ChainStatus::UntrustedRoot);
    };
    if cert.not_before() > now {
        Some(ChainStatus::NotYetValid)
    } else if cert.not_after() < now {
        Some(ChainStatus::Expired)
    } else {
        None
    }
}

/// What an `X509_V_ERR_*` says about a chain.
pub(crate) fn status_of_error(error: i32) -> ChainStatus {
    match error {
        ERR_INVALID_PURPOSE => ChainStatus::WrongPurpose,
        ERR_CERT_HAS_EXPIRED => ChainStatus::Expired,
        ERR_CERT_NOT_YET_VALID => ChainStatus::NotYetValid,
        _ => ChainStatus::UntrustedRoot,
    }
}

fn root_status(
    cert: &X509Ref,
    untrusted: &StackRef<X509>,
    purpose: CertPurpose,
) -> (ChainStatus, Option<X509>, Option<&'static str>) {
    let guard = ROOTS.read().unwrap_or_else(|e| e.into_inner());
    let Some(roots) = guard.as_ref() else {
        let own = cert.issued(cert) == X509VerifyResult::OK;
        return (ChainStatus::UntrustedRoot, None, own.then_some("self_signed"));
    };
    let store = match purpose {
        CertPurpose::SmimeSign => &roots.sign,
        CertPurpose::SmimeEncrypt => &roots.encrypt,
    };
    match verify(store, cert, untrusted) {
        Ok(chain) if chain.result == X509VerifyResult::OK => {
            (ChainStatus::TrustedRoot, chain.issuer, None)
        }
        Ok(chain) => {
            let error = chain.result.as_raw();
            (status_of_error(error), None, untrusted_detail(error))
        }
        Err(_) => (ChainStatus::UntrustedRoot, None, None),
    }
}

/// Checks a certificate the app holds (for example an external recipient
/// chosen for encryption) for `purpose`, and its e-mail when given.
pub fn check_certificate(
    cert_pem: &[u8],
    email: Option<&str>,
    purpose: CertPurpose,
) -> Result<CertCheck> {
    let mut chain = X509::stack_from_pem(cert_pem)
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("certificate PEM".into())))?
        .into_iter();
    let leaf = chain
        .next()
        .ok_or_else(|| SmimeError::InvalidKey("certificate PEM".into()))?;
    let mut untrusted =
        Stack::new().map_err(|_| ossl_failed(SmimeError::Internal("stack".into())))?;
    for c in chain {
        untrusted
            .push(c)
            .map_err(|_| ossl_failed(SmimeError::Internal("stack".into())))?;
    }
    let judged = chain_status(&leaf, &untrusted, purpose);
    Ok(CertCheck {
        revocation: judged.revocation(&leaf, &[]),
        issuer_cert_pem: judged.issuer_pem(),
        chain: judged.status,
        trust_source: judged.source,
        org_anchor_id: judged.org_anchor_id,
        email_match: email.map(|e| email_match(&leaf, e)),
    })
}

#[cfg(test)]
pub(crate) fn clear_trust_roots() {
    *ROOTS.write().unwrap_or_else(|e| e.into_inner()) = None;
    ANCHORS.write().unwrap_or_else(|e| e.into_inner()).clear();
    INTERMEDIATES.write().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
pub(crate) mod tests;
