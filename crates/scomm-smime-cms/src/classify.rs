//! Structural identification of CMS input (R8).
//!
//! Routing never searches raw bytes for OID encodings. Standard CMS is parsed
//! by OpenSSL. The two shapes only older Scomm builds write, which OpenSSL
//! rejects, are parsed field by field in [crate::legacy].

use std::borrow::Cow;
use std::ffi::{c_char, c_int, c_void};

use foreign_types::ForeignType;
use openssl::cms::CmsContentInfo;
use scomm_smime_core::*;

use crate::kekri::{kek_scheme, Scheme};
use crate::legacy;

/// Largest CMS message (DER) the engine reads or writes: 128 MiB. Above
/// every provider's message cap once MIME and transfer encoding are counted
/// (Graph's 150 MB on the wire is about 105 MiB of DER), so any message a
/// supported mailbox delivers can be opened. The writers refuse to produce
/// more ([MAX_PLAINTEXT_LEN]), so nothing the app sends is unreadable.
pub const MAX_MESSAGE_LEN: usize = 128 << 20;

/// Largest plaintext the writers accept: [MAX_MESSAGE_LEN] less 1 MiB for
/// recipient infos and padding. The app checks this before it sends.
pub const MAX_PLAINTEXT_LEN: usize = MAX_MESSAGE_LEN - (1 << 20);

/// Armored (PEM) input is base64, about 4/3 of the DER; bound it before
/// decoding, then check the DER itself.
const MAX_ARMORED_LEN: usize = MAX_MESSAGE_LEN / 3 * 4 + (1 << 20);

pub(crate) fn too_large() -> SmimeError {
    SmimeError::InvalidArgument(format!("message larger than {} MiB", MAX_MESSAGE_LEN >> 20))
}

const OID_ENVELOPED: &str = "1.2.840.113549.1.7.3";
const OID_AUTH_ENVELOPED: &str = "1.2.840.113549.1.9.16.1.23";
const OID_SIGNED: &str = "1.2.840.113549.1.7.2";
const OID_RSAES_OAEP: &str = "1.2.840.113549.1.1.7";
/// `V_ASN1_UNDEF`: the AlgorithmIdentifier has no parameters field.
const PARAMETERS_ABSENT: c_int = -1;

/// `CMS_RECIPINFO_*` from `openssl/cms.h`.
const CMS_RECIPINFO_TRANS: c_int = 0;

// Present in the linked libcrypto but not bound by openssl-sys.
extern "C" {
    fn CMS_get0_type(cms: *const openssl_sys::CMS_ContentInfo) -> *const openssl_sys::ASN1_OBJECT;
    fn CMS_get0_RecipientInfos(
        cms: *mut openssl_sys::CMS_ContentInfo,
    ) -> *mut openssl_sys::OPENSSL_STACK;
    fn CMS_RecipientInfo_type(ri: *mut c_void) -> c_int;
    fn CMS_RecipientInfo_ktri_get0_algs(
        ri: *mut c_void,
        pk: *mut *mut c_void,
        recip: *mut *mut c_void,
        palg: *mut *mut openssl_sys::X509_ALGOR,
    ) -> c_int;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recipient {
    /// KeyTransRecipientInfo (RSA) that OpenSSL can open.
    KeyTransport,
    /// CMS KeyAgreeRecipientInfo, opened by OpenSSL.
    KeyAgreement,
    /// KeyTransRecipientInfo whose `rsaesOaep` parameters are absent, as
    /// older Scomm builds write it while actually using SHA-256. Standard
    /// encoders always write the parameters, and OpenSSL refuses the
    /// recipient without them (`rsa_oaep_decode` in `cms_rsa.c`).
    LegacyKeyTransport,
    /// KEKRecipientInfo carrying a Scomm KEM recipient (F1, D3).
    ScommKem(Scheme),
    /// Legacy Scomm OtherRecipientInfo `1.3.101.110`, XOR-wrapped CEK.
    LegacyX25519,
    /// Legacy Scomm OtherRecipientInfo `1.3.6.1.4.1.54392.1.1`, XOR-wrapped CEK.
    LegacyHybrid,
    /// Any other recipient type; nothing here can open it yet.
    Unsupported,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Enveloped {
        authenticated: bool,
        recipients: Vec<Recipient>,
    },
    /// RFC 5652 SignedData.
    Signed,
    /// Legacy Scomm `SEQUENCE { algorithm, data, signature }` (S0).
    LegacySigned {
        algorithm: &'static str,
    },
    Other,
}

pub(crate) struct Parsed<'a> {
    /// Borrowed from the input unless it was armored.
    pub der: Cow<'a, [u8]>,
    pub kind: Kind,
}

pub(crate) fn classify(input: &[u8]) -> Result<Parsed<'_>> {
    if input.len() > MAX_ARMORED_LEN {
        return Err(too_large());
    }
    let der = unarmor(input)?;
    if der.len() > MAX_MESSAGE_LEN {
        return Err(too_large());
    }
    let kind = match CmsContentInfo::from_der(&der) {
        Ok(cms) => standard_kind(&cms),
        Err(_) => legacy::classify(&der)?,
    };
    Ok(Parsed { der, kind })
}

/// PEM only when the input starts with an armor line; DER starts with 0x30.
pub(crate) fn unarmor(input: &[u8]) -> Result<Cow<'_, [u8]>> {
    let start = input
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    if !input[start..].starts_with(b"-----BEGIN ") {
        return Ok(Cow::Borrowed(input));
    }
    let p = ::pem::parse(&input[start..]).map_err(|_| SmimeError::MalformedMessage)?;
    match p.tag() {
        "PKCS7" | "CMS" => Ok(Cow::Owned(p.into_contents())),
        _ => Err(SmimeError::MalformedMessage),
    }
}

fn standard_kind(cms: &CmsContentInfo) -> Kind {
    let content_type = oid_text(unsafe { CMS_get0_type(cms.as_ptr()) });
    match content_type.as_str() {
        OID_ENVELOPED | OID_AUTH_ENVELOPED => Kind::Enveloped {
            authenticated: content_type == OID_AUTH_ENVELOPED,
            recipients: recipient_types(cms),
        },
        OID_SIGNED => Kind::Signed,
        _ => Kind::Other,
    }
}

fn recipient_types(cms: &CmsContentInfo) -> Vec<Recipient> {
    unsafe {
        let stack = CMS_get0_RecipientInfos(cms.as_ptr());
        if stack.is_null() {
            return Vec::new();
        }
        (0..openssl_sys::OPENSSL_sk_num(stack))
            .map(|i| {
                let ri = openssl_sys::OPENSSL_sk_value(stack, i);
                match CMS_RecipientInfo_type(ri) {
                    CMS_RECIPINFO_TRANS if is_legacy_oaep(ri) => Recipient::LegacyKeyTransport,
                    CMS_RECIPINFO_TRANS => Recipient::KeyTransport,
                    1 => Recipient::KeyAgreement, // CMS_RECIPINFO_AGREE
                    _ => kek_scheme(ri).map_or(Recipient::Unsupported, Recipient::ScommKem),
                }
            })
            .collect()
    }
}

unsafe fn is_legacy_oaep(ri: *mut c_void) -> bool {
    let mut alg: *mut openssl_sys::X509_ALGOR = std::ptr::null_mut();
    if CMS_RecipientInfo_ktri_get0_algs(ri, std::ptr::null_mut(), std::ptr::null_mut(), &mut alg)
        != 1
        || alg.is_null()
    {
        return false;
    }
    let mut obj: *const openssl_sys::ASN1_OBJECT = std::ptr::null();
    let mut ptype: c_int = 0;
    let mut pval: *const c_void = std::ptr::null();
    openssl_sys::X509_ALGOR_get0(&mut obj, &mut ptype, &mut pval, alg);
    ptype == PARAMETERS_ABSENT && oid_text(obj) == OID_RSAES_OAEP
}

fn oid_text(obj: *const openssl_sys::ASN1_OBJECT) -> String {
    if obj.is_null() {
        return String::new();
    }
    let mut buf = [0u8; 128];
    let n = unsafe {
        openssl_sys::OBJ_obj2txt(buf.as_mut_ptr() as *mut c_char, buf.len() as c_int, obj, 1)
    };
    let n = (n.max(0) as usize).min(buf.len() - 1);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Public fields from a small definite-length CMS envelope. Ciphertext,
/// originator certificates and recipient values stay opaque.
pub fn inspect_public_envelope(input: &[u8]) -> Result<(&'static str, String, u8, usize)> {
    if input.len() > 16 * 1024 {
        return Err(too_large());
    }
    envelope_fields(input)
}

/// One RecipientInfo as the envelope names it (ABI 17). The identifiers
/// name a recipient's certificate, never the sender's.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct RecipientRecord {
    /// `ktri`, `kari`, `kekri` or `other`.
    pub kind: &'static str,
    pub issuer: Option<String>,
    /// Uppercase hex, no leading zeros.
    pub serial: Option<String>,
    /// Subject key identifier (or KEK id), uppercase hex.
    pub key_id: Option<String>,
    /// Key transport or agreement algorithm OID.
    pub key_algorithm: Option<String>,
    /// This record names one of the decrypting key's certificates.
    pub matched: bool,
}

/// What a decrypt reports about its envelope beyond the format (ABI 17).
#[derive(Clone, Debug, Default)]
pub struct EnvelopeDetails {
    pub content_cipher_oid: Option<String>,
    pub recipients: Vec<RecipientRecord>,
    /// CA certificates from `originatorInfo`, as PEM, for the intermediate
    /// cache. Never trusted by being here.
    pub ca_certs_pem: Vec<String>,
}

/// Most recipient records reported; the count stays exact.
const MAX_RECIPIENT_RECORDS: usize = 16;

extern "C" {
    fn CMS_get1_certs(cms: *mut openssl_sys::CMS_ContentInfo) -> *mut openssl_sys::stack_st_X509;
    fn CMS_RecipientInfo_ktri_get0_signer_id(
        ri: *mut c_void,
        keyid: *mut *mut openssl_sys::ASN1_OCTET_STRING,
        issuer: *mut *mut openssl_sys::X509_NAME,
        sno: *mut *mut openssl_sys::ASN1_INTEGER,
    ) -> c_int;
    fn CMS_RecipientInfo_kari_get0_alg(
        ri: *mut c_void,
        palg: *mut *mut openssl_sys::X509_ALGOR,
        pukm: *mut *mut openssl_sys::ASN1_OCTET_STRING,
    ) -> c_int;
    fn CMS_RecipientInfo_kari_get0_reks(ri: *mut c_void) -> *mut openssl_sys::OPENSSL_STACK;
    fn CMS_RecipientEncryptedKey_get0_id(
        rek: *mut c_void,
        keyid: *mut *mut openssl_sys::ASN1_OCTET_STRING,
        tm: *mut *mut c_void,
        other: *mut *mut c_void,
        issuer: *mut *mut openssl_sys::X509_NAME,
        sno: *mut *mut openssl_sys::ASN1_INTEGER,
    ) -> c_int;
    fn CMS_RecipientInfo_kekri_get0_id(
        ri: *mut c_void,
        palg: *mut *mut openssl_sys::X509_ALGOR,
        pid: *mut *mut openssl_sys::ASN1_STRING,
        pdate: *mut *mut c_void,
        potherid: *mut *mut openssl_sys::ASN1_OBJECT,
        pothertype: *mut *mut openssl_sys::ASN1_TYPE,
    ) -> c_int;
}

/// Cipher, recipient records and `originatorInfo` CA certificates of an
/// EnvelopedData or AuthEnvelopedData. `certs` are the decrypting key's
/// certificates, to mark the records that name them. Fields that cannot be
/// read stay empty; this never fails a decrypt.
pub(crate) fn envelope_details(der: &[u8], certs: &[openssl::x509::X509]) -> EnvelopeDetails {
    let mut out = EnvelopeDetails {
        content_cipher_oid: envelope_fields(der).ok().map(|f| f.1),
        ..Default::default()
    };
    let Ok(cms) = CmsContentInfo::from_der(der) else {
        let _ = openssl::error::ErrorStack::get();
        return out;
    };
    let ids: Vec<(Vec<u8>, Vec<u8>)> = certs
        .iter()
        .filter_map(|c| {
            let issuer = c.issuer_name().to_der().ok()?;
            let serial = c.serial_number().to_bn().ok()?.to_vec();
            Some((issuer, serial))
        })
        .collect();
    let skis: Vec<Vec<u8>> = certs
        .iter()
        .filter_map(|c| c.subject_key_id().map(|s| s.as_slice().to_vec()))
        .collect();
    unsafe {
        let certs = CMS_get1_certs(cms.as_ptr());
        if !certs.is_null() {
            let stack = openssl::stack::Stack::<openssl::x509::X509>::from_ptr(certs);
            out.ca_certs_pem = crate::trust::ca_certs_pem(&stack);
        }
        let stack = CMS_get0_RecipientInfos(cms.as_ptr());
        if !stack.is_null() {
            for i in 0..openssl_sys::OPENSSL_sk_num(stack) {
                if out.recipients.len() >= MAX_RECIPIENT_RECORDS {
                    break;
                }
                let ri = openssl_sys::OPENSSL_sk_value(stack, i);
                out.recipients.extend(recipient_records(ri, &ids, &skis));
            }
            out.recipients.truncate(MAX_RECIPIENT_RECORDS);
        }
    }
    let _ = openssl::error::ErrorStack::get();
    out
}

unsafe fn recipient_records(
    ri: *mut c_void,
    ids: &[(Vec<u8>, Vec<u8>)],
    skis: &[Vec<u8>],
) -> Vec<RecipientRecord> {
    use foreign_types::ForeignTypeRef;
    use openssl::asn1::{Asn1IntegerRef, Asn1StringRef};
    use openssl::x509::X509NameRef;
    let record = |kind,
                      keyid: *mut openssl_sys::ASN1_OCTET_STRING,
                      issuer: *mut openssl_sys::X509_NAME,
                      sno: *mut openssl_sys::ASN1_INTEGER,
                      alg: *mut openssl_sys::X509_ALGOR| {
        let key_id = (!keyid.is_null())
            .then(|| Asn1StringRef::from_ptr(keyid.cast()).as_slice().to_vec());
        let issuer_der = (!issuer.is_null())
            .then(|| X509NameRef::from_ptr(issuer).to_der().ok())
            .flatten();
        let serial = (!sno.is_null())
            .then(|| Asn1IntegerRef::from_ptr(sno).to_bn().ok())
            .flatten();
        let serial_bytes = serial.as_ref().map(|b| b.to_vec());
        let matched = match (&issuer_der, &serial_bytes, &key_id) {
            (Some(i), Some(s), _) => ids.iter().any(|(ci, cs)| ci == i && cs == s),
            (_, _, Some(k)) => skis.iter().any(|s| s == k),
            _ => false,
        };
        RecipientRecord {
            kind,
            issuer: (!issuer.is_null()).then(|| crate::certinfo::dn(X509NameRef::from_ptr(issuer))),
            serial: serial_bytes.map(|b| crate::certinfo::upper_hex(&b)),
            key_id: key_id.map(|k| crate::certinfo::upper_hex(&k)),
            key_algorithm: algorithm_text(alg),
            matched,
        }
    };
    match CMS_RecipientInfo_type(ri) {
        CMS_RECIPINFO_TRANS => {
            let (mut keyid, mut issuer, mut sno) =
                (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
            let mut alg = std::ptr::null_mut();
            CMS_RecipientInfo_ktri_get0_signer_id(ri, &mut keyid, &mut issuer, &mut sno);
            CMS_RecipientInfo_ktri_get0_algs(ri, std::ptr::null_mut(), std::ptr::null_mut(), &mut alg);
            vec![record("ktri", keyid, issuer, sno, alg)]
        }
        1 => {
            // CMS_RECIPINFO_AGREE: one record per RecipientEncryptedKey.
            let mut alg = std::ptr::null_mut();
            CMS_RecipientInfo_kari_get0_alg(ri, &mut alg, std::ptr::null_mut());
            let reks = CMS_RecipientInfo_kari_get0_reks(ri);
            if reks.is_null() {
                return Vec::new();
            }
            (0..openssl_sys::OPENSSL_sk_num(reks))
                .map(|j| {
                    let rek = openssl_sys::OPENSSL_sk_value(reks, j);
                    let (mut keyid, mut issuer, mut sno) =
                        (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
                    CMS_RecipientEncryptedKey_get0_id(
                        rek,
                        &mut keyid,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &mut issuer,
                        &mut sno,
                    );
                    record("kari", keyid, issuer, sno, alg)
                })
                .collect()
        }
        2 => {
            // CMS_RECIPINFO_KEK: a Scomm KEM recipient, named by its KEK id.
            let (mut alg, mut id) = (std::ptr::null_mut(), std::ptr::null_mut());
            CMS_RecipientInfo_kekri_get0_id(
                ri,
                &mut alg,
                &mut id,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            vec![record("kekri", id.cast(), std::ptr::null_mut(), std::ptr::null_mut(), alg)]
        }
        // CMS_RECIPINFO_KEM: a standard ML-KEM recipient (RFC 9629).
        5 => vec![RecipientRecord {
            kind: "kemri",
            ..Default::default()
        }],
        _ => vec![RecipientRecord {
            kind: "other",
            ..Default::default()
        }],
    }
}

unsafe fn algorithm_text(alg: *mut openssl_sys::X509_ALGOR) -> Option<String> {
    if alg.is_null() {
        return None;
    }
    let mut obj: *const openssl_sys::ASN1_OBJECT = std::ptr::null();
    openssl_sys::X509_ALGOR_get0(&mut obj, std::ptr::null_mut(), std::ptr::null_mut(), alg);
    Some(oid_text(obj)).filter(|t| !t.is_empty())
}

/// Format, content cipher OID, version and recipient count of a definite-
/// length envelope. Ciphertext and recipient values stay opaque.
fn envelope_fields(input: &[u8]) -> Result<(&'static str, String, u8, usize)> {
    use yasna::{ASN1Error, ASN1ErrorKind, Tag};
    let invalid = || ASN1Error::new(ASN1ErrorKind::Invalid);
    yasna::parse_der(input, |r| {
        r.read_sequence(|r| {
            let kind = r.next().read_oid()?;
            let format = match kind.to_string().as_str() {
                OID_ENVELOPED => "enveloped_data",
                OID_AUTH_ENVELOPED => "auth_enveloped_data",
                _ => return Err(invalid()),
            };
            r.next().read_tagged(Tag::context(0), |r| {
                r.read_sequence(|r| {
                    let version = r.next().read_u8()?;
                    r.read_optional(|r| {
                        if r.lookahead_tag()? != Tag::context(0) {
                            return Err(invalid());
                        }
                        r.read_der()
                    })?;
                    let mut recipients = 0;
                    r.next().read_set_of(|r| {
                        if recipients == 64 {
                            return Err(invalid());
                        }
                        r.read_der()?;
                        recipients += 1;
                        Ok(())
                    })?;
                    if recipients == 0 {
                        return Err(invalid());
                    }
                    let mut oid = String::new();
                    r.next().read_sequence(|r| {
                        r.next().read_oid()?;
                        oid = r.next().read_sequence(|r| {
                            let oid = r.next().read_oid()?.to_string();
                            if oid.len() > 127 {
                                return Err(invalid());
                            }
                            r.read_optional(|r| r.read_der())?;
                            Ok(oid)
                        })?;
                        r.read_optional(|r| {
                            if r.lookahead_tag()? != Tag::context(0) {
                                return Err(invalid());
                            }
                            r.read_der()
                        })?;
                        Ok(())
                    })?;
                    // Bounded outer attributes and MAC. No child object is decoded.
                    for _ in 0..3 {
                        if r.read_optional(|r| r.read_der())?.is_none() {
                            break;
                        }
                    }
                    Ok((format, oid, version, recipients))
                })
            })
        })
    })
    .map_err(|_| SmimeError::MalformedMessage)
}
