//! Reader for standard CMS encryption, parsed and opened by OpenSSL only
//! (`design.md` D1, D2, D4, D5): AuthEnvelopedData (F1) and other clients'
//! EnvelopedData (F0-std) with RSA key transport.

use std::ffi::{c_char, c_int, c_long, c_void};
use std::ptr;
use std::sync::OnceLock;

use foreign_types::ForeignType;
use openssl::cms::CmsContentInfo;
use openssl::error::ErrorStack;
use openssl::x509::X509;
use openssl_sys as ffi;
use scomm_smime_core::*;
use yasna::models::ObjectIdentifier;
use yasna::tags::TAG_OCTETSTRING;
use yasna::PCBit;

use crate::bundle::KeyBundle;
use crate::cert::rsa_from_pkcs8;

// Present in the linked libcrypto but not bound by openssl-sys.
extern "C" {
    fn CMS_decrypt_set1_pkey(
        cms: *mut ffi::CMS_ContentInfo,
        pk: *mut ffi::EVP_PKEY,
        cert: *mut ffi::X509,
    ) -> c_int;
    fn OPENSSL_cleanse(ptr: *mut c_void, len: usize);
    fn BIO_free(b: *mut ffi::BIO) -> c_int;
    fn CMS_get0_content(cms: *mut ffi::CMS_ContentInfo) -> *mut *mut ffi::ASN1_OCTET_STRING;
    fn BIO_meth_new(kind: c_int, name: *const c_char) -> *mut ffi::BIO_METHOD;
    fn BIO_meth_set_write(
        method: *mut ffi::BIO_METHOD,
        write: unsafe extern "C" fn(*mut ffi::BIO, *const c_char, c_int) -> c_int,
    ) -> c_int;
    fn BIO_meth_set_ctrl(
        method: *mut ffi::BIO_METHOD,
        ctrl: unsafe extern "C" fn(*mut ffi::BIO, c_int, c_long, *mut c_void) -> c_long,
    ) -> c_int;
    fn BIO_set_data(b: *mut ffi::BIO, data: *mut c_void);
    fn BIO_get_data(b: *mut ffi::BIO) -> *mut c_void;
    fn BIO_set_init(b: *mut ffi::BIO, init: c_int);
}

/// `BIO_TYPE_SOURCE_SINK` and `BIO_CTRL_FLUSH` from `openssl/bio.h`.
const BIO_TYPE_SOURCE_SINK: c_int = 0x0400;
const BIO_CTRL_FLUSH: c_int = 11;

/// Collects decrypted content in the buffer the caller will receive. Wiped
/// unless [`PlaintextSink::take`] hands it out.
struct PlaintextSink(Vec<u8>);

impl PlaintextSink {
    fn write(&mut self, data: &[u8]) {
        if self.0.capacity() - self.0.len() < data.len() {
            // Grow by hand, so the outgrown buffer is wiped.
            let mut larger = Vec::with_capacity((self.0.len() + data.len()) * 2);
            larger.extend_from_slice(&self.0);
            cleanse(&mut self.0);
            self.0 = larger;
        }
        self.0.extend_from_slice(data);
    }

    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for PlaintextSink {
    fn drop(&mut self) {
        cleanse(&mut self.0);
    }
}

unsafe extern "C" fn sink_write(b: *mut ffi::BIO, data: *const c_char, len: c_int) -> c_int {
    let sink = BIO_get_data(b).cast::<PlaintextSink>();
    if sink.is_null() || data.is_null() || len < 0 {
        return -1;
    }
    (*sink).write(std::slice::from_raw_parts(data.cast(), len as usize));
    len
}

unsafe extern "C" fn sink_ctrl(
    _: *mut ffi::BIO,
    command: c_int,
    _: c_long,
    _: *mut c_void,
) -> c_long {
    c_long::from(command == BIO_CTRL_FLUSH)
}

/// The BIO type that writes into a [`PlaintextSink`], made once.
fn sink_method() -> *mut ffi::BIO_METHOD {
    static METHOD: OnceLock<usize> = OnceLock::new();
    *METHOD.get_or_init(|| unsafe {
        let method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, c"scomm plaintext".as_ptr());
        if !method.is_null() {
            BIO_meth_set_write(method, sink_write);
            BIO_meth_set_ctrl(method, sink_ctrl);
        }
        method as usize
    }) as *mut ffi::BIO_METHOD
}

/// Drains OpenSSL's error queue so a failure here does not leak into the
/// next caller's error report.
pub(crate) fn ossl_failed(e: SmimeError) -> SmimeError {
    let _ = ErrorStack::get();
    e
}

/// Wipes a buffer that held plaintext or key material.
pub(crate) fn cleanse(buf: &mut [u8]) {
    if !buf.is_empty() {
        unsafe { OPENSSL_cleanse(buf.as_mut_ptr().cast(), buf.len()) };
    }
}

/// RFC 5084 allows GCM tags of 12 to 16 bytes. OpenSSL 4.1 CMS accepts a
/// `mac` as short as 4 bytes (forgeable by trial at about 2^-32), so the
/// engine enforces the range itself.
const GCM_TAG_LEN: std::ops::RangeInclusive<usize> = 12..=16;
const AUTH_ENVELOPED_ARCS: &[u64] = &[1, 2, 840, 113549, 1, 9, 16, 1, 23];

/// Length of the AuthEnvelopedData `mac`, or `None` for any other content
/// type. `der` is OpenSSL's own DER re-encoding, so BER input is covered; the
/// encrypted content may be left out of it.
/// `mac` is the only universal OCTET STRING directly inside
/// AuthEnvelopedData (RFC 5083 section 2.1).
fn auth_tag_len(der: &[u8]) -> Result<Option<usize>> {
    let auth_enveloped = ObjectIdentifier::from_slice(AUTH_ENVELOPED_ARCS);
    yasna::parse_der(der, |r| {
        r.read_sequence(|r| {
            if r.next().read_oid()? != auth_enveloped {
                r.next().read_der()?;
                return Ok(None);
            }
            r.next().read_tagged(yasna::Tag::context(0), |r| {
                r.read_sequence(|r| {
                    let mut mac = None;
                    while let Some(v) = r.read_optional(|r| r.read_tagged_der())? {
                        if mac.is_none()
                            && v.tag() == TAG_OCTETSTRING
                            && v.pcbit() == PCBit::Primitive
                        {
                            mac = Some(v.value().len());
                        }
                    }
                    Ok(mac.or(Some(0)))
                })
            })
        })
    })
    .map_err(|_| SmimeError::MalformedMessage)
}

/// D5: decrypts the content with the CEK a recipient already set. Bytes leave
/// only if OpenSSL reports success; the buffer is cleansed either way.
pub(crate) unsafe fn release_plaintext(cms: &CmsContentInfo) -> Result<Vec<u8>> {
    // Encode everything but the content, which can be many megabytes and is
    // not needed to read the tag length. It is an OPTIONAL field.
    let slot = CMS_get0_content(cms.as_ptr());
    if slot.is_null() {
        return Err(ossl_failed(SmimeError::MalformedMessage));
    }
    let content = ptr::replace(slot, ptr::null_mut());
    let encoded = cms.to_der();
    *slot = content;
    let der = encoded.map_err(|_| ossl_failed(SmimeError::MalformedMessage))?;
    // CBC content says nothing about why it does not open.
    let mut failure = SmimeError::DecryptionFailed;
    if let Some(n) = auth_tag_len(&der)? {
        if !GCM_TAG_LEN.contains(&n) {
            return Err(SmimeError::IntegrityFailed);
        }
        failure = SmimeError::IntegrityFailed;
    }
    // Decryption never makes the content longer.
    let expected = if content.is_null() {
        0
    } else {
        ffi::ASN1_STRING_length(content.cast()).max(0) as usize
    };
    let mut sink = PlaintextSink(Vec::with_capacity(expected));
    let method = sink_method();
    let out = if method.is_null() {
        ptr::null_mut()
    } else {
        ffi::BIO_new(method)
    };
    if out.is_null() {
        return Err(ossl_failed(SmimeError::Internal("BIO".into())));
    }
    BIO_set_data(out, ptr::from_mut(&mut sink).cast());
    BIO_set_init(out, 1);
    let ok = ffi::CMS_decrypt(
        cms.as_ptr(),
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::null_mut(),
        out,
        ffi::CMS_BINARY,
    );
    BIO_free(out);
    if ok == 1 {
        Ok(sink.take())
    } else {
        Err(ossl_failed(failure))
    }
}

/// Opens a standard enveloped message with the bundle's RSA keys (D2).
///
/// Each key is offered with its certificate, so OpenSSL only tries the
/// KeyTransRecipientInfo naming that certificate. When that RSA decryption
/// fails OpenSSL still reports a match and goes on with a random CEK, so a
/// bad wrapped key and bad content look the same (`cms_smime.c`, MMA defence);
/// the content step then fails. A failing key does not stop the next (D4).
pub(crate) fn decrypt(
    der: &[u8],
    authenticated: bool,
    bundle: &KeyBundle,
) -> Result<DecryptResult> {
    let cms =
        CmsContentInfo::from_der(der).map_err(|_| ossl_failed(SmimeError::MalformedMessage))?;
    let format = if authenticated {
        FORMAT_F1
    } else {
        FORMAT_F0_STD
    };
    let mut matched = false;
    let mut bad_key = None;
    for entry in bundle
        .encryption_entries()
        .filter(|e| {
            (e.alg.contains("rsa") || crate::ec::Curve::from_encryption(&e.alg).is_some())
                && !e.cert_pem.is_empty()
        })
    {
        let Some(pkcs8) = entry.pkcs8_b64.as_ref() else {
            continue;
        };
        let key = match crate::ec::Curve::from_encryption(&entry.alg) {
            Some(curve) => crate::ec::private_key(entry, curve),
            None => rsa_from_pkcs8(pkcs8.as_bytes()),
        };
        let key = match key {
            Ok(key) => key,
            Err(e) => {
                bad_key = Some(e);
                continue;
            }
        };
        // The current certificate, then those a D1 reissue replaced: an
        // older message names the certificate it was encrypted to.
        for pem in std::iter::once(&entry.cert_pem).chain(entry.alias_certs.iter()) {
            let cert = match X509::from_pem(pem.as_bytes()) {
                Ok(cert) => cert,
                Err(_) => {
                    bad_key = Some(ossl_failed(SmimeError::InvalidKey("X.509".into())));
                    continue;
                }
            };
            if unsafe { CMS_decrypt_set1_pkey(cms.as_ptr(), key.as_ptr(), cert.as_ptr()) } != 1
            {
                let _ = ErrorStack::get();
                continue;
            }
            matched = true;
            if let Ok(plaintext) = unsafe { release_plaintext(&cms) } {
                return Ok(DecryptResult {
                    plaintext,
                    algorithm: entry.alg.clone(),
                    format: format.to_string(),
                });
            }
        }
    }
    Err(if matched && authenticated {
        SmimeError::IntegrityFailed
    } else if matched {
        SmimeError::DecryptionFailed
    } else {
        bad_key.unwrap_or(SmimeError::WrongPrivateKey)
    })
}

/// Opens a standard enveloped message with one key a provider holds and its
/// certificate (`add-windows-certificate-store-keys` D1). `Ok(None)` when
/// no recipient names the certificate or the key could not open it; the
/// provider's own status says which. Clear that status before the call.
pub(crate) fn decrypt_with_pkey(
    der: &[u8],
    key: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
    cert: &X509,
) -> Result<Option<Vec<u8>>> {
    let cms =
        CmsContentInfo::from_der(der).map_err(|_| ossl_failed(SmimeError::MalformedMessage))?;
    if unsafe { CMS_decrypt_set1_pkey(cms.as_ptr(), foreign_types::ForeignTypeRef::as_ptr(key), cert.as_ptr()) } != 1 {
        let _ = ErrorStack::get();
        return Ok(None);
    }
    #[allow(unused_mut)]
    let mut plaintext = unsafe { release_plaintext(&cms) }?;
    // OpenSSL hides a failed key operation and opens the content with a
    // random key, which has valid AES-CBC padding about 1 time in 256: with a
    // failed operation the plaintext is garbage. The provider reports no
    // failure for bad RSA PKCS #1 v1.5 padding (N1), so this tells nothing
    // about it.
    #[cfg(extkeys)]
    if crate::extkey::key_operation_failed() {
        crate::wipe(&mut plaintext);
        return Err(SmimeError::WrongPrivateKey);
    }
    Ok(Some(plaintext))
}
