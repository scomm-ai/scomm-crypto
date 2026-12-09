//! Opaque-signed S/MIME (`smime-type=signed-data`, audit A2): SignedData that
//! carries its content. Splitting it into the content and a detached copy of
//! the same SignedData lets the detached verifier judge it, so both forms get
//! one verdict, one set of details and one trust check.

use std::ffi::c_int;

use foreign_types::ForeignType;
use openssl::cms::CmsContentInfo;
use openssl_sys as ffi;
use scomm_smime_core::*;

use crate::classify::{classify, too_large, Kind, MAX_PLAINTEXT_LEN};

extern "C" {
    fn CMS_get0_content(cms: *mut ffi::CMS_ContentInfo) -> *mut *mut ffi::ASN1_OCTET_STRING;
    fn CMS_set_detached(cms: *mut ffi::CMS_ContentInfo, detached: c_int) -> c_int;
}

/// `(content, detached_signed_data_der)` for an attached SignedData. Anything
/// else (enveloped data, a detached signature, legacy formats) is refused as
/// malformed: it is not opaque-signed mail.
pub fn split_attached(input: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let parsed = classify(input)?;
    if parsed.kind != Kind::Signed {
        return Err(SmimeError::MalformedMessage);
    }
    let cms = CmsContentInfo::from_der(&parsed.der).map_err(|_| {
        let _ = openssl::error::ErrorStack::get();
        SmimeError::MalformedMessage
    })?;
    unsafe {
        let slot = CMS_get0_content(cms.as_ptr());
        if slot.is_null() || (*slot).is_null() {
            let _ = openssl::error::ErrorStack::get();
            return Err(SmimeError::MalformedMessage);
        }
        let n = ffi::ASN1_STRING_length(*slot as *const ffi::ASN1_STRING);
        if n < 0 {
            return Err(SmimeError::MalformedMessage);
        }
        if n as usize > MAX_PLAINTEXT_LEN {
            return Err(too_large());
        }
        let data = ffi::ASN1_STRING_get0_data(*slot as *const ffi::ASN1_STRING);
        let content = if n == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(data, n as usize).to_vec()
        };
        if CMS_set_detached(cms.as_ptr(), 1) != 1 {
            let _ = openssl::error::ErrorStack::get();
            return Err(SmimeError::Internal("CMS_set_detached".into()));
        }
        let detached = cms
            .to_der()
            .map_err(|e| SmimeError::Internal(e.to_string()))?;
        Ok((content, detached))
    }
}
