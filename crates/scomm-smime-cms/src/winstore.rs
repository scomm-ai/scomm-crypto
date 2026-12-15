//! Keys in an operating-system store: the Windows certificate store
//! (secMail0 openspec `add-windows-certificate-store-keys`, design D1, D4,
//! D5, D7) and the macOS Keychain (`add-macos-keychain-keys`, M1 to M5).
//!
//! Listing reads certificate properties only. Signing and decryption open
//! the key through `native/oskeys_core.c` and the platform backend
//! (`winkeys.c`, `mackeys.c`), which expose it to OpenSSL as a
//! provider-backed `EVP_PKEY`; the same CMS code as for Vault keys then
//! builds and opens the messages. No private key is ever exported, and no
//! handle leaves this module.
//!
//! `store` names a CurrentUser store on Windows. On macOS it is empty for
//! the user's keychains, or a keychain file path (tests only).
//!
//! [recipients] is platform independent: it lists a message's CMS recipient
//! identifiers so the app can pick candidate keys without parsing CMS.

use std::ffi::c_int;

use foreign_types::ForeignType;
use openssl::cms::CmsContentInfo;
use openssl::x509::X509;
use openssl_sys as ffi;
use scomm_smime_core::*;
use serde_json::{json, Value};

use crate::classify::{classify, Kind, Recipient};
use crate::reader::ossl_failed;

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A serial number as its big-endian magnitude in lowercase hex, the form
/// both certificates and recipient identifiers are compared in.
unsafe fn serial_hex(sno: *const ffi::ASN1_INTEGER) -> Option<String> {
    if sno.is_null() {
        return None;
    }
    let bn = ffi::ASN1_INTEGER_to_BN(sno, std::ptr::null_mut());
    if bn.is_null() {
        return None;
    }
    let bn = openssl::bn::BigNum::from_ptr(bn);
    Some(hex(&bn.to_vec()))
}

unsafe fn name_der_hex(name: *mut ffi::X509_NAME) -> Option<String> {
    if name.is_null() {
        return None;
    }
    let mut out: *mut u8 = std::ptr::null_mut();
    let n = ffi::i2d_X509_NAME(name, &mut out);
    if n <= 0 || out.is_null() {
        return None;
    }
    let v = std::slice::from_raw_parts(out, n as usize).to_vec();
    CRYPTO_free(out.cast(), c"winstore".as_ptr(), 0);
    Some(hex(&v))
}

unsafe fn octets_hex(s: *const ffi::ASN1_OCTET_STRING) -> Option<String> {
    if s.is_null() {
        return None;
    }
    let len = ffi::ASN1_STRING_length(s.cast());
    let data = ffi::ASN1_STRING_get0_data(s.cast());
    if data.is_null() || len <= 0 {
        return None;
    }
    Some(hex(std::slice::from_raw_parts(data, len as usize)))
}

extern "C" {
    fn CRYPTO_free(ptr: *mut std::ffi::c_void, file: *const std::ffi::c_char, line: c_int);
    fn CMS_get0_RecipientInfos(cms: *mut ffi::CMS_ContentInfo) -> *mut ffi::OPENSSL_STACK;
    fn CMS_RecipientInfo_type(ri: *mut std::ffi::c_void) -> c_int;
    fn CMS_RecipientInfo_ktri_get0_signer_id(
        ri: *mut std::ffi::c_void,
        keyid: *mut *mut ffi::ASN1_OCTET_STRING,
        issuer: *mut *mut ffi::X509_NAME,
        sno: *mut *mut ffi::ASN1_INTEGER,
    ) -> c_int;
    fn CMS_RecipientInfo_kari_get0_reks(ri: *mut std::ffi::c_void) -> *mut ffi::OPENSSL_STACK;
    fn CMS_RecipientEncryptedKey_get0_id(
        rek: *mut std::ffi::c_void,
        keyid: *mut *mut ffi::ASN1_OCTET_STRING,
        tm: *mut *mut std::ffi::c_void,
        other: *mut *mut std::ffi::c_void,
        issuer: *mut *mut ffi::X509_NAME,
        sno: *mut *mut ffi::ASN1_INTEGER,
    ) -> c_int;
}

const CMS_RECIPINFO_TRANS: c_int = 0;
const CMS_RECIPINFO_AGREE: c_int = 1;

/// The CMS recipient identifiers of an enveloped message, in order, as a
/// JSON array of `{index, encrypted_key_index?, issuer_der?, serial?, ski?,
/// supported}` (lowercase hex). Values are DER, compared byte for byte.
pub fn recipients(message: &[u8]) -> Result<String> {
    let parsed = classify(message)?;
    let Kind::Enveloped {
        recipients: kinds, ..
    } = &parsed.kind
    else {
        return Err(SmimeError::MalformedMessage);
    };
    let cms = CmsContentInfo::from_der(&parsed.der)
        .map_err(|_| ossl_failed(SmimeError::MalformedMessage))?;
    let mut out = Vec::new();
    unsafe {
        let stack = CMS_get0_RecipientInfos(cms.as_ptr());
        let n = if stack.is_null() {
            0
        } else {
            ffi::OPENSSL_sk_num(stack)
        };
        for i in 0..n {
            let ri = ffi::OPENSSL_sk_value(stack, i);
            let kind = kinds
                .get(i as usize)
                .copied()
                .unwrap_or(Recipient::Unsupported);
            match CMS_RecipientInfo_type(ri) {
                CMS_RECIPINFO_TRANS => {
                    let mut keyid = std::ptr::null_mut();
                    let mut issuer = std::ptr::null_mut();
                    let mut sno = std::ptr::null_mut();
                    CMS_RecipientInfo_ktri_get0_signer_id(ri, &mut keyid, &mut issuer, &mut sno);
                    out.push(json!({
                        "index": i,
                        "issuer_der": name_der_hex(issuer),
                        "serial": serial_hex(sno),
                        "ski": octets_hex(keyid),
                        "supported": kind == Recipient::KeyTransport,
                    }));
                }
                CMS_RECIPINFO_AGREE => {
                    let reks = CMS_RecipientInfo_kari_get0_reks(ri);
                    let m = if reks.is_null() {
                        0
                    } else {
                        ffi::OPENSSL_sk_num(reks)
                    };
                    for j in 0..m {
                        let rek = ffi::OPENSSL_sk_value(reks, j);
                        let mut keyid = std::ptr::null_mut();
                        let mut issuer = std::ptr::null_mut();
                        let mut sno = std::ptr::null_mut();
                        CMS_RecipientEncryptedKey_get0_id(
                            rek,
                            &mut keyid,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            &mut issuer,
                            &mut sno,
                        );
                        out.push(json!({
                            "index": i,
                            "encrypted_key_index": j,
                            "issuer_der": name_der_hex(issuer),
                            "serial": serial_hex(sno),
                            "ski": octets_hex(keyid),
                            "supported": true,
                        }));
                    }
                }
                _ => out.push(json!({ "index": i, "supported": false })),
            }
        }
    }
    let _ = openssl::error::ErrorStack::get();
    Ok(Value::Array(out).to_string())
}

/// Descriptor fields for one store certificate, or `None` when it is not a
/// usable e-mail identity (design D4).
pub(crate) fn describe(der: &[u8], storage: &str, cng: bool) -> Option<Value> {
    let cert = X509::from_der(der).ok()?;
    let key = cert.public_key().ok()?;
    let emails: Vec<String> = {
        let mut v: Vec<String> = cert
            .subject_alt_names()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|n| n.email().map(|e| e.trim().to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        if v.is_empty() {
            for e in cert
                .subject_name()
                .entries_by_nid(openssl::nid::Nid::PKCS9_EMAILADDRESS)
            {
                if let Ok(s) = e.data().to_string() {
                    v.push(s.trim().to_ascii_lowercase());
                }
            }
        }
        v.sort();
        v.dedup();
        v
    };
    if emails.is_empty() {
        return None;
    }
    let ku = unsafe { ffi::X509_get_key_usage(cert.as_ptr()) };
    let eku = unsafe { X509_get_extended_key_usage(cert.as_ptr()) };
    const KU_DIGITAL_SIGNATURE: u32 = 0x80;
    const KU_NON_REPUDIATION: u32 = 0x40;
    const KU_KEY_ENCIPHERMENT: u32 = 0x20;
    const KU_KEY_AGREEMENT: u32 = 0x08;
    const XKU_SMIME: u32 = 0x4;
    const XKU_ANYEKU: u32 = 0x100;
    if eku != u32::MAX && eku & (XKU_SMIME | XKU_ANYEKU) == 0 {
        return None;
    }
    let ku_allows = |bits: u32| ku == u32::MAX || ku & bits != 0;
    let (algorithm, sign_algs, decrypt_algs): (&str, Vec<&str>, Vec<&str>) =
        match (key.id(), key.bits()) {
            (openssl::pkey::Id::RSA, _) => (
                "rsa",
                vec![ALG_RSA_PKCS1, ALG_RSA_PSS],
                vec!["rsa-pkcs1v15", "rsa-oaep"],
            ),
            (openssl::pkey::Id::EC, 256) => ("ecdsa-p256", vec![ALG_ECDSA_P256], vec!["ecdh-p256"]),
            (openssl::pkey::Id::EC, 384) => ("ecdsa-p384", vec![ALG_ECDSA_P384], vec!["ecdh-p384"]),
            (openssl::pkey::Id::EC, 521) => ("ecdsa-p521", vec![ALG_ECDSA_P521], vec!["ecdh-p521"]),
            // Listed, but Windows keys of other types are unsupported (D1).
            _ => ("unsupported", vec![], vec![]),
        };
    let can_sign = ku_allows(KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION);
    let can_decrypt = if algorithm == "rsa" {
        ku_allows(KU_KEY_ENCIPHERMENT)
    } else {
        ku_allows(KU_KEY_AGREEMENT)
    };
    let sha256 = cert.digest(openssl::hash::MessageDigest::sha256()).ok()?;
    let spki = key.public_key_to_der().ok()?;
    let spki_sha256 = openssl::sha::sha256(&spki);
    let serial = cert.serial_number().to_bn().ok()?.to_vec();
    let issuer_der = cert.issuer_name().to_der().ok()?;
    let lower = storage.to_ascii_lowercase();
    // An iOS token is a smart card or security key (add-apple-device-certificates A7).
    let hardware = if lower.contains("smart card")
        || lower.contains("platform crypto")
        || lower == "ios token"
    {
        Some(true)
    } else {
        None
    };
    // A Keychain key may show the access dialog on first use (design M3);
    // an iOS token asks for its PIN.
    let interaction =
        if lower.contains("smart card") || lower == "macos keychain" || lower.starts_with("ios ") {
            "may_prompt"
        } else {
            "silent"
        };
    let dn = |name: &openssl::x509::X509NameRef| -> String {
        name.entries()
            .filter_map(|e| {
                let k = e.object().nid().short_name().ok()?;
                let v = e.data().to_string().ok()?;
                Some(format!("{k}={v}"))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    use base64::Engine as _;
    Some(json!({
        "cert_der": base64::engine::general_purpose::STANDARD.encode(der),
        "sha256": hex(&sha256),
        "spki_sha256": hex(&spki_sha256),
        "emails": emails,
        "subject": dn(cert.subject_name()),
        "issuer": dn(cert.issuer_name()),
        "issuer_der": hex(&issuer_der),
        "serial": hex(&serial),
        "ski": cert.subject_key_id().map(|s| hex(s.as_slice())),
        "algorithm": algorithm,
        "not_before": asn1_unix(cert.not_before()),
        "not_after": asn1_unix(cert.not_after()),
        "sign_algorithms": if can_sign { sign_algs } else { vec![] },
        "decrypt_algorithms": if can_decrypt { decrypt_algs } else { vec![] },
        "storage": storage,
        "cng": cng,
        "hardware": hardware,
        "interaction": interaction,
    }))
}

fn asn1_unix(t: &openssl::asn1::Asn1TimeRef) -> i64 {
    let epoch = openssl::asn1::Asn1Time::from_unix(0).expect("epoch");
    epoch
        .diff(t)
        .map(|d| d.days as i64 * 86_400 + d.secs as i64)
        .unwrap_or(0)
}

extern "C" {
    fn X509_get_extended_key_usage(x: *mut ffi::X509) -> u32;
}

#[cfg_attr(not(oskeys), allow(dead_code))]
/// Decodes a 64-digit hex SHA-256. Anything but 64 ASCII hex digits is an
/// invalid argument (refactor-device-key-stores N6: slicing a string with
/// multi-byte characters by byte index would panic).
fn sha256_bytes(hex_str: &str) -> Result<[u8; 32]> {
    let bad = || SmimeError::InvalidArgument("certificate hash".into());
    let s = hex_str.trim().as_bytes();
    if s.len() != 64 || !s.iter().all(u8::is_ascii_hexdigit) {
        return Err(bad());
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8).ok_or_else(bad);
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = digit(s[2 * i])? << 4 | digit(s[2 * i + 1])?;
    }
    Ok(out)
}

/// Checks a store name before it reaches the native backends, which are
/// reachable only through this module (their C symbols are not exported).
///
/// - A name with a NUL byte names no store: refuse it rather than let the
///   native side read it as the empty (default) store (N7).
/// - On macOS, iOS and Linux production uses the empty name only. Keychain
///   file paths, `group:<access group>`, `module:<library>` and
///   `nssdb:<dir>` exist for tests and are accepted only in builds with the
///   `test-stores` feature (N5): `module:` would load any library. Windows
///   store names stay open: the store is opened read-only and must exist.
#[cfg_attr(not(oskeys), allow(dead_code))]
fn check_store_name(store: &str) -> Result<()> {
    if store.contains('\0') {
        return Err(SmimeError::InvalidArgument("store name".into()));
    }
    let named_store_needs_tests = cfg!(any(target_vendor = "apple", target_os = "linux"))
        && !cfg!(target_os = "android");
    if named_store_needs_tests && !store.is_empty() && !cfg!(feature = "test-stores") {
        return Err(SmimeError::InvalidArgument(
            "store name (test builds only)".into(),
        ));
    }
    Ok(())
}

/// What a store operation needs from the app.
/// The PIN for one operation of a PKCS #11 key that asks for it on every
/// use (CKA_ALWAYS_AUTHENTICATE). It is used for that operation only and
/// never kept (refactor-device-key-stores N2). Other stores prompt through
/// the OS and take no PIN.
#[derive(Clone, Copy)]
pub enum OpPin<'a> {
    Entered(&'a [u8]),
    /// The reader's PIN pad.
    PinPad,
}

pub struct StoreKey<'a> {
    /// CurrentUser store name on Windows, normally `My`; empty on macOS.
    pub store: &'a str,
    /// SHA-256 of the certificate DER, hex.
    pub cert_sha256: &'a str,
}

#[cfg(oskeys)]
mod native {
    use std::ffi::{c_char, c_int, c_long, c_ulong, c_void};

    #[repr(C)]
    pub struct SwKey {
        _p: [u8; 0],
    }

    pub type ListCb = unsafe extern "C" fn(
        user: *mut c_void,
        der: *const u8,
        len: usize,
        provider: *const c_char,
        cng: c_int,
        keyspec: c_ulong,
    );

    extern "C" {
        pub fn scomm_sw_clear_status();
        pub fn scomm_sw_last_status(hresult: *mut c_long) -> c_int;
        pub fn scomm_sw_key_release(k: *mut SwKey);
        pub fn scomm_sw_key_to_evp(k: *mut SwKey) -> *mut openssl_sys::EVP_PKEY;
        pub fn scomm_sw_provider_ready() -> c_int;
    }

    #[cfg(windows)]
    extern "C" {
        fn scomm_sw_list(name: *const u16, cb: ListCb, user: *mut c_void) -> c_int;
        fn scomm_sw_list_public(name: *const u16, cb: ListCb, user: *mut c_void) -> c_int;
        fn scomm_sw_open_key(name: *const u16, sha256: *const u8, silent: c_int) -> *mut SwKey;
        fn scomm_sw_store_changed(name: *const u16) -> c_int;
    }

    #[cfg(target_os = "ios")]
    extern "C" {
        pub fn scomm_mk_set_managed_identities(identities: *const c_void) -> c_int;
    }

    #[cfg(target_vendor = "apple")]
    extern "C" {
        fn scomm_mk_list(path: *const c_char, cb: ListCb, user: *mut c_void) -> c_int;
        fn scomm_mk_open_key(path: *const c_char, sha256: *const u8, silent: c_int) -> *mut SwKey;
        fn scomm_mk_store_changed(path: *const c_char) -> c_int;
    }

    #[cfg(target_os = "linux")]
    extern "C" {
        fn scomm_pk_list(store: *const c_char, cb: ListCb, user: *mut c_void) -> c_int;
        fn scomm_pk_open_key_ctx(
            store: *const c_char,
            sha256: *const u8,
            silent: c_int,
            pin: *const u8,
            pin_len: usize,
            pin_pad: c_int,
        ) -> *mut SwKey;
        fn scomm_pk_store_changed(store: *const c_char) -> c_int;
        pub fn scomm_pk_login(
            store: *const c_char,
            sha256: *const u8,
            pin: *const u8,
            pin_len: usize,
            token_flags: *mut c_ulong,
        ) -> c_int;
        pub fn scomm_pk_logout(store: *const c_char, sha256: *const u8) -> c_int;
    }

    /// The platform's name, for error details.
    #[cfg(windows)]
    pub const PLATFORM: &str = "Windows";
    #[cfg(target_os = "linux")]
    pub const PLATFORM: &str = "PKCS #11";
    #[cfg(target_os = "macos")]
    pub const PLATFORM: &str = "macOS";
    #[cfg(target_os = "ios")]
    pub const PLATFORM: &str = "iOS";

    /// The store name as the backend takes it: UTF-16 on Windows, a C
    /// string on Apple platforms (a name with a NUL names no store).
    #[cfg(windows)]
    fn name(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    #[cfg(not(windows))]
    pub(super) fn name(s: &str) -> std::ffi::CString {
        std::ffi::CString::new(s).unwrap_or_default()
    }

    pub unsafe fn list(store: &str, cb: ListCb, user: *mut c_void) -> c_int {
        let n = name(store);
        #[cfg(windows)]
        return scomm_sw_list(n.as_ptr(), cb, user);
        #[cfg(target_vendor = "apple")]
        return scomm_mk_list(n.as_ptr(), cb, user);
        #[cfg(target_os = "linux")]
        return scomm_pk_list(n.as_ptr(), cb, user);
    }

    /// Every certificate of a Windows store, with or without a key.
    #[cfg(windows)]
    pub unsafe fn list_public(store: &str, cb: ListCb, user: *mut c_void) -> c_int {
        let n = name(store);
        scomm_sw_list_public(n.as_ptr(), cb, user)
    }

    pub unsafe fn open_key(
        store: &str,
        sha256: &[u8; 32],
        silent: bool,
        #[allow(unused_variables)] pin: Option<super::OpPin>,
    ) -> *mut SwKey {
        let n = name(store);
        #[cfg(windows)]
        return scomm_sw_open_key(n.as_ptr(), sha256.as_ptr(), silent as c_int);
        #[cfg(target_vendor = "apple")]
        return scomm_mk_open_key(n.as_ptr(), sha256.as_ptr(), silent as c_int);
        #[cfg(target_os = "linux")]
        {
            let (p, len, pad) = match pin {
                Some(super::OpPin::Entered(p)) => (p.as_ptr(), p.len(), 0),
                Some(super::OpPin::PinPad) => (std::ptr::null(), 0, 1),
                None => (std::ptr::null(), 0, 0),
            };
            return scomm_pk_open_key_ctx(n.as_ptr(), sha256.as_ptr(), silent as c_int, p, len, pad);
        }
    }

    pub fn changed(store: &str) -> bool {
        let n = name(store);
        #[cfg(windows)]
        return unsafe { scomm_sw_store_changed(n.as_ptr()) == 1 };
        #[cfg(target_vendor = "apple")]
        return unsafe { scomm_mk_store_changed(n.as_ptr()) == 1 };
        #[cfg(target_os = "linux")]
        return unsafe { scomm_pk_store_changed(n.as_ptr()) == 1 };
    }
}

/// Maps the native layer's last status to an engine error.
#[cfg(oskeys)]
fn last_error(default: SmimeError) -> SmimeError {
    let mut hr: std::ffi::c_long = 0;
    let status = unsafe { native::scomm_sw_last_status(&mut hr) };
    let detail = format!("0x{:08x}", hr as u32);
    match status {
        0 => default,
        1 => SmimeError::InvalidArgument(detail),
        2 | 3 | 7 | 10 => SmimeError::KeyUnavailable(detail),
        4 => SmimeError::AuthorizationRequired,
        5 => SmimeError::UserCancelled,
        6 => SmimeError::AccessDenied(detail),
        8 => SmimeError::UnsupportedAlgorithm(format!("{} key {detail}", native::PLATFORM)),
        _ => SmimeError::Internal(format!("{} key {detail}", native::PLATFORM)),
    }
}

/// The certificates in `store` that have a private key and can protect
/// e-mail, as a JSON array of descriptors.
#[cfg(oskeys)]
pub fn store_list(store: &str) -> Result<String> {
    unsafe extern "C" fn collect(
        user: *mut std::ffi::c_void,
        der: *const u8,
        len: usize,
        provider: *const std::ffi::c_char,
        cng: std::ffi::c_int,
        keyspec: std::ffi::c_ulong,
    ) {
        let out = &mut *(user as *mut Vec<Value>);
        let der = std::slice::from_raw_parts(der, len);
        let storage = if provider.is_null() {
            String::new()
        } else {
            std::ffi::CStr::from_ptr(provider)
                .to_string_lossy()
                .into_owned()
        };
        if let Some(mut d) = describe(der, &storage, cng != 0) {
            if cfg!(target_os = "linux") {
                pkcs11_fields(&mut d, keyspec as u64);
            }
            out.push(d);
        }
    }
    check_store_name(store)?;
    let mut found: Vec<Value> = Vec::new();
    unsafe {
        native::scomm_sw_clear_status();
        if native::list(store, collect, (&mut found as *mut Vec<Value>).cast()) != 1 {
            return Err(last_error(SmimeError::KeyUnavailable("store".into())));
        }
    }
    let _ = openssl::error::ErrorStack::get();
    Ok(Value::Array(found).to_string())
}

/// Recipient certificates for `email` in the Windows stores `AddressBook`
/// and `My`, as a JSON array of descriptors (the store listing's fields,
/// `storage` the store name). Only certificates naming `email` that can
/// receive encrypted mail are given, expired ones included so the caller
/// can say why one is not used. No private key is needed and none is
/// touched. `chain_pem`, when present, holds the issuing CA certificates
/// found in the Windows `CA` store, nearest first and without the root, as
/// chain helpers. Nothing here is trusted: the caller checks the chain, the
/// address and revocation before using one (refactor-device-key-stores R8).
#[cfg(all(windows, oskeys))]
pub fn store_public(email: &str) -> Result<String> {
    public_in(&["AddressBook", "My"], email)
}

#[cfg(all(windows, oskeys))]
fn public_in(stores: &[&str], email: &str) -> Result<String> {
    unsafe extern "C" fn collect(
        user: *mut std::ffi::c_void,
        der: *const u8,
        len: usize,
        _provider: *const std::ffi::c_char,
        _cng: std::ffi::c_int,
        _keyspec: std::ffi::c_ulong,
    ) {
        let out = &mut *(user as *mut Vec<Vec<u8>>);
        out.push(std::slice::from_raw_parts(der, len).to_vec());
    }
    let email = email.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') || email.contains('\0') {
        return Err(SmimeError::InvalidArgument("email".into()));
    }
    let mut found: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // Read once, and only when a certificate needs its issuers.
    let mut cas: Option<Vec<X509>> = None;
    for &store in stores {
        let mut ders: Vec<Vec<u8>> = Vec::new();
        unsafe {
            native::scomm_sw_clear_status();
            // A store that does not exist (no AddressBook yet) has nothing.
            if native::list_public(store, collect, (&mut ders as *mut Vec<Vec<u8>>).cast()) != 1 {
                continue;
            }
        }
        for der in ders {
            let Some(mut d) = describe(&der, store, false) else {
                continue;
            };
            // Key fields mean nothing for a certificate without a key.
            if let Some(o) = d.as_object_mut() {
                for k in ["cng", "hardware", "interaction", "sign_algorithms"] {
                    o.remove(k);
                }
            }
            let names = d["emails"].as_array().map(|a| a.iter().any(|e| e == email.as_str()));
            let encrypts = d["decrypt_algorithms"].as_array().is_some_and(|a| !a.is_empty());
            if names == Some(true) && encrypts && seen.insert(d["sha256"].to_string()) {
                if let Ok(leaf) = X509::from_der(&der) {
                    let cas = cas.get_or_insert_with(|| ca_store_certificates());
                    let chain: Vec<String> = issuers_of(&leaf, cas)
                        .iter()
                        .filter_map(|c| c.to_pem().ok())
                        .filter_map(|p| String::from_utf8(p).ok())
                        .collect();
                    if !chain.is_empty() {
                        d["chain_pem"] = Value::String(chain.concat());
                    }
                }
                found.push(d);
            }
        }
    }
    let _ = openssl::error::ErrorStack::get();
    Ok(Value::Array(found).to_string())
}

/// The certificates of the Windows `CA` (intermediate authorities) store.
#[cfg(all(windows, oskeys))]
fn ca_store_certificates() -> Vec<X509> {
    unsafe extern "C" fn collect(
        user: *mut std::ffi::c_void,
        der: *const u8,
        len: usize,
        _provider: *const std::ffi::c_char,
        _cng: std::ffi::c_int,
        _keyspec: std::ffi::c_ulong,
    ) {
        let out = &mut *(user as *mut Vec<Vec<u8>>);
        out.push(std::slice::from_raw_parts(der, len).to_vec());
    }
    let mut ders: Vec<Vec<u8>> = Vec::new();
    unsafe {
        native::scomm_sw_clear_status();
        if native::list_public("CA", collect, (&mut ders as *mut Vec<Vec<u8>>).cast()) != 1 {
            return Vec::new();
        }
    }
    ders.iter().filter_map(|d| X509::from_der(d).ok()).collect()
}

/// The issuing CA certificates of `leaf` found in `cas`, nearest first:
/// each names the previous one's issuer as its subject and its key verifies
/// the previous one's signature. Stops at a self-signed certificate, which
/// is left out: trust anchors come only from the engine's own list. These
/// are chain helpers, never trusted by themselves (R8).
#[cfg_attr(not(all(windows, oskeys)), allow(dead_code))]
pub(crate) fn issuers_of(leaf: &X509, cas: &[X509]) -> Vec<X509> {
    const MAX_DEPTH: usize = 5;
    let mut out: Vec<X509> = Vec::new();
    let mut current = leaf.clone();
    for _ in 0..MAX_DEPTH {
        let Ok(issuer) = current.issuer_name().to_der() else {
            break;
        };
        let next = cas.iter().find(|ca| {
            ca.subject_name().to_der().ok().as_deref() == Some(issuer.as_slice())
                && ca
                    .public_key()
                    .is_ok_and(|k| current.verify(&k).unwrap_or(false))
        });
        let Some(ca) = next else { break };
        let self_signed = ca.subject_name().to_der().ok() == ca.issuer_name().to_der().ok();
        if self_signed || out.iter().any(|c| c.to_der().ok() == ca.to_der().ok()) {
            break;
        }
        out.push(ca.clone());
        current = ca.clone();
    }
    let _ = openssl::error::ErrorStack::get();
    out
}

/// Public recipient certificates are read from Windows stores only for now;
/// other platforms answer unsupported until validated (R8, rollout).
#[cfg(not(all(windows, oskeys)))]
pub fn store_public(_email: &str) -> Result<String> {
    Err(SmimeError::UnsupportedAlgorithm("OS recipient certificates".into()))
}

/// PKCS #11 descriptor fields from the backend's flags (add-linux-pkcs11-
/// keys L2): `hardware` for a hardware slot; `interaction` `needs_pin`,
/// `pin_pad` or `silent`; `key: "after_login"` while private objects are
/// hidden.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn pkcs11_fields(d: &mut Value, flags: u64) {
    const HARDWARE: u64 = 0x1;
    const LOGIN_REQUIRED: u64 = 0x2;
    const PIN_PAD: u64 = 0x4;
    const AFTER_LOGIN: u64 = 0x8;
    const PIN_EACH_USE: u64 = 0x10;
    d["hardware"] = Value::Bool(flags & HARDWARE != 0);
    // The key asks for the PIN on every use: one PIN per operation (N2).
    d["pin_each_use"] = Value::Bool(flags & PIN_EACH_USE != 0);
    d["interaction"] = Value::from(if flags & LOGIN_REQUIRED == 0 {
        "silent"
    } else if flags & PIN_PAD != 0 {
        "pin_pad"
    } else {
        "needs_pin"
    });
    d["key"] = Value::from(if flags & AFTER_LOGIN != 0 {
        "after_login"
    } else {
        "present"
    });
}

/// Logs in to the token holding the certificate `cert_sha256` (hex) with
/// `pin` (`None`: the reader's PIN pad). Linux only (add-linux-pkcs11-keys
/// L3). The result is JSON: `{"logged_in":true}`, or `logged_in` false with
/// `reason` `pin_incorrect` or `pin_locked` and the token's `count_low` and
/// `final_try`. Other failures are errors.
#[cfg(target_os = "linux")]
pub fn store_login(store: &str, cert_sha256: &str, pin: Option<&[u8]>) -> Result<String> {
    const PIN_INCORRECT: i64 = 0xA0;
    const PIN_INVALID: i64 = 0xA1;
    const PIN_LEN_RANGE: i64 = 0xA2;
    const PIN_LOCKED: i64 = 0xA4;
    const COUNT_LOW: u64 = 0x10000;
    const FINAL_TRY: u64 = 0x20000;
    let sha = sha256_bytes(cert_sha256)?;
    check_store_name(store)?;
    let n = native::name(store);
    let mut flags: std::ffi::c_ulong = 0;
    let (ptr, len) = match pin {
        Some(p) => (p.as_ptr(), p.len()),
        None => (std::ptr::null(), 0),
    };
    unsafe {
        native::scomm_sw_clear_status();
        if native::scomm_pk_login(n.as_ptr(), sha.as_ptr(), ptr, len, &mut flags) == 1 {
            return Ok(json!({ "logged_in": true }).to_string());
        }
        let mut code: std::ffi::c_long = 0;
        let status = native::scomm_sw_last_status(&mut code);
        let reason = match code as i64 {
            PIN_INCORRECT | PIN_INVALID | PIN_LEN_RANGE if status == 6 => "pin_incorrect",
            PIN_LOCKED if status == 6 => "pin_locked",
            _ => return Err(last_error(SmimeError::KeyUnavailable("token".into()))),
        };
        let flags = flags as u64;
        Ok(json!({
            "logged_in": false,
            "reason": reason,
            "count_low": flags & COUNT_LOW != 0,
            "final_try": flags & FINAL_TRY != 0,
        })
        .to_string())
    }
}

/// Logs out of the token holding `cert_sha256` ("Lock card"). Linux only.
#[cfg(target_os = "linux")]
pub fn store_logout(store: &str, cert_sha256: &str) -> Result<()> {
    let sha = sha256_bytes(cert_sha256)?;
    check_store_name(store)?;
    let n = native::name(store);
    unsafe {
        native::scomm_sw_clear_status();
        if native::scomm_pk_logout(n.as_ptr(), sha.as_ptr()) != 1 {
            return Err(last_error(SmimeError::KeyUnavailable("token".into())));
        }
    }
    Ok(())
}

/// PKCS #11 login exists on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn store_login(_store: &str, _cert_sha256: &str, _pin: Option<&[u8]>) -> Result<String> {
    Err(SmimeError::UnsupportedAlgorithm("PKCS #11".into()))
}

/// PKCS #11 logout exists on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn store_logout(_store: &str, _cert_sha256: &str) -> Result<()> {
    Err(SmimeError::UnsupportedAlgorithm("PKCS #11".into()))
}

/// Whether the store may have changed since the last call.
#[cfg(oskeys)]
pub fn store_changed(store: &str) -> bool {
    check_store_name(store).is_ok() && native::changed(store)
}

/// An OS key as an OpenSSL key, plus its certificate. The key keeps the
/// native handle alive until it is dropped.
#[cfg(oskeys)]
fn open(
    key: &StoreKey,
    silent: bool,
    pin: Option<OpPin>,
) -> Result<(openssl::pkey::PKey<openssl::pkey::Private>, X509)> {
    let sha = sha256_bytes(key.cert_sha256)?;
    check_store_name(key.store)?;
    if pin.is_some() && !cfg!(target_os = "linux") {
        return Err(SmimeError::InvalidArgument("PIN for an OS-prompted key".into()));
    }
    unsafe {
        native::scomm_sw_clear_status();
        if native::scomm_sw_provider_ready() != 1 {
            return Err(ossl_failed(SmimeError::Internal(format!(
                "{} key provider",
                native::PLATFORM
            ))));
        }
        let k = native::open_key(key.store, &sha, silent, pin);
        if k.is_null() {
            return Err(last_error(SmimeError::KeyUnavailable("certificate".into())));
        }
        let pkey = native::scomm_sw_key_to_evp(k);
        native::scomm_sw_key_release(k);
        if pkey.is_null() {
            return Err(ossl_failed(SmimeError::Internal(format!(
                "{} key object",
                native::PLATFORM
            ))));
        }
        let pkey = openssl::pkey::PKey::<openssl::pkey::Private>::from_ptr(pkey);
        let cert = find_certificate(key)?;
        Ok((pkey, cert))
    }
}

/// The store certificate with this hash, read through the listing path.
#[cfg(oskeys)]
fn find_certificate(key: &StoreKey) -> Result<X509> {
    unsafe extern "C" fn pick(
        user: *mut std::ffi::c_void,
        der: *const u8,
        len: usize,
        _p: *const std::ffi::c_char,
        _c: std::ffi::c_int,
        _k: std::ffi::c_ulong,
    ) {
        let (want, out) = &mut *(user as *mut ([u8; 32], Option<Vec<u8>>));
        let der = std::slice::from_raw_parts(der, len);
        if out.is_none() && openssl::sha::sha256(der) == *want {
            *out = Some(der.to_vec());
        }
    }
    let mut state: ([u8; 32], Option<Vec<u8>>) = (sha256_bytes(key.cert_sha256)?, None);
    unsafe {
        native::list(
            key.store,
            pick,
            (&mut state as *mut ([u8; 32], Option<Vec<u8>>)).cast(),
        );
    }
    let der = state
        .1
        .ok_or_else(|| SmimeError::KeyUnavailable("certificate".into()))?;
    X509::from_der(&der).map_err(|_| ossl_failed(SmimeError::InvalidKey("X.509".into())))
}

/// Detached SignedData over `data` with the OS key of `key`, and the
/// RFC 8551 micalg of the digest used. `encryption` names the certificate
/// to advertise for replies (the same one when `None`); `chain_pem` adds CA
/// intermediates the app already holds.
#[cfg(oskeys)]
pub fn store_sign(
    data: &[u8],
    key: &StoreKey,
    encryption: Option<&StoreKey>,
    chain_pem: Option<&str>,
    interactive: bool,
) -> Result<(Vec<u8>, &'static str)> {
    store_sign_pin(data, key, encryption, chain_pem, interactive, None)
}

/// [store_sign] with the PIN for this one signature (N2).
#[cfg(oskeys)]
pub fn store_sign_pin(
    data: &[u8],
    key: &StoreKey,
    encryption: Option<&StoreKey>,
    chain_pem: Option<&str>,
    interactive: bool,
    pin: Option<OpPin>,
) -> Result<(Vec<u8>, &'static str)> {
    use crate::signed::{capabilities_for_certificate, sign_loaded, LoadedSigner, SignAlg};
    let (pkey, cert) = open(key, !interactive, pin)?;
    let (alg, digest, micalg) = match (pkey.id(), pkey.bits()) {
        (openssl::pkey::Id::RSA, _) => (SignAlg::RsaPkcs1, unsafe { ffi::EVP_sha256() }, "sha-256"),
        (openssl::pkey::Id::EC, 256) => (
            SignAlg::Ecdsa(crate::ec::Curve::P256),
            unsafe { ffi::EVP_sha256() },
            "sha-256",
        ),
        (openssl::pkey::Id::EC, 384) => (
            SignAlg::Ecdsa(crate::ec::Curve::P384),
            unsafe { ffi::EVP_sha384() },
            "sha-384",
        ),
        (openssl::pkey::Id::EC, 521) => (
            SignAlg::Ecdsa(crate::ec::Curve::P521),
            unsafe { ffi::EVP_sha512() },
            "sha-512",
        ),
        _ => {
            return Err(SmimeError::UnsupportedAlgorithm(format!(
                "{} signing key",
                native::PLATFORM
            )))
        }
    };
    let encryption_cert = match encryption {
        Some(e) if e.cert_sha256 != key.cert_sha256 => Some(find_certificate(e)?),
        _ => Some(cert.clone()),
    };
    let mut extra = Vec::new();
    if let Some(pem) = chain_pem.filter(|p| !p.is_empty()) {
        for c in X509::stack_from_pem(pem.as_bytes()).unwrap_or_default() {
            let der = c.to_der().ok();
            if c.to_der().ok() != cert.to_der().ok()
                && !extra.iter().any(|x: &X509| x.to_der().ok() == der)
            {
                extra.push(c);
            }
        }
    }
    let caps = capabilities_for_certificate(encryption_cert.as_ref());
    let signers = [LoadedSigner {
        alg,
        digest,
        cert,
        key: pkey,
    }];
    unsafe { native::scomm_sw_clear_status() };
    let der = sign_loaded(data, &signers, &caps, encryption_cert.as_ref(), &extra)
        .map_err(|e| last_error(e))?;
    crate::signed::check_own_signature(data, &der, &signers[0].cert)?;
    Ok((der, micalg))
}

/// Opens `message` with the first of `candidates` (certificate hashes in
/// `store`, in order) that works. Returns the result and the index of the
/// candidate used. Only standard RSA and EC recipients apply.
#[cfg(oskeys)]
pub fn store_decrypt(
    message: &[u8],
    store: &str,
    candidates: &[String],
    interactive: bool,
) -> Result<(DecryptResult, usize)> {
    store_decrypt_pin(message, store, candidates, interactive, None)
}

/// [store_decrypt] with the PIN for one key (N2): the PIN belongs to one
/// certificate, so exactly one candidate is allowed with it.
#[cfg(oskeys)]
pub fn store_decrypt_pin(
    message: &[u8],
    store: &str,
    candidates: &[String],
    interactive: bool,
    pin: Option<OpPin>,
) -> Result<(DecryptResult, usize)> {
    if pin.is_some() && candidates.len() != 1 {
        return Err(SmimeError::InvalidArgument("one candidate with a PIN".into()));
    }
    let parsed = classify(message)?;
    let authenticated = match &parsed.kind {
        Kind::Enveloped {
            authenticated,
            recipients,
        } if recipients
            .iter()
            .any(|r| matches!(r, Recipient::KeyTransport | Recipient::KeyAgreement)) =>
        {
            *authenticated
        }
        Kind::Enveloped { .. } => {
            return Err(SmimeError::UnsupportedAlgorithm("recipient type".into()))
        }
        _ => return Err(SmimeError::MalformedMessage),
    };
    let mut first_error: Option<SmimeError> = None;
    for (i, sha) in candidates.iter().enumerate() {
        let key = StoreKey {
            store,
            cert_sha256: sha,
        };
        let (pkey, cert) = match open(&key, !interactive, pin) {
            Ok(v) => v,
            Err(e) => {
                // A key that needs the user stops here: trying the next one
                // could prompt for a different card (design D6).
                if matches!(
                    e,
                    SmimeError::AuthorizationRequired | SmimeError::UserCancelled
                ) {
                    return Err(e);
                }
                first_error.get_or_insert(e);
                continue;
            }
        };
        unsafe { native::scomm_sw_clear_status() };
        // With the certificate given, OpenSSL's CMS code hides a failed key
        // decryption (against padding oracles) and fails on the content
        // instead. That also hides errors that say nothing about the
        // ciphertext, so the backend's status decides (N1): authorization,
        // cancellation, access and availability errors are reported; any
        // other failure means this key does not open the message.
        let opened = match crate::reader::decrypt_with_pkey(&parsed.der, &pkey, &cert) {
            Ok(v) => v,
            Err(e) => match last_error(e) {
                e @ (SmimeError::AuthorizationRequired | SmimeError::UserCancelled) => {
                    return Err(e)
                }
                e @ (SmimeError::AccessDenied(_) | SmimeError::KeyUnavailable(_)) => {
                    first_error.get_or_insert(e);
                    continue;
                }
                _ => continue,
            },
        };
        match opened {
            Some(plaintext) => {
                let format = if authenticated {
                    FORMAT_F1
                } else {
                    FORMAT_F0_STD
                };
                return Ok((
                    DecryptResult {
                        plaintext,
                        algorithm: match pkey.id() {
                            openssl::pkey::Id::RSA => "rsa".into(),
                            _ => "ecdh".into(),
                        },
                        format: format.to_string(),
                    },
                    i,
                ));
            }
            None => {
                let e = last_error(SmimeError::WrongPrivateKey);
                if matches!(
                    e,
                    SmimeError::AuthorizationRequired | SmimeError::UserCancelled
                ) {
                    return Err(e);
                }
                if !matches!(e, SmimeError::WrongPrivateKey) {
                    first_error.get_or_insert(e);
                }
            }
        }
    }
    Err(first_error.unwrap_or(SmimeError::WrongPrivateKey))
}

/// iOS: replaces the identities device management gave the app with the
/// `SecIdentityRef` values in the `CFArrayRef` `identities` (null clears
/// them). Held in memory only (add-apple-device-certificates A5).
///
/// # Safety
/// `identities` is null or a valid `CFArrayRef`.
#[cfg(target_os = "ios")]
pub unsafe fn set_managed_identities(identities: *const std::ffi::c_void) -> Result<()> {
    native::scomm_sw_clear_status();
    if native::scomm_mk_set_managed_identities(identities) != 1 {
        return Err(last_error(SmimeError::InvalidArgument("identities".into())));
    }
    Ok(())
}

/// Managed identities exist on iOS only.
///
/// # Safety
/// Nothing is read.
#[cfg(not(target_os = "ios"))]
pub unsafe fn set_managed_identities(_identities: *const std::ffi::c_void) -> Result<()> {
    Err(SmimeError::UnsupportedAlgorithm(
        "managed identities".into(),
    ))
}

#[cfg(not(oskeys))]
pub fn store_list(_store: &str) -> Result<String> {
    Err(SmimeError::UnsupportedAlgorithm("OS key store".into()))
}

#[cfg(not(oskeys))]
pub fn store_changed(_store: &str) -> bool {
    false
}

#[cfg(not(oskeys))]
pub fn store_sign(
    _data: &[u8],
    _key: &StoreKey,
    _encryption: Option<&StoreKey>,
    _chain_pem: Option<&str>,
    _interactive: bool,
) -> Result<(Vec<u8>, &'static str)> {
    Err(SmimeError::UnsupportedAlgorithm("OS key store".into()))
}

#[cfg(not(oskeys))]
pub fn store_decrypt(
    _message: &[u8],
    _store: &str,
    _candidates: &[String],
    _interactive: bool,
) -> Result<(DecryptResult, usize)> {
    Err(SmimeError::UnsupportedAlgorithm("OS key store".into()))
}

#[cfg(not(oskeys))]
pub fn store_sign_pin(
    _data: &[u8],
    _key: &StoreKey,
    _encryption: Option<&StoreKey>,
    _chain_pem: Option<&str>,
    _interactive: bool,
    _pin: Option<OpPin>,
) -> Result<(Vec<u8>, &'static str)> {
    Err(SmimeError::UnsupportedAlgorithm("OS key store".into()))
}

#[cfg(not(oskeys))]
pub fn store_decrypt_pin(
    _message: &[u8],
    _store: &str,
    _candidates: &[String],
    _interactive: bool,
    _pin: Option<OpPin>,
) -> Result<(DecryptResult, usize)> {
    Err(SmimeError::UnsupportedAlgorithm("OS key store".into()))
}

#[cfg(test)]
mod tests;
