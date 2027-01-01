//! External keys: S/MIME with a key the app holds elsewhere (secMail0 openspec
//! `add-android-keychain-keys`, K1 and K2). Android KeyChain keys are usable
//! only through Java crypto, which the engine cannot call while OpenSSL
//! runs, so an operation runs in passes: each pass reports the private-key
//! operations it met without an answer; the app has the key perform them
//! and runs the operation again with the answers.
//!
//! The private key never reaches the engine. `native/extkeys.c` looks
//! answers up; `native/oskeys_core.c` turns the certificate into the
//! provider-backed key OpenSSL's CMS code uses.

use scomm_smime_core::*;

/// A private-key operation an external key must perform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtRequest {
    pub op: ExtOp,
    /// DigestInfo, digest, ciphertext or the peer's uncompressed point.
    pub input: Vec<u8>,
}

/// A performed [ExtRequest].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtAnswer {
    pub op: ExtOp,
    pub input: Vec<u8>,
    /// The signature (RSA raw, ECDSA DER), the plaintext or the shared
    /// secret Z. Empty only for an RSA PKCS #1 v1.5 decryption the key
    /// refused as bad padding: the engine then continues with implicit
    /// rejection, so the caller learns nothing about the padding (N1).
    pub output: Vec<u8>,
}

/// Content keys and shared secrets are wiped when the answer goes (N4).
impl Drop for ExtAnswer {
    fn drop(&mut self) {
        crate::wipe(&mut self.input);
        crate::wipe(&mut self.output);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtOp {
    /// RSA PKCS #1 v1.5 over a DigestInfo (`NONEwithRSA`).
    SignRsaPkcs1 = 1,
    /// ECDSA over a digest, DER output (`NONEwithECDSA`).
    SignEcdsa = 2,
    DecryptRsaPkcs1 = 3,
    /// RSAES-OAEP with SHA-256 and MGF1-SHA-256, empty label.
    DecryptRsaOaepSha256 = 4,
    /// Raw ECDH: the shared secret's x coordinate, field length.
    Ecdh = 5,
}

impl ExtOp {
    pub fn name(self) -> &'static str {
        match self {
            ExtOp::SignRsaPkcs1 => "sign-rsa-pkcs1",
            ExtOp::SignEcdsa => "sign-ecdsa",
            ExtOp::DecryptRsaPkcs1 => "decrypt-rsa-pkcs1",
            ExtOp::DecryptRsaOaepSha256 => "decrypt-rsa-oaep-sha256",
            ExtOp::Ecdh => "ecdh",
        }
    }

    pub fn from_name(name: &str) -> Option<ExtOp> {
        [
            ExtOp::SignRsaPkcs1,
            ExtOp::SignEcdsa,
            ExtOp::DecryptRsaPkcs1,
            ExtOp::DecryptRsaOaepSha256,
            ExtOp::Ecdh,
        ]
        .into_iter()
        .find(|o| o.name() == name)
    }

    pub fn from_code(code: i32) -> Option<ExtOp> {
        [
            ExtOp::SignRsaPkcs1,
            ExtOp::SignEcdsa,
            ExtOp::DecryptRsaPkcs1,
            ExtOp::DecryptRsaOaepSha256,
            ExtOp::Ecdh,
        ]
        .into_iter()
        .find(|o| *o as i32 == code)
    }
}

/// The descriptor JSON object for an external key's certificate (the same
/// fields as a store listing; `storage` names where the key is), or `null`
/// when the certificate is not a usable e-mail identity.
pub fn ext_describe(cert_der: &[u8], storage: &str) -> String {
    match crate::winstore::describe(cert_der, storage, false) {
        Some(mut v) => {
            v["interaction"] = "user_pick".into();
            v.to_string()
        }
        None => "null".into(),
    }
}

/// A pass's result: done, or the operations still to perform.
#[derive(Debug)]
pub enum ExtOutcome<T> {
    Done(T),
    Needs(Vec<ExtRequest>),
}

#[cfg(extkeys)]
mod native {
    use std::ffi::{c_int, c_long};

    #[repr(C)]
    pub struct SwKey {
        _p: [u8; 0],
    }

    pub const SW_NEEDS_EXTERNAL: c_int = 11;

    extern "C" {
        pub fn scomm_sw_clear_status();
        pub fn scomm_sw_last_status(code: *mut c_long) -> c_int;
        pub fn scomm_sw_provider_ready() -> c_int;
        pub fn scomm_sw_key_to_evp(k: *mut SwKey) -> *mut openssl_sys::EVP_PKEY;
        pub fn scomm_sw_key_release(k: *mut SwKey);
        pub fn scomm_ext_key_new(der: *const u8, len: usize) -> *mut SwKey;
        pub fn scomm_ext_key_answer(
            k: *mut SwKey,
            op: c_int,
            input: *const u8,
            inlen: usize,
            out: *const u8,
            outlen: usize,
        ) -> c_int;
        pub fn scomm_ext_key_request(
            k: *mut SwKey,
            i: usize,
            op: *mut c_int,
            input: *mut *const u8,
            inlen: *mut usize,
        ) -> c_int;
    }
}

/// Whether a provider-held key failed an operation since the status was
/// cleared.
#[cfg(extkeys)]
pub(crate) fn key_operation_failed() -> bool {
    unsafe { native::scomm_sw_last_status(std::ptr::null_mut()) != 0 }
}

/// The key for `cert_der` with `answers` loaded, as an OpenSSL key. The
/// returned handle keeps the recorded requests; release it after reading
/// them.
#[cfg(extkeys)]
struct Loaded {
    key: *mut native::SwKey,
    pkey: openssl::pkey::PKey<openssl::pkey::Private>,
    cert: openssl::x509::X509,
}

#[cfg(extkeys)]
impl Loaded {
    fn new(cert_der: &[u8], answers: &[ExtAnswer]) -> Result<Loaded> {
        use foreign_types::ForeignType;
        let cert = openssl::x509::X509::from_der(cert_der)
            .map_err(|_| SmimeError::InvalidArgument("certificate".into()))?;
        unsafe {
            native::scomm_sw_clear_status();
            if native::scomm_sw_provider_ready() != 1 {
                return Err(SmimeError::Internal("external key provider".into()));
            }
            let key = native::scomm_ext_key_new(cert_der.as_ptr(), cert_der.len());
            if key.is_null() {
                return Err(SmimeError::UnsupportedAlgorithm("external key".into()));
            }
            for a in answers {
                if native::scomm_ext_key_answer(
                    key,
                    a.op as i32,
                    a.input.as_ptr(),
                    a.input.len(),
                    a.output.as_ptr(),
                    a.output.len(),
                ) != 1
                {
                    native::scomm_sw_key_release(key);
                    return Err(SmimeError::InvalidArgument("answer".into()));
                }
            }
            let p = native::scomm_sw_key_to_evp(key);
            if p.is_null() {
                native::scomm_sw_key_release(key);
                return Err(SmimeError::Internal("external key object".into()));
            }
            Ok(Loaded {
                key,
                pkey: openssl::pkey::PKey::from_ptr(p),
                cert,
            })
        }
    }

    fn requests(&self) -> Vec<ExtRequest> {
        let mut out = Vec::new();
        for i in 0.. {
            let (mut op, mut input, mut len) = (0, std::ptr::null(), 0usize);
            if unsafe { native::scomm_ext_key_request(self.key, i, &mut op, &mut input, &mut len) }
                != 1
            {
                break;
            }
            if let Some(op) = ExtOp::from_code(op) {
                let input = unsafe { std::slice::from_raw_parts(input, len) }.to_vec();
                out.push(ExtRequest { op, input });
            }
        }
        out
    }

    /// The error for a failed pass, unless requests are pending.
    fn status(&self, default: SmimeError) -> std::result::Result<Vec<ExtRequest>, SmimeError> {
        let mut code = 0;
        let status = unsafe { native::scomm_sw_last_status(&mut code) };
        let pending = self.requests();
        if status == native::SW_NEEDS_EXTERNAL || (!pending.is_empty() && status == 0) {
            return Ok(pending);
        }
        Err(match status {
            0 => default,
            8 => SmimeError::UnsupportedAlgorithm("external key".into()),
            _ => SmimeError::Internal(format!("external key {status}")),
        })
    }
}

#[cfg(extkeys)]
impl Drop for Loaded {
    fn drop(&mut self) {
        unsafe { native::scomm_sw_key_release(self.key) };
    }
}

/// Signs `data` (detached, as [crate::winstore::store_sign]) with the
/// external key of `cert_der`, using `signing_time` (Unix seconds) in every
/// pass. Done: the CMS signature DER and micalg.
#[cfg(extkeys)]
pub fn ext_sign(
    data: &[u8],
    cert_der: &[u8],
    signing_time: i64,
    answers: &[ExtAnswer],
) -> Result<ExtOutcome<(Vec<u8>, &'static str)>> {
    use crate::signed::{capabilities_for_certificate, sign_loaded_at, LoadedSigner, SignAlg};
    use openssl_sys as ffi;
    let loaded = Loaded::new(cert_der, answers)?;
    let (alg, digest, micalg) = match (loaded.pkey.id(), loaded.pkey.bits()) {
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
        _ => {
            return Err(SmimeError::UnsupportedAlgorithm(
                "external signing key".into(),
            ))
        }
    };
    let caps = capabilities_for_certificate(Some(&loaded.cert));
    let signers = [LoadedSigner {
        alg,
        digest,
        cert: loaded.cert.clone(),
        key: loaded.pkey.clone(),
    }];
    unsafe { native::scomm_sw_clear_status() };
    match sign_loaded_at(
        data,
        &signers,
        &caps,
        Some(&loaded.cert),
        &[],
        Some(signing_time),
    ) {
        Ok(der) => {
            // N3: a wrong answer from outside never leaves as a signature.
            crate::signed::check_own_signature(data, &der, &loaded.cert)?;
            Ok(ExtOutcome::Done((der, micalg)))
        }
        Err(e) => loaded.status(e).map(ExtOutcome::Needs),
    }
}

/// Opens `message` with the external key of `cert_der`.
#[cfg(extkeys)]
pub fn ext_decrypt(
    message: &[u8],
    cert_der: &[u8],
    answers: &[ExtAnswer],
) -> Result<ExtOutcome<DecryptResult>> {
    use crate::classify::{classify, Kind, Recipient};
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
    let loaded = Loaded::new(cert_der, answers)?;
    unsafe { native::scomm_sw_clear_status() };
    // With the certificate given, OpenSSL hides a failed key decryption
    // (against padding oracles) and fails on the content instead: pending
    // requests decide.
    match crate::reader::decrypt_with_pkey(&parsed.der, &loaded.pkey, &loaded.cert) {
        Ok(Some(plaintext)) => Ok(ExtOutcome::Done(DecryptResult {
            plaintext,
            algorithm: match loaded.pkey.id() {
                openssl::pkey::Id::RSA => "rsa".into(),
                _ => "ecdh".into(),
            },
            format: if authenticated {
                FORMAT_F1
            } else {
                FORMAT_F0_STD
            }
            .to_string(),
        })),
        // A content failure is "this key does not open it" (N1), unless a
        // request is pending or the key reported a real error.
        Ok(None) | Err(_) => loaded
            .status(SmimeError::WrongPrivateKey)
            .map(ExtOutcome::Needs),
    }
}

#[cfg(not(extkeys))]
pub fn ext_sign(
    _data: &[u8],
    _cert_der: &[u8],
    _signing_time: i64,
    _answers: &[ExtAnswer],
) -> Result<ExtOutcome<(Vec<u8>, &'static str)>> {
    Err(SmimeError::UnsupportedAlgorithm("external keys".into()))
}

#[cfg(not(extkeys))]
pub fn ext_decrypt(
    _message: &[u8],
    _cert_der: &[u8],
    _answers: &[ExtAnswer],
) -> Result<ExtOutcome<DecryptResult>> {
    Err(SmimeError::UnsupportedAlgorithm("external keys".into()))
}

#[cfg(all(test, extkeys))]
mod tests;
