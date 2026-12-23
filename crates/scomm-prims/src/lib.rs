//! Shared primitives on the one libcrypto. AES-GCM uses Crypter
//! (EVP_EncryptUpdate / EVP_DecryptUpdate), never EVP_Cipher.

use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, MessageDigest};
use openssl::kdf::argon2id;
use openssl::pkcs5::pbkdf2_hmac;
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use openssl::sign::{Signer, Verifier};
use openssl::symm::{Cipher, Crypter, Mode};
use ossl::pkey::{EvpPkey, EvpPkeyType, MlkeyData, PkeyData};
use ossl::signature::{OsslSignature, SigAlg, SigOp};
use ossl::OsslSecret;

/// Overwrites secret bytes in a way the compiler cannot remove.
pub fn wipe(bytes: &mut [u8]) {
    unsafe { openssl_sys::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len()) }
}

fn init() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| unsafe {
        // OPENSSL_INIT_NO_LOAD_CONFIG (0x80) is not exported by openssl-sys.
        openssl_sys::OPENSSL_init_crypto(
            0x80 | openssl_sys::OPENSSL_INIT_NO_ATEXIT,
            std::ptr::null_mut(),
        );
        // Argon2id lanes run only when the libctx thread cap is at least `p`.
        openssl_sys::OSSL_set_max_threads(std::ptr::null_mut(), 4);
    });
}

fn ctx() -> Result<ossl::OsslContext, String> {
    init();
    // The unchecked constructor silently fell back to the default context
    // when OSSL_LIB_CTX_new() failed; report that failure instead.
    ossl::OsslContext::new_lib_ctx_checked().map_err(|e| format!("OpenSSL library context: {e:?}"))
}

/// Version text of the libcrypto linked into this library.
pub fn openssl_version() -> &'static str {
    init();
    openssl::version::version()
}

pub fn sha256(data: &[u8]) -> Result<Vec<u8>, String> {
    init();
    hash(MessageDigest::sha256(), data)
        .map(|d| d.to_vec())
        .map_err(|e| e.to_string())
}

/// Streaming SHA-256 (R11) on one OpenSSL `EVP_MD_CTX`, for inputs too
/// large to hold at once. `finish` resets it for reuse.
pub struct Sha256Stream(openssl::hash::Hasher);

impl Sha256Stream {
    pub fn new() -> Result<Self, String> {
        init();
        openssl::hash::Hasher::new(MessageDigest::sha256())
            .map(Sha256Stream)
            .map_err(|e| e.to_string())
    }

    pub fn update(&mut self, data: &[u8]) -> Result<(), String> {
        self.0.update(data).map_err(|e| e.to_string())
    }

    pub fn finish(&mut self) -> Result<[u8; 32], String> {
        let d = self.0.finish().map_err(|e| e.to_string())?;
        d.as_ref()
            .try_into()
            .map_err(|_| "sha256 length".to_string())
    }
}

pub fn sha512(data: &[u8]) -> Result<Vec<u8>, String> {
    init();
    hash(MessageDigest::sha512(), data)
        .map(|d| d.to_vec())
        .map_err(|e| e.to_string())
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let pkey = PKey::hmac(key).map_err(|e| e.to_string())?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey).map_err(|e| e.to_string())?;
    signer.update(data).map_err(|e| e.to_string())?;
    signer.sign_to_vec().map_err(|e| e.to_string())
}

pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: usize,
    out_len: usize,
) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; out_len];
    pbkdf2_hmac(
        password,
        salt,
        iterations,
        MessageDigest::sha256(),
        &mut out,
    )
    .map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    lanes: u32,
    mem_kib: u32,
    out_len: usize,
) -> Result<Vec<u8>, String> {
    // One at a time: all calls share the threads of `init`, and one that
    // finds them taken fails. It also bounds the memory in use.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    init();
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = vec![0u8; out_len];
    argon2id(
        None, password, salt, None, None, iterations, lanes, mem_kib, &mut out,
    )
    .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Digest ids shared with the C ABI: 1 MD5, 2 SHA-1, 3 SHA-256, 4 SHA-384, 5 SHA-512.
fn digest_by_id(id: i32) -> Result<MessageDigest, String> {
    init();
    match id {
        1 => Ok(MessageDigest::md5()),
        2 => Ok(MessageDigest::sha1()),
        3 => Ok(MessageDigest::sha256()),
        4 => Ok(MessageDigest::sha384()),
        5 => Ok(MessageDigest::sha512()),
        _ => Err("digest id".into()),
    }
}

pub fn digest(id: i32, data: &[u8]) -> Result<Vec<u8>, String> {
    hash(digest_by_id(id)?, data)
        .map(|d| d.to_vec())
        .map_err(|e| e.to_string())
}

pub fn hmac(id: i32, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let md = digest_by_id(id)?;
    let pkey = PKey::hmac(key).map_err(|e| e.to_string())?;
    let mut signer = Signer::new(md, &pkey).map_err(|e| e.to_string())?;
    signer.update(data).map_err(|e| e.to_string())?;
    signer.sign_to_vec().map_err(|e| e.to_string())
}

pub fn pbkdf2(
    id: i32,
    password: &[u8],
    salt: &[u8],
    iterations: usize,
    out_len: usize,
) -> Result<Vec<u8>, String> {
    let md = digest_by_id(id)?;
    let mut out = vec![0u8; out_len];
    pbkdf2_hmac(password, salt, iterations, md, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// RSASSA-PKCS1-v1_5. `pkcs8` is a PKCS#8 (or PKCS#1) DER private key.
pub fn rsa_pkcs1_sign(id: i32, pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let md = digest_by_id(id)?;
    let key = PKey::private_key_from_der(pkcs8).map_err(|e| e.to_string())?;
    if key.id() != openssl::pkey::Id::RSA {
        return Err("rsa key".into());
    }
    let mut signer = Signer::new(md, &key).map_err(|e| e.to_string())?;
    signer.update(message).map_err(|e| e.to_string())?;
    signer.sign_to_vec().map_err(|e| e.to_string())
}

/// `spki` is a SubjectPublicKeyInfo DER. A bad signature is `Ok(false)`.
pub fn rsa_pkcs1_verify(
    id: i32,
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, String> {
    let md = digest_by_id(id)?;
    let key = PKey::public_key_from_der(spki).map_err(|e| e.to_string())?;
    if key.id() != openssl::pkey::Id::RSA {
        return Err("rsa key".into());
    }
    let mut verifier = Verifier::new(md, &key).map_err(|e| e.to_string())?;
    verifier.update(message).map_err(|e| e.to_string())?;
    Ok(verifier.verify(signature).unwrap_or(false))
}

/// ECDSA over a SubjectPublicKeyInfo DER key. `raw` signatures are the JWS
/// `r || s` form (equal halves); otherwise ASN.1 DER.
pub fn ecdsa_verify(
    id: i32,
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
    raw: bool,
) -> Result<bool, String> {
    let md = digest_by_id(id)?;
    let key = PKey::public_key_from_der(spki).map_err(|e| e.to_string())?;
    if key.id() != openssl::pkey::Id::EC {
        return Err("ec key".into());
    }
    let der = if raw {
        if signature.is_empty() || signature.len() % 2 != 0 {
            return Ok(false);
        }
        let half = signature.len() / 2;
        let r = BigNum::from_slice(&signature[..half]).map_err(|e| e.to_string())?;
        let s = BigNum::from_slice(&signature[half..]).map_err(|e| e.to_string())?;
        EcdsaSig::from_private_components(r, s)
            .and_then(|sig| sig.to_der())
            .map_err(|e| e.to_string())?
    } else {
        signature.to_vec()
    };
    let mut verifier = Verifier::new(md, &key).map_err(|e| e.to_string())?;
    verifier.update(message).map_err(|e| e.to_string())?;
    Ok(verifier.verify(&der).unwrap_or(false))
}

fn aes_cbc_cipher(key: &[u8]) -> Result<Cipher, String> {
    match key.len() {
        16 => Ok(Cipher::aes_128_cbc()),
        24 => Ok(Cipher::aes_192_cbc()),
        32 => Ok(Cipher::aes_256_cbc()),
        _ => Err("aes key".into()),
    }
}

/// AES-CBC with PKCS#7 padding.
pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    openssl::symm::encrypt(aes_cbc_cipher(key)?, key, Some(iv), plaintext)
        .map_err(|e| e.to_string())
}

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    openssl::symm::decrypt(aes_cbc_cipher(key)?, key, Some(iv), ciphertext)
        .map_err(|_| "aes-cbc".to_string())
}

// PKCS#12 bag builders present in the linked libcrypto but not bound by
// openssl-sys (it binds only the one-key PKCS12_create).
extern "C" {
    fn PKCS12_add_cert(
        bags: *mut *mut openssl_sys::OPENSSL_STACK,
        cert: *mut openssl_sys::X509,
    ) -> *mut std::ffi::c_void;
    fn PKCS12_add_key_ex(
        bags: *mut *mut openssl_sys::OPENSSL_STACK,
        key: *mut openssl_sys::EVP_PKEY,
        key_usage: std::ffi::c_int,
        iter: std::ffi::c_int,
        key_nid: std::ffi::c_int,
        pass: *const std::ffi::c_char,
        libctx: *mut std::ffi::c_void,
        propq: *const std::ffi::c_char,
    ) -> *mut std::ffi::c_void;
    fn PKCS12_add_localkeyid(
        bag: *mut std::ffi::c_void,
        name: *const u8,
        namelen: std::ffi::c_int,
    ) -> std::ffi::c_int;
    fn PKCS12_add_safe_ex(
        safes: *mut *mut openssl_sys::OPENSSL_STACK,
        bags: *mut openssl_sys::OPENSSL_STACK,
        safe_nid: std::ffi::c_int,
        iter: std::ffi::c_int,
        pass: *const std::ffi::c_char,
        libctx: *mut std::ffi::c_void,
        propq: *const std::ffi::c_char,
    ) -> std::ffi::c_int;
    fn PKCS12_add_safes_ex(
        safes: *mut openssl_sys::OPENSSL_STACK,
        p7_nid: std::ffi::c_int,
        libctx: *mut std::ffi::c_void,
        propq: *const std::ffi::c_char,
    ) -> *mut openssl_sys::PKCS12;
    fn PKCS12_SAFEBAG_free(bag: *mut std::ffi::c_void);
}

/// A password-protected PKCS#12 file (`.p12`) from PEM holding unencrypted
/// PKCS#8 `PRIVATE KEY` blocks and `CERTIFICATE` blocks. Each key goes in
/// with the certificate holding its public key (one localKeyID per pair);
/// other certificates go in as the chain. Keys and certificates are
/// encrypted with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) and the file has a
/// SHA-256 MAC, all with [iterations]: the form Thunderbird, Outlook /
/// Windows and OpenSSL 3 import. Several keys are allowed (an S/MIME
/// identity has a signing and an encryption key).
pub fn pkcs12_create(pem: &[u8], passphrase: &[u8], iterations: u32) -> Result<Vec<u8>, String> {
    use foreign_types::ForeignTypeRef;
    use openssl::x509::X509;
    use openssl_sys as ffi;
    use std::ffi::{c_int, c_void, CString};
    init();
    let iter = c_int::try_from(iterations)
        .ok()
        .filter(|i| *i > 0)
        .ok_or("iterations")?;
    // PKCS#12 passwords are C strings (BMPString on the wire): no NUL inside.
    let pass = CString::new(passphrase).map_err(|_| "passphrase")?;
    let passlen = c_int::try_from(passphrase.len()).map_err(|_| "passphrase")?;
    let text = std::str::from_utf8(pem).map_err(|_| "not PEM text")?;
    let mut keys = Vec::new();
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let end = rest[start..].find(END).ok_or("PRIVATE KEY block")? + start + END.len();
        keys.push(
            PKey::private_key_from_pem(rest[start..end].as_bytes()).map_err(|e| e.to_string())?,
        );
        rest = &rest[end..];
    }
    let certs = if text.contains("-----BEGIN CERTIFICATE-----") {
        X509::stack_from_pem(pem).map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    if keys.is_empty() {
        return Err("no private key".into());
    }
    let mut paired = vec![false; certs.len()];
    let mut pairs = Vec::new();
    for key in &keys {
        let i = certs
            .iter()
            .position(|c| c.public_key().map(|p| p.public_eq(key)).unwrap_or(false))
            .ok_or("a key without its certificate")?;
        paired[i] = true;
        let id = certs[i]
            .digest(MessageDigest::sha1())
            .map_err(|e| e.to_string())?;
        pairs.push((key, &certs[i], id));
    }
    let failed = |what: &str| {
        let _ = openssl::error::ErrorStack::get();
        what.to_string()
    };
    unsafe {
        let free_bag: unsafe extern "C" fn(*mut c_void) = PKCS12_SAFEBAG_free;
        let free_p7: unsafe extern "C" fn(*mut c_void) =
            std::mem::transmute(ffi::PKCS7_free as unsafe extern "C" fn(*mut ffi::PKCS7));
        let mut cert_bags: *mut ffi::OPENSSL_STACK = std::ptr::null_mut();
        let mut key_bags: *mut ffi::OPENSSL_STACK = std::ptr::null_mut();
        let mut safes: *mut ffi::OPENSSL_STACK = std::ptr::null_mut();
        let cleanup =
            |c: *mut ffi::OPENSSL_STACK, k: *mut ffi::OPENSSL_STACK, s: *mut ffi::OPENSSL_STACK| {
                ffi::OPENSSL_sk_pop_free(c, Some(free_bag));
                ffi::OPENSSL_sk_pop_free(k, Some(free_bag));
                ffi::OPENSSL_sk_pop_free(s, Some(free_p7));
            };
        let id_len = |id: &[u8]| id.len() as c_int;
        for (key, cert, id) in &pairs {
            let bag = PKCS12_add_cert(&mut cert_bags, cert.as_ptr());
            if bag.is_null() || PKCS12_add_localkeyid(bag, id.as_ptr(), id_len(id)) != 1 {
                cleanup(cert_bags, key_bags, safes);
                return Err(failed("PKCS#12 certificate bag"));
            }
            let bag = PKCS12_add_key_ex(
                &mut key_bags,
                key.as_ptr(),
                0,
                iter,
                ffi::NID_aes_256_cbc,
                pass.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if bag.is_null() || PKCS12_add_localkeyid(bag, id.as_ptr(), id_len(id)) != 1 {
                cleanup(cert_bags, key_bags, safes);
                return Err(failed("PKCS#12 key bag"));
            }
        }
        for (cert, _) in certs.iter().zip(&paired).filter(|(_, p)| !**p) {
            if PKCS12_add_cert(&mut cert_bags, cert.as_ptr()).is_null() {
                cleanup(cert_bags, key_bags, safes);
                return Err(failed("PKCS#12 chain bag"));
            }
        }
        let ok = PKCS12_add_safe_ex(
            &mut safes,
            cert_bags,
            ffi::NID_aes_256_cbc,
            iter,
            pass.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null(),
        ) == 1
            && PKCS12_add_safe_ex(
                &mut safes,
                key_bags,
                -1, // key bags are already shrouded: plain data safe
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) == 1;
        if !ok {
            cleanup(cert_bags, key_bags, safes);
            return Err(failed("PKCS#12 safes"));
        }
        let p12 = PKCS12_add_safes_ex(safes, 0, std::ptr::null_mut(), std::ptr::null());
        cleanup(cert_bags, key_bags, safes);
        if p12.is_null() {
            return Err(failed("PKCS#12"));
        }
        let mac = ffi::PKCS12_set_mac(
            p12,
            pass.as_ptr(),
            passlen,
            std::ptr::null_mut(),
            0,
            iter,
            ffi::EVP_sha256(),
        );
        let len = if mac == 1 {
            ffi::i2d_PKCS12(p12, std::ptr::null_mut())
        } else {
            0
        };
        let mut out = vec![0u8; len.max(0) as usize];
        let mut w = out.as_mut_ptr();
        let written = if len > 0 {
            ffi::i2d_PKCS12(p12, &mut w)
        } else {
            0
        };
        ffi::PKCS12_free(p12);
        if len <= 0 || written != len {
            return Err(failed("PKCS#12 DER"));
        }
        Ok(out)
    }
}

/// Largest buffer [random] fills in one call.
pub const MAX_RANDOM_LEN: usize = 1 << 20;

pub fn random(n: usize) -> Result<Vec<u8>, String> {
    if n > MAX_RANDOM_LEN {
        return Err(format!("random length above {MAX_RANDOM_LEN} bytes"));
    }
    let mut buf = vec![0u8; n];
    rand_bytes(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

pub fn aes256gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), String> {
    let mut crypter = Crypter::new(Cipher::aes_256_gcm(), Mode::Encrypt, key, Some(nonce))
        .map_err(|e| e.to_string())?;
    crypter.pad(false);
    if !aad.is_empty() {
        crypter.aad_update(aad).map_err(|e| e.to_string())?;
    }
    let mut out = vec![0u8; plaintext.len() + 32];
    let mut n = crypter
        .update(plaintext, &mut out)
        .map_err(|e| e.to_string())?;
    n += crypter.finalize(&mut out[n..]).map_err(|e| e.to_string())?;
    out.truncate(n);
    let mut tag = [0u8; 16];
    crypter.get_tag(&mut tag).map_err(|e| e.to_string())?;
    Ok((out, tag))
}

pub fn aes256gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, String> {
    // OpenSSL accepts tags as short as 1 byte; ours are always 16 (audit F4).
    if tag.len() != 16 {
        return Err("aes-gcm tag".to_string());
    }
    let mut crypter = Crypter::new(Cipher::aes_256_gcm(), Mode::Decrypt, key, Some(nonce))
        .map_err(|e| e.to_string())?;
    crypter.pad(false);
    crypter.set_tag(tag).map_err(|e| e.to_string())?;
    if !aad.is_empty() {
        crypter.aad_update(aad).map_err(|e| e.to_string())?;
    }
    let mut out = vec![0u8; ciphertext.len() + 32];
    let mut n = crypter
        .update(ciphertext, &mut out)
        .map_err(|e| e.to_string())?;
    n += crypter
        .finalize(&mut out[n..])
        .map_err(|_| "aes-gcm tag".to_string())?;
    out.truncate(n);
    Ok(out)
}

pub fn ed25519_from_seed(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    if seed.len() != 32 {
        return Err("ed25519 seed".into());
    }
    let secret = PKey::private_key_from_raw_bytes(seed, openssl::pkey::Id::ED25519)
        .map_err(|e| e.to_string())?;
    let public = secret.raw_public_key().map_err(|e| e.to_string())?;
    Ok((public, seed.to_vec()))
}

pub fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let secret = PKey::private_key_from_raw_bytes(seed, openssl::pkey::Id::ED25519)
        .map_err(|e| e.to_string())?;
    let mut signer = Signer::new_without_digest(&secret).map_err(|e| e.to_string())?;
    signer
        .sign_oneshot_to_vec(message)
        .map_err(|e| e.to_string())
}

pub fn x25519_public(seed: &[u8]) -> Result<Vec<u8>, String> {
    if seed.len() != 32 {
        return Err("x25519 seed".into());
    }
    let secret = PKey::private_key_from_raw_bytes(seed, openssl::pkey::Id::X25519)
        .map_err(|e| e.to_string())?;
    secret.raw_public_key().map_err(|e| e.to_string())
}

pub fn x25519_dh(seed: &[u8], peer: &[u8]) -> Result<Vec<u8>, String> {
    let secret = PKey::private_key_from_raw_bytes(seed, openssl::pkey::Id::X25519)
        .map_err(|e| e.to_string())?;
    let public = PKey::public_key_from_raw_bytes(peer, openssl::pkey::Id::X25519)
        .map_err(|e| e.to_string())?;
    let mut deriver = openssl::derive::Deriver::new(&secret).map_err(|e| e.to_string())?;
    deriver.set_peer(&public).map_err(|e| e.to_string())?;
    deriver.derive_to_vec().map_err(|e| e.to_string())
}

pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, String> {
    let key = PKey::public_key_from_raw_bytes(public, openssl::pkey::Id::ED25519)
        .map_err(|e| e.to_string())?;
    let mut verifier = Verifier::new_without_digest(&key).map_err(|e| e.to_string())?;
    verifier
        .verify_oneshot(signature, message)
        .map_err(|e| e.to_string())
}

pub fn mldsa65_public(seed: &[u8]) -> Result<Vec<u8>, String> {
    if seed.len() != 32 {
        return Err("ml-dsa seed".into());
    }
    let c = ctx()?;
    let key = EvpPkey::import(
        &c,
        EvpPkeyType::Mldsa65,
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(seed)),
        }),
    )
    .map_err(|e| e.to_string())?;
    match key.export().map_err(|e| e.to_string())? {
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(ref pk),
            ..
        }) => Ok(pk.clone()),
        _ => Err("ml-dsa public".into()),
    }
}

pub fn mldsa65_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, String> {
    if public.len() != 1952 || signature.len() != 3309 {
        return Err("ml-dsa lengths".into());
    }
    let c = ctx()?;
    let mut key = EvpPkey::import(
        &c,
        EvpPkeyType::Mldsa65,
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(public.to_vec()),
            prikey: None,
            seed: None,
        }),
    )
    .map_err(|e| e.to_string())?;
    let mut verifier = OsslSignature::new(&c, SigOp::Verify, SigAlg::Mldsa65, &mut key, None)
        .map_err(|e| e.to_string())?;
    Ok(verifier
        .verify(message, Some(signature))
        .map_err(|e| e.to_string())
        .is_ok())
}

/// Seed is ML-DSA-65 (32) then Ed25519 (32). Signature is ML-DSA (3309) then Ed25519 (64).
pub fn msk_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    if seed.len() != 64 {
        return Err("msk seed".into());
    }
    let mut out = mldsa65_sign(&seed[..32], message)?;
    out.extend(ed25519_sign(&seed[32..], message)?);
    Ok(out)
}

pub fn msk_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, String> {
    if public.len() != 1952 + 32 || signature.len() != 3309 + 64 {
        return Err("msk lengths".into());
    }
    let ml = mldsa65_verify(&public[..1952], message, &signature[..3309])?;
    let ed = ed25519_verify(&public[1952..], message, &signature[3309..])?;
    Ok(ml && ed)
}

pub fn mldsa65_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    if seed.len() != 32 {
        return Err("ml-dsa seed".into());
    }
    let c = ctx()?;
    let mut key = EvpPkey::import(
        &c,
        EvpPkeyType::Mldsa65,
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(seed)),
        }),
    )
    .map_err(|e| e.to_string())?;
    let mut signer = OsslSignature::new(&c, SigOp::Sign, SigAlg::Mldsa65, &mut key, None)
        .map_err(|e| e.to_string())?;
    let mut signature = vec![0u8; 3309];
    signer
        .sign(message, Some(&mut signature))
        .map_err(|e| e.to_string())?;
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every split of inputs around the 64-byte block boundary gives the
    /// one-shot digest.
    #[test]
    fn sha256_stream_matches_one_shot_at_chunk_boundaries() {
        let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        for len in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 129, 300] {
            let want = sha256(&data[..len]).unwrap();
            for split in [0usize, 1, 31, 32, 63, 64, 65, len] {
                let split = split.min(len);
                let mut s = Sha256Stream::new().unwrap();
                s.update(&data[..split]).unwrap();
                s.update(&[]).unwrap();
                s.update(&data[split..len]).unwrap();
                assert_eq!(
                    s.finish().unwrap().to_vec(),
                    want,
                    "len {len} split {split}"
                );
            }
            let mut bytewise = Sha256Stream::new().unwrap();
            for b in &data[..len] {
                bytewise.update(std::slice::from_ref(b)).unwrap();
            }
            assert_eq!(
                bytewise.finish().unwrap().to_vec(),
                want,
                "len {len} byte by byte"
            );
        }
        // finish resets the stream for the next input.
        let mut s = Sha256Stream::new().unwrap();
        s.update(b"first").unwrap();
        s.finish().unwrap();
        s.update(b"abc").unwrap();
        assert_eq!(s.finish().unwrap().to_vec(), sha256(b"abc").unwrap());
    }

    /// 100 MB in 1 MiB and odd-sized pieces, as a large attachment arrives.
    #[test]
    fn sha256_stream_100_mb() {
        let total = 100 * 1024 * 1024;
        let data: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let want = sha256(&data).unwrap();
        for chunk in [1 << 20, 65_537] {
            let mut s = Sha256Stream::new().unwrap();
            for piece in data.chunks(chunk) {
                s.update(piece).unwrap();
            }
            assert_eq!(s.finish().unwrap().to_vec(), want, "chunk {chunk}");
        }
    }

    #[test]
    fn sha256_abc() {
        let dig = sha256(b"abc").unwrap();
        assert_eq!(
            hex::encode_simple(&dig),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn gcm_roundtrip_and_empty_wrong_tag() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let (ct, tag) = aes256gcm_encrypt(&key, &nonce, b"aad", b"hello").unwrap();
        let pt = aes256gcm_decrypt(&key, &nonce, b"aad", &ct, &tag).unwrap();
        assert_eq!(pt, b"hello");
        let (empty, tag) = aes256gcm_encrypt(&key, &nonce, b"", b"").unwrap();
        assert!(empty.is_empty());
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(aes256gcm_decrypt(&key, &nonce, b"", &empty, &bad).is_err());
        // A truncated (yet correct-prefix) tag is refused, not checked short.
        for n in [1, 4, 8, 12, 15] {
            assert!(aes256gcm_decrypt(&key, &nonce, b"", &empty, &tag[..n]).is_err());
        }
    }

    #[test]
    fn kdf_and_random() {
        let dk = pbkdf2_hmac_sha256(b"pw", b"salt", 1, 32).unwrap();
        assert_eq!(dk.len(), 32);
        let ak = argon2id_derive(b"pw", b"saltsalt", 1, 1, 8192, 32).unwrap();
        assert_eq!(ak.len(), 32);
        assert_eq!(random(16).unwrap().len(), 16);
    }

    #[test]
    fn digests_and_hmac() {
        assert_eq!(
            hex::encode_simple(&digest(2, b"abc").unwrap()),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode_simple(&digest(1, b"abc").unwrap()),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        // RFC 4231 test case 2
        assert_eq!(
            hex::encode_simple(&hmac(3, b"Jefe", b"what do ya want for nothing?").unwrap()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex::encode_simple(&pbkdf2(2, b"password", b"salt", 2, 20).unwrap()),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
    }

    #[test]
    fn rsa_pkcs1_roundtrip() {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let pkcs8 = key.private_key_to_pkcs8().unwrap();
        let spki = key.public_key_to_der().unwrap();
        let sig = rsa_pkcs1_sign(3, &pkcs8, b"attrs").unwrap();
        assert_eq!(sig.len(), 256);
        assert!(rsa_pkcs1_verify(3, &spki, b"attrs", &sig).unwrap());
        assert!(!rsa_pkcs1_verify(3, &spki, b"other", &sig).unwrap());
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!rsa_pkcs1_verify(3, &spki, b"attrs", &bad).unwrap());
    }

    #[test]
    fn ecdsa_p256_raw_and_der() {
        use openssl::ec::{EcGroup, EcKey};
        use openssl::nid::Nid;
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let key = PKey::from_ec_key(ec.clone()).unwrap();
        let spki = key.public_key_to_der().unwrap();
        let sig = EcdsaSig::sign(
            &openssl::hash::hash(MessageDigest::sha256(), b"jwt").unwrap(),
            &ec,
        )
        .unwrap();
        let der = sig.to_der().unwrap();
        assert!(ecdsa_verify(3, &spki, b"jwt", &der, false).unwrap());
        let mut raw = sig.r().to_vec_padded(32).unwrap();
        raw.extend(sig.s().to_vec_padded(32).unwrap());
        assert!(ecdsa_verify(3, &spki, b"jwt", &raw, true).unwrap());
        assert!(!ecdsa_verify(3, &spki, b"nope", &raw, true).unwrap());
    }

    #[test]
    fn aes_cbc_roundtrip() {
        let key = [1u8; 32];
        let iv = [2u8; 16];
        let ct = aes_cbc_encrypt(&key, &iv, b"hello").unwrap();
        assert_eq!(ct.len(), 16);
        assert_eq!(aes_cbc_decrypt(&key, &iv, &ct).unwrap(), b"hello");
    }

    #[test]
    fn pkcs12_two_keys_with_their_certs_and_a_chain() {
        use openssl::ec::{EcGroup, EcKey};
        use openssl::nid::Nid;
        use openssl::pkcs12::Pkcs12;
        use openssl::x509::{X509NameBuilder, X509};
        let leaf = |cn: &str| {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
            let name = name.build();
            let mut b = X509::builder().unwrap();
            b.set_version(2).unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(&name).unwrap();
            b.set_pubkey(&key).unwrap();
            let now = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
            let later = openssl::asn1::Asn1Time::days_from_now(30).unwrap();
            b.set_not_before(&now).unwrap();
            b.set_not_after(&later).unwrap();
            b.sign(&key, MessageDigest::sha256()).unwrap();
            (key, b.build())
        };
        let (sign_key, sign_cert) = leaf("sign");
        let (enc_key, enc_cert) = leaf("enc");
        let (_, chain) = leaf("ca");
        let mut pem = Vec::new();
        for k in [&sign_key, &enc_key] {
            pem.extend(k.private_key_to_pem_pkcs8().unwrap());
        }
        for c in [&sign_cert, &enc_cert, &chain] {
            pem.extend(c.to_pem().unwrap());
        }

        let der = pkcs12_create(&pem, b"pass word", 2048).unwrap();
        let parsed = Pkcs12::from_der(&der).unwrap().parse2("pass word").unwrap();
        let (key, cert) = (parsed.pkey.unwrap(), parsed.cert.unwrap());
        assert!(cert.public_key().unwrap().public_eq(&key));
        assert_eq!(parsed.ca.unwrap().len(), 2);
        assert!(Pkcs12::from_der(&der).unwrap().parse2("wrong").is_err());

        // `openssl pkcs12` sees both keys and all three certificates.
        let bin = std::env::var("SCOMM_OPENSSL_CLI").unwrap_or_else(|_| "openssl".into());
        let path = std::env::temp_dir().join(format!("scomm-p12-{}.p12", std::process::id()));
        std::fs::write(&path, &der).unwrap();
        match std::process::Command::new(&bin)
            .args(["pkcs12", "-nodes", "-passin", "pass:pass word", "-in"])
            .arg(&path)
            .output()
        {
            Ok(r) => {
                assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
                let text = String::from_utf8_lossy(&r.stdout);
                assert_eq!(text.matches("BEGIN PRIVATE KEY").count(), 2);
                assert_eq!(text.matches("BEGIN CERTIFICATE").count(), 3);
            }
            Err(_) => println!("skipped CLI check: {bin} not usable here"),
        }
        let _ = std::fs::remove_file(&path);

        let (lone, _) = leaf("lone");
        let mut no_cert = lone.private_key_to_pem_pkcs8().unwrap();
        no_cert.extend(sign_cert.to_pem().unwrap());
        assert!(pkcs12_create(&no_cert, b"p", 2048).is_err());
        assert!(pkcs12_create(&sign_cert.to_pem().unwrap(), b"p", 2048).is_err());
        assert!(pkcs12_create(&pem, b"p", 0).is_err());
    }

    #[test]
    fn msk_roundtrip() {
        let seed = [9u8; 64];
        let sig = msk_sign(&seed, b"canonical").unwrap();
        assert_eq!(sig.len(), 3309 + 64);
        let mut public = mldsa65_public(&seed[..32]).unwrap();
        public.extend(ed25519_from_seed(&seed[32..]).unwrap().0);
        assert!(msk_verify(&public, b"canonical", &sig).unwrap());
    }

    #[test]
    fn x25519_agreement() {
        let a = [4u8; 32];
        let b = [5u8; 32];
        let ap = x25519_public(&a).unwrap();
        let bp = x25519_public(&b).unwrap();
        assert_eq!(x25519_dh(&a, &bp).unwrap(), x25519_dh(&b, &ap).unwrap());
    }

    #[test]
    fn ed25519_roundtrip() {
        let seed = [3u8; 32];
        let (public, _) = ed25519_from_seed(&seed).unwrap();
        let sig = ed25519_sign(&seed, b"msg").unwrap();
        assert!(ed25519_verify(&public, b"msg", &sig).unwrap());
        assert!(!ed25519_verify(&public, b"nope", &sig).unwrap());
    }
}

#[cfg(test)]
mod hex {
    pub fn encode_simple(bytes: &[u8]) -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(H[(b >> 4) as usize] as char);
            s.push(H[(b & 0xf) as usize] as char);
        }
        s
    }
}
