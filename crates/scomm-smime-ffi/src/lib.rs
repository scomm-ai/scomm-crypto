//! C ABI. CMS engine types do not cross this boundary.

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use scomm_smime_cms::{
    add_intermediates, add_mldsa_certificates, add_revocation, cert_info, check_certificate,
    create_csr, import, ocsp_request, reissue_self_signed, remove_entries, rsa_certificate_ders,
    set_org_anchors, set_trust_roots, signature_digest_oid, with_verify_time, with_write_options,
    CmsSmime, DecryptEnvelope, SignatureAlgorithms, WriteOptions, MAX_PLAINTEXT_LEN,
};
use scomm_smime_core::*;
use serde_json::json;

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn engine() -> CmsSmime {
    CmsSmime::new()
}

fn set_error(msg: String) {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(msg));
}

fn clear_error() {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = None);
}

/// Hands `bytes` to the caller. A `Vec` is moved, not copied, so return large
/// results by value.
unsafe fn write_buf(bytes: impl Into<Vec<u8>>, out: *mut *mut u8, out_len: *mut usize) {
    let bytes: Vec<u8> = bytes.into();
    if bytes.is_empty() {
        *out = ptr::null_mut();
        *out_len = 0;
        return;
    }
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    *out = Box::into_raw(boxed) as *mut u8;
    *out_len = len;
}

unsafe fn read_slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    }
}

fn key_info_json(info: &SmimeKeyInfo) -> String {
    let identities: Vec<serde_json::Value> = info
        .identities
        .iter()
        .map(|c| {
            json!({
                "fingerprint": c.fingerprint,
                "serial": c.serial,
                "algorithm": c.algorithm,
                "email": c.email,
                "subject": c.subject,
                "usage": if c.usage == KeyUsage::Signing { "signing" } else { "encryption" },
                "has_secret": c.has_secret,
                "pqc": c.is_pqc(),
                "legacy_key_ids": c.legacy_key_ids,
            })
        })
        .collect();
    json!({
        "algorithm": info.primary_algorithm(),
        "is_pqc": info.is_pqc(),
        "is_pqc_signing": info.is_pqc_signing(),
        "identities": identities,
    })
    .to_string()
}

fn map_err(e: SmimeError) -> i32 {
    set_error(e.to_string());
    e.code()
}

fn run(f: impl FnOnce() -> Result<i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(code)) => code,
        Ok(Err(e)) => map_err(e),
        Err(_) => {
            set_error("panic in scomm-smime".into());
            SmimeError::Internal("panic".into()).code()
        }
    }
}

fn sign_algorithm(name: &[u8]) -> Result<&'static str> {
    [
        ALG_ED25519,
        ALG_MLDSA65,
        ALG_MLDSA87,
        ALG_HYBRID_MLDSA65,
        ALG_RSA_PSS,
        ALG_RSA_PKCS1,
        ALG_ECDSA_P256,
        ALG_ECDSA_P384,
        ALG_ECDSA_P521,
    ]
    .into_iter()
    .find(|alg| alg.as_bytes() == name)
    .ok_or_else(|| SmimeError::UnsupportedAlgorithm(String::from_utf8_lossy(name).into_owned()))
}

/// Most recipients one encrypt call accepts.
const MAX_RECIPIENTS: usize = 1000;

fn parse_recipients(buf: &[u8]) -> Result<Vec<Vec<u8>>> {
    if buf.len() < 4 {
        return Err(SmimeError::InvalidArgument("recipients buffer".into()));
    }
    let n = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;
    if n > MAX_RECIPIENTS {
        return Err(SmimeError::InvalidArgument("too many recipients".into()));
    }
    let mut i = 4;
    // Each recipient needs at least its 4-byte length (migration report F2).
    let mut out = Vec::with_capacity(n.min(buf.len() / 4));
    for _ in 0..n {
        if i + 4 > buf.len() {
            return Err(SmimeError::InvalidArgument("truncated recipient".into()));
        }
        let len = u32::from_be_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + len > buf.len() {
            return Err(SmimeError::InvalidArgument(
                "truncated recipient key".into(),
            ));
        }
        out.push(buf[i..i + len].to_vec());
        i += len;
    }
    Ok(out)
}

unsafe fn read_opt_str(ptr: *const u8, len: usize) -> Option<String> {
    if ptr.is_null() || len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(ptr, len)).into_owned())
    }
}

fn validity_name(v: SignatureValidity) -> &'static str {
    match v {
        SignatureValidity::CryptographicallyValid => "valid",
        SignatureValidity::CryptographicallyInvalid => "invalid",
        SignatureValidity::UnknownSigner => "unknown-signer",
        SignatureValidity::MalformedSignature => "malformed",
        SignatureValidity::UnsupportedAlgorithm => "unsupported",
        SignatureValidity::RefusedAlgorithm => "refused",
    }
}

fn chain_name(c: ChainStatus) -> &'static str {
    match c {
        ChainStatus::TrustedRoot => "trusted-root",
        ChainStatus::TrustedOrgAnchor => "trusted-org-anchor",
        ChainStatus::UntrustedRoot => "untrusted-root",
        ChainStatus::NoChain => "no-chain",
        ChainStatus::Expired => "expired",
        ChainStatus::NotYetValid => "not-yet-valid",
        ChainStatus::WrongPurpose => "wrong-purpose",
        ChainStatus::RefusedBySystem => "refused-by-system",
    }
}

fn revocation_name(s: RevocationStatus) -> &'static str {
    match s {
        RevocationStatus::NotChecked => "not-checked",
        RevocationStatus::Good => "good",
        RevocationStatus::Revoked => "revoked",
    }
}

/// `{reason, revoked_at, source, kind, updated_at}`; null when not checked.
fn revocation_json(r: &Revocation) -> serde_json::Value {
    if r.status == RevocationStatus::NotChecked {
        return serde_json::Value::Null;
    }
    json!({
        "reason": r.reason,
        "revoked_at": r.revoked_at,
        "source": r.source.map(|s| match s {
            RevocationSource::Message => "message",
            RevocationSource::Imported => "imported",
            RevocationSource::Fetched => "fetched",
            RevocationSource::System => "system",
        }),
        "kind": r.kind.map(|k| match k {
            RevocationKind::Crl => "crl",
            RevocationKind::Ocsp => "ocsp",
        }),
        "updated_at": r.updated_at,
    })
}

/// Verdict JSON (`design.md` "Trust model", "Verdict").
fn verdict_json(v: &SignatureVerdict) -> String {
    json!({
        "validity": validity_name(v.validity),
        "format": v.format.map(|f| match f {
            SignatureFormat::S1 => "s1",
            SignatureFormat::S0 => "s0",
        }),
        "signer_fingerprint": v.signer_fingerprint,
        "signer_cert_pem": v.signer_cert_pem,
        "encryption_cert_pem": v.encryption_cert_pem,
        "chain": chain_name(v.chain),
        "trust_source": v.trust_source,
        "org_anchor_id": v.org_anchor_id,
        "chain_top_ca_pem": v.chain_top_ca_pem,
        "email_match": v.email_match,
        "weak_algorithm": v.weak_algorithm,
        "revocation": revocation_name(v.revocation.status),
        "revocation_details": revocation_json(&v.revocation),
        "issuer_cert_pem": v.issuer_cert_pem,
        "certificate_expired_now": v.certificate_expired_now,
        "ca_certs_pem": v.ca_certs_pem,
        "pq_signer_cert_pem": v.pq_signer_cert_pem,
    })
    .to_string()
}

/// [verdict_json] plus the ABI 17 signer fields: why an untrusted chain is
/// untrusted, the claimed signing time and the signer's SMIMECapabilities.
fn verdict_json_with(v: &SignatureVerdict, a: &SignatureAlgorithms) -> String {
    let mut out: serde_json::Value =
        serde_json::from_str(&verdict_json(v)).unwrap_or_else(|_| json!({}));
    out["chain_detail"] = json!(a.chain_detail);
    out["signing_time"] = json!(a.signing_time);
    out["smime_capabilities"] = json!(a.capabilities);
    out["signers"] = a
        .signers
        .iter()
        .map(|s| {
            json!({
                "validity": validity_name(s.validity),
                "hybrid": s.hybrid,
                "name": s.name,
                "emails": s.emails,
                "fingerprint": s.fingerprint,
                "cert_pem": s.cert_pem,
                "chain": s.chain.map(chain_name),
                "email_match": s.email_match,
                "weak_algorithm": s.weak_algorithm,
                "digest_oid": s.digest_oid,
                "signature_oid": s.signature_oid,
                "signing_time": s.signing_time,
            })
        })
        .collect();
    out.to_string()
}

#[no_mangle]
pub extern "C" fn scomm_smime_abi_version() -> u32 {
    ABI_VERSION
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_buffer_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let mut buf = Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len));
    // Buffers may hold plaintext or key material: wiped before they go (N4).
    scomm_smime_cms::wipe(&mut buf);
    drop(buf);
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_last_error(out: *mut *mut u8, out_len: *mut usize) -> i32 {
    let msg = LAST_ERROR.with(|slot| slot.borrow().clone().unwrap_or_default());
    write_buf(msg.as_bytes(), out, out_len);
    0
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_inspect(
    key: *const u8,
    key_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let key = read_slice(key, key_len);
    run(|| {
        clear_error();
        let info = engine().inspect_key(&key)?;
        unsafe { write_buf(key_info_json(&info).as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_generate(
    userid: *const u8,
    userid_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    profile: i32,
    public_out: *mut *mut u8,
    public_len: *mut usize,
    secret_out: *mut *mut u8,
    secret_len: *mut usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    scomm_smime_generate_with_validity(
        userid,
        userid_len,
        passphrase,
        passphrase_len,
        profile,
        0,
        public_out,
        public_len,
        secret_out,
        secret_len,
        json_out,
        json_len,
    )
}

/// ABI 5. As `scomm_smime_generate`, valid for `validity_years` from now
/// (1 to 10). 0 keeps the engine's previous default lifetime.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_generate_with_validity(
    userid: *const u8,
    userid_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    profile: i32,
    validity_years: u32,
    public_out: *mut *mut u8,
    public_len: *mut usize,
    secret_out: *mut *mut u8,
    secret_len: *mut usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    scomm_smime_generate_with_capabilities(
        userid,
        userid_len,
        passphrase,
        passphrase_len,
        profile,
        validity_years,
        GENERATE_SIGN | GENERATE_ENCRYPT,
        public_out,
        public_len,
        secret_out,
        secret_len,
        json_out,
        json_len,
    )
}

/// `capabilities` bit for the signing entry.
pub const GENERATE_SIGN: u32 = 1;
/// `capabilities` bit for the encryption entry.
pub const GENERATE_ENCRYPT: u32 = 2;

/// ABI 24. As `scomm_smime_generate_with_validity`, keeping only the
/// entries `capabilities` names for the classical profiles. 0 or unknown
/// bits are refused.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_generate_with_capabilities(
    userid: *const u8,
    userid_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    profile: i32,
    validity_years: u32,
    capabilities: u32,
    public_out: *mut *mut u8,
    public_len: *mut usize,
    secret_out: *mut *mut u8,
    secret_len: *mut usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    if capabilities == 0 || capabilities & !(GENERATE_SIGN | GENERATE_ENCRYPT) != 0 {
        set_error("unknown key capabilities".into());
        return SmimeError::InvalidArgument("capabilities".into()).code();
    }
    let userid = String::from_utf8_lossy(read_slice(userid, userid_len)).into_owned();
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    let profile = match profile {
        0 => KeyProfile::Classical,
        1 => KeyProfile::PqcCms,
        2 => KeyProfile::PqcEncryption,
        3 => KeyProfile::PqcSigning,
        4 => KeyProfile::ClassicalP256,
        5 => KeyProfile::ClassicalP384,
        6 => KeyProfile::ClassicalP521,
        7 => KeyProfile::PqcEncryptionHigh,
        8 => KeyProfile::PqcSigningHigh,
        _ => {
            set_error("unknown key profile".into());
            return SmimeError::InvalidArgument("profile".into()).code();
        }
    };
    run(|| {
        clear_error();
        let generated = engine().generate_key(&GenerateKeyOptions {
            userid,
            passphrase: pass,
            profile,
            validity_years: (validity_years != 0).then_some(validity_years),
            sign: capabilities & GENERATE_SIGN != 0,
            encrypt: capabilities & GENERATE_ENCRYPT != 0,
        })?;
        unsafe {
            write_buf(generated.public, public_out, public_len);
            write_buf(generated.secret, secret_out, secret_len);
            write_buf(
                key_info_json(&generated.info).as_bytes(),
                json_out,
                json_len,
            );
        }
        Ok(0)
    })
}

#[no_mangle]
pub extern "C" fn scomm_smime_pqc_ready() -> i32 {
    1
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_export_public(
    key: *const u8,
    key_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let key = read_slice(key, key_len);
    run(|| {
        clear_error();
        let public = engine().export_public_key(&key)?;
        unsafe { write_buf(public, out, out_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_encrypt(
    plaintext: *const u8,
    plaintext_len: usize,
    recipients: *const u8,
    recipients_len: usize,
    armored: i32,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let plaintext = read_slice(plaintext, plaintext_len);
    let recipients = read_slice(recipients, recipients_len);
    run(|| {
        clear_error();
        let recips = parse_recipients(&recipients)?;
        let refs: Vec<&[u8]> = recips.iter().map(|v| v.as_slice()).collect();
        let ct = engine().encrypt(
            &plaintext,
            &refs,
            &EncryptOptions {
                armored: armored != 0,
            },
        )?;
        unsafe { write_buf(ct, out, out_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_decrypt(
    ciphertext: *const u8,
    ciphertext_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let ciphertext = read_slice(ciphertext, ciphertext_len);
    let private_key = read_slice(private_key, private_key_len);
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    // D5: a failure leaves the caller with no buffer at all.
    *out = ptr::null_mut();
    *out_len = 0;
    run(|| {
        clear_error();
        let pt = engine().decrypt(&ciphertext, &private_key, pass.as_deref())?;
        unsafe { write_buf(pt.plaintext, out, out_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_sign(
    data: *const u8,
    data_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    algorithm: *const u8,
    algorithm_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    let private_key = read_slice(private_key, private_key_len);
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    let algorithm = read_slice(algorithm, algorithm_len);
    run(|| {
        clear_error();
        let options = SignOptions {
            detached: false,
            algorithm: sign_algorithm(&algorithm)?,
        };
        let sig = engine().sign(&data, &private_key, pass.as_deref(), &options)?;
        unsafe { write_buf(sig, out, out_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_verify(
    data: *const u8,
    data_len: usize,
    signature: *const u8,
    signature_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    valid_out: *mut i32,
) -> i32 {
    let data = read_slice(data, data_len);
    let signature = read_slice(signature, signature_len);
    let public_key = read_slice(public_key, public_key_len);
    run(|| {
        clear_error();
        let v = engine().verify(&data, &signature, &public_key)?;
        let ok = v.validity == SignatureValidity::CryptographicallyValid;
        unsafe { *valid_out = if ok { 1 } else { 0 } };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_inspect_message(
    message: *const u8,
    message_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let message = read_slice(message, message_len);
    run(|| {
        clear_error();
        let info = engine().inspect_message(&message)?;
        let json = json!({
            "encrypted": info.encrypted,
            "signed": info.signed,
            "pqc": info.pqc,
            "classical_recipient": info.classical_recipient,
            "algorithm": info.algorithm,
        })
        .to_string();
        unsafe { write_buf(json.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_test_passphrase(
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
) -> i32 {
    let private_key = read_slice(private_key, private_key_len);
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    run(|| {
        clear_error();
        engine().test_passphrase(&private_key, pass.as_deref())?;
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pop_sign_mldsa(
    data: *const u8,
    data_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    let private_key = read_slice(private_key, private_key_len);
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    run(|| {
        clear_error();
        let sig = engine().pop_sign_mldsa(&data, &private_key, pass.as_deref())?;
        unsafe { write_buf(sig, out, out_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pop_hybrid_shared(
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    kem_ciphertext: *const u8,
    kem_ciphertext_len: usize,
    ephemeral_x25519: *const u8,
    ephemeral_x25519_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let private_key = read_slice(private_key, private_key_len);
    let kem = read_slice(kem_ciphertext, kem_ciphertext_len);
    let eph = read_slice(ephemeral_x25519, ephemeral_x25519_len);
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    run(|| {
        clear_error();
        let shared = engine().pop_hybrid_shared(&private_key, pass.as_deref(), &kem, &eph)?;
        unsafe { write_buf(shared, out, out_len) };
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pop_sign_classical(
    data: *const u8,
    data_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    let private_key = read_slice(private_key, private_key_len);
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    run(|| {
        clear_error();
        let sig = engine().pop_sign_classical(&data, &private_key, pass.as_deref())?;
        unsafe { write_buf(sig, out, out_len) };
        Ok(0)
    })
}

/// Decrypts a key directory RSA proof challenge under the fixed OAEP label
/// `SComm/Pubkey/1/decrypt_pop` (ABI 14; replaces the unlabelled
/// `scomm_smime_pop_rsa_decrypt`).
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pop_rsa_decrypt_v2(
    ciphertext: *const u8,
    ciphertext_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let ciphertext = read_slice(ciphertext, ciphertext_len);
    let private_key = read_slice(private_key, private_key_len);
    let pass = if passphrase.is_null() || passphrase_len == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(read_slice(passphrase, passphrase_len)).into_owned())
    };
    run(|| {
        clear_error();
        let plaintext = engine().pop_rsa_decrypt(&ciphertext, &private_key, pass.as_deref())?;
        unsafe { write_buf(plaintext, out, out_len) };
        Ok(0)
    })
}

/// Raw proof-of-possession signature with the signing entry named
/// `algorithm` (ABI 9).
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pop_sign_raw(
    data: *const u8,
    data_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    algorithm: *const u8,
    algorithm_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    let private_key = read_slice(private_key, private_key_len);
    let algorithm = String::from_utf8_lossy(read_slice(algorithm, algorithm_len)).into_owned();
    run(|| {
        clear_error();
        let sig = engine().pop_sign_raw(&data, &private_key, &algorithm, None)?;
        unsafe { write_buf(sig, out, out_len) };
        Ok(0)
    })
}

/// Raw ECDH shared secret between the encryption entry named `algorithm`
/// and the peer SPKI (DER), for a directory decrypt challenge (ABI 9).
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pop_ecdh_shared(
    private_key: *const u8,
    private_key_len: usize,
    algorithm: *const u8,
    algorithm_len: usize,
    peer_spki: *const u8,
    peer_spki_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let private_key = read_slice(private_key, private_key_len);
    let algorithm = String::from_utf8_lossy(read_slice(algorithm, algorithm_len)).into_owned();
    let peer = read_slice(peer_spki, peer_spki_len);
    run(|| {
        clear_error();
        let shared = engine().pop_ecdh_shared(&private_key, &algorithm, &peer, None)?;
        unsafe { write_buf(shared, out, out_len) };
        Ok(0)
    })
}

/// Detached signature verdict as JSON. `public_key` (optional) is a bundle
/// already held for the sender; `sender` (optional) is the From address.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_verify_detached(
    data: *const u8,
    data_len: usize,
    signature: *const u8,
    signature_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    sender: *const u8,
    sender_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    let signature = read_slice(signature, signature_len);
    let public_key = (!public_key.is_null() && public_key_len > 0)
        .then(|| read_slice(public_key, public_key_len));
    let sender = read_opt_str(sender, sender_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let v = engine().verify_detached(
            &data,
            &signature,
            public_key.as_deref(),
            sender.as_deref(),
        )?;
        unsafe { write_buf(verdict_json(&v).as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// Detached signature with the named algorithm: S1 SignedData for RSA
/// PKCS#1 v1.5 now and for every algorithm once Release 2 writers are on.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_sign_detached(
    data: *const u8,
    data_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    algorithm: *const u8,
    algorithm_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    let private_key = read_slice(private_key, private_key_len);
    let pass = read_opt_str(passphrase, passphrase_len);
    let algorithm = read_slice(algorithm, algorithm_len);
    *out = ptr::null_mut();
    *out_len = 0;
    run(|| {
        clear_error();
        let options = SignOptions {
            detached: true,
            algorithm: sign_algorithm(&algorithm)?,
        };
        let sig = engine().sign(&data, &private_key, pass.as_deref(), &options)?;
        unsafe { write_buf(sig, out, out_len) };
        Ok(0)
    })
}

/// Certificate details as JSON (PEM or DER input).
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_cert_info(
    cert: *const u8,
    cert_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let cert = read_slice(cert, cert_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let info = cert_info(&cert)?;
        let text = serde_json::to_string(&info).map_err(|e| SmimeError::Internal(e.to_string()))?;
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// Loads the bundled e-mail roots (PEM); writes how many were read. Empty
/// input clears them.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_set_trust_roots(
    pem: *const u8,
    pem_len: usize,
    count_out: *mut usize,
) -> i32 {
    let pem = read_slice(pem, pem_len);
    run(|| {
        clear_error();
        let n = set_trust_roots(&pem)?;
        unsafe { *count_out = n };
        Ok(0)
    })
}

/// ABI 11. Loads the organization anchors (JSON array of `{id, cert_pem,
/// scopes}`); writes how many were read. An empty array clears them; a
/// non-CA certificate or an anchor without a mail domain refuses the list.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_set_org_anchors_v1(
    json: *const u8,
    json_len: usize,
    count_out: *mut usize,
) -> i32 {
    let json = read_slice(json, json_len);
    run(|| {
        clear_error();
        let n = set_org_anchors(&json)?;
        unsafe { *count_out = n };
        Ok(0)
    })
}

/// ABI 12. Adds CA certificates (PEM) seen in signed mail to the
/// intermediate cache, which helps build chains and is never trusted;
/// writes how many the cache holds. Non-CA certificates are skipped.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_add_intermediates_v1(
    pem: *const u8,
    pem_len: usize,
    count_out: *mut usize,
) -> i32 {
    let pem = read_slice(pem, pem_len);
    run(|| {
        clear_error();
        let n = add_intermediates(&pem)?;
        unsafe { *count_out = n };
        Ok(0)
    })
}

/// ABI 13. Adds CRLs (PEM or DER) or one OCSP response (DER) that the user
/// imported (`source` 0) or the app fetched with the user's opt-in (1);
/// writes how many the store holds. Refuses anything else.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_add_revocation_v1(
    data: *const u8,
    data_len: usize,
    source: i32,
    count_out: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    run(|| {
        clear_error();
        let source = match source {
            0 => RevocationSource::Imported,
            1 => RevocationSource::Fetched,
            other => return Err(SmimeError::InvalidArgument(format!("source {other}"))),
        };
        let n = add_revocation(&data, source)?;
        unsafe { *count_out = n };
        Ok(0)
    })
}

/// ABI 13. A DER OCSP request for a certificate and its issuer (PEM each).
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_ocsp_request_v1(
    cert_pem: *const u8,
    cert_pem_len: usize,
    issuer_pem: *const u8,
    issuer_pem_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let cert_pem = read_slice(cert_pem, cert_pem_len);
    let issuer_pem = read_slice(issuer_pem, issuer_pem_len);
    *out = ptr::null_mut();
    *out_len = 0;
    run(|| {
        clear_error();
        let der = ocsp_request(&cert_pem, &issuer_pem)?;
        unsafe { write_buf(der, out, out_len) };
        Ok(0)
    })
}

/// Path B check of a certificate (with its chain, PEM) for signing
/// (`purpose` 0) or encryption (1); JSON `{chain, email_match}`.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_check_certificate(
    cert_pem: *const u8,
    cert_pem_len: usize,
    email: *const u8,
    email_len: usize,
    purpose: i32,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let cert_pem = read_slice(cert_pem, cert_pem_len);
    let email = read_opt_str(email, email_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let purpose = match purpose {
            0 => CertPurpose::SmimeSign,
            1 => CertPurpose::SmimeEncrypt,
            other => return Err(SmimeError::InvalidArgument(format!("purpose {other}"))),
        };
        let c = check_certificate(&cert_pem, email.as_deref(), purpose)?;
        let text = json!({
            "chain": chain_name(c.chain),
            "trust_source": c.trust_source,
            "org_anchor_id": c.org_anchor_id,
            "email_match": c.email_match,
            "revocation": revocation_name(c.revocation.status),
            "revocation_details": revocation_json(&c.revocation),
            "issuer_cert_pem": c.issuer_cert_pem,
        })
        .to_string();
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// ML-DSA certificate migration (Q5). Writes the updated secret bundle, or
/// leaves `out` empty when there is nothing to do.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_add_mldsa_certificates(
    secret: *const u8,
    secret_len: usize,
    email: *const u8,
    email_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let secret = read_slice(secret, secret_len);
    let email = read_opt_str(email, email_len).unwrap_or_default();
    *out = ptr::null_mut();
    *out_len = 0;
    run(|| {
        clear_error();
        if let Some(updated) = add_mldsa_certificates(&secret, &email)? {
            unsafe { write_buf(updated, out, out_len) };
        }
        Ok(0)
    })
}

/// ABI 10. Gives the user's own self-signed certificates the D1 extensions
/// (KU, EKU, SAN, SKI, random serial) and certifies X25519 entries from the
/// Ed25519 signing certificate. Writes the updated secret bundle, or leaves
/// `out` empty when nothing needed it.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_reissue_self_signed_v1(
    secret: *const u8,
    secret_len: usize,
    userid: *const u8,
    userid_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let secret = read_slice(secret, secret_len);
    let userid = read_opt_str(userid, userid_len).unwrap_or_default();
    *out = ptr::null_mut();
    *out_len = 0;
    run(|| {
        clear_error();
        if let Some(updated) = reissue_self_signed(&secret, &userid)? {
            unsafe { write_buf(updated, out, out_len) };
        }
        Ok(0)
    })
}

/// ABI 4. Writes [secret] without the entries whose `spki_b64` is listed in
/// [spkis], a JSON array of strings. Fails rather than leave no entry.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_remove_entries(
    secret: *const u8,
    secret_len: usize,
    spkis: *const u8,
    spkis_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let secret = read_slice(secret, secret_len);
    let spkis = read_slice(spkis, spkis_len);
    *out = ptr::null_mut();
    *out_len = 0;
    run(|| {
        clear_error();
        let spkis: Vec<String> = serde_json::from_slice(&spkis)
            .map_err(|_| SmimeError::InvalidArgument("spkis must be a JSON string array".into()))?;
        let updated = remove_entries(&secret, &spkis)?;
        unsafe { write_buf(updated, out, out_len) };
        Ok(0)
    })
}

/// ABI 6. Reads S/MIME import files (PKCS#12, PKCS#7, PEM/DER certificates
/// and keys). [files] uses the recipients buffer layout (u32 count, then
/// u32 length + bytes per file, big-endian). Writes JSON
/// `{certificates: [{cert_pem, spki_b64, is_ca, key_algorithm, pkcs8_b64?}],
/// unmatched_keys}`. Errors: 12 password required, 13 wrong password,
/// 2 malformed file, 1 unsupported file, 5 unsupported file encryption.
/// The output holds unencrypted private keys: callers store it at once and
/// must not log it.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_import(
    files: *const u8,
    files_len: usize,
    password: *const u8,
    password_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let files = read_slice(files, files_len);
    let password = read_slice(password, password_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let files = parse_recipients(&files)?;
        let password = String::from_utf8(password.to_vec())
            .map_err(|_| SmimeError::InvalidArgument("password must be UTF-8".into()))?;
        let result = import(&files, &password)?;
        let text =
            serde_json::to_string(&result).map_err(|e| SmimeError::Internal(e.to_string()))?;
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// ABI 7. A PKCS#10 request for a CA-issued S/MIME certificate with a new
/// RSA key. [request] is JSON `{email, name?, key_bits, sign, encrypt}`
/// (`key_bits` 2048 or 3072). Writes JSON `{csr_pem, pkcs8_b64, spki_b64,
/// spki_sha256}`; the request's self-signature is checked first. The output
/// holds the unencrypted private key: callers store it at once and must not
/// log it. Errors: 1 bad request, 5 unsupported key size.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_create_csr(
    request: *const u8,
    request_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let request = read_slice(request, request_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let request = serde_json::from_slice(&request)
            .map_err(|_| SmimeError::InvalidArgument("csr request JSON".into()))?;
        let result = create_csr(&request)?;
        let text =
            serde_json::to_string(&result).map_err(|e| SmimeError::Internal(e.to_string()))?;
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// [scomm_smime_decrypt] plus JSON `{format, algorithm}` (D6): the app
/// shows anything other than `f1` as not integrity protected.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_decrypt_ex(
    ciphertext: *const u8,
    ciphertext_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let ciphertext = read_slice(ciphertext, ciphertext_len);
    let private_key = read_slice(private_key, private_key_len);
    let pass = read_opt_str(passphrase, passphrase_len);
    // D5: a failure leaves the caller with no buffer at all.
    *out = ptr::null_mut();
    *out_len = 0;
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let pt = engine().decrypt(&ciphertext, &private_key, pass.as_deref())?;
        let meta = json!({"format": pt.format, "algorithm": pt.algorithm}).to_string();
        unsafe {
            write_buf(pt.plaintext, out, out_len);
            write_buf(meta.as_bytes(), json_out, json_len);
        }
        Ok(0)
    })
}

/// The `format` output of a decryption: format, algorithm and the CA
/// certificates the message carried.
pub fn decrypt_meta(envelope: &DecryptEnvelope, opened: &DecryptResult) -> String {
    let ca_certs = envelope.details.as_ref().map(|d| &d.ca_certs_pem);
    json!({
        "format": opened.format,
        "algorithm": opened.algorithm,
        "ca_certs_pem": ca_certs.cloned().unwrap_or_default(),
    })
    .to_string()
}

/// The security evidence of a decryption, also of a failed one.
pub fn decrypt_evidence(
    envelope: &DecryptEnvelope,
    opened: std::result::Result<&DecryptResult, &SmimeError>,
) -> String {
    let mut evidence = json!({});
    if let Some(format) = envelope.format {
        evidence["container"] = json!({"state":"declared","value":format});
    }
    if let Some(count) = envelope.recipient_records {
        evidence["recipientRecordCount"] = json!({"state":"declared","value":count});
    }
    // ABI 17: the content cipher (observed once the content opened) and
    // the recipient records by issuer and serial or key id.
    let cipher_state = if opened.is_ok() {
        "observed"
    } else {
        "declared"
    };
    if let Some(d) = envelope.details.as_ref() {
        if let Some(oid) = d.content_cipher_oid.as_ref() {
            evidence["contentCipher"] =
                json!({"state":cipher_state,"value":{"namespace":"oid","id":oid}});
        }
        evidence["recipients"] = json!({
            "complete": envelope.recipient_records == Some(d.recipients.len()),
            "knownCount": envelope.recipient_records,
            "entries": d.recipients.iter().map(|r| json!({
                "kind": r.kind,
                "issuer": r.issuer,
                "serial": r.serial,
                "keyId": r.key_id,
                "keyAlgorithm": r.key_algorithm,
                "matched": r.matched,
            })).collect::<Vec<_>>(),
        });
    }
    let state = match opened {
        Ok(pt) => {
            evidence["format"] = json!({"state":"observed","value":pt.format});
            evidence["integrity"] = match pt.format.as_str() {
                FORMAT_F1 => json!({"state":"verified","value":"aead_passed"}),
                FORMAT_F0_STD | FORMAT_F0_SCOMM => {
                    json!({"state":"observed","value":"no_authenticated_integrity"})
                }
                _ => json!({"state":"unavailable"}),
            };
            "succeeded"
        }
        Err(error) => {
            let (state, reason) = match error {
                SmimeError::UnsupportedAlgorithm(_) => ("unsupported", "unsupported_algorithm"),
                SmimeError::WrongPrivateKey => ("failed", "no_matching_key"),
                SmimeError::InvalidKey(_) => ("failed", "key_unavailable"),
                SmimeError::MalformedMessage => ("failed", "malformed_message"),
                _ => ("failed", "decryption_failed"),
            };
            evidence["failure"] = json!({"state":"observed","value":reason});
            state
        }
    };
    json!({
        "version": 1, "protocol": "smime", "source": "native_operation",
        "operation": "decrypt", "state": state, "evidence": evidence,
    })
    .to_string()
}

// Added independently of the existing ABI version and verdict payload.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_decrypt_with_details_v1(
    ciphertext: *const u8,
    ciphertext_len: usize,
    private_key: *const u8,
    private_key_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    format: *mut *mut u8,
    format_len: *mut usize,
    details: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    if out.is_null()
        || out_len.is_null()
        || format.is_null()
        || format_len.is_null()
        || details.is_null()
        || details_len.is_null()
    {
        return 1;
    }
    *out = ptr::null_mut();
    *out_len = 0;
    *format = ptr::null_mut();
    *format_len = 0;
    *details = ptr::null_mut();
    *details_len = 0;
    run(|| {
        clear_error();
        let _ = (passphrase, passphrase_len);
        let mut envelope = DecryptEnvelope::default();
        let opened = engine().decrypt_with_details(
            read_slice(ciphertext, ciphertext_len),
            read_slice(private_key, private_key_len),
            &mut envelope,
        );
        let evidence = decrypt_evidence(&envelope, opened.as_ref());
        let pt = match opened {
            Ok(result) => result,
            Err(error) => {
                write_buf(evidence.as_bytes(), details, details_len);
                return Err(error);
            }
        };
        let meta = decrypt_meta(&envelope, &pt);
        write_buf(pt.plaintext, out, out_len);
        write_buf(meta.as_bytes(), format, format_len);
        write_buf(evidence.as_bytes(), details, details_len);
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_smime_verify_detached_with_details_v1(
    data: *const u8,
    data_len: usize,
    signature: *const u8,
    signature_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    sender: *const u8,
    sender_len: usize,
    verdict: *mut *mut u8,
    verdict_len: *mut usize,
    details: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    if verdict.is_null() || verdict_len.is_null() || details.is_null() || details_len.is_null() {
        return 1;
    }
    *verdict = ptr::null_mut();
    *verdict_len = 0;
    *details = ptr::null_mut();
    *details_len = 0;
    run(|| {
        clear_error();
        let sender = read_opt_str(sender, sender_len);
        let key = (!public_key.is_null() && public_key_len > 0)
            .then(|| read_slice(public_key, public_key_len));
        let (result, algorithms) = engine().verify_detached_with_details(
            read_slice(data, data_len),
            read_slice(signature, signature_len),
            key,
            sender.as_deref(),
        )?;
        let valid = result.validity == SignatureValidity::CryptographicallyValid;
        let mut evidence = json!({});
        if valid {
            evidence["signatureValidity"] = json!({"state":"verified","value":"valid"});
            if let Some(fp) = result.signer_fingerprint.as_ref() {
                evidence["signerSpkiFingerprint"] = json!({"state":"verified","value":fp});
            }
        }
        let provenance = if valid { "observed" } else { "declared" };
        for (field, oid) in [
            ("digestAlgorithm", algorithms.digest_oid.clone()),
            ("signatureAlgorithm", algorithms.signature_oid.clone()),
        ] {
            if let Some(oid) = oid {
                evidence[field] = json!({
                    "state":provenance, "value":{"namespace":"oid","id":oid},
                });
            }
        }
        let state = match result.validity {
            SignatureValidity::CryptographicallyValid => "succeeded",
            SignatureValidity::UnsupportedAlgorithm => "unsupported",
            SignatureValidity::UnknownSigner => "incomplete",
            _ => "failed",
        };
        let metadata = json!({
            "version": 1, "protocol": "smime", "source": "native_operation",
            "operation": "verify_detached", "state": state, "evidence": evidence,
        })
        .to_string();
        write_buf(
            verdict_json_with(&result, &algorithms).as_bytes(),
            verdict,
            verdict_len,
        );
        write_buf(metadata.as_bytes(), details, details_len);
        Ok(0)
    })
}

/// ABI 15. Opaque-signed S/MIME (`smime-type=signed-data`): the content
/// of an attached SignedData and the same SignedData detached, for
/// `scomm_smime_verify_detached_with_details_v2`. Anything that is not
/// SignedData with content fails as a malformed message.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_split_attached_v1(
    signed: *const u8,
    signed_len: usize,
    content: *mut *mut u8,
    content_len: *mut usize,
    signature: *mut *mut u8,
    signature_len: *mut usize,
) -> i32 {
    if content.is_null() || content_len.is_null() || signature.is_null() || signature_len.is_null()
    {
        return 1;
    }
    *content = ptr::null_mut();
    *content_len = 0;
    *signature = ptr::null_mut();
    *signature_len = 0;
    run(|| {
        clear_error();
        let (data, detached) = scomm_smime_cms::split_attached(read_slice(signed, signed_len))?;
        write_buf(data, content, content_len);
        write_buf(detached, signature, signature_len);
        Ok(0)
    })
}

/// ABI 17. The digest OID (dotted text) of the classical SignerInfo in a
/// SignedData, DER or PEM, for the `micalg` of a rewrapped opaque signature.
/// Fails as a malformed message when none can be read.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_signature_digest_v1(
    signature: *const u8,
    signature_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return 1;
    }
    *out = ptr::null_mut();
    *out_len = 0;
    run(|| {
        clear_error();
        let oid = signature_digest_oid(read_slice(signature, signature_len))
            .ok_or(SmimeError::MalformedMessage)?;
        write_buf(oid.as_bytes(), out, out_len);
        Ok(0)
    })
}

/// ABI 17. `scomm_smime_encrypt` with the app's per-message choices, as
/// JSON `{"content_cipher":"gcm"|"auto","rsa_pkcs1_v15":[index]}` (design
/// D5 and Q2 of `add-smime-certificate-details`). Empty options behave as
/// `scomm_smime_encrypt`.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_encrypt_v2(
    plaintext: *const u8,
    plaintext_len: usize,
    recipients: *const u8,
    recipients_len: usize,
    armored: i32,
    options: *const u8,
    options_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return 1;
    }
    *out = ptr::null_mut();
    *out_len = 0;
    let plaintext = read_slice(plaintext, plaintext_len);
    let recipients = read_slice(recipients, recipients_len);
    let options = read_slice(options, options_len);
    run(|| {
        clear_error();
        // `content_cipher` "gcm": every recipient reads AES-256-GCM; anything
        // else keeps the ABI 16 choice. `rsa_pkcs1_v15`: recipient indexes
        // whose RSA certificates do not list RSAES-OAEP.
        let opts: serde_json::Value = if options.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&options)
                .map_err(|_| SmimeError::InvalidArgument("encrypt options".into()))?
        };
        let recips = parse_recipients(&recipients)?;
        let mut pkcs1 = Vec::new();
        for index in opts["rsa_pkcs1_v15"].as_array().into_iter().flatten() {
            let key = index
                .as_u64()
                .and_then(|i| recips.get(i as usize))
                .ok_or_else(|| SmimeError::InvalidArgument("rsa_pkcs1_v15 index".into()))?;
            pkcs1.extend(rsa_certificate_ders(key));
        }
        let write = WriteOptions {
            gcm: opts["content_cipher"] == "gcm",
            rsa_pkcs1_v15: pkcs1,
        };
        let refs: Vec<&[u8]> = recips.iter().map(|v| v.as_slice()).collect();
        let ct = with_write_options(write, || {
            engine().encrypt(
                &plaintext,
                &refs,
                &EncryptOptions {
                    armored: armored != 0,
                },
            )
        })?;
        unsafe { write_buf(ct, out, out_len) };
        Ok(0)
    })
}

/// ABI 12. As `_v1`, with the chain judged at `at_unix` (Unix seconds; 0
/// is now), such as the time the provider received the message.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_verify_detached_with_details_v2(
    data: *const u8,
    data_len: usize,
    signature: *const u8,
    signature_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    sender: *const u8,
    sender_len: usize,
    at_unix: i64,
    verdict: *mut *mut u8,
    verdict_len: *mut usize,
    details: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    if verdict.is_null() || verdict_len.is_null() || details.is_null() || details_len.is_null() {
        return 1;
    }
    *verdict = ptr::null_mut();
    *verdict_len = 0;
    *details = ptr::null_mut();
    *details_len = 0;
    run(|| {
        clear_error();
        let sender = read_opt_str(sender, sender_len);
        let key = (!public_key.is_null() && public_key_len > 0)
            .then(|| read_slice(public_key, public_key_len));
        let at = (at_unix != 0).then_some(at_unix);
        let (result, algorithms) = with_verify_time(at, || {
            engine().verify_detached_with_details(
                read_slice(data, data_len),
                read_slice(signature, signature_len),
                key,
                sender.as_deref(),
            )
        })?;
        let valid = result.validity == SignatureValidity::CryptographicallyValid;
        let mut evidence = json!({});
        if valid {
            evidence["signatureValidity"] = json!({"state":"verified","value":"valid"});
            if let Some(fp) = result.signer_fingerprint.as_ref() {
                evidence["signerSpkiFingerprint"] = json!({"state":"verified","value":fp});
            }
        }
        let provenance = if valid { "observed" } else { "declared" };
        for (field, oid) in [
            ("digestAlgorithm", algorithms.digest_oid.clone()),
            ("signatureAlgorithm", algorithms.signature_oid.clone()),
        ] {
            if let Some(oid) = oid {
                evidence[field] = json!({
                    "state":provenance, "value":{"namespace":"oid","id":oid},
                });
            }
        }
        let state = match result.validity {
            SignatureValidity::CryptographicallyValid => "succeeded",
            SignatureValidity::UnsupportedAlgorithm => "unsupported",
            SignatureValidity::UnknownSigner => "incomplete",
            _ => "failed",
        };
        let metadata = json!({
            "version": 1, "protocol": "smime", "source": "native_operation",
            "operation": "verify_detached", "state": state, "evidence": evidence,
        })
        .to_string();
        write_buf(
            verdict_json_with(&result, &algorithms).as_bytes(),
            verdict,
            verdict_len,
        );
        write_buf(metadata.as_bytes(), details, details_len);
        Ok(0)
    })
}

/// Only complete DER envelopes are supported by this metadata-only reader.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_inspect_public_envelope_v1(
    envelope: *const u8,
    envelope_len: usize,
    input_kind: u32,
    input_extent: u32,
    details: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    if details.is_null() || details_len.is_null() {
        return 1;
    }
    *details = ptr::null_mut();
    *details_len = 0;
    if envelope.is_null()
        || envelope_len == 0
        || !matches!(input_kind, 1 | 2)
        || !matches!(input_extent, 1 | 2)
    {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let mut report = json!({
            "version": 1, "protocol": "smime", "source": "public_inspection",
            "operation": "inspect_public_envelope", "state": "unavailable", "evidence": {},
        });
        if input_kind != 1 || input_extent != 1 {
            report["limit"] = json!("unsupported_input_extent");
        } else if envelope_len > 16 * 1024 {
            report["limit"] = json!("input_bytes");
        } else {
            match scomm_smime_cms::inspect_public_envelope(read_slice(envelope, envelope_len)) {
                Ok((format, oid, version, count)) => {
                    report["state"] = json!("complete");
                    report["evidence"] = json!({
                        "container": {"state":"declared","value":format},
                        "contentCipher": {"state":"declared","value":{"namespace":"oid","id":oid}},
                        "containerVersion": {"state":"declared","value":version},
                        "recipientRecordCount": {"state":"declared","value":count},
                    });
                }
                Err(_) => report["state"] = json!("malformed"),
            }
        }
        write_buf(report.to_string().as_bytes(), details, details_len);
        0
    }))
    .unwrap_or(2)
}

/// Largest plaintext `scomm_smime_encrypt` accepts (ABI 3). Anything the
/// engine writes within it can be read back.
#[no_mangle]
pub extern "C" fn scomm_smime_max_plaintext_len() -> usize {
    MAX_PLAINTEXT_LEN
}

/// Referenced by `libscomm_openpgp` so the linker keeps these CMS exports
/// in the one client library.
pub fn link_anchor() -> usize {
    let exports: [*const (); 67] = [
        scomm_smime_buffer_free as *const (),
        scomm_smime_last_error as *const (),
        scomm_smime_inspect as *const (),
        scomm_smime_generate as *const (),
        scomm_smime_export_public as *const (),
        scomm_smime_encrypt as *const (),
        scomm_smime_decrypt as *const (),
        scomm_smime_sign as *const (),
        scomm_smime_verify as *const (),
        scomm_smime_inspect_message as *const (),
        scomm_smime_test_passphrase as *const (),
        scomm_smime_pop_sign_mldsa as *const (),
        scomm_smime_pop_hybrid_shared as *const (),
        scomm_smime_pop_sign_classical as *const (),
        scomm_smime_pop_rsa_decrypt_v2 as *const (),
        scomm_smime_abi_version as *const (),
        scomm_smime_verify_detached as *const (),
        scomm_smime_sign_detached as *const (),
        scomm_smime_cert_info as *const (),
        scomm_smime_set_trust_roots as *const (),
        scomm_smime_check_certificate as *const (),
        scomm_smime_add_mldsa_certificates as *const (),
        scomm_smime_decrypt_ex as *const (),
        scomm_smime_decrypt_with_details_v1 as *const (),
        scomm_smime_inspect_public_envelope_v1 as *const (),
        scomm_smime_verify_detached_with_details_v1 as *const (),
        scomm_smime_max_plaintext_len as *const (),
        scomm_smime_remove_entries as *const (),
        scomm_smime_generate_with_validity as *const (),
        scomm_smime_generate_with_capabilities as *const (),
        scomm_smime_import as *const (),
        scomm_smime_create_csr as *const (),
        scomm_smime_pop_sign_raw as *const (),
        scomm_smime_pop_ecdh_shared as *const (),
        scomm_smime_reissue_self_signed_v1 as *const (),
        scomm_smime_set_org_anchors_v1 as *const (),
        scomm_smime_add_intermediates_v1 as *const (),
        scomm_smime_verify_detached_with_details_v2 as *const (),
        scomm_smime_add_revocation_v1 as *const (),
        scomm_smime_ocsp_request_v1 as *const (),
        scomm_smime_split_attached_v1 as *const (),
        scomm_smime_signature_digest_v1 as *const (),
        scomm_smime_encrypt_v2 as *const (),
        scomm_smime_winstore_list_v1 as *const (),
        scomm_smime_winstore_changed_v1 as *const (),
        scomm_smime_recipients_v1 as *const (),
        scomm_smime_winstore_sign_v1 as *const (),
        scomm_smime_winstore_decrypt_v1 as *const (),
        scomm_smime_keychain_list_v1 as *const (),
        scomm_smime_keychain_changed_v1 as *const (),
        scomm_smime_keychain_sign_v1 as *const (),
        scomm_smime_keychain_decrypt_v1 as *const (),
        scomm_smime_keychain_set_managed_v1 as *const (),
        scomm_smime_pkcs11_list_v1 as *const (),
        scomm_smime_pkcs11_changed_v1 as *const (),
        scomm_smime_pkcs11_sign_v1 as *const (),
        scomm_smime_pkcs11_decrypt_v1 as *const (),
        scomm_smime_pkcs11_login_v1 as *const (),
        scomm_smime_pkcs11_logout_v1 as *const (),
        scomm_smime_extkey_sign_v1 as *const (),
        scomm_smime_extkey_decrypt_v1 as *const (),
        scomm_smime_extkey_describe_v1 as *const (),
        scomm_smime_pkcs11_sign_v2 as *const (),
        scomm_smime_pkcs11_decrypt_v2 as *const (),
        scomm_smime_extkey_sign_v2 as *const (),
        scomm_smime_extkey_decrypt_v2 as *const (),
        scomm_smime_os_public_certificates_v1 as *const (),
    ];
    exports
        .iter()
        .fold(0, |n, ptr| n.wrapping_add(*ptr as usize))
}

// ---------------------------------------------------------------------------
// ABI 18: keys in the Windows certificate store (secMail0 openspec
// `add-windows-certificate-store-keys`). Keys are named by store and
// certificate SHA-256; no private key or native handle crosses this
// boundary. On other platforms the store calls return 5 (unsupported).
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct WinStoreSignRequest {
    #[serde(default)]
    store: String,
    cert: String,
    #[serde(default)]
    encryption_cert: Option<String>,
    #[serde(default)]
    chain_pem: Option<String>,
    #[serde(default)]
    interactive: bool,
}

#[derive(serde::Deserialize)]
struct WinStoreDecryptRequest {
    #[serde(default)]
    store: String,
    candidates: Vec<String>,
    #[serde(default)]
    interactive: bool,
}

/// Which OS store an export serves: each works on its own platform only.
#[derive(Clone, Copy)]
enum OsStore {
    Windows,
    MacKeychain,
    Pkcs11,
}

impl OsStore {
    fn available(self) -> bool {
        match self {
            OsStore::Windows => cfg!(windows),
            OsStore::MacKeychain => cfg!(target_vendor = "apple"),
            OsStore::Pkcs11 => cfg!(target_os = "linux"),
        }
    }

    fn check(self) -> Result<()> {
        if self.available() {
            return Ok(());
        }
        Err(SmimeError::UnsupportedAlgorithm(
            match self {
                OsStore::Windows => "Windows certificate store",
                OsStore::MacKeychain => "Apple Keychain",
                OsStore::Pkcs11 => "PKCS #11",
            }
            .into(),
        ))
    }
}

fn parse_request<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| SmimeError::InvalidArgument(format!("request: {e}")))
}

unsafe fn os_store_list(
    os: OsStore,
    store: *const u8,
    store_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let store = read_slice(store, store_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        os.check()?;
        let store = String::from_utf8(store.to_vec())
            .map_err(|_| SmimeError::InvalidArgument("store name".into()))?;
        let text = scomm_smime_cms::winstore::store_list(&store)?;
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// The e-mail certificates with a private key in `CurrentUser\<store>`, as
/// a JSON array of descriptors. Reads certificate properties only: never
/// opens a key, never prompts.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_winstore_list_v1(
    store: *const u8,
    store_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    os_store_list(OsStore::Windows, store, store_len, json_out, json_len)
}

unsafe fn os_store_changed(os: OsStore, store: *const u8, store_len: usize) -> i32 {
    let store = read_slice(store, store_len);
    if !os.available() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        String::from_utf8(store.to_vec())
            .map(|s| scomm_smime_cms::winstore::store_changed(&s) as i32)
            .unwrap_or(0)
    }))
    .unwrap_or(0)
}

/// 1 when `CurrentUser\<store>` may have changed since the last call (and
/// on the first call), else 0. Never blocks.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_winstore_changed_v1(
    store: *const u8,
    store_len: usize,
) -> i32 {
    os_store_changed(OsStore::Windows, store, store_len)
}

/// The CMS recipient identifiers of an enveloped message as JSON, so the
/// app can choose candidate keys without parsing CMS. Any platform.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_recipients_v1(
    message: *const u8,
    message_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let message = read_slice(message, message_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let text = scomm_smime_cms::winstore::recipients(&message)?;
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

unsafe fn os_store_sign(
    os: OsStore,
    pin: Option<scomm_smime_cms::winstore::OpPin>,
    data: *const u8,
    data_len: usize,
    request: *const u8,
    request_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    micalg_out: *mut *mut u8,
    micalg_len: *mut usize,
) -> i32 {
    let data = read_slice(data, data_len);
    let request = read_slice(request, request_len);
    *out = ptr::null_mut();
    *out_len = 0;
    *micalg_out = ptr::null_mut();
    *micalg_len = 0;
    run(|| {
        clear_error();
        let r: WinStoreSignRequest = parse_request(&request)?;
        os.check()?;
        let key = scomm_smime_cms::winstore::StoreKey {
            store: &r.store,
            cert_sha256: &r.cert,
        };
        let encryption =
            r.encryption_cert
                .as_deref()
                .map(|c| scomm_smime_cms::winstore::StoreKey {
                    store: &r.store,
                    cert_sha256: c,
                });
        let (sig, micalg) = scomm_smime_cms::winstore::store_sign_pin(
            &data,
            &key,
            encryption.as_ref(),
            r.chain_pem.as_deref(),
            r.interactive,
            pin,
        )?;
        unsafe {
            write_buf(sig, out, out_len);
            write_buf(micalg.as_bytes(), micalg_out, micalg_len);
        }
        Ok(0)
    })
}

/// Detached SignedData over `data` with a Windows certificate's key.
/// `request` is JSON `{store, cert, encryption_cert?, chain_pem?,
/// interactive}` (certificate SHA-256 in hex). Writes the DER signature and
/// the RFC 8551 micalg. Silent requests fail with 14 when the key needs the
/// user; 15 means the user cancelled.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_winstore_sign_v1(
    data: *const u8,
    data_len: usize,
    request: *const u8,
    request_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    micalg_out: *mut *mut u8,
    micalg_len: *mut usize,
) -> i32 {
    os_store_sign(
        OsStore::Windows,
        None,
        data,
        data_len,
        request,
        request_len,
        out,
        out_len,
        micalg_out,
        micalg_len,
    )
}

unsafe fn os_store_decrypt(
    os: OsStore,
    pin: Option<scomm_smime_cms::winstore::OpPin>,
    message: *const u8,
    message_len: usize,
    request: *const u8,
    request_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
    details_out: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    let message = read_slice(message, message_len);
    let request = read_slice(request, request_len);
    *plaintext_out = ptr::null_mut();
    *plaintext_len = 0;
    *details_out = ptr::null_mut();
    *details_len = 0;
    run(|| {
        clear_error();
        let r: WinStoreDecryptRequest = parse_request(&request)?;
        os.check()?;
        let (result, index) = scomm_smime_cms::winstore::store_decrypt_pin(
            &message,
            &r.store,
            &r.candidates,
            r.interactive,
            pin,
        )?;
        let details = json!({
            "format": result.format,
            "algorithm": result.algorithm,
            "candidate": index,
        })
        .to_string();
        unsafe {
            write_buf(result.plaintext, plaintext_out, plaintext_len);
            write_buf(details.as_bytes(), details_out, details_len);
        }
        Ok(0)
    })
}

/// Opens an enveloped message with the first of `candidates` that works.
/// `request` is JSON `{store, candidates: [cert SHA-256 hex], interactive}`.
/// Writes the plaintext and JSON `{format, algorithm, candidate}`. Codes as
/// for [scomm_smime_winstore_sign_v1]; 10 when no candidate opens it.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_winstore_decrypt_v1(
    message: *const u8,
    message_len: usize,
    request: *const u8,
    request_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
    details_out: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    os_store_decrypt(
        OsStore::Windows,
        None,
        message,
        message_len,
        request,
        request_len,
        plaintext_out,
        plaintext_len,
        details_out,
        details_len,
    )
}

// ---------------------------------------------------------------------------
// ABI 19: keys in the macOS Keychain (secMail0 openspec
// `add-macos-keychain-keys`). Same requests and results as the Windows
// store calls; on other platforms they return 5 (unsupported).
// ---------------------------------------------------------------------------

/// ABI 19. The e-mail identities in the user's macOS keychains (System
/// keychains and tokens excluded), as JSON descriptors in the same shape as
/// [scomm_smime_winstore_list_v1]. `store` is empty; tests pass a keychain
/// file path. Reads certificates only: never uses a key, never prompts.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_keychain_list_v1(
    store: *const u8,
    store_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    os_store_list(OsStore::MacKeychain, store, store_len, json_out, json_len)
}

/// ABI 20. iOS: replaces the identities device management gave the app
/// with the `SecIdentityRef` values in `identities`, a `CFArrayRef` (null
/// clears them). Held in memory for the process, never written anywhere;
/// listed by [scomm_smime_keychain_list_v1] after the token identities.
/// Called from Swift. Unsupported (5) on other platforms.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_keychain_set_managed_v1(
    identities: *const std::ffi::c_void,
) -> i32 {
    run(|| {
        clear_error();
        scomm_smime_cms::winstore::set_managed_identities(identities)?;
        Ok(0)
    })
}

/// ABI 19. 1 when the listed Keychain identities may have changed since the
/// last call (and on the first call), else 0. 0 on other platforms.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_keychain_changed_v1(
    store: *const u8,
    store_len: usize,
) -> i32 {
    os_store_changed(OsStore::MacKeychain, store, store_len)
}

/// ABI 19. As [scomm_smime_winstore_sign_v1] with a Keychain identity's
/// key. A silent request never uses the key and fails with 14.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_keychain_sign_v1(
    data: *const u8,
    data_len: usize,
    request: *const u8,
    request_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    micalg_out: *mut *mut u8,
    micalg_len: *mut usize,
) -> i32 {
    os_store_sign(
        OsStore::MacKeychain,
        None,
        data,
        data_len,
        request,
        request_len,
        out,
        out_len,
        micalg_out,
        micalg_len,
    )
}

/// ABI 19. As [scomm_smime_winstore_decrypt_v1] with Keychain identities.
/// A silent request never uses a key and fails with 14.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_keychain_decrypt_v1(
    message: *const u8,
    message_len: usize,
    request: *const u8,
    request_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
    details_out: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    os_store_decrypt(
        OsStore::MacKeychain,
        None,
        message,
        message_len,
        request,
        request_len,
        plaintext_out,
        plaintext_len,
        details_out,
        details_len,
    )
}

/// ABI 21. Certificates on PKCS #11 tokens (smart cards, security keys and,
/// outside the Flatpak, the user's NSS database), as JSON descriptors in the
/// shape of [scomm_smime_winstore_list_v1] plus `key` (`present` or
/// `after_login`); `interaction` is `silent`, `needs_pin` or `pin_pad`.
/// `store` is empty; tests pass `module:<path>` or `nssdb:<dir>`. Never
/// logs in and never uses a key. Linux only (add-linux-pkcs11-keys).
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_list_v1(
    store: *const u8,
    store_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    os_store_list(OsStore::Pkcs11, store, store_len, json_out, json_len)
}

/// ABI 21. 1 when the tokens, their certificates or login states may have
/// changed since the last call (and on the first call), else 0.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_changed_v1(store: *const u8, store_len: usize) -> i32 {
    os_store_changed(OsStore::Pkcs11, store, store_len)
}

/// ABI 21. As [scomm_smime_winstore_sign_v1] with a token key. A token that
/// needs a login this process has not done fails with 14, silent or not;
/// the app then asks for the PIN and calls [scomm_smime_pkcs11_login_v1].
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_sign_v1(
    data: *const u8,
    data_len: usize,
    request: *const u8,
    request_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    micalg_out: *mut *mut u8,
    micalg_len: *mut usize,
) -> i32 {
    os_store_sign(
        OsStore::Pkcs11,
        None,
        data,
        data_len,
        request,
        request_len,
        out,
        out_len,
        micalg_out,
        micalg_len,
    )
}

/// ABI 21. As [scomm_smime_winstore_decrypt_v1] with token keys.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_decrypt_v1(
    message: *const u8,
    message_len: usize,
    request: *const u8,
    request_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
    details_out: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    os_store_decrypt(
        OsStore::Pkcs11,
        None,
        message,
        message_len,
        request,
        request_len,
        plaintext_out,
        plaintext_len,
        details_out,
        details_len,
    )
}

/// ABI 23. Recipient certificates for `email` (UTF-8) from the OS stores
/// (Windows: CurrentUser `AddressBook` and `My`), as a JSON array of
/// descriptors. None is trusted for being there: check each one. 5
/// (unsupported) on platforms not validated yet.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_os_public_certificates_v1(
    email: *const u8,
    email_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let email = read_slice(email, email_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let email =
            String::from_utf8(email.to_vec()).map_err(|_| SmimeError::InvalidArgument("email".into()))?;
        let text = scomm_smime_cms::winstore::store_public(&email)?;
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// The operation PIN of the v2 calls: `pin_mode` 0 none, 1 the `pin`
/// bytes, 2 the reader's PIN pad. The bytes are borrowed for the call only.
unsafe fn op_pin<'a>(
    pin: *const u8,
    pin_len: usize,
    pin_mode: i32,
) -> std::result::Result<Option<scomm_smime_cms::winstore::OpPin<'a>>, ()> {
    use scomm_smime_cms::winstore::OpPin;
    match pin_mode {
        0 => Ok(None),
        1 if !pin.is_null() => Ok(Some(OpPin::Entered(read_slice(pin, pin_len)))),
        2 => Ok(Some(OpPin::PinPad)),
        _ => Err(()),
    }
}

/// ABI 23. As [scomm_smime_pkcs11_sign_v1], with the PIN for this one
/// signature when the key asks for it on every use (`pin_mode` as in
/// [op_pin]). The PIN is used once and never kept.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_sign_v2(
    data: *const u8,
    data_len: usize,
    request: *const u8,
    request_len: usize,
    pin: *const u8,
    pin_len: usize,
    pin_mode: i32,
    out: *mut *mut u8,
    out_len: *mut usize,
    micalg_out: *mut *mut u8,
    micalg_len: *mut usize,
) -> i32 {
    let Ok(pin) = op_pin(pin, pin_len, pin_mode) else {
        *out = ptr::null_mut();
        *out_len = 0;
        *micalg_out = ptr::null_mut();
        *micalg_len = 0;
        return run(|| Err(SmimeError::InvalidArgument("pin_mode".into())));
    };
    os_store_sign(
        OsStore::Pkcs11,
        pin,
        data,
        data_len,
        request,
        request_len,
        out,
        out_len,
        micalg_out,
        micalg_len,
    )
}

/// ABI 23. As [scomm_smime_pkcs11_decrypt_v1], with the PIN for one key:
/// `candidates` must then name exactly one certificate.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_decrypt_v2(
    message: *const u8,
    message_len: usize,
    request: *const u8,
    request_len: usize,
    pin: *const u8,
    pin_len: usize,
    pin_mode: i32,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
    details_out: *mut *mut u8,
    details_len: *mut usize,
) -> i32 {
    let Ok(pin) = op_pin(pin, pin_len, pin_mode) else {
        *plaintext_out = ptr::null_mut();
        *plaintext_len = 0;
        *details_out = ptr::null_mut();
        *details_len = 0;
        return run(|| Err(SmimeError::InvalidArgument("pin_mode".into())));
    };
    os_store_decrypt(
        OsStore::Pkcs11,
        pin,
        message,
        message_len,
        request,
        request_len,
        plaintext_out,
        plaintext_len,
        details_out,
        details_len,
    )
}

/// ABI 21. Logs in to the token holding the certificate whose SHA-256 is
/// `cert` (hex) with the PIN bytes (`pin_pad` 1: the reader's PIN pad, no
/// PIN passed). The engine never keeps the PIN (ABI 23): a key that asks
/// for it on every use takes it with each operation through
/// [scomm_smime_pkcs11_sign_v2] and [scomm_smime_pkcs11_decrypt_v2]. The
/// caller wipes its buffer. JSON: `{"logged_in":true}`, or `logged_in` false with
/// `reason` (`pin_incorrect`, `pin_locked`), `count_low` and `final_try`.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_login_v1(
    store: *const u8,
    store_len: usize,
    cert: *const u8,
    cert_len: usize,
    pin: *const u8,
    pin_len: usize,
    pin_pad: i32,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let store = read_slice(store, store_len);
    let cert = read_slice(cert, cert_len);
    let pin = if pin_pad != 0 {
        None
    } else {
        Some(read_slice(pin, pin_len))
    };
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        OsStore::Pkcs11.check()?;
        let store = String::from_utf8(store.to_vec())
            .map_err(|_| SmimeError::InvalidArgument("store name".into()))?;
        let cert = String::from_utf8(cert.to_vec())
            .map_err(|_| SmimeError::InvalidArgument("certificate hash".into()))?;
        let text = scomm_smime_cms::winstore::store_login(&store, &cert, pin)?;
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// ABI 21. Logs out of the token holding the certificate `cert` (hex)
/// ("Lock card").
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_pkcs11_logout_v1(
    store: *const u8,
    store_len: usize,
    cert: *const u8,
    cert_len: usize,
) -> i32 {
    let store = read_slice(store, store_len);
    let cert = read_slice(cert, cert_len);
    run(|| {
        clear_error();
        OsStore::Pkcs11.check()?;
        let store = String::from_utf8(store.to_vec())
            .map_err(|_| SmimeError::InvalidArgument("store name".into()))?;
        let cert = String::from_utf8(cert.to_vec())
            .map_err(|_| SmimeError::InvalidArgument("certificate hash".into()))?;
        scomm_smime_cms::winstore::store_logout(&store, &cert)?;
        Ok(0)
    })
}

/// External-key answers as JSON: `[{"op", "input", "output"}]`, base64.
fn ext_answers(json: &[u8]) -> Result<Vec<scomm_smime_cms::extkey::ExtAnswer>> {
    use base64::Engine as _;
    use scomm_smime_cms::extkey::{ExtAnswer, ExtOp};
    if json.is_empty() {
        return Ok(Vec::new());
    }
    let bad = || SmimeError::InvalidArgument("answers".into());
    let value: serde_json::Value = serde_json::from_slice(json).map_err(|_| bad())?;
    let b64 = |v: &serde_json::Value| {
        v.as_str()
            .and_then(|t| base64::engine::general_purpose::STANDARD.decode(t).ok())
            .ok_or_else(bad)
    };
    value
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|a| {
            Ok(ExtAnswer {
                op: a["op"]
                    .as_str()
                    .and_then(ExtOp::from_name)
                    .ok_or_else(bad)?,
                input: b64(&a["input"])?,
                output: b64(&a["output"])?,
            })
        })
        .collect()
}

fn ext_requests_json(requests: &[scomm_smime_cms::extkey::ExtRequest]) -> serde_json::Value {
    use base64::Engine as _;
    serde_json::json!({
        "done": false,
        "requests": requests
            .iter()
            .map(|r| serde_json::json!({
                "op": r.op.name(),
                "input": base64::engine::general_purpose::STANDARD.encode(&r.input),
            }))
            .collect::<Vec<_>>(),
    })
}

/// ABI 22. Signs `data` (detached S/MIME) with the external key of the
/// certificate `cert` (DER), using `signing_time` (Unix seconds) for the
/// signingTime attribute in every pass (secMail0 `add-android-keychain-keys`
/// K1, K2). `answers` is JSON (`[{"op", "input", "output"}]`, base64), empty
/// on the first pass. `json_out` is `{"done": true, "signature", "micalg"}`
/// or `{"done": false, "requests": [{"op", "input"}]}`: perform the requests
/// with the key and call again with them added to the answers.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_extkey_sign_v1(
    cert: *const u8,
    cert_len: usize,
    data: *const u8,
    data_len: usize,
    signing_time: i64,
    answers: *const u8,
    answers_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let cert = read_slice(cert, cert_len);
    let data = read_slice(data, data_len);
    let answers = read_slice(answers, answers_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        use base64::Engine as _;
        use scomm_smime_cms::extkey::{ext_sign, ExtOutcome};
        clear_error();
        let parsed = ext_answers(&answers);
        let answers = parsed?;
        let value = match ext_sign(&data, &cert, signing_time, &answers)? {
            ExtOutcome::Done((signature, micalg)) => serde_json::json!({
                "done": true,
                "signature": base64::engine::general_purpose::STANDARD.encode(signature),
                "micalg": micalg,
            }),
            ExtOutcome::Needs(r) => ext_requests_json(&r),
        };
        unsafe { write_buf(value.to_string().as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// ABI 22. Opens `message` (S/MIME EnvelopedData or AuthEnvelopedData DER)
/// with the external key of the certificate `cert` (DER). Answers and
/// `json_out` as [scomm_smime_extkey_sign_v1]; done is `{"done": true,
/// "plaintext", "format", "algorithm"}`.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_extkey_decrypt_v1(
    cert: *const u8,
    cert_len: usize,
    message: *const u8,
    message_len: usize,
    answers: *const u8,
    answers_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let cert = read_slice(cert, cert_len);
    let message = read_slice(message, message_len);
    let answers = read_slice(answers, answers_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        use base64::Engine as _;
        use scomm_smime_cms::extkey::{ext_decrypt, ExtOutcome};
        clear_error();
        let parsed = ext_answers(&answers);
        let answers = parsed?;
        let value = match ext_decrypt(&message, &cert, &answers)? {
            ExtOutcome::Done(mut r) => {
                let v = serde_json::json!({
                    "done": true,
                    "plaintext": base64::engine::general_purpose::STANDARD.encode(&r.plaintext),
                    "format": r.format,
                    "algorithm": r.algorithm,
                });
                scomm_smime_cms::wipe(&mut r.plaintext);
                v
            }
            ExtOutcome::Needs(r) => ext_requests_json(&r),
        };
        unsafe { write_buf(value.to_string().as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// External-key answers in binary (ABI 23), so no base64 or JSON copy of a
/// content key or shared secret is made: records of `op` (1 byte, the
/// SCOMM_EXT_* number), input length (u32 big-endian), input, output length
/// (u32 big-endian), output. An empty output is allowed only for an RSA
/// PKCS #1 v1.5 decryption the key refused as bad padding.
fn ext_answers_bin(mut b: &[u8]) -> Result<Vec<scomm_smime_cms::extkey::ExtAnswer>> {
    use scomm_smime_cms::extkey::{ExtAnswer, ExtOp};
    let bad = || SmimeError::InvalidArgument("answers".into());
    let take = |b: &mut &[u8], n: usize| -> Result<Vec<u8>> {
        if b.len() < n {
            return Err(bad());
        }
        let (h, t) = b.split_at(n);
        *b = t;
        Ok(h.to_vec())
    };
    let mut out = Vec::new();
    while !b.is_empty() {
        let op = ExtOp::from_code(i32::from(take(&mut b, 1)?[0])).ok_or_else(bad)?;
        let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().unwrap()) as usize;
        let input = take(&mut b, n)?;
        let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().unwrap()) as usize;
        let output = take(&mut b, n)?;
        out.push(ExtAnswer { op, input, output });
    }
    Ok(out)
}

/// ABI 23. As [scomm_smime_extkey_sign_v1] with binary answers (see
/// [ext_answers_bin]).
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_extkey_sign_v2(
    cert: *const u8,
    cert_len: usize,
    data: *const u8,
    data_len: usize,
    signing_time: i64,
    answers: *const u8,
    answers_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let cert = read_slice(cert, cert_len);
    let data = read_slice(data, data_len);
    let answers = read_slice(answers, answers_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        use base64::Engine as _;
        use scomm_smime_cms::extkey::{ext_sign, ExtOutcome};
        clear_error();
        let answers = ext_answers_bin(answers)?;
        let value = match ext_sign(&data, &cert, signing_time, &answers)? {
            ExtOutcome::Done((signature, micalg)) => serde_json::json!({
                "done": true,
                "signature": base64::engine::general_purpose::STANDARD.encode(signature),
                "micalg": micalg,
            }),
            ExtOutcome::Needs(r) => ext_requests_json(&r),
        };
        unsafe { write_buf(value.to_string().as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// ABI 23. As [scomm_smime_extkey_decrypt_v1] with binary answers (see
/// [ext_answers_bin]). The plaintext goes to its own buffer, never into
/// JSON; `json_out` is `{"done": true, "format", "algorithm"}` or the
/// requests. Free both with [scomm_smime_buffer_free], which wipes them.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_extkey_decrypt_v2(
    cert: *const u8,
    cert_len: usize,
    message: *const u8,
    message_len: usize,
    answers: *const u8,
    answers_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len: *mut usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let cert = read_slice(cert, cert_len);
    let message = read_slice(message, message_len);
    let answers = read_slice(answers, answers_len);
    *plaintext_out = ptr::null_mut();
    *plaintext_len = 0;
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        use scomm_smime_cms::extkey::{ext_decrypt, ExtOutcome};
        clear_error();
        let answers = ext_answers_bin(answers)?;
        let value = match ext_decrypt(&message, &cert, &answers)? {
            ExtOutcome::Done(r) => {
                unsafe { write_buf(r.plaintext, plaintext_out, plaintext_len) };
                serde_json::json!({
                    "done": true,
                    "format": r.format,
                    "algorithm": r.algorithm,
                })
            }
            ExtOutcome::Needs(r) => ext_requests_json(&r),
        };
        unsafe { write_buf(value.to_string().as_bytes(), json_out, json_len) };
        Ok(0)
    })
}

/// ABI 22. The descriptor JSON object for the certificate `cert` (DER) of
/// an external key held in `storage` (UTF-8, for example "Android"), as a
/// store listing would give it, with `interaction` `user_pick`; `null` when
/// it is not a usable e-mail identity.
#[no_mangle]
pub unsafe extern "C" fn scomm_smime_extkey_describe_v1(
    cert: *const u8,
    cert_len: usize,
    storage: *const u8,
    storage_len: usize,
    json_out: *mut *mut u8,
    json_len: *mut usize,
) -> i32 {
    let cert = read_slice(cert, cert_len);
    let storage = read_slice(storage, storage_len);
    *json_out = ptr::null_mut();
    *json_len = 0;
    run(|| {
        clear_error();
        let storage = String::from_utf8(storage.to_vec())
            .map_err(|_| SmimeError::InvalidArgument("storage".into()))?;
        let text = scomm_smime_cms::extkey::ext_describe(&cert, &storage);
        unsafe { write_buf(text.as_bytes(), json_out, json_len) };
        Ok(0)
    })
}
