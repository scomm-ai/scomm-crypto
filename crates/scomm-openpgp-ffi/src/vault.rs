//! C ABI of the key vault (`include/scomm_vault.h`). No function takes a
//! private key back out: what leaves is a result, public data, or an export
//! encrypted under the user's password.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Arc;

use scomm_smime_core::SmimeError;
use scomm_vault::ops::Plaintext;
use scomm_vault::{change, export, keystore, msk, ops, prove, request, stage};
use scomm_vault::{Result, Session, VaultError};
use serde_json::{json, Value};

use crate::{clear_error, decrypt_details, read_slice, set_error, write_buf};

const ABI_VERSION: u32 = 1;

/// Runs `f` with the outputs emptied first, so a failure leaves the caller
/// with nothing to free.
unsafe fn run(outputs: &[(*mut *mut u8, *mut usize)], f: impl FnOnce() -> Result<()>) -> i32 {
    if outputs.iter().any(|(p, len)| p.is_null() || len.is_null()) {
        return VaultError::InvalidArgument(String::new()).code();
    }
    for (p, len) in outputs {
        **p = ptr::null_mut();
        **len = 0;
    }
    clear_error();
    let outcome = catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| Err(VaultError::Internal("panic in scomm-vault".into())));
    match outcome {
        Ok(()) => 0,
        Err(e) => {
            set_error(e.to_string());
            e.code()
        }
    }
}

unsafe fn text<'a>(p: *const u8, len: usize) -> Result<&'a str> {
    std::str::from_utf8(read_slice(p, len))
        .map_err(|_| VaultError::InvalidArgument("not UTF-8".into()))
}

unsafe fn json_request(p: *const u8, len: usize) -> Result<Value> {
    request::parse(text(p, len)?)
}

fn optional(session: u64) -> Result<Option<Arc<Session>>> {
    if session == 0 {
        return Ok(None);
    }
    scomm_vault::session(session).map(Some)
}

/// The version of the functions below.
#[no_mangle]
pub extern "C" fn scomm_vault_abi_version() -> u32 {
    ABI_VERSION
}

/// Why the last call on this thread failed.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_last_error(out: *mut *mut u8, out_len: *mut usize) -> i32 {
    crate::scomm_openpgp_last_error(out, out_len)
}

/// Overwrites and frees a buffer one of these functions returned.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_buffer_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    scomm_prims::wipe(std::slice::from_raw_parts_mut(ptr, len));
    crate::scomm_openpgp_buffer_free(ptr, len);
}

unsafe fn write_created(
    made: change::Created,
    container: (*mut *mut u8, *mut usize),
    device_key: (*mut *mut u8, *mut usize),
    json: (*mut *mut u8, *mut usize),
) {
    write_buf(made.container, container.0, container.1);
    write_buf(made.device_key, device_key.0, device_key.1);
    write_buf(made.info.to_string(), json.0, json.1);
}

/// A new vault, or a staged backup as this device's vault.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_create(
    request: *const u8,
    request_len: usize,
    container_out: *mut *mut u8,
    container_out_len: *mut usize,
    device_key_out: *mut *mut u8,
    device_key_out_len: *mut usize,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    let container = (container_out, container_out_len);
    let device_key = (device_key_out, device_key_out_len);
    let json = (json_out, json_out_len);
    run(&[container, device_key, json], || {
        let made = change::create(&json_request(request, request_len)?)?;
        write_created(made, container, device_key, json);
        Ok(())
    })
}

/// Adds an unlock slot for the engine to a vault an earlier version made.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_enroll(
    request: *const u8,
    request_len: usize,
    container: *const u8,
    container_len: usize,
    legacy_kek: *const u8,
    legacy_kek_len: usize,
    container_out: *mut *mut u8,
    container_out_len: *mut usize,
    device_key_out: *mut *mut u8,
    device_key_out_len: *mut usize,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    let out = (container_out, container_out_len);
    let device_key = (device_key_out, device_key_out_len);
    let json = (json_out, json_out_len);
    run(&[out, device_key, json], || {
        let made = change::enroll(
            &json_request(request, request_len)?,
            text(container, container_len)?,
            read_slice(legacy_kek, legacy_kek_len),
        )?;
        write_created(made, out, device_key, json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn scomm_vault_open(
    container: *const u8,
    container_len: usize,
    device_key: *const u8,
    device_key_len: usize,
    session_out: *mut u64,
) -> i32 {
    if session_out.is_null() {
        return VaultError::InvalidArgument(String::new()).code();
    }
    *session_out = 0;
    run(&[], || {
        let container = text(container, container_len)?;
        *session_out = scomm_vault::open(container, text(device_key, device_key_len)?)?;
        Ok(())
    })
}

/// Forgets a session; 0 forgets every session and every staged secret.
#[no_mangle]
pub extern "C" fn scomm_vault_lock(session: u64) {
    let _ = catch_unwind(|| scomm_vault::close(session));
}

/// Removes this vault's key from the system's key store.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_forget(device_key: *const u8, device_key_len: usize) -> i32 {
    run(&[], || {
        keystore::DeviceKey::parse(text(device_key, device_key_len)?)?.forget()
    })
}

/// Removes every vault key of this application from the system's key store.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_forget_all() -> i32 {
    run(&[], keystore::forget_all)
}

#[no_mangle]
pub unsafe extern "C" fn scomm_vault_list(
    session: u64,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    run(&[(json_out, json_out_len)], || {
        let listed = scomm_vault::session(session)?.list()?;
        write_buf(listed.to_string(), json_out, json_out_len);
        Ok(())
    })
}

fn raw_json(text: String) -> Value {
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

/// `json_out` holds `key_id`, `evidence` and for S/MIME `meta`. When no key
/// opens an S/MIME message it still holds `evidence`.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_decrypt(
    session: u64,
    request: *const u8,
    request_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    signature_out: *mut *mut u8,
    signature_out_len: *mut usize,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    let outputs = [
        (out, out_len),
        (signature_out, signature_out_len),
        (json_out, json_out_len),
    ];
    run(&outputs, || {
        let session = scomm_vault::session(session)?;
        let request = json_request(request, request_len)?;
        let smime = request["family"] == "smime";
        let ciphertext = read_slice(ciphertext, ciphertext_len);
        let report = ops::decrypt(&session, &request, ciphertext);
        let evidence = |opened| raw_json(scomm_smime::decrypt_evidence(&report.envelope, opened));
        let opened = match report.result {
            Ok(opened) => opened,
            Err(e) => {
                if smime {
                    let cause = match &e {
                        VaultError::Smime(e) => e,
                        VaultError::NoMatchingKey => &SmimeError::WrongPrivateKey,
                        _ => &SmimeError::DecryptionFailed,
                    };
                    let details = json!({"evidence": evidence(Err(cause))});
                    write_buf(details.to_string(), json_out, json_out_len);
                }
                return Err(e);
            }
        };
        let details = match &opened.plaintext {
            Plaintext::OpenPgp(result) => json!({
                "key_id": opened.key_id,
                "evidence": raw_json(decrypt_details(result)),
            }),
            Plaintext::Smime(result) => json!({
                "key_id": opened.key_id,
                "evidence": evidence(Ok(result)),
                "meta": raw_json(scomm_smime::decrypt_meta(&report.envelope, result)),
            }),
        };
        write_buf(details.to_string(), json_out, json_out_len);
        match opened.plaintext {
            Plaintext::OpenPgp(result) => {
                write_buf(result.plaintext, out, out_len);
                write_buf(result.signature_packets, signature_out, signature_out_len);
            }
            Plaintext::Smime(result) => write_buf(result.plaintext, out, out_len),
        }
        Ok(())
    })
}

/// A detached mail signature, checked with the public key before it returns.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_sign(
    session: u64,
    request: *const u8,
    request_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    run(&[(out, out_len), (json_out, json_out_len)], || {
        let session = scomm_vault::session(session)?;
        let request = json_request(request, request_len)?;
        let signed = ops::sign(&session, &request, read_slice(data, data_len))?;
        write_buf(signed.signature, out, out_len);
        write_buf(signed.details.to_string(), json_out, json_out_len);
        Ok(())
    })
}

/// Signs a key directory request with the vault's identity key.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_msk_sign(
    session: u64,
    operation: *const u8,
    operation_len: usize,
    payload: *const u8,
    payload_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    run(&[(out, out_len)], || {
        let session = scomm_vault::session(session)?;
        let operation = text(operation, operation_len)?;
        let signature = msk::sign(&session, operation, read_slice(payload, payload_len))?;
        write_buf(signature, out, out_len);
        Ok(())
    })
}

/// Proves to the key directory that a key is here. `session` 0 is enough for
/// a staged key.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_prove(
    session: u64,
    request: *const u8,
    request_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    run(&[(out, out_len)], || {
        let session = optional(session)?;
        let request = json_request(request, request_len)?;
        let data = read_slice(data, data_len);
        write_buf(
            prove::prove(session.as_deref(), &request, data)?,
            out,
            out_len,
        );
        Ok(())
    })
}

/// Uses a key on a probe message.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_test_key(
    session: u64,
    request: *const u8,
    request_len: usize,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    run(&[(json_out, json_out_len)], || {
        let session = optional(session)?;
        let tested = ops::test_key(session.as_deref(), &json_request(request, request_len)?)?;
        write_buf(tested.to_string(), json_out, json_out_len);
        Ok(())
    })
}

/// Makes or reads a secret and keeps it here until a change stores it.
/// `data` is the user's file, `secret` its password or a new passphrase.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_stage(
    session: u64,
    request: *const u8,
    request_len: usize,
    data: *const u8,
    data_len: usize,
    secret: *const u8,
    secret_len: usize,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    run(&[(json_out, json_out_len)], || {
        let session = optional(session)?;
        let staged = stage::stage(
            session.as_deref(),
            &json_request(request, request_len)?,
            read_slice(data, data_len),
            read_slice(secret, secret_len),
        )?;
        write_buf(staged.to_string(), json_out, json_out_len);
        Ok(())
    })
}

/// Prepares a change. The caller stores `container_out`, then commits; it is
/// empty when the request changed nothing.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_apply(
    session: u64,
    request: *const u8,
    request_len: usize,
    container_out: *mut *mut u8,
    container_out_len: *mut usize,
    json_out: *mut *mut u8,
    json_out_len: *mut usize,
) -> i32 {
    let outputs = [
        (container_out, container_out_len),
        (json_out, json_out_len),
    ];
    run(&outputs, || {
        let session = scomm_vault::session(session)?;
        let applied = change::apply(&session, &json_request(request, request_len)?)?;
        write_buf(
            applied.container.unwrap_or_default(),
            container_out,
            container_out_len,
        );
        write_buf(applied.info.to_string(), json_out, json_out_len);
        Ok(())
    })
}

/// The container of the last apply is stored: use it.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_commit(session: u64) -> i32 {
    run(&[], || change::commit(&*scomm_vault::session(session)?))
}

/// The container of the last apply was not stored: drop it.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_abort(session: u64) -> i32 {
    run(&[], || {
        change::abort(&*scomm_vault::session(session)?);
        Ok(())
    })
}

/// Keys for the user to keep, encrypted under `password`, which must not be
/// empty. The kind `public` gives a whole public key and needs no password.
#[no_mangle]
pub unsafe extern "C" fn scomm_vault_export(
    session: u64,
    request: *const u8,
    request_len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    run(&[(out, out_len)], || {
        let session = scomm_vault::session(session)?;
        let request = json_request(request, request_len)?;
        let file = export::export(&session, &request, read_slice(password, password_len))?;
        write_buf(file, out, out_len);
        Ok(())
    })
}

/// Java calls this when it loads the library, which is the only time the
/// application's own classes can be found.
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn JNI_OnLoad(
    vm: *mut std::ffi::c_void,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    keystore::jni_load(vm)
}

#[cfg(test)]
#[path = "vault_tests.rs"]
mod tests;
