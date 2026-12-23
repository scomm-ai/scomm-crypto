//! The key that opens a vault, kept by the operating system
//! (`native/keystore.c`). Only the opaque [DeviceKey] leaves this crate.

use std::ffi::{c_char, c_int, c_long, CString};

use serde_json::{json, Value};

use crate::ckvf::b64;
use crate::ckvf::crypto::random_bytes;
use crate::ckvf::secret::SecretBytes;
use crate::error::{Result, VaultError};

const KEY_LEN: usize = 32;
/// DPAPI adds about 200 bytes, the Android Keystore 28.
const MAX_WRAPPED: usize = 4096;

const OK: c_int = 0;
const LOST: c_int = 2;

extern "C" {
    fn scomm_vk_protect(
        id: *const c_char,
        key: *const u8,
        blob: *mut u8,
        blob_len: *mut usize,
        detail: *mut c_long,
    ) -> c_int;
    fn scomm_vk_unprotect(
        id: *const c_char,
        blob: *const u8,
        blob_len: usize,
        key: *mut u8,
        detail: *mut c_long,
    ) -> c_int;
    fn scomm_vk_forget(id: *const c_char, detail: *mut c_long) -> c_int;
    fn scomm_vk_forget_all(detail: *mut c_long) -> c_int;
}

/// Finds the Android key store class. Returns the JNI version.
///
/// # Safety
/// `vm` is the `JavaVM` that `JNI_OnLoad` received.
#[cfg(target_os = "android")]
pub unsafe fn jni_load(vm: *mut std::ffi::c_void) -> i32 {
    extern "C" {
        fn scomm_vk_jni_load(vm: *mut std::ffi::c_void) -> i32;
    }
    scomm_vk_jni_load(vm)
}

fn outcome(rc: c_int, detail: c_long) -> Result<()> {
    match rc {
        OK => Ok(()),
        LOST => Err(VaultError::KeystoreLost(detail.into())),
        _ => Err(VaultError::KeystoreUnavailable(detail.into())),
    }
}

/// Which unlock slot of a container this device opens, and where the slot's
/// key is. Safe to store: the key itself is in the system's key store, or
/// wrapped by it in `wrapped`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKey {
    pub slot: String,
    item: String,
    wrapped: Vec<u8>,
}

fn is_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl DeviceKey {
    /// A new key for a new slot.
    pub(crate) fn create() -> Result<(Self, SecretBytes)> {
        let key = SecretBytes::from(random_bytes(KEY_LEN));
        let slot = b64::encode(&random_bytes(16));
        let item = b64::encode(&random_bytes(16));
        let wrapped = protect(&item, &key)?;
        Ok((
            Self {
                slot,
                item,
                wrapped,
            },
            key,
        ))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let invalid = || VaultError::argument("device key");
        let value: Value = serde_json::from_str(text).map_err(|_| invalid())?;
        let field = |name: &str| value.get(name).and_then(Value::as_str);
        let (Some(slot), Some(item)) = (field("slot"), field("item")) else {
            return Err(invalid());
        };
        if value.get("v") != Some(&json!(1)) || !is_id(slot) || !is_id(item) {
            return Err(invalid());
        }
        let wrapped = match field("kek") {
            Some(text) => b64::decode(text).map_err(|_| invalid())?,
            None => Vec::new(),
        };
        Ok(Self {
            slot: slot.into(),
            item: item.into(),
            wrapped,
        })
    }

    pub fn to_json(&self) -> String {
        let mut value = json!({"v": 1, "slot": self.slot, "item": self.item});
        if !self.wrapped.is_empty() {
            value["kek"] = b64::encode(&self.wrapped).into();
        }
        value.to_string()
    }

    pub(crate) fn unprotect(&self) -> Result<SecretBytes> {
        unprotect(&self.item, &self.wrapped)
    }

    pub fn forget(&self) -> Result<()> {
        forget(&self.item)
    }
}

fn c_id(id: &str) -> CString {
    CString::new(id).expect("ids hold no NUL")
}

fn protect(id: &str, key: &[u8]) -> Result<Vec<u8>> {
    #[cfg(feature = "test-keystore")]
    if let Some(result) = memory::protect(id, key) {
        return result;
    }
    let mut blob = vec![0u8; MAX_WRAPPED];
    let mut len = blob.len();
    let mut detail = 0;
    let rc = unsafe {
        scomm_vk_protect(
            c_id(id).as_ptr(),
            key.as_ptr(),
            blob.as_mut_ptr(),
            &mut len,
            &mut detail,
        )
    };
    outcome(rc, detail)?;
    blob.truncate(len);
    Ok(blob)
}

fn unprotect(id: &str, wrapped: &[u8]) -> Result<SecretBytes> {
    #[cfg(feature = "test-keystore")]
    if let Some(result) = memory::unprotect(id) {
        return result;
    }
    let mut key = vec![0u8; KEY_LEN];
    let mut detail = 0;
    let rc = unsafe {
        scomm_vk_unprotect(
            c_id(id).as_ptr(),
            wrapped.as_ptr(),
            wrapped.len(),
            key.as_mut_ptr(),
            &mut detail,
        )
    };
    let key = SecretBytes::from(key);
    outcome(rc, detail)?;
    Ok(key)
}

fn forget(id: &str) -> Result<()> {
    #[cfg(feature = "test-keystore")]
    if let Some(result) = memory::forget(Some(id)) {
        return result;
    }
    let mut detail = 0;
    let rc = unsafe { scomm_vk_forget(c_id(id).as_ptr(), &mut detail) };
    outcome(rc, detail)
}

/// Removes every vault key this application has in the system's key store.
pub fn forget_all() -> Result<()> {
    #[cfg(feature = "test-keystore")]
    if let Some(result) = memory::forget(None) {
        return result;
    }
    let mut detail = 0;
    let rc = unsafe { scomm_vk_forget_all(&mut detail) };
    outcome(rc, detail)
}

/// A key store in memory, so tests leave the user's alone.
#[cfg(feature = "test-keystore")]
pub mod memory {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Store {
        enabled: bool,
        unavailable: bool,
        keys: HashMap<String, Vec<u8>>,
    }

    static STORE: Mutex<Option<Store>> = Mutex::new(None);

    fn with<T>(f: impl FnOnce(&mut Store) -> T) -> T {
        let mut store = STORE.lock().unwrap_or_else(|e| e.into_inner());
        f(store.get_or_insert_with(Store::default))
    }

    pub fn enable() {
        with(|s| s.enabled = true);
    }

    /// Makes every call fail as a locked key store does.
    pub fn set_unavailable(unavailable: bool) {
        with(|s| s.unavailable = unavailable);
    }

    fn call<T>(f: impl FnOnce(&mut Store) -> Result<T>) -> Option<Result<T>> {
        with(|s| match (s.enabled, s.unavailable) {
            (false, _) => None,
            (true, true) => Some(Err(VaultError::KeystoreUnavailable(0))),
            (true, false) => Some(f(s)),
        })
    }

    pub(super) fn protect(id: &str, key: &[u8]) -> Option<Result<Vec<u8>>> {
        call(|s| {
            s.keys.insert(id.into(), key.to_vec());
            Ok(Vec::new())
        })
    }

    pub(super) fn unprotect(id: &str) -> Option<Result<SecretBytes>> {
        call(|s| match s.keys.get(id) {
            Some(key) => Ok(key.clone().into()),
            None => Err(VaultError::KeystoreLost(0)),
        })
    }

    pub(super) fn forget(id: Option<&str>) -> Option<Result<()>> {
        call(|s| {
            match id {
                Some(id) => {
                    s.keys.remove(id);
                }
                None => s.keys.clear(),
            }
            Ok(())
        })
    }
}
