//! The operating system's own key store. A program of its own: the others
//! keep their keys in memory.

use scomm_vault::{change, keystore, VaultError};
use serde_json::json;

#[test]
fn a_vault_opens_with_the_key_in_the_system_store() {
    let create = || change::create(&json!({"email": "a@example.com", "device_id": "d"}));
    let made = match create() {
        Ok(made) => made,
        // No unlocked keyring. CI has a job that starts one.
        Err(VaultError::KeystoreUnavailable(detail))
            if cfg!(target_os = "linux") && std::env::var_os("SCOMM_KEYRING_TESTS").is_none() =>
        {
            println!("skipped: no keyring ({detail})");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let open = |container: &str, device_key: &str| {
        scomm_vault::open(container, device_key).map(scomm_vault::close)
    };
    open(&made.container, &made.device_key).unwrap();
    let other = create().unwrap();
    assert!(open(&made.container, &other.device_key).is_err());

    // Windows wraps the key; a changed wrapping does not open.
    let mut parts: serde_json::Value = serde_json::from_str(&made.device_key).unwrap();
    assert_eq!(parts.get("kek").is_some(), cfg!(windows));
    if let Some(wrapped) = parts["kek"].as_str().map(str::to_string) {
        let foreign: serde_json::Value = serde_json::from_str(&other.device_key).unwrap();
        for bad in [foreign["kek"].as_str().unwrap(), &wrapped[..40]] {
            parts["kek"] = bad.into();
            let failed = open(&made.container, &parts.to_string());
            assert!(matches!(failed, Err(VaultError::KeystoreLost(_))), "{failed:?}");
        }
    }

    // Only these two items: a developer's own vaults stay.
    for vault in [&made, &other] {
        let key = keystore::DeviceKey::parse(&vault.device_key).unwrap();
        key.forget().unwrap();
        if !cfg!(windows) {
            let failed = open(&vault.container, &vault.device_key);
            assert!(matches!(failed, Err(VaultError::KeystoreLost(_))), "{failed:?}");
        }
    }
}
