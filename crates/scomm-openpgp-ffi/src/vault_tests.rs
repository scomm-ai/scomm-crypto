use super::*;

type Out = (*mut u8, usize);

/// Garbage a caller might leave in the output variables.
const DIRTY: Out = (8 as *mut u8, 77);

unsafe fn take(out: Out) -> Vec<u8> {
    let bytes = read_slice(out.0, out.1).to_vec();
    scomm_vault_buffer_free(out.0, out.1);
    bytes
}

unsafe fn json_of(out: Out) -> Value {
    serde_json::from_slice(&take(out)).unwrap()
}

unsafe fn last_error() -> String {
    let mut out = DIRTY;
    assert_eq!(scomm_vault_last_error(&mut out.0, &mut out.1), 0);
    String::from_utf8(take(out)).unwrap()
}

struct Made {
    container: Vec<u8>,
    device_key: Vec<u8>,
    session: u64,
}

unsafe fn make() -> Made {
    keystore::memory::enable();
    let request = br#"{"email":"alice@example.com","device_id":"d"}"#;
    let (mut container, mut device_key, mut info) = (DIRTY, DIRTY, DIRTY);
    let code = scomm_vault_create(
        request.as_ptr(),
        request.len(),
        &mut container.0,
        &mut container.1,
        &mut device_key.0,
        &mut device_key.1,
        &mut info.0,
        &mut info.1,
    );
    assert_eq!(code, 0, "{}", last_error());
    assert_eq!(json_of(info)["generation"], 1);
    let (container, device_key) = (take(container), take(device_key));
    let mut session = 77;
    let code = open(&container, &device_key, &mut session);
    assert_eq!(code, 0, "{}", last_error());
    Made { container, device_key, session }
}

unsafe fn open(container: &[u8], device_key: &[u8], session: &mut u64) -> i32 {
    scomm_vault_open(
        container.as_ptr(),
        container.len(),
        device_key.as_ptr(),
        device_key.len(),
        session,
    )
}

unsafe fn stage(request: &str, secret: &[u8]) -> Value {
    let mut out = DIRTY;
    let code = scomm_vault_stage(
        0,
        request.as_ptr(),
        request.len(),
        ptr::null(),
        0,
        secret.as_ptr(),
        secret.len(),
        &mut out.0,
        &mut out.1,
    );
    assert_eq!(code, 0, "{}", last_error());
    json_of(out)
}

unsafe fn apply(session: u64, request: &Value) -> (i32, Out, Out) {
    let request = request.to_string();
    let (mut container, mut info) = (DIRTY, DIRTY);
    let code = scomm_vault_apply(
        session,
        request.as_ptr(),
        request.len(),
        &mut container.0,
        &mut container.1,
        &mut info.0,
        &mut info.1,
    );
    (code, container, info)
}

unsafe fn decrypt(session: u64, family: &str, message: &[u8]) -> (i32, [Out; 3]) {
    let request = json!({"family": family}).to_string();
    let mut out = [DIRTY; 3];
    let [plain, signature, details] = &mut out;
    let code = scomm_vault_decrypt(
        session,
        request.as_ptr(),
        request.len(),
        message.as_ptr(),
        message.len(),
        &mut plain.0,
        &mut plain.1,
        &mut signature.0,
        &mut signature.1,
        &mut details.0,
        &mut details.1,
    );
    (code, out)
}

#[test]
fn a_key_is_made_stored_and_used() {
    unsafe {
        let mut made = make();
        let key = stage(
            r#"{"kind":"openpgp_generate","userid":"alice@example.com","profile":0}"#,
            b"words",
        );
        let request = json!({"ops": [{"op": "import", "staged": key["staged"],
            "purpose": ["sign", "encrypt"], "algorithm": "a", "meta": {}}]});
        // A change that is dropped, then the same one kept.
        let (code, container, info) = apply(made.session, &request);
        assert_eq!(code, 0, "{}", last_error());
        take(container);
        take(info);
        assert_eq!(apply(made.session, &request).0, 8);
        assert_eq!(scomm_vault_abort(made.session), 0);
        let (_, container, info) = apply(made.session, &request);
        made.container = take(container);
        let id = json_of(info)["results"][0]["key"].clone();
        assert_eq!(scomm_vault_commit(made.session), 0);
        assert_eq!(scomm_vault_commit(made.session), 1);

        // Nothing to store when nothing changes.
        let retire = json!({"ops": [{"op": "reactivate", "key": id}]});
        let (code, container, info) = apply(made.session, &retire);
        assert_eq!((code, container), (0, (ptr::null_mut(), 0)));
        assert_eq!(json_of(info)["changed"], false);

        // The stored container opens in a new session, which signs.
        scomm_vault_lock(made.session);
        let mut session = 0;
        assert_eq!(open(&made.container, &made.device_key, &mut session), 0);
        let request = json!({ "key": id }).to_string();
        let (mut signature, mut details) = (DIRTY, DIRTY);
        let code = scomm_vault_sign(
            session,
            request.as_ptr(),
            request.len(),
            b"text".as_ptr(),
            4,
            &mut signature.0,
            &mut signature.1,
            &mut details.0,
            &mut details.1,
        );
        assert_eq!(code, 0, "{}", last_error());
        assert!(take(signature).starts_with(b"-----BEGIN PGP SIGNATURE-----"));
        assert_eq!(json_of(details), json!({}));
        let mut listed = DIRTY;
        assert_eq!(scomm_vault_list(session, &mut listed.0, &mut listed.1), 0);
        assert_eq!(json_of(listed)["keys"][0]["absolute_key_id"], id);
        let device_key = &made.device_key;
        assert_eq!(scomm_vault_forget(device_key.as_ptr(), device_key.len()), 0);
        assert_eq!(open(&made.container, device_key, &mut session), 4);
    }
}

#[test]
fn a_failed_call_leaves_nothing_to_free() {
    unsafe {
        let made = make();
        let (code, out) = decrypt(made.session, "openpgp", b"not a message");
        assert_ne!(code, 0);
        assert_eq!(out, [(ptr::null_mut(), 0); 3]);
        assert!(!last_error().is_empty());
        // S/MIME says what it saw, also when it could not open the message.
        let (code, [plain, signature, details]) = decrypt(made.session, "smime", b"no message");
        assert_ne!(code, 0);
        assert_eq!([plain, signature], [(ptr::null_mut(), 0); 2]);
        assert!(json_of(details)["evidence"].is_object());

        let mut session = 77;
        assert_ne!(open(b"{}", &made.device_key, &mut session), 0);
        assert_eq!(session, 0);
        assert_eq!(open(&[0xff], &made.device_key, &mut session), 1);

        let session = made.session;
        assert_eq!(scomm_vault_list(session, ptr::null_mut(), ptr::null_mut()), 1);
        let opened = scomm_vault_open(ptr::null(), 0, ptr::null(), 0, ptr::null_mut());
        assert_eq!(opened, 1);
        scomm_vault_buffer_free(ptr::null_mut(), 0);
        scomm_vault_lock(session);
        let (code, out) = decrypt(session, "openpgp", b"x");
        assert_eq!((code, out), (2, [(ptr::null_mut(), 0); 3]));
    }
}
