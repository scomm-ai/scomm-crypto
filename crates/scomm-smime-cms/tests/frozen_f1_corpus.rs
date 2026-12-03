//! F1 messages (AuthEnvelopedData with Scomm KEKRI) written by an earlier
//! build, which every later release must keep opening: the v1 composite KEM
//! and the v2 `X25519MLKEM768` scheme (`adopt-openssl-4-1-1-and-x25519mlkem768`).
//! Throwaway test material.
//!
//! The files come from the ignored unit test `write_frozen_f1_corpus`, which
//! never rewrites them.

use std::fs;
use std::path::PathBuf;

use scomm_smime_cms::CmsSmime;
use scomm_smime_core::*;

const PLAINTEXT: &[u8] = b"Content-Type: text/plain\r\n\r\nfrozen F1 plaintext\r\n";

fn file(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/f1").join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn opens(message: &str, key: &str, algorithm: &str) {
    let out = CmsSmime::new()
        .decrypt(&file(message), &file(&format!("{key}.sec.json")), None)
        .unwrap_or_else(|e| panic!("{message} with {key}: {e}"));
    assert_eq!(out.plaintext, PLAINTEXT, "{message} with {key}");
    assert_eq!(
        (out.format.as_str(), out.algorithm.as_str()),
        (FORMAT_F1, algorithm),
        "{message} with {key}"
    );
}

#[test]
fn frozen_f1_messages_still_open() {
    opens("hybrid-v1.cms", "hybrid", ALG_MLKEM_HYBRID);
    opens("hybrid-v2.cms", "hybrid", ALG_MLKEM_HYBRID);
    opens("mixed-v2.cms", "hybrid", ALG_MLKEM_HYBRID);
    opens("mixed-v2.cms", "classical", ALG_X25519);
}

#[test]
fn frozen_v2_message_does_not_open_with_another_key() {
    assert!(CmsSmime::new()
        .decrypt(&file("hybrid-v2.cms"), &file("classical.sec.json"), None)
        .is_err());
}
