//! Scomm S/MIME types and provider contract.
//!
//! This crate must not depend on OpenSSL (or any other CMS engine).

mod error;
mod provider;
mod types;

pub use error::{Result, SmimeError};
pub use provider::SmimeProvider;
pub use types::*;

/// FFI / Dart ABI version. Bump when the C ABI breaks.
/// 3: verdict, detached signing, certificate info, trust roots, ML-DSA
/// certificate migration and decrypt with format (task 3.6).
/// 4: post-quantum-only key profiles (2, 3) and bundle entry removal.
/// 5: `scomm_smime_generate_with_validity` (certificate lifetime in years).
/// 6: `scomm_smime_import` (PKCS#12, PKCS#7, PEM/DER certificates and keys)
/// and error codes 12 (password required) and 13 (wrong password).
/// 7: `scomm_smime_create_csr` (PKCS#10 request for a CA certificate).
/// 8: NIST EC profiles 4/5/6, ECDSA and CMS ECDH support.
/// 9: `scomm_smime_pop_sign_raw` and `scomm_smime_pop_ecdh_shared`, the
/// directory proofs of possession for ECDSA, RSA PKCS#1 and NIST ECDH keys.
/// 10: `scomm_smime_reissue_self_signed_v1` (D1 certificates for the user's
/// own keys) and `encryption_cert_pem` in the signature verdict.
/// 11: `scomm_smime_set_org_anchors_v1`, chain `trusted-org-anchor` and
/// `org_anchor_id` in the verdict and certificate check.
/// 12: `scomm_smime_verify_detached_with_details_v2` (chains judged at a
/// given time), `scomm_smime_add_intermediates_v1`, the verdict's
/// `certificate_expired_now` and `ca_certs_pem`, `key_type` (P-256, P-384)
/// in certificate requests and `policy_oids` in certificate details.
/// 13: revocation from CRLs and OCSP responses (`revocation` and its
/// details, `issuer_cert_pem` in the verdict and certificate check),
/// `scomm_smime_add_revocation_v1`, `scomm_smime_ocsp_request_v1`, and
/// `ocsp_urls`/`crl_urls` in certificate details.
/// 14: `scomm_smime_pop_rsa_decrypt_v2` replaces `scomm_smime_pop_rsa_decrypt`
/// (OAEP label `SComm/Pubkey/1/decrypt_pop`).
/// 15: `scomm_smime_split_attached_v1` (opaque-signed mail); standard
/// recipients get AES-256-CBC EnvelopedData.
/// 16: `smime-hybrid-mldsa65` signs with two SignerInfos (classical and
///     ML-DSA-65); verify accepts that pair, needs both, and reports
///     `pq_signer_cert_pem`; RSA counts as a classical recipient (audit
///     2026-12-08 S3, S6).
/// 17: `scomm_smime_signature_digest_v1`, `scomm_smime_encrypt_v2` (GCM
///     for recipients that read it, PKCS#1 v1.5 key transport per RSA
///     recipient); decrypt details carry the content cipher, recipient
///     records and `originatorInfo` CA certificates (`ca_certs_pem` in the
///     format JSON); the verdict of the detail verifiers carries
///     `chain_detail`, `signing_time` and `smime_capabilities`; certificate
///     details carry `ca_issuer_urls`; signatures list AES-128-CBC.
/// 18: keys in the Windows certificate store: `scomm_smime_winstore_list_v1`,
///     `_changed_v1`, `_sign_v1`, `_decrypt_v1`, `scomm_smime_recipients_v1`,
///     and error codes 14 to 17 (secMail0 openspec
///     `add-windows-certificate-store-keys`).
/// 19: keys in the macOS Keychain: `scomm_smime_keychain_list_v1`,
///     `_changed_v1`, `_sign_v1`, `_decrypt_v1` (secMail0 openspec
///     `add-macos-keychain-keys`).
/// 20: the Keychain calls answer on iOS too (token identities, and managed
///     identities set by `scomm_smime_keychain_set_managed_v1`; secMail0
///     openspec `add-apple-device-certificates`).
/// 21: keys on PKCS #11 tokens on Linux: `scomm_smime_pkcs11_list_v1`,
///     `_changed_v1`, `_sign_v1`, `_decrypt_v1`, `_login_v1`, `_logout_v1`
///     (secMail0 openspec `add-linux-pkcs11-keys`).
/// 22: external keys, answered in passes by the app (Android KeyChain):
///     `scomm_smime_extkey_sign_v1`, `_decrypt_v1`, `_describe_v1` (secMail0 openspec
///     `add-android-keychain-keys`).
/// 23: device-key hardening (secMail10 openspec `refactor-device-key-stores`):
///     `scomm_smime_pkcs11_sign_v2`, `_decrypt_v2` take the PIN for one
///     operation and the engine no longer keeps a PIN after login;
///     `scomm_smime_extkey_sign_v2`, `_decrypt_v2` take binary answers and
///     return the plaintext in its own buffer; RSA PKCS #1 v1.5 decryption
///     with device keys uses implicit rejection; signatures made with device
///     keys are verified before they are returned; buffers are wiped when
///     freed; test-only store names need the `test-stores` feature.
/// 25: private keys never cross the C interface; the vault calls
///     (`scomm_vault_*`) do that work. Gone: `generate*`, `sign`,
///     `sign_detached`, `decrypt`, `decrypt_ex`, `decrypt_with_details_v1`,
///     `test_passphrase`, the `pop_*` calls, `create_csr`,
///     `add_mldsa_certificates`, `reissue_self_signed_v1` and
///     `remove_entries`; `import` reports `has_private_key` instead of the
///     key. Verdicts list every signer (`signers`), say `refused` for a
///     signature whose algorithm is not accepted, and name who vouches for
///     the chain (`trust_source`); chain `refused-by-system`; error 18
///     (integrity check failed); certificate details carry all
///     `email_addresses`.
/// 26: a plain PEM certificate is read by its own key type instead of as RSA,
///     so mail can be encrypted to X25519 certificates; certificate details
///     say `can_encrypt`.
/// 27: mail can be encrypted to certificates with an ML-KEM-768 or
///     ML-KEM-1024 key (RFC 9935, RFC 9936); recipient records gain the kind
///     `kemri`; certificate details say `can_sign`.
/// 28: `scomm_smime_attach_content_v1`, the inverse of
///     `scomm_smime_split_attached_v1`. `scomm_smime_inspect` gives each
///     entry's `spki_b64`, `key_fingerprint` and `certificate_matches`, and
///     certificate details give `spki_b64`.
pub const ABI_VERSION: u32 = 28;
