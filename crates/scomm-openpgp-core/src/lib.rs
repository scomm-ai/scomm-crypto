//! Scomm OpenPGP types and provider contract.
//!
//! This crate must not depend on Sequoia (or any other OpenPGP engine).

mod error;
mod provider;
mod types;

pub use error::{OpenPgpError, Result};
pub use provider::OpenPgpProvider;
pub use types::*;

/// FFI / Dart ABI version. Bump when the C ABI breaks.
/// 6: `scomm_openpgp_generate_with_validity` (key lifetime in years).
/// 7: additive NIST curve generation profiles 3 through 8.
/// 8: additive `scomm_openpgp_pop_sign_raw` / `scomm_openpgp_pop_ecdh_shared`
///    (directory proofs for NIST P-curve keys).
/// 9: additive `scomm_openpgp_decrypt_split_v1` (signatures of an encrypted
///    message as one detached signature) and `scomm_openpgp_export_secret_v1`
///    (armored TSK export) — audit 2026-12-08 O2, A12.
/// 10: additive `scomm_openpgp_generate_with_capabilities`.
/// 11: private keys never cross the C interface; the vault calls
///     (`scomm_vault_*`) do that work. Gone: `generate*`, `sign`, `sign_pop`,
///     `decrypt*`, `export_curve_secret`, `export_secret_v1`,
///     `test_passphrase`, the `pop_*` calls and the `scomm_prims_*` calls
///     that took or returned private keys. The detached verdict lists every
///     signature (`signatures`) and says `refused` for one whose algorithm
///     is not accepted; error 14 (integrity check failed).
/// 12: additive `scomm_openpgp_inspect_packets_v1` and
///     `scomm_openpgp_last_error_key_v1`. Encrypting, decrypting and
///     importing refuse removed algorithms (IDEA, CAST5, Blowfish, Twofish,
///     RIPEMD-160) with error 5.
pub const ABI_VERSION: u32 = 12;
