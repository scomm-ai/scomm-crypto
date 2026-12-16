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
pub const ABI_VERSION: u32 = 10;
