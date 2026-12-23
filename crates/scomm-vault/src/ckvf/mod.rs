//! Cryptographic Key Vault Format (CKVF) containers.
//!
//! Ported from the CKVF Rust SDK 0.1 (Apache-2.0) onto the one libcrypto, with
//! the hybrid Identity Key (container version "1.1"), secrets that are wiped
//! when dropped, and strict parsing of every list entry.

pub mod aad;
pub mod b64;
pub mod crypto;
pub mod custody;
pub mod errors;
pub mod generation;
pub mod identity;
pub mod jcs;
pub mod keyid;
pub mod limits;
pub mod merge;
pub mod openpgp;
pub mod registries;
pub mod secret;
pub mod slots;
pub mod types;
pub mod validate;
pub mod vault;
pub mod version;
