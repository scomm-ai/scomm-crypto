//! The key vault. It opens the encrypted container (CKVF) with a key the
//! operating system's key store protects, and signs and decrypts by key id.
//! No function returns a private key: exports are encrypted under a password
//! the user chose, and everything else returns results or public data.
//!
//! This crate reads and writes no files and opens no connection. The caller
//! stores the container.

pub mod change;
pub mod ckvf;
pub mod error;
pub mod export;
mod extensions;
pub mod keystore;
pub mod msk;
pub mod ops;
mod package;
pub mod prove;
pub mod request;
pub mod session;
pub mod stage;

pub use error::{Result, VaultError};
pub use session::{close, open, session, Session};
