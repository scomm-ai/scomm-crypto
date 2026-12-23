//! Why a vault call failed. The numbers are the C ABI's.

use std::fmt;

use scomm_openpgp_core::OpenPgpError;
use scomm_smime_core::SmimeError;

use crate::ckvf::errors::CkvfError;

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Debug, Clone)]
pub enum VaultError {
    InvalidArgument(String),
    /// The session was locked, or never existed.
    Locked,
    /// The system's key store cannot be used now. The vault is still there.
    KeystoreUnavailable(i64),
    /// The key store no longer holds this vault's key.
    KeystoreLost(i64),
    /// No private key here opens the message.
    NoMatchingKey,
    KeyNotFound,
    /// The stored vault is not the one this session opened.
    StaleGeneration,
    /// A change is waiting for commit or abort.
    ChangePending,
    /// The request does not fit what the key may be used for.
    Refused(&'static str),
    Unsupported(&'static str),
    /// The key is revoked, so it cannot be made active or sign.
    KeyRevoked,
    /// The key is protected with a passphrase the vault does not have.
    PassphraseRequired,
    WrongPassword,
    /// The backup is for another mailbox.
    IdentityMismatch,
    /// The user deleted this private key. An import brings it back only with
    /// `restore_deleted`.
    KeyDeleted,
    Container(CkvfError),
    Internal(String),
    OpenPgp(OpenPgpError),
    Smime(SmimeError),
}

/// Added to the error numbers of the OpenPGP and the S/MIME engine.
pub const OPENPGP_ERRORS: i32 = 100;
pub const SMIME_ERRORS: i32 = 200;

impl VaultError {
    pub fn code(&self) -> i32 {
        match self {
            Self::InvalidArgument(_) => 1,
            Self::Locked => 2,
            Self::KeystoreUnavailable(_) => 3,
            Self::KeystoreLost(_) => 4,
            Self::NoMatchingKey => 5,
            Self::KeyNotFound => 6,
            Self::StaleGeneration => 7,
            Self::ChangePending => 8,
            Self::Refused(_) => 9,
            Self::Unsupported(_) => 10,
            Self::KeyRevoked => 11,
            Self::PassphraseRequired => 12,
            Self::WrongPassword => 13,
            Self::IdentityMismatch => 14,
            Self::Container(_) => 15,
            Self::KeyDeleted => 16,
            Self::Internal(_) => 99,
            Self::OpenPgp(e) => OPENPGP_ERRORS + e.code(),
            Self::Smime(e) => SMIME_ERRORS + e.code(),
        }
    }

    pub(crate) fn argument(what: impl Into<String>) -> Self {
        Self::InvalidArgument(what.into())
    }
}

/// Container errors start with their `ERR_` code; callers read it.
impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Self::Locked => f.write_str("the vault is locked"),
            Self::KeystoreUnavailable(n) => write!(f, "key store unavailable ({n})"),
            Self::KeystoreLost(n) => write!(f, "the key store lost the vault key ({n})"),
            Self::NoMatchingKey => f.write_str("no matching private key"),
            Self::KeyNotFound => f.write_str("no such key"),
            Self::StaleGeneration => f.write_str("the stored vault has changed"),
            Self::ChangePending => f.write_str("another vault change is not finished"),
            Self::Refused(m) => write!(f, "refused: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::KeyRevoked => f.write_str("key revoked"),
            Self::PassphraseRequired => f.write_str("passphrase required"),
            Self::WrongPassword => f.write_str("wrong password"),
            Self::IdentityMismatch => f.write_str("backup of another mailbox"),
            Self::KeyDeleted => f.write_str("the private key was deleted"),
            Self::Container(e) => e.fmt(f),
            Self::Internal(m) => write!(f, "internal error: {m}"),
            Self::OpenPgp(e) => e.fmt(f),
            Self::Smime(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<CkvfError> for VaultError {
    fn from(e: CkvfError) -> Self {
        match e.code() {
            "ERR_IDENTITY_MISMATCH" => Self::IdentityMismatch,
            _ => Self::Container(e),
        }
    }
}

impl From<OpenPgpError> for VaultError {
    fn from(e: OpenPgpError) -> Self {
        Self::OpenPgp(e)
    }
}

impl From<SmimeError> for VaultError {
    fn from(e: SmimeError) -> Self {
        Self::Smime(e)
    }
}
