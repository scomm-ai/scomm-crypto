use std::fmt;

/// Stable error categories for Rust callers and (later) the C ABI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenPgpError {
    InvalidArgument(String),
    InvalidKey(String),
    KeyExpired,
    KeyRevoked,
    UnsupportedAlgorithm(String),
    NoSuitableEncryptionKey,
    /// Recipient certificate `index` (0-based, in the order given) has no
    /// supported, live, non-revoked encryption key. `fingerprint` is its
    /// primary fingerprint in upper-case hex. Same code as
    /// [`Self::NoSuitableEncryptionKey`] so older callers still fail closed.
    RecipientWithoutEncryptionKey {
        index: usize,
        fingerprint: String,
    },
    NoSuitableSigningKey,
    BadSignature,
    DecryptionFailed,
    WrongPrivateKey,
    MalformedMessage,
    UnsupportedPacket,
    LibrePgpKyber,
    /// The message was opened with the right key, but its integrity check
    /// failed: it was changed or damaged. No content is handed out.
    IntegrityFailed,
    Internal(String),
}

impl OpenPgpError {
    pub fn code(&self) -> i32 {
        match self {
            Self::InvalidArgument(_) => 1,
            Self::InvalidKey(_) => 2,
            Self::KeyExpired => 3,
            Self::KeyRevoked => 4,
            Self::UnsupportedAlgorithm(_) => 5,
            Self::NoSuitableEncryptionKey | Self::RecipientWithoutEncryptionKey { .. } => 6,
            Self::NoSuitableSigningKey => 7,
            Self::BadSignature => 8,
            Self::DecryptionFailed => 9,
            Self::WrongPrivateKey => 10,
            Self::MalformedMessage => 11,
            Self::UnsupportedPacket => 12,
            Self::LibrePgpKyber => 13,
            Self::IntegrityFailed => 14,
            Self::Internal(_) => 99,
        }
    }
}

impl fmt::Display for OpenPgpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
            Self::KeyExpired => write!(f, "key expired"),
            Self::KeyRevoked => write!(f, "key revoked"),
            Self::UnsupportedAlgorithm(m) => write!(f, "unsupported algorithm: {m}"),
            Self::NoSuitableEncryptionKey => write!(f, "no suitable encryption key"),
            // Callers parse this text: keep the format stable.
            Self::RecipientWithoutEncryptionKey { index, fingerprint } => write!(
                f,
                "no suitable encryption key for recipient {index} ({fingerprint})"
            ),
            Self::NoSuitableSigningKey => write!(f, "no suitable signing key"),
            Self::BadSignature => write!(f, "bad signature"),
            Self::DecryptionFailed => write!(f, "decryption failed"),
            Self::WrongPrivateKey => write!(f, "wrong private key"),
            Self::MalformedMessage => write!(f, "malformed message"),
            Self::UnsupportedPacket => write!(f, "unsupported packet"),
            Self::LibrePgpKyber => write!(
                f,
                "LibrePGP Kyber is not RFC 9980; import a classical or RFC 9980 composite key"
            ),
            Self::IntegrityFailed => write!(f, "message integrity check failed"),
            Self::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for OpenPgpError {}

pub type Result<T> = std::result::Result<T, OpenPgpError>;
