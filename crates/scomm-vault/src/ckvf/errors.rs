//! CKVF error codes (Community Draft 0.1).

#[derive(Debug, Clone)]
pub enum CkvfError {
    Code { code: &'static str },
    WithMessage { code: &'static str, message: String },
}

impl std::fmt::Display for CkvfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Code { code } => f.write_str(code),
            Self::WithMessage { code, message } => write!(f, "{code}: {message}"),
        }
    }
}

impl std::error::Error for CkvfError {}

impl CkvfError {
    pub fn new(code: &'static str) -> Self {
        Self::Code { code }
    }

    pub fn msg(code: &'static str, message: impl Into<String>) -> Self {
        Self::WithMessage {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Code { code } | Self::WithMessage { code, .. } => code,
        }
    }
}

pub fn fail<T>(code: &'static str) -> Result<T, CkvfError> {
    Err(CkvfError::new(code))
}

pub fn fail_msg<T>(code: &'static str, message: impl Into<String>) -> Result<T, CkvfError> {
    Err(CkvfError::msg(code, message))
}
