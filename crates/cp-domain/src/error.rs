use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("invariant violation: {0}")]
    InvariantViolation(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("account locked until {retry_after_secs}s: {message}")]
    AccountLocked {
        message: String,
        retry_after_secs: i64,
    },

    #[error("forbidden (required_perm={required_perm:?}): {message}")]
    Forbidden {
        message: String,
        required_perm: Option<String>,
    },

    #[error("refresh token reuse detected: session family revoked")]
    TokenReuseCompromised,

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl DomainError {
    pub fn forbidden(msg: impl Into<String>, perm: Option<&str>) -> Self {
        Self::Forbidden {
            message: msg.into(),
            required_perm: perm.map(str::to_string),
        }
    }
}

pub type DomainResult<T> = Result<T, DomainError>;
