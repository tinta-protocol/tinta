use std::fmt;

/// Unified error type for all `aegis-core` components.
///
/// Error messages must never contain secret material (passphrases, seeds,
/// bot tokens, API keys or bearer tokens). Components that handle secrets
/// redact them before constructing an error string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    Io(String),
    Json(String),
    Math(String),
    Overflow(String),
    InvalidInput(String),
    Crypto(String),
    Keystore(String),
    Lock(String),
    Address(String),
    Rpc { method: String, exit_code: i64 },
    RpcTransport(String),
    Http(String),
    Timeout(String),
    Protocol(String),
    Pq(String),
    Config(String),
    NotFound(String),
    RateLimited { retry_after_sec: u64 },
    CursorTooOld(String),
}

impl CoreError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidInput(msg.into())
    }
    pub fn math(msg: impl Into<String>) -> Self {
        Self::Math(msg.into())
    }
    pub fn overflow(msg: impl Into<String>) -> Self {
        Self::Overflow(msg.into())
    }
    pub fn keystore(msg: impl Into<String>) -> Self {
        Self::Keystore(msg.into())
    }
    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::Crypto(msg.into())
    }
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::Protocol(msg.into())
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Io(e) => write!(f, "I/O error: {e}"),
            CoreError::Json(e) => write!(f, "JSON error: {e}"),
            CoreError::Math(e) => write!(f, "math error: {e}"),
            CoreError::Overflow(e) => write!(f, "integer overflow: {e}"),
            CoreError::InvalidInput(e) => write!(f, "invalid input: {e}"),
            CoreError::Crypto(e) => write!(f, "crypto error: {e}"),
            CoreError::Keystore(e) => write!(f, "keystore error: {e}"),
            CoreError::Lock(e) => write!(f, "lock error: {e}"),
            CoreError::Address(e) => write!(f, "address error: {e}"),
            CoreError::Rpc { method, exit_code } => {
                write!(
                    f,
                    "TON get-method \"{method}\" failed with exit code {exit_code}"
                )
            }
            CoreError::RpcTransport(e) => write!(f, "TON RPC transport error: {e}"),
            CoreError::Http(e) => write!(f, "HTTP error: {e}"),
            CoreError::Timeout(e) => write!(f, "request timed out: {e}"),
            CoreError::Protocol(e) => write!(f, "protocol error: {e}"),
            CoreError::Pq(e) => write!(f, "PQ error: {e}"),
            CoreError::Config(e) => write!(f, "config error: {e}"),
            CoreError::NotFound(e) => write!(f, "not found: {e}"),
            CoreError::RateLimited { retry_after_sec } => {
                write!(f, "rate limited (retry after {retry_after_sec}s)")
            }
            CoreError::CursorTooOld(e) => write!(f, "transaction cursor too old: {e}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e.to_string())
    }
}

impl From<hex::FromHexError> for CoreError {
    fn from(e: hex::FromHexError) -> Self {
        Self::InvalidInput(format!("hex: {e}"))
    }
}

impl From<aegis_pq::PqError> for CoreError {
    fn from(e: aegis_pq::PqError) -> Self {
        Self::Pq(e.to_string())
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
