use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid data: {0}")]
    Invalid(String),
    #[error("signature verification failed: {0}")]
    BadSignature(&'static str),
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    #[error("decoding failed: {0}")]
    Decode(String),
    #[error("manifest rollback: seen version {seen}, got {got}")]
    Rollback { seen: u64, got: u64 },
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}
