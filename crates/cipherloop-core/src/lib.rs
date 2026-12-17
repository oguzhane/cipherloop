//! Shared types, canonical encodings and cryptography for cipherloop.
//!
//! See `docs/spec.md` for the protocol description.

pub mod blob;
pub mod cert;
pub mod crypto;
pub mod encoding;
pub mod enroll;
pub mod error;
pub mod leave;
pub mod manifest;
pub mod request;
pub mod sealed;

pub use error::{Error, Result};

/// Validates a machine id or group name: 1-64 chars of `[a-z0-9._-]`, starting with `[a-z0-9]`.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// Current unix time in seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
