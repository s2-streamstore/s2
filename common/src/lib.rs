//! Common types and utilities shared across S2 crates.

pub mod access;
pub mod base32;
pub mod basin;
pub mod caps;
pub mod config;
pub mod deep_size;
pub mod encryption;
#[doc(hidden)]
pub mod export;
pub mod http;
pub mod location;
pub mod maybe;
pub mod metrics;
pub mod network_policy;
pub mod read_extent;
pub mod record;
pub mod resources;
pub mod stream;
mod strings;

/// Input or configuration validation error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
#[non_exhaustive]
pub struct ValidationError {
    /// Diagnostic detail describing why validation failed.
    pub message: String,
}

impl ValidationError {
    /// Construct a [`ValidationError`] with the given diagnostic message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl From<String> for ValidationError {
    fn from(message: String) -> Self {
        Self { message }
    }
}

impl From<&str> for ValidationError {
    fn from(message: &str) -> Self {
        Self {
            message: message.to_owned(),
        }
    }
}
