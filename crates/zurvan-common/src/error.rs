//! Unified runtime error types for Zurvan.

use std::time::Duration;

use thiserror::Error;

/// Shared result alias across Zurvan crates.
pub type Result<T> = std::result::Result<T, ZurvanError>;

/// Core runtime error variants.
#[derive(Debug, Error)]
pub enum ZurvanError {
    /// Underlying OS or socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Operation exceeded its deadline (handshake, idle, or half-close timeout).
    #[error("{operation} timed out after {duration:?}")]
    Timeout {
        operation: &'static str,
        duration: Duration,
    },

    /// Operation was aborted via structured cancellation token.
    #[error("operation cancelled")]
    Cancelled,

    /// Connection or concurrency limit exceeded.
    #[error("connection limit exceeded: {0}")]
    LimitExceeded(String),

    /// Malformed target address or host.
    #[error("invalid address '{0}'")]
    InvalidAddress(String),

    /// Wire-protocol framing or authentication violation.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Resource or stream already closed.
    #[error("closed: {0}")]
    Closed(&'static str),

    /// Catch-all structured error message.
    #[error("{0}")]
    Other(String),
}
