use thiserror::Error;

/// Errors returned by the core library.
#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("unexpected response: {0}")]
    UnexpectedResponse(String),

    #[error("invalid detection data: {0}")]
    InvalidDetectionData(String),

    #[error("device returned error {code}: {message}")]
    Device { code: u16, message: String },

    #[error("timed out waiting for device response")]
    Timeout,

    #[error("transport is not connected")]
    NotConnected,

    #[error("unsupported operation: {0}")]
    Unsupported(&'static str),
}

/// Convenient result alias used across the workspace.
pub type Result<T> = std::result::Result<T, Error>;
