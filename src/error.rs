//! Library error types. The CLI/GUI edge renders them via their
//! `Display`; nothing uses `String` as error transport.

use thiserror::Error;

/// Unified library error.
#[derive(Debug, Error)]
pub enum CleanerError {
    /// Generic filesystem error.
    #[error("{0}")]
    Io(#[from] std::io::Error),

    /// Invalid, empty or wrong-schema-version JSON report.
    #[error("{0}")]
    Report(String),

    /// A configuration path that cannot be resolved.
    #[error("{0}")]
    Config(String),

    /// A failed Recycle Bin operation.
    #[error("{0}")]
    Trash(String),
}
