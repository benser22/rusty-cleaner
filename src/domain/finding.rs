//! Finding: the result unit of every scan.

use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// Detected item kind.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory (measured recursively).
    Directory,
}

/// An item found by `scan` or `find`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    /// Catalog rule that produced it (`"find"` for manual searches).
    pub rule_id: String,
    /// Associated application name.
    pub app: String,
    /// Full path as displayed and revalidated.
    pub path: String,
    /// Item kind.
    pub kind: Kind,
    /// Size in bytes (whole tree if a directory).
    pub size_bytes: u64,
    /// Most recent modification date, if readable.
    pub modified: Option<SystemTime>,
}
