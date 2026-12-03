//! Model for the JSON report published by `scan`.
//!
//! `schema_version` is part of the contract: consumers check
//! the version before interpreting the rest.

use serde::Serialize;

use crate::domain::finding::Finding;

/// Classic scan report.
#[derive(Serialize)]
pub struct ScanReport {
    pub schema_version: u32,
    /// Version of the tool that generated it.
    pub tool: String,
    /// Generation instant (RFC 3339).
    pub generated_at: String,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}
