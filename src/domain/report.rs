//! Models for the JSON reports published by `scan` and `scan --deep`.
//!
//! `schema_version` is part of the contract: consumers check
//! the version before interpreting the rest.

use serde::Serialize;

use crate::domain::finding::Finding;
use crate::engine::deep::DeepFinding;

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

/// Deep scan report. Read-only: never cleanable.
#[derive(Serialize)]
pub struct DeepReport {
    pub schema_version: u32,
    /// Origin mode; always `"deep"`.
    pub mode: String,
    pub tool: String,
    pub generated_at: String,
    pub findings: Vec<DeepFinding>,
    pub warnings: Vec<String>,
}
