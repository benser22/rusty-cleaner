//! Models for the cleaning process: per-item result and log.

use serde::Serialize;

/// The result of trying to move an item to the Recycle Bin.
#[derive(Serialize, Clone, Debug)]
pub struct MoveResult {
    /// Path the attempt belonged to.
    pub path: String,
    /// Final state: `moved` | `omitted` | `error`.
    pub status: String,
    /// Readable reason when the state is not `moved`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Auditable log of a clean, written next to the report.
#[derive(Serialize)]
pub struct CleanLog {
    pub schema_version: u32,
    /// Report the clean was based on.
    pub from: String,
    /// Total moved in bytes.
    pub moved_bytes: u64,
    /// Per-item result, in selection order.
    pub results: Vec<MoveResult>,
}
