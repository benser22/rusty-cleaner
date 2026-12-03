//! Spanish labels shared by the terminal table and the GUI.

use crate::domain::finding::Kind;
use crate::engine::deep::{Confidence, OrphanStatus};

pub fn deep_status_label(status: OrphanStatus) -> &'static str {
    match status {
        OrphanStatus::Orphan => "huérfano",
        OrphanStatus::Residual => "residual",
        OrphanStatus::Unverified => "dudoso",
    }
}

pub fn deep_confidence_label(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::High => "alta",
        Confidence::Medium => "media",
        Confidence::Low => "baja",
    }
}

pub fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Directory => "carpeta",
        Kind::File => "archivo",
    }
}

/// Modification date formatted for table columns.
pub fn modified_label(modified: Option<std::time::SystemTime>) -> String {
    modified
        .map(|t| {
            let dt: chrono::DateTime<chrono::Local> = t.into();
            dt.format("%Y-%m-%d %H:%M").to_string()
        })
        .unwrap_or_else(|| "-".into())
}
