//! Append-only audit trail on disk: `%LOCALAPPDATA%\rusty-cleaner\audit.jsonl`
//! (plan sections 6.4 and 6.6). One JSON object per line, so a broken line
//! never hides the rest of the history.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::domain::audit::{AuditEntry, SCHEMA_VERSION};

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("no se pudo escribir el historial: {0}")]
    Io(#[from] std::io::Error),
    #[error("no se pudo codificar la entrada del historial: {0}")]
    Encode(String),
}

/// Path of the audit file, next to the session manifests.
pub fn default_path() -> Result<PathBuf, crate::error::CleanerError> {
    ["LOCALAPPDATA", "APPDATA"]
        .iter()
        .find_map(|key| {
            std::env::var(key)
                .ok()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
        .map(|base| base.join("rusty-cleaner").join("audit.jsonl"))
        .ok_or_else(|| {
            crate::error::CleanerError::Config(
                "ni LOCALAPPDATA ni APPDATA están disponibles".into(),
            )
        })
}

/// Appends one entry as a single line. The caller keeps the action result
/// even if this fails: history is required by S10, not a reason to undo.
pub fn append(path: &Path, entry: &AuditEntry) -> Result<(), AuditError> {
    if entry.schema_version != SCHEMA_VERSION {
        return Err(AuditError::Encode(String::from(
            "versión de historial no soportada",
        )));
    }
    let line =
        serde_json::to_string(entry).map_err(|error| AuditError::Encode(error.to_string()))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(format!("{line}\n").as_bytes())?;
    file.flush()?;
    Ok(())
}

/// Every readable entry, oldest first. A missing file means no history; a
/// malformed line is ignored but kept on disk.
pub fn load(path: &Path) -> Vec<AuditEntry> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<AuditEntry>(line).ok())
        .filter(|entry| entry.schema_version == SCHEMA_VERSION)
        .collect()
}

/// Newest entries first, capped at `limit`.
pub fn load_recent(path: &Path, limit: usize) -> Vec<AuditEntry> {
    let mut entries = load(path);
    entries.reverse();
    entries.truncate(limit);
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::audit::{CloseKind, CloseResult};

    fn entry(pid: u32, result: CloseResult) -> AuditEntry {
        AuditEntry {
            schema_version: SCHEMA_VERSION,
            timestamp: String::from("2026-12-10T00:20:00+00:00"),
            kind: CloseKind::CloseApp,
            pid,
            name: String::from("slack.exe"),
            exe: String::from(r"C:\Program Files\slack.exe"),
            start_time: 134_409_475_230_000_000,
            result,
            message: String::from("mensaje"),
        }
    }

    #[test]
    fn append_and_load_keep_the_order() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("rusty-cleaner").join("audit.jsonl");
        append(&path, &entry(10, CloseResult::Closed)).unwrap();
        append(&path, &entry(20, CloseResult::MinimizedToTray)).unwrap();

        let all = load(&path);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].pid, 10);
        assert_eq!(all[1].pid, 20);

        let recent = load_recent(&path, 1);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].pid, 20);
    }

    #[test]
    fn a_missing_file_lists_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(load(&tmp.path().join("audit.jsonl")).is_empty());
    }

    #[test]
    fn a_broken_line_is_skipped_but_kept() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("audit.jsonl");
        append(&path, &entry(10, CloseResult::Closed)).unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "{{ not json").unwrap();
        append(&path, &entry(20, CloseResult::Denied)).unwrap();

        let all = load(&path);
        assert_eq!(all.len(), 2);
        assert!(fs::read_to_string(&path).unwrap().contains("not json"));
    }
}
