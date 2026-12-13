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

/// Entries older than this leave the file on the next start of the sampler.
pub const RETENTION_DAYS: i64 = 30;

/// Most lines kept on disk (plan section 6.6: 1,000 entries).
pub const MAX_LINES: usize = 1000;

/// True when the entry is older than `days` days at `now`. A timestamp that
/// cannot be read is never «old»: the entry stays.
pub fn is_older_than(entry: &AuditEntry, days: i64, now: chrono::DateTime<chrono::Utc>) -> bool {
    chrono::DateTime::parse_from_rfc3339(&entry.timestamp)
        .map(|at| now.signed_duration_since(at) > chrono::Duration::days(days))
        .unwrap_or(false)
}

/// Rewrites the file without entries older than `RETENTION_DAYS` and with
/// at most `MAX_LINES` lines (the newest). A line that does not parse is
/// kept (it may come from a newer version) unless the cap pushes it out.
/// The file is replaced only when something changes.
pub fn prune(path: &Path, now: chrono::DateTime<chrono::Utc>) -> Result<(), AuditError> {
    let Ok(text) = fs::read_to_string(path) else {
        return Ok(());
    };
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let mut kept: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| {
            serde_json::from_str::<AuditEntry>(line)
                .map(|entry| !is_older_than(&entry, RETENTION_DAYS, now))
                .unwrap_or(true)
        })
        .collect();
    if kept.len() > MAX_LINES {
        kept = kept.split_off(kept.len() - MAX_LINES);
    }
    if kept.len() == lines.len() {
        return Ok(());
    }
    let mut body = kept.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let temporary = path.with_extension("jsonl.tmp");
    fs::write(&temporary, body)?;
    fs::rename(&temporary, path)?;
    Ok(())
}

/// Deletes the whole trail (the «Borrar historial» button). A missing
/// file is already empty.
pub fn clear(path: &Path) -> Result<(), AuditError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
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
    fn prune_drops_old_entries_keeps_new_and_unreadable_ones() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("audit.jsonl");
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-12T12:00:00+00:00")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut old = entry(1, CloseResult::Closed);
        old.timestamp = String::from("2026-10-01T10:00:00+00:00");
        let mut fresh = entry(2, CloseResult::Closed);
        fresh.timestamp = String::from("2026-12-10T10:00:00+00:00");
        let mut undated = entry(3, CloseResult::Closed);
        undated.timestamp = String::new();
        append(&path, &old).unwrap();
        append(&path, &fresh).unwrap();
        append(&path, &undated).unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "{{ not json").unwrap();

        prune(&path, now).unwrap();
        let pids: Vec<u32> = load(&path).iter().map(|e| e.pid).collect();
        assert_eq!(pids, vec![2, 3]);
        assert!(fs::read_to_string(&path).unwrap().contains("not json"));
        assert!(!path.with_extension("jsonl.tmp").exists());
    }

    #[test]
    fn prune_caps_the_file_to_the_newest_lines() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("audit.jsonl");
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-10T12:00:00+00:00")
            .unwrap()
            .with_timezone(&chrono::Utc);
        for pid in 0..(MAX_LINES as u32 + 5) {
            append(&path, &entry(pid, CloseResult::Closed)).unwrap();
        }
        prune(&path, now).unwrap();
        let all = load(&path);
        assert_eq!(all.len(), MAX_LINES);
        assert_eq!(all[0].pid, 5);
    }

    #[test]
    fn clear_removes_the_file_and_a_missing_one_is_fine() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("audit.jsonl");
        append(&path, &entry(1, CloseResult::Closed)).unwrap();
        clear(&path).unwrap();
        assert!(load(&path).is_empty());
        clear(&path).unwrap();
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
