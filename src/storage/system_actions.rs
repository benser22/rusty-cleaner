//! Manifest of reversible system actions: every «Deshabilitar» is
//! recorded with enough information to undo it, so nothing system
//! state is ever lost. Batches are appended; restoring pops the last
//! one and replays it in reverse order.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CleanerError;

/// Path of the manifest, next to the whitelist.
pub fn default_path() -> Result<PathBuf, CleanerError> {
    match std::env::var("APPDATA") {
        Ok(appdata) if !appdata.is_empty() => Ok(PathBuf::from(appdata)
            .join("rusty-cleaner")
            .join("system-actions.json")),
        _ => Err(CleanerError::Config(
            "variable de entorno APPDATA no disponible".into(),
        )),
    }
}

/// What kind of system item was disabled.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ActionKind {
    /// A Run/RunOnce registry value.
    RunValue,
    /// A Startup folder file moved to the backup folder.
    StartupFile,
    /// A scheduled task disabled with `schtasks`.
    Task,
    /// A service disabled by setting `Start` to 4.
    Service,
    /// An orphan uninstall registry key.
    UninstallEntry,
}

/// One disabled item. `detail` is a small JSON blob with whatever the
/// restore needs: the old command of a Run value, the old `Start`
/// value of a service, the task name…
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ActionEntry {
    pub kind: ActionKind,
    /// Registry id (`HKCU\...`) or real path, as shown to the user.
    pub target: String,
    /// `.reg` backup or the moved file's new location, when there is one.
    pub backup: Option<String>,
    /// Restore data as JSON.
    pub detail: Option<String>,
}

/// A set of items disabled together.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Batch {
    pub done_at: String,
    pub entries: Vec<ActionEntry>,
}

/// Reads the manifest; a missing file is an empty manifest.
pub fn load(path: &Path) -> Result<Vec<Batch>, CleanerError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(serde_json::from_str(&text)
            .map_err(|error| CleanerError::Report(format!("manifiesto corrupto: {error}")))?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// True when there is at least one batch, for enabling GUI buttons.
pub fn has_pending(path: &Path) -> bool {
    load(path).is_ok_and(|batches| !batches.is_empty())
}

/// Appends a batch to the manifest.
pub fn append(path: &Path, batch: &Batch) -> Result<(), CleanerError> {
    let mut batches = load(path)?;
    batches.push(batch.clone());
    save(path, &batches)
}

/// Removes the last batch (after a successful restore).
pub fn drop_last(path: &Path) -> Result<(), CleanerError> {
    let mut batches = load(path)?;
    batches.pop();
    save(path, &batches)
}

fn save(path: &Path, batches: &[Batch]) -> Result<(), CleanerError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(batches).map_err(|error| {
        CleanerError::Report(format!("no se pudo serializar el manifiesto: {error}"))
    })?;
    fs::write(path, text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: ActionKind, target: &str) -> ActionEntry {
        ActionEntry {
            kind,
            target: target.into(),
            backup: None,
            detail: None,
        }
    }

    #[test]
    fn missing_file_is_an_empty_manifest() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("system-actions.json");
        assert!(load(&path).unwrap().is_empty());
    }

    #[test]
    fn batches_round_trip_and_pop_in_order() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("system-actions.json");
        append(
            &path,
            &Batch {
                done_at: "2026-12-05T10:00:00+01:00".into(),
                entries: vec![entry(ActionKind::RunValue, r"HKCU\...\Run\App")],
            },
        )
        .unwrap();
        append(
            &path,
            &Batch {
                done_at: "2026-12-05T11:00:00+01:00".into(),
                entries: vec![
                    entry(ActionKind::Service, r"HKLM\...\Services\svc"),
                    entry(ActionKind::Task, r"C:\Windows\System32\Tasks\T"),
                ],
            },
        )
        .unwrap();

        let batches = load(&path).unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].entries.len(), 2);
        assert_eq!(batches[1].entries[0].kind, ActionKind::Service);

        drop_last(&path).unwrap();
        let batches = load(&path).unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].entries[0].kind, ActionKind::RunValue);
    }

    #[test]
    fn corrupt_manifest_is_an_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("system-actions.json");
        std::fs::write(&path, "{ no soy json").unwrap();
        assert!(load(&path).is_err());
    }
}

#[test]
fn pending_reflects_the_manifest_content() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("system-actions.json");
    assert!(!has_pending(&path));
    let batch = Batch {
        done_at: "2026-12-07T10:00:00+01:00".into(),
        entries: vec![ActionEntry {
            kind: ActionKind::RunValue,
            target: r"HKCU\...\Run\App".into(),
            backup: None,
            detail: None,
        }],
    };
    append(&path, &batch).unwrap();
    assert!(has_pending(&path));
}
