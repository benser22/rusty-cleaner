//! Manifest of the cleanings: what was moved to the Recycle Bin and
//! from which report, so «Restaurar última limpieza» can undo the
//! last batch exactly.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CleanerError;

/// Path of the cleaning manifest, next to the other state files.
pub fn default_path() -> Result<PathBuf, CleanerError> {
    match std::env::var("APPDATA") {
        Ok(appdata) if !appdata.is_empty() => Ok(PathBuf::from(appdata)
            .join("rusty-cleaner")
            .join("clean-manifest.json")),
        _ => Err(CleanerError::Config(
            "variable de entorno APPDATA no disponible".into(),
        )),
    }
}

/// One cleaning batch: every item that reached the Recycle Bin.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Batch {
    pub done_at: String,
    /// Report the clean was based on, for the record.
    pub from: String,
    /// Original paths, in movement order.
    pub moved: Vec<String>,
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

/// Appends one batch.
pub fn append(path: &Path, batch: &Batch) -> Result<(), CleanerError> {
    let mut batches = load(path)?;
    batches.push(batch.clone());
    save(path, &batches)
}

/// Removes the last batch, after a fully successful restore.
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

    fn batch(moved: &[&str]) -> Batch {
        Batch {
            done_at: "2026-12-07T10:00:00+01:00".into(),
            from: "informe.json".into(),
            moved: moved.iter().map(|s| (*s).into()).collect(),
        }
    }

    #[test]
    fn missing_file_is_empty() {
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(load(&tmp.path().join("clean-manifest.json"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn batches_round_trip_and_drop_in_order() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("clean-manifest.json");
        append(&path, &batch(&[r"C:\a.txt"])).unwrap();
        append(&path, &batch(&[r"C:\b.txt", r"C:\c"])).unwrap();

        let batches = load(&path).unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].moved, vec![r"C:\b.txt", r"C:\c"]);

        drop_last(&path).unwrap();
        assert_eq!(load(&path).unwrap().len(), 1);
    }

    #[test]
    fn corrupt_manifest_is_an_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("clean-manifest.json");
        fs::write(&path, "no soy json").unwrap();
        assert!(load(&path).is_err());
    }
}
