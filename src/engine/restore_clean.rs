//! «Restaurar última limpieza»: maps the cleaning manifest's moved
//! paths to their Recycle Bin items and moves them back. Read-only
//! matching plus the restore itself; nothing is deleted beyond the
//! `$I` metadata of successfully restored items.

use std::path::{Path, PathBuf};

use crate::ports::recycle::{self, RecycleEntry};
use crate::storage::clean_manifest;

/// Result of restoring one item, for the caller to show.
pub struct RestoreOutcome {
    pub target: String,
    pub error: Option<String>,
}

/// Restores the last cleaning batch, best effort. The manifest keeps
/// the batch when anything fails, so nothing is lost.
pub fn restore_last(manifest_path: &Path) -> Result<Vec<RestoreOutcome>, String> {
    let batches = clean_manifest::load(manifest_path)
        .map_err(|error| format!("no se pudo leer el manifiesto: {error}"))?;
    let Some(last) = batches.last() else {
        return Err("no hay limpiezas que restaurar".into());
    };

    let mut warnings = Vec::new();
    let bin = recycle::entries(&mut warnings);
    let mut outcomes = Vec::new();
    for target in last.moved.iter().rev() {
        match find_entry(&bin, target) {
            Some(entry) => match recycle::restore_entry(&entry) {
                Ok(()) => outcomes.push(RestoreOutcome {
                    target: target.clone(),
                    error: None,
                }),
                Err(error) => outcomes.push(RestoreOutcome {
                    target: target.clone(),
                    error: Some(error.to_string()),
                }),
            },
            None => outcomes.push(RestoreOutcome {
                target: target.clone(),
                error: Some(
                    "no está en la Papelera de reciclaje (ya se vació o se restauró a mano)".into(),
                ),
            }),
        }
    }

    let restored_any = outcomes.iter().any(|outcome| outcome.error.is_none());
    if outcomes.iter().all(|outcome| outcome.error.is_none()) {
        clean_manifest::drop_last(manifest_path)
            .map_err(|error| format!("no se pudo actualizar el manifiesto: {error}"))?;
    }
    if restored_any {
        crate::ports::shell_notify::notify_all_views_refreshed();
        crate::ports::shell_notify::notify_bin_icon_changed();
    }
    Ok(outcomes)
}

/// Finds the Recycle Bin entry whose recorded original path matches
/// the manifest target, ignoring the `\\?\` prefix Windows adds.
fn find_entry(entries: &[RecycleEntry], target: &str) -> Option<RecycleEntry> {
    let wanted = normalize(target);
    entries
        .iter()
        .find(|entry| normalize(&entry.original) == wanted)
        .cloned()
}

fn normalize(path: &str) -> String {
    PathBuf::from(path.trim_start_matches(r"\\?\"))
        .to_string_lossy()
        .to_lowercase()
}

/// Records a finished clean as one manifest batch.
pub fn record(from: &str, moved_paths: &[String]) {
    let Some(path) = clean_manifest::default_path().ok() else {
        return;
    };
    let batch = clean_manifest::Batch {
        done_at: chrono::Local::now().to_rfc3339(),
        from: from.to_string(),
        moved: moved_paths.to_vec(),
    };
    if let Err(error) = clean_manifest::append(&path, &batch) {
        eprintln!("aviso: no se pudo registrar la limpieza: {error}");
    }
}

/// Number of items of the last batch that are still in the Recycle
/// Bin and therefore restorable. A batch whose items are gone (the
/// bin was emptied, or items were restored by hand) must not enable
/// the restore button: the action would only report failures.
pub fn restorable_in_last() -> usize {
    let Some(path) = clean_manifest::default_path().ok() else {
        return 0;
    };
    let Ok(batches) = clean_manifest::load(&path) else {
        return 0;
    };
    let Some(last) = batches.last() else {
        return 0;
    };
    let mut warnings = Vec::new();
    let bin = recycle::entries(&mut warnings);
    restorable_count(&last.moved, &bin)
}

/// Pure part of `restorable_in_last`, testable without a real bin.
fn restorable_count(targets: &[String], bin: &[RecycleEntry]) -> usize {
    targets
        .iter()
        .filter(|target| find_entry(bin, target).is_some())
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(original: &str) -> RecycleEntry {
        RecycleEntry {
            i_file: PathBuf::from(r"C:\$Recycle.Bin\sid\$IAAAA11"),
            r_file: PathBuf::from(r"C:\$Recycle.Bin\sid\$RAAAA11"),
            original: original.into(),
            size_bytes: 0,
        }
    }

    #[test]
    fn restorable_count_needs_bin_matches() {
        let bin = [entry(r"C:\a.txt"), entry(r"C:\b.txt")];
        let targets: Vec<String> = vec![r"C:\a.txt".into(), r"C:\gone".into(), r"C:\B.TXT".into()];
        assert_eq!(restorable_count(&targets, &bin), 2);
    }

    #[test]
    fn paths_match_ignoring_prefix_and_case() {
        assert!(find_entry(
            &[entry(r"\\?\C:\Users\Benja\AppData\Local\Temp\x.txt")],
            r"c:\users\benja\appdata\local\temp\X.TXT"
        )
        .is_some());
    }

    #[test]
    fn unknown_paths_do_not_match() {
        assert!(find_entry(&[entry(r"C:\a.txt")], r"C:\b.txt").is_none());
    }
}
