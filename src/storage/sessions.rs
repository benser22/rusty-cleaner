//! Session manifests on disk: `%LOCALAPPDATA%\rusty-cleaner\sessions\<id>.json`
//! (plan sections 6.6 and 8.7). Local-only state: it never travels with the
//! roaming profile. A corrupt or future-schema file is preserved and never
//! applied.

use std::fs;
use std::path::{Path, PathBuf};

use crate::domain::session::{SessionChange, SessionManifest, SCHEMA_VERSION};
use crate::ports::fs::replace_atomic;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("manifiesto corrupto: {0}")]
    Corrupt(String),
    #[error("versión de manifiesto no soportada: {0}")]
    UnsupportedSchema(u32),
    #[error("{0}")]
    Invalid(String),
}

/// Directory of the session manifests. `LOCALAPPDATA` first: this state
/// belongs to the machine, not to the roaming profile.
pub fn default_dir() -> Result<PathBuf, crate::error::CleanerError> {
    ["LOCALAPPDATA", "APPDATA"]
        .iter()
        .find_map(|key| {
            std::env::var(key)
                .ok()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
        .map(|base| base.join("rusty-cleaner").join("sessions"))
        .ok_or_else(|| {
            crate::error::CleanerError::Config(
                "ni LOCALAPPDATA ni APPDATA están disponibles".into(),
            )
        })
}

/// Session id: timestamp plus a short suffix, unique enough for one machine.
pub fn new_session_id() -> String {
    let now = chrono::Local::now();
    let suffix = now.timestamp_subsec_nanos() & 0xffff;
    format!("{}-{suffix:04x}", now.format("%Y%m%d-%H%M%S"))
}

/// Writes the manifest atomically and returns its path.
pub fn save(dir: &Path, manifest: &SessionManifest) -> Result<PathBuf, SessionError> {
    manifest
        .validate()
        .map_err(|reason| SessionError::Invalid(reason.to_owned()))?;
    let path = dir.join(format!("{}.json", manifest.session_id));
    let text = serde_json::to_string_pretty(manifest)
        .map_err(|error| SessionError::Corrupt(error.to_string()))?;
    replace_atomic(&path, &text)?;
    Ok(path)
}

/// Loads one manifest; a missing file is an I/O error, not an empty value.
pub fn load(path: &Path) -> Result<SessionManifest, SessionError> {
    let text = fs::read_to_string(path)?;
    let manifest: SessionManifest =
        serde_json::from_str(&text).map_err(|error| SessionError::Corrupt(error.to_string()))?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(SessionError::UnsupportedSchema(manifest.schema_version));
    }
    manifest
        .validate()
        .map_err(|reason| SessionError::Invalid(reason.to_owned()))?;
    Ok(manifest)
}

/// Manifest files, oldest first by file name (the id starts with the time).
pub fn list(dir: &Path) -> Result<Vec<PathBuf>, SessionError> {
    let mut files = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Newest manifests that store an adjustment for that PID, newest first.
/// Corrupt files are skipped with a warning, never deleted and never applied.
pub fn for_pid(dir: &Path, pid: u32) -> Result<Vec<(PathBuf, SessionManifest)>, SessionError> {
    let mut found = Vec::new();
    for path in list(dir)?.into_iter().rev() {
        match load(&path) {
            Ok(manifest) if manifest.has_pid(pid) => found.push((path, manifest)),
            Ok(_) => {}
            Err(error) => eprintln!("aviso: se conserva {} sin aplicar: {error}", path.display()),
        }
    }
    Ok(found)
}

/// Newest manifests that store a power-plan change, newest first.
/// Corrupt files are skipped with a warning, never deleted and never applied.
pub fn for_power_plan(dir: &Path) -> Result<Vec<(PathBuf, SessionManifest)>, SessionError> {
    let mut found = Vec::new();
    for path in list(dir)?.into_iter().rev() {
        match load(&path) {
            Ok(manifest) if manifest.has_power_plan() => found.push((path, manifest)),
            Ok(_) => {}
            Err(error) => eprintln!("aviso: se conserva {} sin aplicar: {error}", path.display()),
        }
    }
    Ok(found)
}

/// Every readable manifest, oldest first. Used by the read-only session
/// panel; a corrupt file is skipped with a warning and left untouched.
pub fn load_all(dir: &Path) -> Vec<(PathBuf, SessionManifest)> {
    list(dir)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|path| match load(&path) {
            Ok(manifest) => Some((path, manifest)),
            Err(error) => {
                eprintln!("aviso: no se pudo leer {}: {error}", path.display());
                None
            }
        })
        .collect()
}

/// Every manifest still on disk, oldest first: the pending sessions the
/// next startup must report (plan section 6.6). A run interrupted before
/// restoring leaves its manifest here; nothing is applied silently.
pub fn pending(dir: &Path) -> Vec<SessionManifest> {
    load_all(dir)
        .into_iter()
        .map(|(_path, manifest)| manifest)
        .collect()
}

/// One pending manifest by session id, with its path. Corrupt files are
/// skipped with a warning and left untouched, like everywhere else.
pub fn find_by_id(dir: &Path, id: &str) -> Option<(PathBuf, SessionManifest)> {
    load_all(dir)
        .into_iter()
        .find(|(_path, manifest)| manifest.session_id == id)
}

/// Removes a manifest once every change was restored or expired. A failed
/// restoration keeps it for the next attempt.
pub fn remove(path: &Path) -> Result<(), SessionError> {
    fs::remove_file(path)?;
    Ok(())
}

/// Drops the power-plan changes once they were restored at exit (plan
/// section 6.6). The file keeps whatever else is stored; it leaves disk
/// when nothing remains. A failed restore never calls this, so the
/// manifest stays for the next attempt.
pub fn drop_power_changes(
    dir: &Path,
    path: &Path,
    manifest: &SessionManifest,
) -> Result<(), SessionError> {
    let mut remaining = manifest.clone();
    remaining
        .changes
        .retain(|change| !matches!(change, SessionChange::PowerPlan(_)));
    if remaining.changes.is_empty() {
        remove(path)
    } else {
        save(dir, &remaining).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::session::{
        OnAppExit, ProcessAdjust, SessionChange, ThrottlingState, BELOW_NORMAL_PRIORITY_CLASS,
    };

    fn manifest(id: &str, pid: u32) -> SessionManifest {
        SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: id.into(),
            preset: "custom".into(),
            started_at: "2026-12-09T10:14:03-03:00".into(),
            expires_at: None,
            changes: vec![SessionChange::EfficiencyMode(ProcessAdjust {
                pid,
                name: "chrome.exe".into(),
                exe: r"C:\Program Files\chrome.exe".into(),
                start_time: 134_409_475_230_000_000,
                previous_priority: 32,
                applied_priority: BELOW_NORMAL_PRIORITY_CLASS,
                previous_throttling: ThrottlingState {
                    control: 0,
                    state: 0,
                },
                applied_throttling: ThrottlingState {
                    control: 1,
                    state: 1,
                },
                on_app_exit: OnAppExit::ExpiresWithProcess,
            })],
        }
    }

    #[test]
    fn save_load_round_trip_and_list_sorted() {
        let tmp = tempfile::TempDir::new().unwrap();
        let first = manifest("20261209-101403-aaaa", 10);
        let second = manifest("20261209-101500-bbbb", 20);
        save(tmp.path(), &first).unwrap();
        save(tmp.path(), &second).unwrap();

        assert_eq!(
            load(&tmp.path().join(first.session_id.clone() + ".json")).unwrap(),
            first
        );
        let files = list(tmp.path()).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files[0].ends_with(format!("{}.json", first.session_id)));
    }

    #[test]
    fn for_pid_returns_newest_first_and_skips_other_pids() {
        let tmp = tempfile::TempDir::new().unwrap();
        save(tmp.path(), &manifest("20261209-101403-aaaa", 10)).unwrap();
        save(tmp.path(), &manifest("20261209-101500-bbbb", 10)).unwrap();
        save(tmp.path(), &manifest("20261209-101600-cccc", 20)).unwrap();

        let found = for_pid(tmp.path(), 10).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].1.session_id, "20261209-101500-bbbb");
        assert!(for_pid(tmp.path(), 20).unwrap().len() == 1);
        assert!(for_pid(tmp.path(), 30).unwrap().is_empty());
    }

    #[test]
    fn a_corrupt_file_is_preserved_and_skipped() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("20261209-101403-aaaa.json");
        fs::write(&path, "{ no soy json").unwrap();
        save(tmp.path(), &manifest("20261209-101500-bbbb", 10)).unwrap();

        assert!(load(&path).is_err());
        let found = for_pid(tmp.path(), 10).unwrap();
        assert_eq!(found.len(), 1);
        assert!(path.exists());
    }

    #[test]
    fn a_future_schema_is_not_loaded() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut future = manifest("20261209-101403-aaaa", 10);
        future.schema_version = 2;
        let path = tmp.path().join(format!("{}.json", future.session_id));
        fs::write(&path, serde_json::to_string(&future).unwrap()).unwrap();
        assert!(matches!(
            load(&path),
            Err(SessionError::UnsupportedSchema(2))
        ));
    }

    #[test]
    fn a_missing_directory_lists_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(list(&tmp.path().join("sessions")).unwrap().is_empty());
        assert!(for_pid(&tmp.path().join("sessions"), 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn remove_deletes_only_that_manifest() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = save(tmp.path(), &manifest("20261209-101403-aaaa", 10)).unwrap();
        remove(&path).unwrap();
        assert!(!path.exists());
        assert!(list(tmp.path()).unwrap().is_empty());
    }

    #[test]
    fn for_power_plan_returns_only_power_manifests_newest_first() {
        use crate::domain::session::{OnAppExit, PowerPlanAdjust};
        let tmp = tempfile::TempDir::new().unwrap();
        let mut power = manifest("20261209-101403-aaaa", 10);
        power.changes = vec![SessionChange::PowerPlan(PowerPlanAdjust {
            previous: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
            applied: "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".into(),
            on_app_exit: OnAppExit::Restore,
        })];
        save(tmp.path(), &power).unwrap();
        save(tmp.path(), &manifest("20261209-101500-bbbb", 20)).unwrap();
        fs::write(tmp.path().join("20261209-101600-cccc.json"), "{ roto").unwrap();

        let found = for_power_plan(tmp.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.session_id, "20261209-101403-aaaa");
    }

    #[test]
    fn drop_power_changes_keeps_the_process_entries_and_removes_only_power_manifests() {
        use crate::domain::session::{OnAppExit, PowerPlanAdjust};
        let tmp = tempfile::TempDir::new().unwrap();

        let mut mixed = manifest("20261209-101403-aaaa", 10);
        mixed
            .changes
            .push(SessionChange::PowerPlan(PowerPlanAdjust {
                previous: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
                applied: "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".into(),
                on_app_exit: OnAppExit::Restore,
            }));
        let mut power_only = manifest("20261209-101500-bbbb", 20);
        power_only.changes = vec![SessionChange::PowerPlan(PowerPlanAdjust {
            previous: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
            applied: "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".into(),
            on_app_exit: OnAppExit::Restore,
        })];

        let mixed_path = save(tmp.path(), &mixed).unwrap();
        let power_path = save(tmp.path(), &power_only).unwrap();

        drop_power_changes(tmp.path(), &mixed_path, &mixed).unwrap();
        let kept = load(&mixed_path).unwrap();
        assert_eq!(kept.changes.len(), 1);
        assert!(matches!(kept.changes[0], SessionChange::EfficiencyMode(_)));

        drop_power_changes(tmp.path(), &power_path, &power_only).unwrap();
        assert!(!power_path.exists());
        assert!(mixed_path.exists());
    }

    #[test]
    fn a_manifest_left_by_an_abrupt_close_is_pending_on_the_next_start() {
        let tmp = tempfile::TempDir::new().unwrap();
        save(tmp.path(), &manifest("20261209-101403-aaaa", 10)).unwrap();
        // Simulation: the run ends without restoring or removing anything.
        fs::write(tmp.path().join("20261209-101500-bbbb.json"), "{ roto").unwrap();

        let pending = pending(tmp.path());
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].session_id, "20261209-101403-aaaa");
        assert!(tmp.path().join("20261209-101500-bbbb.json").exists());
    }

    #[test]
    fn find_by_id_returns_the_matching_pending_manifest() {
        let tmp = tempfile::TempDir::new().unwrap();
        save(tmp.path(), &manifest("20261209-101403-aaaa", 10)).unwrap();
        fs::write(tmp.path().join("20261209-101500-bbbb.json"), "{ roto").unwrap();

        let found = find_by_id(tmp.path(), "20261209-101403-aaaa").unwrap();
        assert_eq!(found.1.session_id, "20261209-101403-aaaa");
        assert!(found.0.ends_with("20261209-101403-aaaa.json"));
        assert!(find_by_id(tmp.path(), "no-existe").is_none());
    }

    #[test]
    fn load_all_returns_readable_manifests_oldest_first() {
        let tmp = tempfile::TempDir::new().unwrap();
        save(tmp.path(), &manifest("20261209-101500-bbbb", 20)).unwrap();
        save(tmp.path(), &manifest("20261209-101403-aaaa", 10)).unwrap();
        fs::write(tmp.path().join("20261209-101600-cccc.json"), "{ roto").unwrap();

        let all = load_all(tmp.path());
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].1.session_id, "20261209-101403-aaaa");
        assert_eq!(all[1].1.session_id, "20261209-101500-bbbb");
        assert!(tmp.path().join("20261209-101600-cccc.json").exists());
    }
}
