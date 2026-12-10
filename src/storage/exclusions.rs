use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::engine::advice::Exclusions;

/// Apps the user asked the recommendations to ignore.
/// It takes priority over any rule.
#[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
pub struct ExclusionFile {
    pub schema_version: u32,
    pub apps: Vec<String>,
    pub exes: Vec<String>,
}

/// Exclusions file under %APPDATA%/rusty-cleaner.
pub fn default_path() -> Result<PathBuf, crate::error::CleanerError> {
    match std::env::var("APPDATA") {
        Ok(appdata) if !appdata.is_empty() => Ok(PathBuf::from(appdata)
            .join("rusty-cleaner")
            .join("exclusions.json")),
        _ => Err(crate::error::CleanerError::Config(
            "variable de entorno APPDATA no disponible".into(),
        )),
    }
}

/// Loads the exclusions; a missing or broken file means "no exclusions".
pub fn load_from(path: &Path) -> Exclusions {
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<ExclusionFile>(&text) {
            Ok(file) if file.schema_version == 1 => Exclusions {
                apps: file.apps,
                exes: file.exes,
            },
            _ => {
                eprintln!("aviso: exclusions.json no es válido; se ignora");
                Exclusions::default()
            }
        },
        Err(_) => Exclusions::default(),
    }
}

/// Adds one entry to the exclusions: a path (contains a separator) goes
/// to `exes`, a bare process name goes to `apps`. Dedup is case-insensitive.
pub fn add_entry(exclusions: &mut Exclusions, entry: &str) {
    let entry = entry.trim();
    if entry.is_empty() {
        return;
    }
    if entry.contains('\\') || entry.contains('/') {
        if !exclusions
            .exes
            .iter()
            .any(|path| path.eq_ignore_ascii_case(entry))
        {
            exclusions.exes.push(String::from(entry));
        }
    } else if !exclusions
        .apps
        .iter()
        .any(|app| app.eq_ignore_ascii_case(entry))
    {
        exclusions.apps.push(String::from(entry));
    }
}

/// Removes one entry, matching either list case-insensitively.
pub fn remove_entry(exclusions: &mut Exclusions, entry: &str) {
    let entry = entry.trim();
    exclusions
        .apps
        .retain(|app| !app.eq_ignore_ascii_case(entry));
    exclusions
        .exes
        .retain(|path| !path.eq_ignore_ascii_case(entry));
}

/// Saves the exclusions with the current schema.
pub fn save_to(path: &Path, exclusions: &Exclusions) -> Result<(), crate::error::CleanerError> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let file = ExclusionFile {
        schema_version: 1,
        apps: exclusions.apps.clone(),
        exes: exclusions.exes.clone(),
    };
    let text = serde_json::to_string_pretty(&file)
        .map_err(|e| crate::error::CleanerError::Config(e.to_string()))?;
    fs::write(path, text).map_err(|e| crate::error::CleanerError::Config(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_keeps_apps_and_exes() {
        let dir = std::env::temp_dir().join("rusty-cleaner-exclusions-test");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("exclusions.json");
        let mut exclusions = Exclusions::default();
        exclusions.apps.push(String::from("somejob.exe"));
        exclusions.exes.push(String::from("C:\\tools\\somejob.exe"));
        save_to(&path, &exclusions).unwrap();
        let loaded = load_from(&path);
        assert_eq!(loaded, exclusions);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn missing_file_means_no_exclusions() {
        let loaded = load_from(Path::new("C:/no-such-file-abc123.json"));
        assert!(loaded.apps.is_empty());
    }

    #[test]
    fn add_entry_classifies_paths_and_names() {
        let mut exclusions = Exclusions::default();
        add_entry(&mut exclusions, "somejob.exe");
        add_entry(&mut exclusions, "C:\\tools\\other.exe");
        assert_eq!(exclusions.apps, vec!["somejob.exe"]);
        assert_eq!(exclusions.exes, vec!["C:\\tools\\other.exe"]);
    }

    #[test]
    fn add_entry_dedups_case_insensitively_and_skips_blank() {
        let mut exclusions = Exclusions::default();
        add_entry(&mut exclusions, "SomeJob.exe");
        add_entry(&mut exclusions, "  somejob.exe  ");
        add_entry(&mut exclusions, "   ");
        assert_eq!(exclusions.apps, vec!["SomeJob.exe"]);
        assert!(exclusions.exes.is_empty());
    }

    #[test]
    fn remove_entry_matches_either_list_without_case() {
        let mut exclusions = Exclusions::default();
        add_entry(&mut exclusions, "somejob.exe");
        add_entry(&mut exclusions, "C:\\tools\\other.exe");
        remove_entry(&mut exclusions, "SOMEJOB.EXE");
        remove_entry(&mut exclusions, "c:\\TOOLS\\other.exe");
        assert!(exclusions.apps.is_empty());
        assert!(exclusions.exes.is_empty());
    }
}
