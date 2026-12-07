//! Read-only process inventory used as live evidence of installed apps.
//!
//! Windows system executables are ignored: they are not apps the user
//! installed, and listing them would bury the real results.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sysinfo::System;

use crate::domain::app::{AppRecord, AppSource};

/// Apps with a process running right now.
pub fn running_apps(vars: &BTreeMap<String, String>, warnings: &mut Vec<String>) -> Vec<AppRecord> {
    let system = match System::new_all() {
        Ok(system) => system,
        Err(error) => {
            warnings.push(format!("no se pudo leer la lista de procesos: {error}"));
            return Vec::new();
        }
    };
    let windows_dirs: Vec<&str> = ["WINDIR", "SYSTEMROOT"]
        .iter()
        .filter_map(|key| vars.get(*key))
        .map(String::as_str)
        .collect();

    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for process in system.processes().values() {
        let Some(executable) = process.exe() else {
            continue;
        };
        if executable.as_os_str().is_empty() || under_any(executable, &windows_dirs) {
            continue;
        }
        let key = executable.to_string_lossy().to_lowercase();
        if !seen.insert(key) {
            continue;
        }
        let name = executable
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string())
            .filter(|name| !name.is_empty());
        let Some(name) = name else {
            continue;
        };
        records.push(AppRecord {
            name,
            version: None,
            install_location: None,
            executable: Some(executable.to_path_buf()),
            source: AppSource::Process,
            uninstall: None,
        });
    }
    records
}

fn under_any(path: &Path, roots: &[&str]) -> bool {
    let path = path.to_string_lossy().replace('/', "\\").to_lowercase();
    roots.iter().any(|root| {
        let root = root
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        !root.is_empty()
            && (path == root
                || (path.starts_with(&root) && path.as_bytes().get(root.len()) == Some(&b'\\')))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_are_inside_the_windows_root() {
        assert!(under_any(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            &[r"C:\Windows"]
        ));
        assert!(under_any(
            Path::new(r"C:\Windows\explorer.exe"),
            &[r"C:\Windows"]
        ));
    }

    #[test]
    fn app_paths_are_not_inside_the_windows_root() {
        assert!(!under_any(
            Path::new(r"C:\Program Files\App\app.exe"),
            &[r"C:\Windows"]
        ));
        assert!(!under_any(
            Path::new(r"C:\WindowsApps\App\app.exe"),
            &[r"C:\Windows"]
        ));
    }
}
