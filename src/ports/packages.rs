//! Read-only inventory of apps installed by package managers.
//!
//! Scoop, Chocolatey and WinGet keep their apps in predictable folders. Their
//! names are extra evidence: an app data folder that matches one of them is
//! not a leftover. Missing folders degrade to silence; read errors warn.
//! Each record also carries its manager's uninstall command, so the Apps
//! tab can launch the official uninstaller for packaged apps.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::domain::app::{AppRecord, AppSource};

/// Apps installed by Scoop, Chocolatey or WinGet.
pub fn installed_apps(
    vars: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Vec<AppRecord> {
    let mut records = Vec::new();
    if let Some(root) = scoop_root(vars) {
        read_dirs(&root.join("apps"), &mut records, warnings, |name| {
            format!("scoop uninstall {name}")
        });
    }
    if let Some(root) = chocolatey_root(vars) {
        read_dirs(&root.join("lib"), &mut records, warnings, |name| {
            format!("choco uninstall {name} -y")
        });
    }
    if let Some(local) = vars.get("LOCALAPPDATA") {
        read_links(
            &PathBuf::from(local)
                .join("Microsoft")
                .join("WinGet")
                .join("Links"),
            &mut records,
            warnings,
        );
    }
    records
}

fn scoop_root(vars: &BTreeMap<String, String>) -> Option<PathBuf> {
    vars.get("SCOOP").map(PathBuf::from).or_else(|| {
        vars.get("USERPROFILE")
            .map(|path| PathBuf::from(path).join("scoop"))
    })
}

fn chocolatey_root(vars: &BTreeMap<String, String>) -> Option<PathBuf> {
    vars.get("ChocolateyInstall")
        .map(PathBuf::from)
        .or_else(|| {
            vars.get("PROGRAMDATA")
                .map(|path| PathBuf::from(path).join("chocolatey"))
        })
}

/// One subdirectory per installed package; `uninstall_for` builds
/// the manager's own uninstall command from the folder name.
fn read_dirs(
    root: &Path,
    records: &mut Vec<AppRecord>,
    warnings: &mut Vec<String>,
    uninstall_for: impl Fn(&str) -> String,
) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            warnings.push(format!("{}: {e}", root.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        records.push(AppRecord {
            name: name.to_string(),
            version: None,
            install_location: Some(path.clone()),
            executable: None,
            source: AppSource::Package,
            // The folder name is the package id; the manager's own
            // uninstaller runs in a visible console.
            uninstall: Some(uninstall_for(name)),
        });
    }
}

/// One executable shim per WinGet app.
fn read_links(root: &Path, records: &mut Vec<AppRecord>, warnings: &mut Vec<String>) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            warnings.push(format!("{}: {e}", root.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        {
            continue;
        }
        let Some(name) = path
            .file_stem()
            .and_then(|name| name.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        records.push(AppRecord {
            name: name.clone(),
            version: None,
            install_location: None,
            executable: Some(path),
            source: AppSource::Package,
            // The shim name usually matches the package name;
            // winget resolves it interactively.
            uninstall: Some(format!("winget uninstall {name}")),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fixture() -> (TempDir, BTreeMap<String, String>) {
        let tmp = TempDir::new().unwrap();
        let mut vars = BTreeMap::new();
        for (key, dir) in [
            ("USERPROFILE", "Perfil"),
            ("LOCALAPPDATA", "Local"),
            ("PROGRAMDATA", "PD"),
        ] {
            let path = tmp.path().join(dir);
            fs::create_dir_all(&path).unwrap();
            vars.insert(key.to_string(), path.display().to_string());
        }
        (tmp, vars)
    }

    #[test]
    fn scoop_apps_are_listed_by_folder_name() {
        let (tmp, vars) = fixture();
        let app = tmp.path().join("Perfil/scoop/apps/neovim/current");
        fs::create_dir_all(&app).unwrap();

        let mut warnings = Vec::new();
        let records = installed_apps(&vars, &mut warnings);

        assert!(warnings.is_empty(), "{warnings:?}");
        let record = records
            .iter()
            .find(|record| record.name == "neovim")
            .unwrap();
        assert_eq!(record.source, AppSource::Package);
        assert_eq!(
            record.install_location,
            Some(tmp.path().join("Perfil/scoop/apps/neovim"))
        );
    }

    #[test]
    fn chocolatey_packages_are_listed() {
        let (tmp, vars) = fixture();
        fs::create_dir_all(tmp.path().join("PD/chocolatey/lib/googlechrome")).unwrap();

        let records = installed_apps(&vars, &mut Vec::new());

        assert!(records.iter().any(|record| record.name == "googlechrome"));
    }

    #[test]
    fn winget_links_are_evidence_by_executable() {
        let (tmp, vars) = fixture();
        let link = tmp.path().join("Local/Microsoft/WinGet/Links/git.exe");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        fs::write(&link, b"x").unwrap();

        let records = installed_apps(&vars, &mut Vec::new());

        let record = records.iter().find(|record| record.name == "git").unwrap();
        assert_eq!(record.executable.as_deref(), Some(link.as_path()));
    }

    #[test]
    fn missing_roots_are_silent() {
        let (tmp, vars) = fixture();
        let _ = tmp;

        let mut warnings = Vec::new();
        let records = installed_apps(&vars, &mut warnings);

        assert!(records.is_empty());
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}
