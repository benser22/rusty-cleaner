//! Installed-app inventory.
//!
//! Registry entries are the primary source. Shortcuts and processes are
//! evidence: they attach to an app by executable name or install path, and
//! only create a new entry when nothing matches. Built once per scan.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::Serialize;

use crate::domain::app::{normalize_name, AppRecord, AppSource, InstalledApp};
use crate::domain::rule;
use crate::engine::safety;
use crate::engine::shortcut;

/// Result of reading the sources, with non-fatal problems.
#[derive(Serialize, Clone, Debug, Default)]
pub struct Inventory {
    pub apps: Vec<InstalledApp>,
    pub warnings: Vec<String>,
}

impl Inventory {
    /// Merges every source into one app list. Pure: no I/O.
    pub fn build(records: Vec<AppRecord>) -> Self {
        let mut apps: Vec<InstalledApp> = Vec::new();

        // Registry is the identity of an app. Read all of it first: App Paths
        // may arrive before the uninstall key of the same app.
        for record in records
            .iter()
            .filter(|record| record.source == AppSource::Registry)
        {
            let Some(index) = find_by_name(&apps, &record.name) else {
                push_new(&mut apps, record.clone());
                continue;
            };
            merge_record(&mut apps[index], record.clone());
        }

        // App Paths can extend a registry entry, by name, executable or path.
        for record in records
            .iter()
            .filter(|record| record.source == AppSource::AppPath)
        {
            let index =
                find_by_name(&apps, &record.name).or_else(|| find_evidence_target(&apps, record));
            let Some(index) = index else {
                push_new(&mut apps, record.clone());
                continue;
            };
            merge_record(&mut apps[index], record.clone());
        }

        // Shortcuts, processes and package sources add evidence; they create
        // an entry only when nothing else matches.
        for record in records.iter().filter(|record| {
            matches!(
                record.source,
                AppSource::Shortcut | AppSource::Process | AppSource::Package | AppSource::Store
            )
        }) {
            let Some(index) = find_evidence_target(&apps, record) else {
                push_new(&mut apps, record.clone());
                continue;
            };
            merge_record(&mut apps[index], record.clone());
        }

        apps.retain(|app| !app.normalized.is_empty());
        apps.sort_by(|left, right| {
            left.normalized
                .cmp(&right.normalized)
                .then_with(|| left.name.cmp(&right.name))
        });
        Self {
            apps,
            warnings: Vec::new(),
        }
    }

    /// True if a name or a path belongs to an installed app. Used later by
    /// discovery to separate leftovers from live apps.
    pub fn is_installed(&self, needle: &str) -> bool {
        self.locate(needle).is_some()
    }

    /// True on an exact or compact-equal name only. Used for weak hints
    /// like a child folder name, where a loose match would hide leftovers.
    pub fn is_installed_exact(&self, needle: &str) -> bool {
        let normalized = normalize_name(needle);
        !normalized.is_empty()
            && self.apps.iter().any(|app| {
                app.normalized == normalized || compact(&app.normalized) == compact(&normalized)
            })
    }

    /// True if the app matching this name (or path) has a running process.
    pub fn is_running(&self, needle: &str) -> bool {
        self.locate(needle)
            .is_some_and(|index| self.apps[index].running)
    }

    /// True when an installed app name appears inside an installer file
    /// stem: `firefox installer` belongs to `Mozilla Firefox`. Any app
    /// word of four letters or more that appears in the stem counts;
    /// short words would match too many installers.
    pub fn matches_installer(&self, stem: &str) -> bool {
        let normalized = normalize_name(stem);
        if normalized.is_empty() {
            return false;
        }
        let compact_stem = compact(&normalized);
        let stem_tokens: Vec<&str> = normalized.split(' ').collect();
        self.apps.iter().any(|app| {
            if app.normalized.len() >= 4 && compact_stem.contains(&compact(&app.normalized)) {
                return true;
            }
            app.normalized
                .split(' ')
                .any(|token| token.len() >= 4 && stem_tokens.contains(&token))
        })
    }

    /// Index of the app matching a name or a path, if any.
    fn locate(&self, needle: &str) -> Option<usize> {
        let trimmed = needle.trim();
        if trimmed.is_empty() {
            return None;
        }
        if looks_like_path(trimmed) {
            let path = Path::new(trimmed);
            return self.apps.iter().position(|app| app_matches_path(app, path));
        }
        let normalized = normalize_name(trimmed);
        if normalized.is_empty() {
            return None;
        }
        self.apps
            .iter()
            .position(|app| folder_matches_name(app, &normalized))
    }
}

/// Loose match used by discovery to keep a data folder that belongs to an
/// installed app. It adds the compact-prefix rule on top of `name_matches`,
/// so `AMDSoftwareInstaller` belongs to `AMD Software`.
fn folder_matches_name(app: &InstalledApp, normalized: &str) -> bool {
    name_matches(app, normalized) || compact_prefix(&app.normalized, normalized)
}

/// Whole compact name as the prefix of the other: `amdsoftware` starts
/// `amdsoftwareinstaller`. Short tokens like `hp` never qualify.
fn compact_prefix(a: &str, b: &str) -> bool {
    let (short, long) = {
        let a = compact(a);
        let b = compact(b);
        if a.len() <= b.len() {
            (a, b)
        } else {
            (b, a)
        }
    };
    short.len() >= 4 && long.starts_with(&short)
}

/// True when a normalized name identifies the app: the same name, the same
/// name without separators (`DockerDesktop` == `Docker Desktop`) or the same
/// run of whole words (`AMD` finds `AMD Software`).
fn name_matches(app: &InstalledApp, normalized: &str) -> bool {
    if app.normalized == normalized {
        return true;
    }
    if compact(&app.normalized) == compact(normalized) {
        return true;
    }
    let app_tokens: Vec<&str> = app.normalized.split(' ').collect();
    let needle_tokens: Vec<&str> = normalized.split(' ').collect();
    app_tokens
        .windows(needle_tokens.len())
        .any(|window| window == needle_tokens)
}

fn compact(name: &str) -> String {
    name.chars().filter(|ch| ch.is_alphanumeric()).collect()
}

/// Reads every source once. A source that fails degrades to a warning.
pub fn collect(vars: &BTreeMap<String, String>) -> Inventory {
    let mut warnings = Vec::new();
    let mut records = crate::ports::registry::installed_apps(vars, &mut warnings);
    records.extend(crate::ports::registry::store_apps(&mut warnings));
    records.extend(crate::ports::packages::installed_apps(vars, &mut warnings));
    records.extend(shortcut_apps(vars, &mut warnings));
    records.extend(crate::ports::processes::running_apps(vars, &mut warnings));
    let mut inventory = Inventory::build(records);
    inventory.warnings = warnings;
    inventory
}

fn shortcut_apps(vars: &BTreeMap<String, String>, warnings: &mut Vec<String>) -> Vec<AppRecord> {
    let windows_dirs: Vec<&str> = ["WINDIR", "SYSTEMROOT"]
        .iter()
        .filter_map(|key| vars.get(*key))
        .map(String::as_str)
        .collect();
    let mut paths = Vec::new();
    for pattern in shortcut::scope_patterns() {
        let root = rule::expand_path(pattern, vars);
        match fs::symlink_metadata(&root) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                warnings.push(format!("{}: {error}", root.display()));
                continue;
            }
        }
        shortcut::collect_links(&root, &[], warnings, &mut paths);
    }
    paths.sort();
    paths.dedup();

    let mut records = Vec::new();
    for path in paths {
        let name = match path.file_stem() {
            Some(name) => name.to_string_lossy().to_string(),
            None => continue,
        };
        match shortcut::target(&path) {
            Ok(Some(target)) => {
                if !is_executable(&target) || under_any(&target, &windows_dirs) {
                    continue;
                }
                if fs::metadata(&target).is_err() {
                    continue;
                }
                records.push(AppRecord {
                    name,
                    version: None,
                    install_location: None,
                    executable: Some(target),
                    source: AppSource::Shortcut,
                    uninstall: None,
                });
            }
            Ok(None) => {}
            Err(error) => warnings.push(error),
        }
    }
    records
}

fn find_by_name(apps: &[InstalledApp], name: &str) -> Option<usize> {
    let normalized = normalize_name(name);
    if normalized.is_empty() {
        return None;
    }
    apps.iter().position(|app| app.normalized == normalized)
}

fn find_evidence_target(apps: &[InstalledApp], record: &AppRecord) -> Option<usize> {
    if let Some(index) = find_by_executable_name(apps, record) {
        return Some(index);
    }
    if let Some(index) = find_by_install_path(apps, record) {
        return Some(index);
    }
    // Package sources use their own names (`googlechrome`, `DockerDesktop`):
    // merge them when the compact or whole-word name matches a catalog app.
    if matches!(record.source, AppSource::Package | AppSource::Store) {
        if let Some(index) = find_by_fuzzy_name(apps, &record.name) {
            return Some(index);
        }
    }
    find_by_name(apps, &record.name)
}

fn find_by_fuzzy_name(apps: &[InstalledApp], name: &str) -> Option<usize> {
    let normalized = normalize_name(name);
    if normalized.is_empty() {
        return None;
    }
    apps.iter().position(|app| name_matches(app, &normalized))
}

/// Exact executable name first: several apps can share an install root
/// (Microsoft Office is the usual case).
fn find_by_executable_name(apps: &[InstalledApp], record: &AppRecord) -> Option<usize> {
    let name = record.executable.as_ref()?.file_name()?;
    apps.iter().position(|app| {
        app.executables.iter().any(|executable| {
            executable
                .file_name()
                .is_some_and(|other| other.eq_ignore_ascii_case(name))
        })
    })
}

/// Longest install root wins, so a sub-app is not swallowed by a parent.
fn find_by_install_path(apps: &[InstalledApp], record: &AppRecord) -> Option<usize> {
    let candidate = record
        .install_location
        .as_deref()
        .or(record.executable.as_deref())?;
    let mut best: Option<(usize, usize)> = None;
    for (index, app) in apps.iter().enumerate() {
        let Some(root) = app.install_location.as_deref() else {
            continue;
        };
        if !under_or_equal(candidate, root) {
            continue;
        }
        let length = safety::normalize_path(root).len();
        if best.is_none_or(|(best_length, _)| length > best_length) {
            best = Some((length, index));
        }
    }
    best.map(|(_, index)| index)
}

fn push_new(apps: &mut Vec<InstalledApp>, record: AppRecord) {
    let normalized = normalize_name(&record.name);
    if normalized.is_empty() {
        return;
    }
    let running = record.source == AppSource::Process;
    apps.push(InstalledApp {
        name: record.name,
        normalized,
        version: record.version,
        install_location: record.install_location,
        executables: record.executable.into_iter().collect(),
        sources: vec![record.source],
        running,
        uninstall: record.uninstall,
    });
}

fn merge_record(app: &mut InstalledApp, record: AppRecord) {
    if app.version.is_none() {
        app.version = record.version;
    }
    if app.uninstall.is_none() {
        app.uninstall = record.uninstall;
    }
    if app.install_location.is_none() {
        app.install_location = record.install_location;
    }
    if let Some(executable) = record.executable {
        if !app
            .executables
            .iter()
            .any(|known| safety::normalize_path(known) == safety::normalize_path(&executable))
        {
            app.executables.push(executable);
        }
    }
    if !app.sources.contains(&record.source) {
        app.sources.push(record.source);
        app.sources.sort();
    }
    if record.source == AppSource::Process {
        app.running = true;
    }
}

fn under_or_equal(path: &Path, root: &Path) -> bool {
    safety::normalize_path(path) == safety::normalize_path(root) || safety::path_under(path, root)
}

fn looks_like_path(text: &str) -> bool {
    text.contains('\\') || text.contains('/') || text.contains(':')
}

fn is_executable(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
}

fn under_any(path: &Path, roots: &[&str]) -> bool {
    roots
        .iter()
        .any(|root| under_or_equal(path, Path::new(root)))
}

fn app_matches_path(app: &InstalledApp, path: &Path) -> bool {
    if app
        .install_location
        .as_deref()
        .is_some_and(|root| under_or_equal(path, root))
    {
        return true;
    }
    if app.executables.iter().any(|executable| {
        safety::normalize_path(executable) == safety::normalize_path(path)
            || executable
                .parent()
                .is_some_and(|root| under_or_equal(path, root))
    }) {
        return true;
    }
    folder_matches_executable(app, path)
}

/// A data folder named after the app executable (`Claude-Data/` next to
/// `claude.exe`) belongs to the app even when it lives outside its install
/// root. Only distinctive first tokens count, never short ones.
fn folder_matches_executable(app: &InstalledApp, path: &Path) -> bool {
    let Some(folder) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let folder = normalize_name(folder);
    if folder.is_empty() {
        return false;
    }
    let folder_tokens: Vec<&str> = folder.split(' ').collect();
    let folder_first = folder_tokens.first().copied().unwrap_or("");
    if folder_first.len() < 4 {
        return false;
    }
    let folder_compact = compact(&folder);
    app.executables.iter().any(|executable| {
        let Some(stem) = executable.file_stem().and_then(|stem| stem.to_str()) else {
            return false;
        };
        let stem = normalize_name(stem);
        if stem.is_empty() {
            return false;
        }
        if compact(&stem) == folder_compact {
            return true;
        }
        stem.split(' ').next() == Some(folder_first)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn record(name: &str, source: AppSource) -> AppRecord {
        AppRecord {
            name: name.into(),
            version: None,
            install_location: None,
            executable: None,
            source,
            uninstall: None,
        }
    }

    fn registry(name: &str, install: &str, exe: &str) -> AppRecord {
        AppRecord {
            name: name.into(),
            version: None,
            install_location: Some(PathBuf::from(install)),
            executable: Some(PathBuf::from(exe)),
            source: AppSource::Registry,
            uninstall: None,
        }
    }

    #[test]
    fn duplicate_registry_entries_merge() {
        let mut first = registry(
            "Acme Suite (x64)",
            r"C:\Program Files\Acme",
            r"C:\Program Files\Acme\acme.exe",
        );
        first.version = Some("1.0".into());
        let mut second = registry(
            "ACME suite 2.0",
            r"C:\Program Files\Acme",
            r"C:\Program Files\Acme\acme.exe",
        );
        second.version = Some("2.0".into());

        let inventory = Inventory::build(vec![first, second]);
        assert_eq!(inventory.apps.len(), 1);
        assert_eq!(inventory.apps[0].version.as_deref(), Some("1.0"));
        assert_eq!(inventory.apps[0].executables.len(), 1);
    }

    #[test]
    fn shortcut_attaches_by_install_path() {
        let inventory = Inventory::build(vec![
            registry(
                "Acme Suite",
                r"C:\Program Files\Acme",
                r"C:\Program Files\Acme\acme.exe",
            ),
            AppRecord {
                name: "Acme launcher".into(),
                version: None,
                install_location: None,
                executable: Some(PathBuf::from(r"C:\Program Files\Acme\launcher.exe")),
                source: AppSource::Shortcut,
                uninstall: None,
            },
        ]);

        assert_eq!(inventory.apps.len(), 1);
        assert!(inventory.apps[0].sources.contains(&AppSource::Shortcut));
        assert_eq!(inventory.apps[0].executables.len(), 2);
    }

    #[test]
    fn process_marks_the_app_as_running() {
        let inventory = Inventory::build(vec![
            registry(
                "Acme Suite",
                r"C:\Program Files\Acme",
                r"C:\Program Files\Acme\acme.exe",
            ),
            AppRecord {
                name: "acme".into(),
                version: None,
                install_location: None,
                executable: Some(PathBuf::from(r"C:\Program Files\Acme\acme.exe")),
                source: AppSource::Process,
                uninstall: None,
            },
        ]);

        assert_eq!(inventory.apps.len(), 1);
        assert!(inventory.apps[0].running);
    }

    #[test]
    fn process_without_registry_creates_its_own_app() {
        let inventory = Inventory::build(vec![AppRecord {
            name: "Portable".into(),
            version: None,
            install_location: None,
            executable: Some(PathBuf::from(r"D:\Tools\portable.exe")),
            source: AppSource::Process,
            uninstall: None,
        }]);

        assert_eq!(inventory.apps.len(), 1);
        assert!(inventory.apps[0].running);
        assert_eq!(inventory.apps[0].sources, vec![AppSource::Process]);
    }

    #[test]
    fn apps_sharing_an_install_root_stay_separate() {
        let word = registry(
            "Microsoft Word",
            r"C:\Program Files\Microsoft Office",
            r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        );
        let excel = registry(
            "Microsoft Excel",
            r"C:\Program Files\Microsoft Office",
            r"C:\Program Files\Microsoft Office\EXCEL.EXE",
        );
        let shortcut = AppRecord {
            name: "Word".into(),
            version: None,
            install_location: None,
            executable: Some(PathBuf::from(
                r"C:\Program Files\Microsoft Office\WINWORD.EXE",
            )),
            source: AppSource::Shortcut,
            uninstall: None,
        };

        let inventory = Inventory::build(vec![word, excel, shortcut]);
        assert_eq!(inventory.apps.len(), 2);
        let word = inventory
            .apps
            .iter()
            .find(|app| app.normalized == "microsoft word")
            .unwrap();
        assert!(word.sources.contains(&AppSource::Shortcut));
    }

    #[test]
    fn is_installed_matches_name_and_path() {
        let inventory = Inventory::build(vec![registry(
            "Acme Suite",
            r"C:\Program Files\Acme",
            r"C:\Program Files\Acme\acme.exe",
        )]);
        assert!(inventory.is_installed("acme suite"));
        assert!(inventory.is_installed("ACME-Suite"));
        assert!(inventory.is_installed(r"C:\Program Files\Acme\cache"));
        assert!(!inventory.is_installed("Other"));
    }

    #[test]
    fn app_path_merges_with_the_registry_entry_by_executable_name() {
        let inventory = Inventory::build(vec![
            registry(
                "Google Chrome",
                r"C:\Program Files\Google\Chrome\Application",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            ),
            AppRecord {
                name: "chrome".into(),
                version: None,
                install_location: None,
                executable: Some(PathBuf::from(
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                )),
                source: AppSource::AppPath,
                uninstall: None,
            },
        ]);

        assert_eq!(inventory.apps.len(), 1);
        assert!(inventory.apps[0].sources.contains(&AppSource::AppPath));
    }

    #[test]
    fn app_path_merges_by_install_path_when_the_registry_has_no_icon() {
        let inventory = Inventory::build(vec![
            AppRecord {
                name: "Google Chrome".into(),
                version: Some("158".into()),
                install_location: Some(PathBuf::from(
                    r"C:\Program Files\Google\Chrome\Application",
                )),
                executable: None,
                source: AppSource::Registry,
                uninstall: None,
            },
            AppRecord {
                name: "chrome".into(),
                version: None,
                install_location: None,
                executable: Some(PathBuf::from(
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                )),
                source: AppSource::AppPath,
                uninstall: None,
            },
        ]);

        assert_eq!(inventory.apps.len(), 1, "{:?}", inventory.apps);
        assert!(inventory.apps[0].sources.contains(&AppSource::AppPath));
    }

    #[test]
    fn is_installed_accepts_short_names_inside_long_names() {
        let inventory = Inventory::build(vec![registry(
            "Google Chrome",
            r"C:\Program Files\Google\Chrome\Application",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        )]);
        assert!(inventory.is_installed("chrome"));
    }

    #[test]
    fn short_vendor_names_match_whole_tokens() {
        let inventory = Inventory::build(vec![
            registry(
                "AMD Software",
                r"C:\Program Files\AMD",
                r"C:\Program Files\AMD\amd.exe",
            ),
            registry(
                "HP Support Assistant",
                r"C:\Program Files\HP",
                r"C:\Program Files\HP\hpsa.exe",
            ),
        ]);

        assert!(inventory.is_installed("AMD"));
        assert!(inventory.is_installed("HP"));
        assert!(!inventory.is_installed("MP"));
    }

    #[test]
    fn concatenated_names_match_spaced_names() {
        let inventory = Inventory::build(vec![registry(
            "Docker Desktop",
            r"C:\Program Files\Docker",
            r"C:\Program Files\Docker\Docker Desktop.exe",
        )]);

        assert!(inventory.is_installed("DockerDesktop"));
        assert!(inventory.is_installed("docker desktop"));
    }

    #[test]
    fn compact_prefix_matches_an_installer_folder() {
        let inventory = Inventory::build(vec![registry(
            "AMD Software",
            r"C:\Program Files\AMD",
            r"C:\Program Files\AMD\amd.exe",
        )]);

        assert!(inventory.is_installed("AMDSoftwareInstaller"));
        assert!(!inventory.is_installed("AM"));
    }

    #[test]
    fn data_folder_named_after_the_executable_belongs_to_the_app() {
        let inventory = Inventory::build(vec![registry(
            "Claude",
            r"C:\Program Files\WindowsApps\Claude",
            r"C:\Program Files\WindowsApps\Claude\claude.exe",
        )]);

        assert!(inventory.is_installed(r"C:\Users\Benja\AppData\Local\Claude-Data"));
        assert!(inventory.is_installed(r"C:\Users\Benja\AppData\Local\Claude-3p"));
    }

    #[test]
    fn package_name_merges_with_a_registry_app() {
        let inventory = Inventory::build(vec![
            registry(
                "Google Chrome",
                r"C:\Program Files\Google\Chrome\Application",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            ),
            AppRecord {
                name: "googlechrome".into(),
                version: None,
                install_location: Some(PathBuf::from(
                    r"C:\ProgramData\chocolatey\lib\googlechrome",
                )),
                executable: None,
                source: AppSource::Package,
                uninstall: None,
            },
        ]);

        assert_eq!(inventory.apps.len(), 1, "{:?}", inventory.apps);
        assert!(inventory.apps[0].sources.contains(&AppSource::Package));
    }

    #[test]
    fn store_names_match_short_vendor_names() {
        let inventory = Inventory::build(vec![AppRecord {
            name: "Samsung Electronics Quick Share".into(),
            version: None,
            install_location: None,
            executable: None,
            source: AppSource::Store,
            uninstall: None,
        }]);

        assert!(inventory.is_installed("Samsung"));
    }

    #[test]
    fn empty_names_are_dropped() {
        let inventory = Inventory::build(vec![record("(...)", AppSource::Registry)]);
        assert!(inventory.apps.is_empty());
    }

    #[test]
    fn is_running_only_matches_apps_with_a_process() {
        let inventory = Inventory::build(vec![
            registry(
                "Acme Suite",
                r"C:\Program Files\Acme",
                r"C:\Program Files\Acme\acme.exe",
            ),
            AppRecord {
                name: "runner".into(),
                version: None,
                install_location: None,
                executable: None,
                source: AppSource::Process,
                uninstall: None,
            },
        ]);
        assert!(inventory.is_running("runner"));
        assert!(!inventory.is_running("acme suite"));
    }
}
