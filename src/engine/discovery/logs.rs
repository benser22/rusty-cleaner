//! Log and crash-dump discovery.
//!
//! Candidates are old log files in log-named folders under the data
//! trees, plus any matching file under `%TEMP%`. Fresh or tiny files
//! are skipped, security and system folders are pruned, and the score
//! decides between `Review` and `Keep`: a lone old log of an installed
//! app is not worth reporting.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::domain::assessment::Signal;
use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::{self, Category};
use crate::engine::inventory::Inventory;
use crate::engine::{scanner, score};

/// Rule id of every finding reported here.
const RULE_ID: &str = "discovery-logs";

/// Extensions of app logs and traces.
const LOG_EXTENSIONS: &[&str] = &["log", "old", "bak", "etl"];

/// Extensions of crash dumps; they need a longer age.
const DUMP_EXTENSIONS: &[&str] = &["dmp", "mdmp"];

/// Folders that turn any matching file inside into a candidate.
const LOG_FOLDERS: &[&str] = &["log", "logs", "crash", "crashes", "crashpad", "crashdumps"];

/// Path terms never descended into: antivirus, security, drivers and
/// system software. Checked as substrings of the whole path, so an
/// antivirus suite keeps its logs out of the report.
const EXCLUDED_TERMS: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "drivers",
    "driver",
    "security",
    "antivirus",
    "defender",
    "usoshared",
];

fn excluded(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    EXCLUDED_TERMS.iter().any(|term| lower.contains(term))
}

/// Trees where the walk looks for log folders. `%TEMP%` is its own
/// relaxed tree: any matching file counts.
const TREE_PATTERNS: &[&str] = &["%APPDATA%", "%LOCALAPPDATA%", "%PROGRAMDATA%"];
const TEMP_PATTERN: &str = "%TEMP%";

/// Search depth from each tree root.
const MAX_DEPTH: u32 = 8;

/// Logs younger than this are not candidates.
const MIN_LOG_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// Dumps younger than this are not candidates.
const MIN_DUMP_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Smaller files are noise.
const MIN_SIZE: u64 = 100 * 1024;

/// Age from which the file also earns the `stale` signal.
const STALE_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// Size from which the file also earns the `size_high` signal.
const SIZE_HIGH: u64 = 100 * 1024 * 1024;

/// Reports old logs and dumps as `AppCache` findings. Read-only;
/// problems go to `warnings`.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut files = Vec::new();
    for pattern in TREE_PATTERNS {
        let tree = rule::expand_path(pattern, ctx.vars);
        for folder in log_folders(&tree, 0, warnings) {
            let app = app_of(&tree, &folder);
            collect_files(&folder, &app, 0, &mut files, warnings);
        }
    }
    let temp = rule::expand_path(TEMP_PATTERN, ctx.vars);
    collect_files(&temp, "temp", 0, &mut files, warnings);

    let mut findings: Vec<Finding> = files
        .into_iter()
        .filter_map(|(path, app)| candidate(ctx, inventory, path, app))
        .collect();
    scanner::dedupe_findings(&mut findings);
    findings
}

/// Log-named folders under `tree`, pruning excluded segments and
/// honouring the depth cap. The tree root itself is never returned.
fn log_folders(tree: &Path, depth: u32, warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let mut folders = Vec::new();
    let entries = match fs::read_dir(tree) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return folders,
        Err(e) => {
            warnings.push(format!("{}: {}", tree.display(), e));
            return folders;
        }
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(name) = child.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if excluded(&child) {
            continue;
        }
        if LOG_FOLDERS.contains(&lower.as_str()) {
            folders.push(child);
            continue;
        }
        subdirs.push(child);
    }
    if depth + 1 < MAX_DEPTH {
        for subdir in subdirs {
            folders.extend(log_folders(&subdir, depth + 1, warnings));
        }
    }
    folders
}

/// Matching files inside a log folder, at any depth.
fn collect_files(
    folder: &Path,
    app: &str,
    depth: u32,
    out: &mut Vec<(PathBuf, String)>,
    warnings: &mut Vec<String>,
) {
    if depth >= MAX_DEPTH {
        return;
    }
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            warnings.push(format!("{}: {}", folder.display(), e));
            return;
        }
    };
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if excluded(&child) {
                continue;
            }
            collect_files(&child, app, depth + 1, out, warnings);
        } else if matches(&child) {
            out.push((child, app.to_string()));
        }
    }
}

/// Name-based pattern match: `*.log`, `*.log.*`, `*.old`, `*.bak`,
/// `*.etl`, `*.dmp` and `*.mdmp`.
fn matches(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".log")
        || lower.contains(".log.")
        || LOG_EXTENSIONS
            .iter()
            .any(|extension| lower.ends_with(&format!(".{extension}")))
        || DUMP_EXTENSIONS
            .iter()
            .any(|extension| lower.ends_with(&format!(".{extension}")))
}

/// Age class of a candidate, from its extension.
fn is_dump(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| {
            let lower = name.to_ascii_lowercase();
            DUMP_EXTENSIONS
                .iter()
                .any(|extension| lower.ends_with(&format!(".{extension}")))
        })
        .unwrap_or(false)
}

/// First path segment under the tree: the app the log belongs to.
fn app_of(tree: &Path, folder: &Path) -> String {
    folder
        .strip_prefix(tree)
        .ok()
        .and_then(|rest| rest.components().next())
        .map(|component| component.as_os_str().to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Applies the age and size filters and scores the file.
fn candidate(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    path: PathBuf,
    app: String,
) -> Option<Finding> {
    let meta = fs::metadata(&path).ok()?;
    let size = meta.len();
    if size < MIN_SIZE {
        return None;
    }
    let modified = meta.modified().ok()?;
    let min_age = if is_dump(&path) {
        MIN_DUMP_AGE
    } else {
        MIN_LOG_AGE
    };
    let old_enough = ctx.now.checked_sub(min_age)?;
    if modified > old_enough {
        return None;
    }

    let mut signals = vec![Signal::DiagnosticOld];
    if !inventory.is_installed(&app) {
        signals.push(Signal::AppAbsent);
    } else if inventory.is_running(&app) {
        signals.push(Signal::AppInUse);
    }
    if let Some(stale) = ctx.now.checked_sub(STALE_AGE) {
        if modified <= stale {
            signals.push(Signal::Stale);
        }
    }
    if size >= SIZE_HIGH {
        signals.push(Signal::SizeHigh);
    }

    let mut finding = Finding {
        rule_id: RULE_ID.into(),
        app,
        category: Some(Category::AppCache),
        path: path.display().to_string(),
        kind: Kind::File,
        size_bytes: size,
        review: scanner::is_review(size),
        modified: Some(modified),
        assessment: None,
    };
    finding.assessment = Some(score::assess_generic(&finding, &signals));
    Some(finding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::app::{AppRecord, AppSource};
    use crate::domain::assessment::Recommendation;
    use std::collections::BTreeMap;
    use std::time::SystemTime;
    use tempfile::TempDir;

    struct Fixture {
        _tmp: TempDir,
        vars: BTreeMap<String, String>,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let mut vars = BTreeMap::new();
            for (key, dir) in [
                ("APPDATA", "Roaming"),
                ("LOCALAPPDATA", "Local"),
                ("PROGRAMDATA", "PD"),
                ("TEMP", "Temp"),
            ] {
                let path = tmp.path().join(dir);
                fs::create_dir_all(&path).unwrap();
                vars.insert(key.to_string(), path.display().to_string());
            }
            Self { _tmp: tmp, vars }
        }

        fn tree(&self, key: &str) -> PathBuf {
            PathBuf::from(&self.vars[key])
        }

        fn file(&self, path: &Path, size: usize) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, vec![b'x'; size]).unwrap();
        }

        /// Shifts `now` forward so freshly written files look old enough
        /// without touching their timestamps.
        fn scan(&self, days_ahead: u64, inventory: &Inventory) -> Vec<Finding> {
            let ctx = scanner::ScanContext {
                vars: &self.vars,
                now: SystemTime::now() + Duration::from_secs(days_ahead * 24 * 60 * 60),
            };
            scan(&ctx, inventory, &mut Vec::new())
        }
    }

    fn installed(app: &str) -> Inventory {
        Inventory::build(vec![AppRecord {
            name: app.into(),
            version: None,
            install_location: None,
            executable: None,
            source: AppSource::Registry,
            uninstall: None,
        }])
    }

    fn running(app: &str) -> Inventory {
        Inventory::build(vec![AppRecord {
            name: app.into(),
            version: None,
            install_location: None,
            executable: None,
            source: AppSource::Process,
            uninstall: None,
        }])
    }

    const KB: usize = 1024;

    #[test]
    fn old_log_in_a_log_folder_is_reported() {
        let fx = Fixture::new();
        let log = fx.tree("APPDATA").join("app/logs/main.log");
        fx.file(&log, 200 * KB);

        let findings = fx.scan(20, &installed("app"));
        assert_eq!(findings.len(), 1, "app not installed: reported anyway");
    }

    #[test]
    fn absent_app_pushes_the_log_to_review() {
        let fx = Fixture::new();
        fx.file(&fx.tree("APPDATA").join("app/logs/main.log"), 200 * KB);

        let findings = fx.scan(20, &Inventory::build(vec![]));
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::AppAbsent));
    }

    #[test]
    fn running_app_log_is_kept() {
        let fx = Fixture::new();
        fx.file(&fx.tree("APPDATA").join("app/logs/main.log"), 200 * KB);

        let findings = fx.scan(20, &running("app"));
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Keep);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::AppInUse));
    }

    #[test]
    fn fresh_or_tiny_logs_are_skipped() {
        let fx = Fixture::new();
        fx.file(&fx.tree("APPDATA").join("app/logs/new.log"), 200 * KB);
        fx.file(&fx.tree("APPDATA").join("app/logs/tiny.log"), 10);

        let findings = fx.scan(5, &Inventory::build(vec![]));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn dumps_need_thirty_days() {
        let fx = Fixture::new();
        let dump = fx
            .tree("LOCALAPPDATA")
            .join("app")
            .join("crashdumps")
            .join("app.dmp");
        fx.file(&dump, 200 * KB);

        let findings = fx.scan(20, &Inventory::build(vec![]));
        assert!(findings.is_empty(), "20 days: too fresh for a dump");

        let findings = fx.scan(35, &Inventory::build(vec![]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, dump.display().to_string());
    }

    #[test]
    fn numbered_log_pattern_matches() {
        let fx = Fixture::new();
        fx.file(&fx.tree("APPDATA").join("app/logs/main.log.1"), 200 * KB);

        let findings = fx.scan(20, &Inventory::build(vec![]));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn bak_outside_a_log_folder_is_skipped() {
        let fx = Fixture::new();
        fx.file(&fx.tree("APPDATA").join("app/config.bak"), 200 * KB);

        let findings = fx.scan(20, &Inventory::build(vec![]));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn temp_files_need_no_log_folder() {
        let fx = Fixture::new();
        fx.file(&fx.tree("TEMP").join("setup.log"), 200 * KB);

        let findings = fx.scan(20, &Inventory::build(vec![]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].app, "temp");
    }

    #[test]
    fn system_and_security_folders_are_pruned() {
        let fx = Fixture::new();
        fx.file(
            &fx.tree("LOCALAPPDATA").join("Microsoft/app/logs/main.log"),
            200 * KB,
        );
        fx.file(
            &fx.tree("PROGRAMDATA").join("Acme Antivirus/logs/scan.log"),
            200 * KB,
        );

        let findings = fx.scan(20, &Inventory::build(vec![]));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn very_old_log_earns_the_stale_signal() {
        let fx = Fixture::new();
        fx.file(&fx.tree("APPDATA").join("app/logs/main.log"), 200 * KB);

        let findings = fx.scan(100, &Inventory::build(vec![]));
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::Stale));
    }

    #[test]
    fn folder_search_is_depth_capped() {
        let fx = Fixture::new();
        let deep = fx.tree("APPDATA").join("a/b/c/d/e/f/g/h/i/logs");
        fx.file(&deep.join("main.log"), 200 * KB);

        let findings = fx.scan(20, &Inventory::build(vec![]));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let log = fx.tree("APPDATA").join("app/logs/main.log");
        fx.file(&log, 200 * KB);
        let before = fs::read(&log).unwrap();

        let _ = fx.scan(20, &Inventory::build(vec![]));

        assert_eq!(fs::read(&log).unwrap(), before);
    }
}
