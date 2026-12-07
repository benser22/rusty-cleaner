//! Cache discovery by directory name.
//!
//! It walks app directories only, up to three levels deep, and reports
//! well-known cache directories. It never follows links, never descends
//! into a reported cache, and prunes user-data folders. The result is
//! `Review` or `Keep`: generic discovery never reaches `Safe`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::domain::assessment::{Assessment, Reason, Recommendation, Signal};
use crate::domain::finding::Finding;
use crate::domain::rule::{self, Category};
use crate::engine::inventory::Inventory;
use crate::engine::safety;
use crate::engine::{scanner, score};

/// Rule id of every finding produced here.
const RULE_ID: &str = "discovery-cache";

/// Cache directory names accepted by the walk, matched lowercase.
const CACHE_NAMES: &[&str] = &[
    "cache",
    "caches",
    "code cache",
    "gpucache",
    "shadercache",
    "grshadercache",
    "dawncache",
    "graphitedawncache",
    "crashpad",
    "crash reports",
];

/// `CacheStorage` only counts inside `Service Worker`.
const SERVICE_WORKER: &str = "service worker";

/// Folders never entered nor reported: user data and sessions.
const BLOCKED_NAMES: &[&str] = &[
    "localstate",
    "roamingstate",
    "local storage",
    "session storage",
    "indexeddb",
    "network",
    "login data",
    "web data",
];

/// Shared vendor roots: not one app, catalog territory.
const SHARED_ROOTS: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "programs",
    "package cache",
    "common files",
];

/// Roots where one first-level folder is one app. `%USERPROFILE%`
/// only contributes dot directories (`.app` style data folders).
const ROOT_PATTERNS: &[&str] = &[
    "%APPDATA%",
    "%LOCALAPPDATA%",
    "%LOCALAPPDATA%/Programs",
    "%PROGRAMDATA%",
    "%USERPROFILE%",
];

const PROFILE_PATTERN: &str = "%USERPROFILE%";

/// Caches are searched at most this deep inside the app directory.
const MAX_DEPTH: u32 = 3;

/// Extensions that mark the content as more than a plain cache.
const DATABASE_EXTENSIONS: &[&str] = &["db", "sqlite", "sqlite3", "sav"];

/// Size above which the finding gets the `size_high` signal.
const SIZE_HIGH_BYTES: u64 = 100 * 1024 * 1024;

const STALE_AFTER: Duration = Duration::from_secs(90 * 24 * 60 * 60);
const RECENT_WITHIN: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Reports well-known caches inside app directories as findings of the
/// `AppCache` category. Read-only; problems go to `warnings`.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let roots = safety::allowed_roots(ctx.vars);
    let forbidden = safety::blocked_roots(ctx.vars);
    let mut findings = Vec::new();
    for pattern in ROOT_PATTERNS {
        let root = rule::expand_path(pattern, ctx.vars);
        let dot_only = *pattern == PROFILE_PATTERN;
        for app_dir in app_dirs(&root, dot_only, warnings) {
            match safety::validate_location(&app_dir, &roots, &forbidden) {
                Ok(()) => {
                    let app_name = app_display_name(&app_dir);
                    scan_app_dir(
                        ctx,
                        inventory,
                        &app_name,
                        &app_dir,
                        0,
                        &mut findings,
                        warnings,
                    );
                }
                Err(e) => warnings.push(format!("{}: {}", app_dir.display(), e)),
            }
        }
    }
    findings
}

/// First-level directories that act as app roots. Links are ignored;
/// under `%USERPROFILE%` only dot directories qualify, and shared
/// vendor roots are skipped.
fn app_dirs(root: &Path, dot_only: bool, warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            warnings.push(format!("{}: {}", root.display(), e));
            return Vec::new();
        }
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if dot_only && !name.starts_with('.') {
            continue;
        }
        if SHARED_ROOTS.contains(&lower.as_str()) {
            continue;
        }
        dirs.push(path);
    }
    dirs
}

fn scan_app_dir(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    app_name: &str,
    app_dir: &Path,
    depth: u32,
    findings: &mut Vec<Finding>,
    warnings: &mut Vec<String>,
) {
    if depth >= MAX_DEPTH {
        return;
    }
    let entries = match fs::read_dir(app_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            warnings.push(format!("{}: {}", app_dir.display(), e));
            return;
        }
    };
    let parent = app_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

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
        if BLOCKED_NAMES.contains(&lower.as_str()) {
            continue;
        }
        if is_cache_dir(&lower, &parent) {
            if let Some(finding) = report(ctx, inventory, app_name, &child, warnings) {
                findings.push(finding);
            }
            // Never descend into a reported cache: nested duplicates
            // would measure the same files twice.
            continue;
        }
        scan_app_dir(
            ctx,
            inventory,
            app_name,
            &child,
            depth + 1,
            findings,
            warnings,
        );
    }
}

/// True when a directory name is an accepted cache at this position.
fn is_cache_dir(name: &str, parent: &str) -> bool {
    if parent == SERVICE_WORKER {
        return name == "cachestorage";
    }
    CACHE_NAMES.contains(&name)
}

fn app_display_name(app_dir: &Path) -> String {
    app_dir
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.trim_start_matches('.').to_string())
        .unwrap_or_default()
}

fn report(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    app_name: &str,
    cache_dir: &Path,
    warnings: &mut Vec<String>,
) -> Option<Finding> {
    let (kind, size_bytes, modified) = scanner::measure(cache_dir, warnings)?;
    let mut signals = vec![Signal::KnownCache];
    if let Some(modified) = modified {
        let stale = ctx.now.checked_sub(STALE_AFTER);
        let recent = ctx.now.checked_sub(RECENT_WITHIN);
        if stale.is_some_and(|cutoff| modified <= cutoff) {
            signals.push(Signal::Stale);
        } else if recent.is_some_and(|cutoff| modified >= cutoff) {
            signals.push(Signal::RecentlyUsed);
        }
    }
    if size_bytes > SIZE_HIGH_BYTES {
        signals.push(Signal::SizeHigh);
    }
    if inventory.is_running(app_name) {
        signals.push(Signal::AppInUse);
    }

    let mut finding = Finding {
        rule_id: RULE_ID.into(),
        app: app_name.to_string(),
        category: Some(Category::AppCache),
        path: cache_dir.display().to_string(),
        kind,
        size_bytes,
        review: scanner::is_review(size_bytes),
        modified,
        assessment: None,
    };
    finding.assessment = Some(assess(&finding, &signals, has_database(cache_dir)));
    Some(finding)
}

/// Assessment for one discovered cache. Database content caps the
/// recommendation at `Review` without a veto: a cache may legitimately
/// index its own content.
fn assess(finding: &Finding, signals: &[Signal], has_database: bool) -> Assessment {
    let mut assessment = score::assess_generic(finding, signals);
    if has_database {
        assessment.recommendation = assessment.recommendation.max(Recommendation::Review);
        assessment.reasons.push(Reason {
            code: Signal::ProjectOrSave,
            detail: "La carpeta contiene bases de datos: revísala antes de borrar.".into(),
            weight: 0,
        });
    }
    assessment
}

/// First-level files that look like databases inside the cache.
fn has_database(cache_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .path()
            .extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| extension.to_ascii_lowercase())
            .is_some_and(|extension| DATABASE_EXTENSIONS.contains(&extension.as_str()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::app::{AppRecord, AppSource};
    use std::collections::BTreeMap;
    use std::path::Path;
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
                ("USERPROFILE", "Perfil"),
                ("PROGRAMDATA", "PD"),
            ] {
                let path = tmp.path().join(dir);
                fs::create_dir_all(&path).unwrap();
                vars.insert(key.to_string(), path.display().to_string());
            }
            Self { _tmp: tmp, vars }
        }

        fn root(&self, key: &str) -> PathBuf {
            PathBuf::from(&self.vars[key])
        }

        fn app(&self, key: &str, rest: &str) -> PathBuf {
            self.root(key).join(rest)
        }

        fn file(&self, path: &Path, contents: &[u8]) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, contents).unwrap();
        }

        fn scan(&self, records: Vec<AppRecord>) -> Vec<Finding> {
            let context = scanner::ScanContext {
                vars: &self.vars,
                // Mid window: neither stale nor recently used, so the
                // base score stays at `known_cache` alone.
                now: SystemTime::now() + Duration::from_secs(45 * 24 * 60 * 60),
            };
            let inventory = Inventory::build(records);
            scan(&context, &inventory, &mut Vec::new())
        }
    }

    fn running_app(name: &str) -> AppRecord {
        AppRecord {
            name: name.into(),
            version: None,
            install_location: None,
            executable: None,
            source: AppSource::Process,
            uninstall: None,
        }
    }

    #[test]
    fn known_cache_inside_an_app_dir_is_review() {
        let fx = Fixture::new();
        let cache = fx.app("APPDATA", "myapp").join("Cache");
        fx.file(&cache.join("data.bin"), b"12345");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "discovery-cache");
        assert_eq!(finding.app, "myapp");
        assert_eq!(finding.category, Some(Category::AppCache));
        assert_eq!(finding.path, cache.display().to_string());
        let assessment = finding.assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert_eq!(assessment.score, Some(40));
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::KnownCache));
    }

    #[test]
    fn running_app_is_keep() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/Cache/data.bin"), b"x");

        let findings = fx.scan(vec![running_app("myapp")]);
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Keep);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::AppInUse));
    }

    #[test]
    fn database_content_stays_review_with_a_reason() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/Cache/index.db"), b"x");

        let findings = fx.scan(vec![]);
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::ProjectOrSave));
    }

    #[test]
    fn blocked_names_are_never_entered_nor_reported() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/LocalState/Cache/data.bin"), b"x");
        fx.file(&fx.app("APPDATA", "myapp/Network/Cache/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn depth_is_limited_to_three_levels() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/a/Cache/data.bin"), b"x");
        fx.file(&fx.app("APPDATA", "myapp/a/b/Cache/data.bin"), b"x");
        fx.file(&fx.app("APPDATA", "myapp/a/b/c/Cache/data.bin"), b"x");
        fx.file(&fx.app("APPDATA", "myapp/a/b/c/d/Cache/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|finding| finding.app == "myapp"));
    }

    #[test]
    fn cache_outside_app_dirs_is_ignored() {
        let fx = Fixture::new();
        fx.file(&fx.app("LOCALAPPDATA", "Cache/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn profile_walk_only_takes_dot_directories() {
        let fx = Fixture::new();
        fx.file(&fx.app("USERPROFILE", ".myapp/Cache/data.bin"), b"x");
        fx.file(&fx.app("USERPROFILE", "Documents/Cache/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].app, "myapp");
    }

    #[test]
    fn dot_name_is_reported_without_the_dot() {
        let fx = Fixture::new();
        fx.file(&fx.app("USERPROFILE", ".cache/Cache/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert_eq!(findings[0].app, "cache");
    }

    #[test]
    fn shared_roots_are_skipped() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "Microsoft/myapp/Cache/data.bin"), b"x");
        fx.file(&fx.app("LOCALAPPDATA", "Packages/app/Cache/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn service_worker_cachestorage_matches_and_cachestorage_alone_does_not() {
        let fx = Fixture::new();
        fx.file(
            &fx.app("APPDATA", "myapp/Service Worker/CacheStorage/data.bin"),
            b"x",
        );
        fx.file(&fx.app("APPDATA", "other/CacheStorage/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].path.contains("Service Worker"));
    }

    #[test]
    fn stale_cache_gains_the_stale_signal() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/Cache/data.bin"), b"x");
        let context = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now() + Duration::from_secs(120 * 24 * 60 * 60),
        };
        let inventory = Inventory::build(vec![]);
        let findings = scan(&context, &inventory, &mut Vec::new());

        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.score, Some(50));
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::Stale));
    }

    #[test]
    fn recently_used_cache_is_penalized() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/Cache/data.bin"), b"x");
        let context = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now(),
        };
        let inventory = Inventory::build(vec![]);
        let findings = scan(&context, &inventory, &mut Vec::new());

        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.score, Some(25));
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::RecentlyUsed));
    }

    #[test]
    fn big_cache_gains_the_size_signal() {
        let fx = Fixture::new();
        let file = fx.app("APPDATA", "myapp/Cache/data.bin");
        fx.file(&file, b"");
        // Sparse file: the size counts without writing 150 MB.
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(150 * 1024 * 1024)
            .unwrap();

        let findings = fx.scan(vec![]);
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.score, Some(45));
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::SizeHigh));
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let file = fx.app("APPDATA", "myapp/Cache/data.bin");
        fx.file(&file, b"contenido");
        let before = fs::read(&file).unwrap();

        let _ = fx.scan(vec![]);

        assert_eq!(fs::read(&file).unwrap(), before);
    }
}
