//! Old version discovery: Squirrel-style `app-<version>` folders left
//! behind by in-place updates. Only the newest version stays; the
//! older ones are reported as leftovers. The recommendation never
//! rises above `Review`: an old version folder may still hold settings.
//! Read-only.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::domain::assessment::{Assessment, Confidence, Reason, Recommendation, Signal, Value};
use crate::domain::finding::Finding;
use crate::domain::rule::Category;
use crate::engine::{safety, scanner};

/// Rule id of every finding produced here.
const RULE_ID: &str = "discovery-versions";

/// Trees where Squirrel-style installers leave `app-<version>` folders.
const ROOT_PATTERNS: &[&str] = &["%LOCALAPPDATA%"];

/// Prefix every versioned folder shares.
const VERSION_PREFIX: &str = "app-";

/// Reports old version folders as findings of the `AppLeftover`
/// category. Read-only; problems go to `warnings`.
pub fn scan(ctx: &scanner::ScanContext<'_>, warnings: &mut Vec<String>) -> Vec<Finding> {
    let roots = safety::allowed_roots(ctx.vars);
    let forbidden = safety::blocked_roots(ctx.vars);
    let mut findings = Vec::new();
    for pattern in ROOT_PATTERNS {
        let root = crate::domain::rule::expand_path(pattern, ctx.vars);
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                warnings.push(format!("{}: {}", root.display(), e));
                continue;
            }
        };
        for entry in entries.flatten() {
            let app_dir = entry.path();
            let Ok(meta) = fs::symlink_metadata(&app_dir) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            for path in old_versions(&app_dir, ctx, &roots, &forbidden, warnings) {
                if let Some(finding) = report(&path, warnings) {
                    findings.push(finding);
                }
            }
        }
    }
    findings.sort_by(|a, b| {
        safety::normalize_path(Path::new(&a.path)).cmp(&safety::normalize_path(Path::new(&b.path)))
    });
    findings
}

/// Version folders of one app, newest first in the name order. Only
/// folders named `app-<digits and dots>` count.
fn version_dirs(app_dir: &Path) -> Vec<(PathBuf, Vec<u64>)> {
    let Ok(entries) = fs::read_dir(app_dir) else {
        return Vec::new();
    };
    let mut versions = Vec::new();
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
        if let Some(version) = parse_version(name) {
            versions.push((path, version));
        }
    }
    versions
}

/// `app-1.2.3` becomes `[1, 2, 3]`; anything else is `None`.
fn parse_version(name: &str) -> Option<Vec<u64>> {
    let rest = name
        .strip_prefix(VERSION_PREFIX)
        .or_else(|| name.strip_prefix(&format!("{VERSION_PREFIX}.")))?;
    if rest.is_empty() {
        return None;
    }
    let numbers: Vec<u64> = rest
        .split('.')
        .map(|part| part.parse().ok())
        .collect::<Option<_>>()?;
    if numbers.iter().all(|part| *part == 0) {
        return None;
    }
    Some(numbers)
}

/// Picks the version folders older than the newest one.
fn old_versions(
    app_dir: &Path,
    ctx: &scanner::ScanContext<'_>,
    roots: &[PathBuf],
    forbidden: &[PathBuf],
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let _ = ctx;
    let mut versions = version_dirs(app_dir);
    if versions.len() < 2 {
        return Vec::new();
    }
    versions.sort_by(|a, b| b.1.cmp(&a.1));
    let newest = &versions[0];
    let mut out = Vec::new();
    for (path, _) in versions.iter().skip(1) {
        if let Err(e) = safety::validate_location(path, roots, forbidden) {
            warnings.push(format!("{}: {}", path.display(), e));
            continue;
        }
        out.push(path.clone());
    }
    let _ = newest;
    out
}

/// Builds one finding for an old version folder.
fn report(path: &Path, warnings: &mut Vec<String>) -> Option<Finding> {
    let name = path.file_name().and_then(|name| name.to_str())?.to_string();
    let (kind, size_bytes, modified) = scanner::measure(path, warnings)?;

    let mut finding = Finding {
        rule_id: RULE_ID.into(),
        app: name,
        category: Some(Category::AppLeftover),
        path: path.display().to_string(),
        kind,
        size_bytes,
        review: scanner::is_review(size_bytes),
        modified,
        assessment: None,
    };
    finding.assessment = Some(assess());
    Some(finding)
}

/// Assessment for one old version folder. Always `Review`.
fn assess() -> Assessment {
    Assessment {
        recommendation: Recommendation::Review,
        confidence: Confidence::Medium,
        value: Value::Unknown,
        score: Some(15),
        reasons: vec![Reason {
            code: Signal::AppAbsent,
            detail: "Queda una versión más nueva de la app: esta carpeta es un resto de la actualización.".into(),
            weight: 15,
        }],
        what_if: "Es una versión anterior de la app que ya se actualizó. La más nueva queda intacta, pero la carpeta vieja puede contener ajustes: revísala antes de borrarla.".into(),
        regenerate: None,
        native_command: None,
        requires_admin: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            let local = tmp.path().join("Local");
            fs::create_dir_all(&local).unwrap();
            vars.insert("LOCALAPPDATA".to_string(), local.display().to_string());
            Self { _tmp: tmp, vars }
        }

        fn app_dir(&self, name: &str) -> PathBuf {
            PathBuf::from(&self.vars["LOCALAPPDATA"]).join(name)
        }

        fn version(&self, app: &str, version: &str) -> PathBuf {
            let dir = self.app_dir(app).join(version);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("app.exe"), b"x").unwrap();
            dir
        }

        fn scan(&self) -> Vec<Finding> {
            let context = scanner::ScanContext {
                vars: &self.vars,
                now: SystemTime::now(),
            };
            scan(&context, &mut Vec::new())
        }
    }

    #[test]
    fn older_versions_are_reported_and_newest_stays() {
        let fx = Fixture::new();
        let old = fx.version("miapp", "app-1.0.0");
        fx.version("miapp", "app-1.1.0");

        let findings = fx.scan();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].path, old.display().to_string());
        assert_eq!(findings[0].rule_id, "discovery-versions");
        assert_eq!(findings[0].category, Some(Category::AppLeftover));
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
    }

    #[test]
    fn single_version_is_never_reported() {
        let fx = Fixture::new();
        fx.version("miapp", "app-2.0.0");

        let findings = fx.scan();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn newest_wins_by_semantic_order_not_by_name() {
        let fx = Fixture::new();
        fx.version("miapp", "app-1.2.0");
        fx.version("miapp", "app-1.5.0");
        fx.version("miapp", "app-1.10.0");

        let findings = fx.scan();
        let paths: Vec<&str> = findings.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(paths.iter().all(|path| !path.contains("1.10.0")));
    }

    #[test]
    fn non_numeric_names_are_ignored() {
        let fx = Fixture::new();
        fx.version("miapp", "app-beta");
        fx.version("miapp", "app-1.0.0");

        let findings = fx.scan();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn apps_without_version_folders_are_ignored() {
        let fx = Fixture::new();
        let dir = fx.app_dir("otraapp");
        fs::create_dir_all(dir.join("data")).unwrap();

        let findings = fx.scan();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let file = fx.version("miapp", "app-1.0.0").join("app.exe");
        fx.version("miapp", "app-1.1.0");
        let before = fs::read(&file).unwrap();

        let _ = fx.scan();

        assert_eq!(fs::read(&file).unwrap(), before);
    }
}
