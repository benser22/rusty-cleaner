//! Read-only walk over catalog locations.
//! It never creates, modifies or deletes anything; problems go to `warnings`.
//! Category-aware collection expands wildcards against the real
//! filesystem and applies the per-rule filters (min age, browser
//! blacklist, staleness of `target/` projects).

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::{self, Category, Rule, Special};
use crate::engine::safety;
use crate::engine::score;

const MAX_DEPTH: u32 = 24;

/// Folders bigger than this are listed with the `review` flag:
/// the user decides, nothing is preselected.
const REVIEW_LIMIT: u64 = 2 * 1024 * 1024 * 1024;

/// A Rust project untouched for this long may have its `target/`
/// cleaned without losing recent build state.
const TARGET_STALENESS: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// `target/` dirs are searched at most this many levels below the base.
const TARGET_MAX_DEPTH: u32 = 4;

/// Values injected by the caller: environment variables and the
/// instant used by the age filters. The engine never reads them
/// from the system itself.
pub struct ScanContext<'a> {
    pub vars: &'a std::collections::BTreeMap<String, String>,
    /// Reference instant for `min_age` and project staleness.
    pub now: SystemTime,
}

/// Collects every finding of one rule (all its paths), deduped.
pub fn collect_rule(
    ctx: &ScanContext<'_>,
    rule: &Rule,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut findings = match rule.special {
        Some(Special::CargoTargetDirs) => collect_target_dirs(ctx, rule, warnings),
        None => {
            let mut findings = Vec::new();
            for pattern in &rule.paths {
                let expanded = rule::expand_path(pattern, ctx.vars);
                for path in expand_wildcards(&expanded, warnings) {
                    if let Some(finding) = collect_filtered(ctx, rule, &path, warnings) {
                        findings.push(finding);
                    }
                }
            }
            findings
        }
    };
    dedupe_findings(&mut findings);
    findings
}

/// Collects the findings of several rules filtered by category,
/// deduped across rules (the same path must never appear twice).
pub fn collect_categories(
    ctx: &ScanContext<'_>,
    rules: &[Rule],
    categories: &[Category],
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules.iter().filter(|r| categories.contains(&r.category)) {
        findings.extend(collect_rule(ctx, rule, warnings));
    }
    dedupe_findings(&mut findings);
    findings
}

/// Measures one location and applies the category filters.
fn collect_filtered(
    ctx: &ScanContext<'_>,
    rule: &Rule,
    path: &Path,
    warnings: &mut Vec<String>,
) -> Option<Finding> {
    let finding = collect(rule, path, warnings)?;

    if rule.category == Category::BrowserCache && blacklist_hit(&finding.path) {
        warnings.push(format!(
            "{}: nombre de la lista negra del navegador, se omite",
            finding.path
        ));
        return None;
    }

    if let Some(min_age) = rule.min_age {
        let cutoff = ctx.now.checked_sub(min_age)?;
        match finding.modified {
            Some(mtime) if mtime <= cutoff => {}
            _ => return None,
        }
    }

    Some(finding)
}

/// True when any path segment is on the browser blacklist
/// (sessions, credentials, history): never listed.
fn blacklist_hit(path: &str) -> bool {
    path.split(['\\', '/']).any(|segment| {
        rule::BROWSER_BLACKLIST
            .iter()
            .any(|name| segment.eq_ignore_ascii_case(name))
    })
}

/// Removes findings whose normalized path was already reported.
pub fn dedupe_findings(findings: &mut Vec<Finding>) {
    let mut seen = BTreeSet::new();
    findings.retain(|finding| seen.insert(safety::normalize_path(Path::new(&finding.path))));
}

/// Expands `*` segments against the real filesystem. Patterns
/// without wildcards return the path itself (checked later by
/// `collect`). Never follows links; unmatched patterns yield nothing.
fn expand_wildcards(path: &Path, warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let text = path.to_string_lossy();
    if !text.contains('*') {
        return vec![path.to_path_buf()];
    }
    let segments: Vec<&str> = text.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    let first_wildcard = segments
        .iter()
        .position(|segment| segment.contains('*'))
        .unwrap_or(segments.len());
    // Literal prefix rebuilt as text: `PathBuf::push` on a bare
    // drive letter (`C:`) would drop the separator.
    let base = segments[..first_wildcard].join("\\");
    let mut results = Vec::new();
    expand_segments(
        PathBuf::from(base),
        &segments[first_wildcard..],
        0,
        &mut results,
        warnings,
    );
    results
}

fn expand_segments(
    current: PathBuf,
    segments: &[&str],
    index: usize,
    results: &mut Vec<PathBuf>,
    warnings: &mut Vec<String>,
) {
    if index == segments.len() {
        results.push(current);
        return;
    }
    let segment = segments[index];
    if !segment.contains('*') {
        expand_segments(
            current.join(segment),
            segments,
            index + 1,
            results,
            warnings,
        );
        return;
    }

    let is_last = index + 1 == segments.len();
    let entries = match fs::read_dir(&current) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            warnings.push(format!("{}: {}", current.display(), e));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warnings.push(format!("{}: {}", current.display(), e));
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().to_string();
        if !glob_matches(segment, &name) {
            continue;
        }
        let child = current.join(&name);
        let meta = match fs::symlink_metadata(&child) {
            Ok(meta) => meta,
            Err(e) => {
                warnings.push(format!("{}: {}", child.display(), e));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            warnings.push(format!("{}: es un enlace, se ignora", child.display()));
            continue;
        }
        // A wildcard in the middle only matches directories to descend
        // into; the last wildcard matches files and folders alike.
        if is_last || meta.is_dir() {
            expand_segments(child, segments, index + 1, results, warnings);
        }
    }
}

/// Case-insensitive glob match where `*` stands for anything.
fn glob_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let name = name.to_lowercase();
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let mut rest = name.as_str();
    if let Some(first) = parts.first() {
        if !rest.starts_with(first) {
            return false;
        }
        rest = &rest[first.len()..];
    }
    for part in parts.iter().take(parts.len() - 1).skip(1) {
        match rest.find(part) {
            Some(pos) => rest = &rest[pos + part.len()..],
            None => return false,
        }
    }
    if let Some(last) = parts.last() {
        if !last.is_empty() && !rest.ends_with(last) {
            return false;
        }
    }
    true
}

/// `target/` dirs of stale projects: the walk looks under the base
/// up to `TARGET_MAX_DEPTH` levels and keeps only `target` dirs whose
/// parent (the project) was not modified for 90 days.
fn collect_target_dirs(
    ctx: &ScanContext<'_>,
    rule: &Rule,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for pattern in &rule.paths {
        let base = rule::expand_path(pattern, ctx.vars);
        find_target_dirs(&base, ctx, rule, 0, &mut findings, warnings);
    }
    dedupe_findings(&mut findings);
    findings
}

fn find_target_dirs(
    dir: &Path,
    ctx: &ScanContext<'_>,
    rule: &Rule,
    depth: u32,
    findings: &mut Vec<Finding>,
    warnings: &mut Vec<String>,
) {
    if depth > TARGET_MAX_DEPTH {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            warnings.push(format!("{}: {}", dir.display(), e));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warnings.push(format!("{}: {}", dir.display(), e));
                continue;
            }
        };
        let child = entry.path();
        let meta = match fs::symlink_metadata(&child) {
            Ok(meta) => meta,
            Err(e) => {
                warnings.push(format!("{}: {}", child.display(), e));
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if child.file_name().is_some_and(|name| name == "target") {
            // Never descend into a target dir; nested workspaces
            // would report the same artifacts twice.
            if let Some(finding) = stale_target(ctx, rule, &child) {
                findings.push(finding);
            }
            continue;
        }
        find_target_dirs(&child, ctx, rule, depth + 1, findings, warnings);
    }
}

/// Keeps a `target/` only when its parent (the project) is at least
/// 90 days old; the clock comes from the injected context.
fn stale_target(ctx: &ScanContext<'_>, rule: &Rule, target_dir: &Path) -> Option<Finding> {
    let project = target_dir.parent()?;
    let mtime = fs::symlink_metadata(project).ok()?.modified().ok()?;
    let cutoff = ctx.now.checked_sub(TARGET_STALENESS)?;
    if mtime > cutoff {
        return None;
    }
    collect_filtered(ctx, rule, target_dir, &mut Vec::new())
}

/// Measures a catalog location and returns a finding if it exists.
/// `None` with empty warnings means "does not exist": normal absence.
/// Blocked entries surface as warnings instead of findings.
pub fn collect(rule: &Rule, base: &Path, warnings: &mut Vec<String>) -> Option<Finding> {
    let (kind, size_bytes, modified) = measure(base, warnings)?;

    let mut finding = Finding {
        rule_id: rule.id.clone(),
        app: rule.app.clone(),
        category: Some(rule.category),
        path: base.display().to_string(),
        kind,
        size_bytes,
        review: is_review(size_bytes),
        modified,
        assessment: None,
    };
    finding.assessment = Some(score::assess_fixed(rule, &finding));
    Some(finding)
}

/// Measures one path read-only: kind, recursive size and last
/// modification. Shared by the catalog and the discovery engines.
/// `None` with empty warnings means "does not exist": normal absence.
pub fn measure(path: &Path, warnings: &mut Vec<String>) -> Option<(Kind, u64, Option<SystemTime>)> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            warnings.push(format!("{}: {}", path.display(), e));
            return None;
        }
    };

    if meta.file_type().is_symlink() {
        warnings.push(format!("{}: es un enlace, se ignora", path.display()));
        return None;
    }

    let kind = if meta.is_dir() {
        Kind::Directory
    } else {
        Kind::File
    };

    let (size_bytes, modified) = match kind {
        Kind::File => (meta.len(), meta.modified().ok()),
        Kind::Directory => walk(path, warnings, 0).unwrap_or((0, meta.modified().ok())),
    };
    Some((kind, size_bytes, modified))
}

/// True when the size crosses the review threshold (2 GB).
pub fn is_review(size_bytes: u64) -> bool {
    size_bytes > REVIEW_LIMIT
}

/// Size and most recent date of a tree, without following links.
/// Locked or unreadable entries surface as warnings, not findings.
fn walk(
    path: &Path,
    warnings: &mut Vec<String>,
    depth: u32,
) -> io::Result<(u64, Option<SystemTime>)> {
    if depth > MAX_DEPTH {
        warnings.push(format!("{}: profundidad máxima, se omite", path.display()));
        return Ok((0, None));
    }

    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok((0, None));
    }

    let mtime = meta.modified().ok();
    if !meta.is_dir() {
        return Ok((meta.len(), mtime));
    }

    let mut total = 0u64;
    let mut latest = mtime;
    for entry in fs::read_dir(path)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warnings.push(format!("{}: {}", path.display(), e));
                continue;
            }
        };
        let child = entry.path();
        match walk(&child, warnings, depth + 1) {
            Ok((size, mtime)) => {
                total += size;
                if mtime.is_some_and(|t| latest.is_none_or(|l| t > l)) {
                    latest = mtime;
                }
            }
            Err(e) => warnings.push(format!("{}: {}", child.display(), e)),
        }
    }

    Ok((total, latest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::rule::{Category, DeepRule, Protection, Risk, RuleClass};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn sample_rule(root: &Path) -> Rule {
        Rule {
            id: "test".into(),
            app: "test".into(),
            category: Category::AppLeftover,
            description: "prueba".into(),
            justify: "hallazgo de prueba".into(),
            paths: vec![root.display().to_string()],
            risk: Risk::Low,
            class: RuleClass::OrphanData,
            value: None,
            native_command: None,
            requires_admin: false,
            protection: Protection::None,
            min_age: None,
            deep: DeepRule::default(),
            special: None,
        }
    }

    fn rule_with(category: Category, paths: &[&str]) -> Rule {
        Rule {
            id: "test".into(),
            app: "test".into(),
            category,
            description: "prueba".into(),
            justify: "hallazgo de prueba".into(),
            paths: paths.iter().map(|p| p.to_string()).collect(),
            risk: Risk::Low,
            class: RuleClass::InstantCache,
            value: None,
            native_command: None,
            requires_admin: false,
            protection: Protection::None,
            min_age: None,
            deep: DeepRule::default(),
            special: None,
        }
    }

    #[test]
    fn detects_directory_with_size() {
        let tmp = TempDir::new().unwrap();
        let sub = tmp.path().join("cache");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("data.bin"), [0u8; 5]).unwrap();

        let mut warnings = Vec::new();
        let finding = collect(&sample_rule(tmp.path()), &sub, &mut warnings).unwrap();

        assert_eq!(finding.kind, Kind::Directory);
        assert_eq!(finding.size_bytes, 5);
        assert!(finding.modified.is_some());
        assert!(warnings.is_empty());
        assert_eq!(finding.category, Some(Category::AppLeftover));
        assert!(!finding.review);
    }

    #[test]
    fn missing_path_is_silent_absence() {
        let tmp = TempDir::new().unwrap();
        let ghost = tmp.path().join("no-existe");
        let mut warnings = Vec::new();
        assert!(collect(&sample_rule(tmp.path()), &ghost, &mut warnings).is_none());
        assert!(warnings.is_empty());
    }

    #[test]
    fn scan_does_not_modify_tree() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.txt"), "hola").unwrap();
        let before = std::fs::read(tmp.path().join("a.txt")).unwrap();

        let mut warnings = Vec::new();
        collect(&sample_rule(tmp.path()), tmp.path(), &mut warnings);

        assert_eq!(std::fs::read(tmp.path().join("a.txt")).unwrap(), before);
    }

    #[test]
    fn review_flags_huge_sizes_only() {
        assert!(!is_review(2 * 1024 * 1024 * 1024));
        assert!(is_review(2 * 1024 * 1024 * 1024 + 1));
    }

    fn vars_for(tmp: &TempDir) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("LOCALAPPDATA".to_string(), tmp.path().display().to_string()),
            ("TEMP".to_string(), tmp.path().display().to_string()),
        ])
    }

    fn context<'a>(vars: &'a BTreeMap<String, String>, now: SystemTime) -> ScanContext<'a> {
        ScanContext { vars, now }
    }

    #[test]
    fn wildcard_lists_temp_children_but_not_temp_itself() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.tmp"), "aa").unwrap();
        let sub = tmp.path().join("syz");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("b.dat"), "bbb").unwrap();

        let vars = vars_for(&tmp);
        let context = context(&vars, SystemTime::now());
        let rule = rule_with(Category::Temp, &["%TEMP%/*"]);
        let mut warnings = Vec::new();
        let findings = collect_rule(&context, &rule, &mut warnings);

        let paths: Vec<&str> = findings.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&sub.display().to_string().as_str()));
        assert!(!paths.contains(&tmp.path().display().to_string().as_str()));
        assert_eq!(findings.len(), 2, "warnings: {warnings:?}");
    }

    #[test]
    fn wildcard_file_pattern_matches_only_names() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("thumbcache_1.db"), "x").unwrap();
        fs::write(tmp.path().join("thumbcache_idx.db"), "x").unwrap();
        fs::write(tmp.path().join("otro.db"), "x").unwrap();

        let vars = vars_for(&tmp);
        let context = context(&vars, SystemTime::now());
        let rule = rule_with(Category::AppCache, &["%LOCALAPPDATA%/thumbcache_*.db"]);
        let mut warnings = Vec::new();
        let findings = collect_rule(&context, &rule, &mut warnings);

        assert_eq!(findings.len(), 2, "warnings: {warnings:?}");
        assert!(findings.iter().all(|f| f.kind == Kind::File));
    }

    #[test]
    fn wildcard_mid_segment_needs_the_subpath() {
        let tmp = TempDir::new().unwrap();
        for profile in ["Default", "Profile 2", "Vacio"] {
            fs::create_dir_all(tmp.path().join("User Data").join(profile)).unwrap();
        }
        fs::create_dir_all(tmp.path().join("User Data/Default/Cache")).unwrap();
        fs::create_dir_all(tmp.path().join("User Data/Profile 2/Cache")).unwrap();
        fs::write(tmp.path().join("User Data/Default/Cache/f"), "x").unwrap();
        fs::write(tmp.path().join("User Data/Profile 2/Cache/f"), "x").unwrap();

        let vars = vars_for(&tmp);
        let context = context(&vars, SystemTime::now());
        let rule = rule_with(
            Category::BrowserCache,
            &["%LOCALAPPDATA%/User Data/*/Cache"],
        );
        let mut warnings = Vec::new();
        let findings = collect_rule(&context, &rule, &mut warnings);

        assert_eq!(findings.len(), 2, "warnings: {warnings:?}");
        assert!(findings
            .iter()
            .all(|f| f.path.contains("Cache") && !f.path.contains("Vacio")));
    }

    #[test]
    fn browser_blacklist_suppresses_findings() {
        let tmp = TempDir::new().unwrap();
        let profile = tmp.path().join("User Data/Default");
        fs::create_dir_all(profile.join("Cookies")).unwrap();
        fs::write(profile.join("Cookies/cookies.db"), "x").unwrap();
        fs::create_dir_all(profile.join("GPUCache")).unwrap();
        fs::write(profile.join("GPUCache/f"), "x").unwrap();

        let vars = vars_for(&tmp);
        let context = context(&vars, SystemTime::now());
        let rule = rule_with(
            Category::BrowserCache,
            &["%LOCALAPPDATA%/User Data/Default/*"],
        );
        let mut warnings = Vec::new();
        let findings = collect_rule(&context, &rule, &mut warnings);

        assert_eq!(findings.len(), 1, "warnings: {warnings:?}");
        assert!(findings[0].path.contains("GPUCache"));
        assert!(warnings
            .iter()
            .any(|w| w.contains("lista negra") && w.contains("Cookies")));
    }

    #[test]
    fn duplicated_paths_across_rules_appear_once() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.tmp"), "x").unwrap();

        let vars = vars_for(&tmp);
        let context = context(&vars, SystemTime::now());
        let rules = vec![
            rule_with(Category::Temp, &["%TEMP%/*"]),
            rule_with(Category::Temp, &["%LOCALAPPDATA%/*.tmp"]),
        ];
        let mut warnings = Vec::new();
        let findings = collect_categories(&context, &rules, &[Category::Temp], &mut warnings);

        assert_eq!(findings.len(), 1, "warnings: {warnings:?}");
    }

    #[test]
    fn min_age_filters_recent_files() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("logs");
        fs::create_dir(&file).unwrap();
        fs::write(file.join("app.log"), "x").unwrap();

        let vars = vars_for(&tmp);
        let old_rule = Rule {
            min_age: Some(Duration::from_secs(14 * 24 * 60 * 60)),
            ..rule_with(Category::AppCache, &["%LOCALAPPDATA%/logs"])
        };

        // Seen from an instant 30 days ahead, the log is old enough.
        let ahead = context(&vars, SystemTime::now() + Duration::from_secs(30 * 86400));
        let mut warnings = Vec::new();
        assert_eq!(collect_rule(&ahead, &old_rule, &mut warnings).len(), 1);

        // Seen from the past, the log is too recent to be listed.
        let behind = context(&vars, SystemTime::now() - Duration::from_secs(100 * 86400));
        assert_eq!(collect_rule(&behind, &old_rule, &mut Vec::new()).len(), 0);
    }

    #[test]
    fn target_dirs_need_a_stale_project() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("dev").join("proyecto").join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join("debug/app.exe"), "MZ").unwrap();

        let vars = vars_for(&tmp);
        let rule = Rule {
            special: Some(Special::CargoTargetDirs),
            ..rule_with(Category::DevCache, &["%LOCALAPPDATA%"])
        };

        // Injected 200 days ahead: the project is stale, target counts.
        let stale = context(&vars, SystemTime::now() + Duration::from_secs(200 * 86400));
        let mut warnings = Vec::new();
        let findings = collect_rule(&stale, &rule, &mut warnings);
        assert_eq!(findings.len(), 1, "warnings: {warnings:?}");
        assert_eq!(findings[0].path, target.display().to_string());

        // Injected now: the project was just created, target is skipped.
        let fresh = context(&vars, SystemTime::now());
        assert_eq!(collect_rule(&fresh, &rule, &mut Vec::new()).len(), 0);
    }

    #[test]
    fn target_walk_stops_at_max_depth() {
        let tmp = TempDir::new().unwrap();
        let deep = tmp.path().join("a/b/c/d/e/target");
        fs::create_dir_all(&deep).unwrap();

        let vars = vars_for(&tmp);
        let rule = Rule {
            special: Some(Special::CargoTargetDirs),
            ..rule_with(Category::DevCache, &["%LOCALAPPDATA%"])
        };
        let context = context(&vars, SystemTime::now() + Duration::from_secs(400 * 86400));
        let mut warnings = Vec::new();
        assert!(collect_rule(&context, &rule, &mut warnings).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn link_child_surfaces_as_warning_not_finding() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("enlace");
        if std::os::windows::fs::symlink_dir(&real, &link).is_err() {
            return; // sin privilegio no se puede comprobar
        }

        let vars = vars_for(&tmp);
        let context = context(&vars, SystemTime::now());
        let rule = rule_with(Category::Temp, &["%TEMP%/*"]);
        let mut warnings = Vec::new();
        let findings = collect_rule(&context, &rule, &mut warnings);

        assert!(
            !findings.iter().any(|f| f.path.contains("enlace")),
            "warnings: {warnings:?}"
        );
        assert!(warnings.iter().any(|w| w.contains("es un enlace")));
    }
}
