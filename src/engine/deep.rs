//! Leftover detection by footprint, not by name.
//!
//! The deep mode combines independent signals: install
//! anchors, known folders, expected executables and shortcuts
//! broken. It only classifies an orphan with verifiable absence and at
//! two distinct witness roots. It is strictly read-only.

use serde::Serialize;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::domain::assessment::Confidence;
use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::{self, Category, LocationKind, Risk, Rule};
use crate::engine::safety;
use crate::engine::scanner;
use crate::engine::score;
use crate::engine::shortcut;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum OrphanStatus {
    Orphan,
    Residual,
    Unverified,
}

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Signal {
    pub code: String,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Evidence {
    pub summary: String,
    pub witnesses: u8,
    pub signals: Vec<Signal>,
}

#[derive(Serialize, Clone, Debug)]
pub struct DeepFinding {
    pub rule_id: String,
    pub app: String,
    pub path: String,
    pub kind: Kind,
    pub size_bytes: u64,
    pub modified: Option<SystemTime>,
    pub location: LocationKind,
    pub status: OrphanStatus,
    pub confidence: Confidence,
    pub risk: Risk,
    pub evidence: Evidence,
}

/// Shortcut read from the Start Menu or the Desktop.
#[derive(Clone, Debug)]
pub struct LinkInfo {
    pub path: PathBuf,
    pub target: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Witness {
    AppData,
    LocalAppData,
    ProgramData,
    UserProfile,
    InstallDirNoExe,
    ShortcutDangling,
    Other,
}

impl Witness {
    fn label(self) -> &'static str {
        match self {
            Witness::AppData => "%APPDATA%",
            Witness::LocalAppData => "%LOCALAPPDATA%",
            Witness::ProgramData => "%PROGRAMDATA%",
            Witness::UserProfile => "perfil del usuario",
            Witness::InstallDirNoExe => "carpeta de instalación sin ejecutable",
            Witness::ShortcutDangling => "acceso directo roto",
            Witness::Other => "otra ubicación",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum AnchorState {
    Present,
    #[default]
    Absent,
    Unverifiable,
}

struct Env<'a> {
    vars: &'a BTreeMap<String, String>,
    roots: &'a [PathBuf],
    forbidden: &'a [PathBuf],
    excludes: &'a [String],
    whitelisted: &'a [String],
}

impl Env<'_> {
    fn is_blocked(&self, path: &str) -> bool {
        safety::is_excluded(path, self.excludes) || safety::is_excluded(path, self.whitelisted)
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    path: PathBuf,
    kind: Kind,
    size_bytes: u64,
    modified: Option<SystemTime>,
    source: LocationKind,
}

impl Candidate {
    fn source_rank(&self) -> u8 {
        match self.source {
            LocationKind::InstallDir => 0,
            LocationKind::Catalog => 1,
            LocationKind::Data => 2,
            LocationKind::Logs => 3,
            LocationKind::Telemetry => 4,
            LocationKind::Shortcut => 5,
        }
    }
}

#[derive(Default)]
struct Assessment {
    anchors: AnchorState,
    witnesses: BTreeSet<Witness>,
    signals: BTreeMap<String, String>,
}

impl Assessment {
    fn add_signal(&mut self, code: &str, detail: String) {
        match self.signals.entry(code.to_string()) {
            Entry::Vacant(slot) => {
                slot.insert(detail);
            }
            Entry::Occupied(mut slot) => {
                let existing = slot.get_mut();
                if !existing.contains(&detail) {
                    existing.push_str("; ");
                    existing.push_str(&detail);
                }
            }
        }
    }
}

/// Scans one app or the whole catalog without modifying anything.
pub fn scan_deep(
    vars: &BTreeMap<String, String>,
    app_filter: Option<&str>,
    excludes: &[String],
    whitelisted: &[String],
    warnings: &mut Vec<String>,
) -> Vec<DeepFinding> {
    let roots = safety::allowed_roots(vars);
    if roots.is_empty() {
        warnings.push("aviso: no hay raíces estándar disponibles; no se puede analizar".into());
        return Vec::new();
    }
    let forbidden = safety::blocked_roots(vars);
    let env = Env {
        vars,
        roots: &roots,
        forbidden: &forbidden,
        excludes,
        whitelisted,
    };

    let selected: Vec<Rule> = rule::catalog()
        .into_iter()
        // Only leftover rules carry the deep contract; general
        // category rules (with wildcards) are out of scope here.
        .filter(|rule| rule.category == Category::AppLeftover)
        .filter(|rule| app_filter.is_none_or(|name| rule.app.eq_ignore_ascii_case(name)))
        .collect();
    if selected.is_empty() {
        warnings.push(format!(
            "app desconocida: {}",
            app_filter.unwrap_or_default()
        ));
        return Vec::new();
    }

    let mut contexts: Vec<(Rule, Vec<PathBuf>)> = Vec::new();
    for rule in selected {
        let mut install_roots = Vec::new();
        for pattern in &rule.deep.install_roots {
            let Some(path) = expand_location(pattern, env.vars) else {
                continue;
            };
            if env.is_blocked(&path.display().to_string()) {
                continue;
            }
            match safety::validate_location(&path, env.roots, env.forbidden) {
                Ok(()) => install_roots.push(path),
                Err(e) => warnings.push(format!("{}: {}: {}", rule.app, pattern, e)),
            }
        }
        contexts.push((rule, install_roots));
    }

    let shortcuts = collect_shortcuts(&env, warnings);
    let mut attributed: Vec<Vec<LinkInfo>> = vec![Vec::new(); contexts.len()];
    for link in &shortcuts {
        let Some(target) = &link.target else {
            continue;
        };
        if fs::symlink_metadata(target).is_ok() {
            continue;
        }
        let link_text = link.path.display().to_string();
        let target_text = target.display().to_string();
        if env.is_blocked(&link_text) || env.is_blocked(&target_text) {
            continue;
        }
        if safety::validate_location(target, env.roots, env.forbidden).is_err() {
            continue;
        }
        let owners: Vec<usize> = contexts
            .iter()
            .enumerate()
            .filter(|(_, (_, install_roots))| {
                install_roots
                    .iter()
                    .any(|root| safety::path_under(target, root))
            })
            .map(|(index, _)| index)
            .collect();
        match owners.as_slice() {
            [] => {}
            [only] => attributed[*only].push(link.clone()),
            _ => warnings.push(format!(
                "acceso directo ambiguo ({} apps): {} -> {}",
                owners.len(),
                link_text,
                target_text
            )),
        }
    }

    let mut findings = Vec::new();
    for (index, (rule, install_roots)) in contexts.iter().enumerate() {
        findings.extend(scan_rule(
            rule,
            install_roots,
            &attributed[index],
            &env,
            warnings,
        ));
    }

    findings.sort_by(|a, b| {
        status_rank(a.status)
            .cmp(&status_rank(b.status))
            .then_with(|| a.app.cmp(&b.app))
            .then_with(|| {
                safety::normalize_path(Path::new(&a.path))
                    .cmp(&safety::normalize_path(Path::new(&b.path)))
            })
    });
    findings
}

/// Converts orphan findings into cleanable findings of the
/// `AppLeftover` category. Residual (app installed) and unverified
/// findings stay out: they are reported as evidence, never cleaned.
/// The rest of the deep detail (`DeepFinding`) remains internal.
pub fn orphan_findings(findings: &[DeepFinding]) -> Vec<Finding> {
    findings
        .iter()
        .filter(|finding| finding.status == OrphanStatus::Orphan)
        .map(|finding| {
            let mut clean = Finding {
                rule_id: finding.rule_id.clone(),
                app: finding.app.clone(),
                category: Some(Category::AppLeftover),
                path: finding.path.clone(),
                kind: finding.kind,
                size_bytes: finding.size_bytes,
                review: scanner::is_review(finding.size_bytes),
                modified: finding.modified,
                assessment: None,
            };
            clean.assessment = Some(score::assess_orphan(
                &clean,
                finding.confidence,
                finding.evidence.witnesses,
            ));
            clean
        })
        .collect()
}

fn status_rank(status: OrphanStatus) -> u8 {
    match status {
        OrphanStatus::Orphan => 0,
        OrphanStatus::Residual => 1,
        OrphanStatus::Unverified => 2,
    }
}

fn scan_rule(
    rule: &Rule,
    install_roots: &[PathBuf],
    links: &[LinkInfo],
    env: &Env<'_>,
    warnings: &mut Vec<String>,
) -> Vec<DeepFinding> {
    let mut assessment = Assessment::default();
    let mut candidates: Vec<Candidate> = Vec::new();

    // 1. Explicit installation anchors.
    for pattern in &rule.deep.anchors {
        let Some(path) = expand_location(pattern, env.vars) else {
            continue;
        };
        if let Err(e) = safety::validate_location(&path, env.roots, env.forbidden) {
            warnings.push(format!("{}: {}: {}", rule.app, pattern, e));
            continue;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!("{}: es un enlace, se ignora", path.display()));
            }
            Ok(_) => {
                assessment.anchors = AnchorState::Present;
                assessment.add_signal("install_anchor_present", path.display().to_string());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                assessment.anchors = AnchorState::Unverifiable;
                warnings.push(format!("{}: {}", path.display(), e));
            }
        }
    }

    // 2. Declared installation roots.
    for root in install_roots {
        match fs::symlink_metadata(root) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                assessment.anchors = AnchorState::Unverifiable;
                warnings.push(format!("{}: {}", root.display(), e));
                continue;
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                warnings.push(format!("{}: es un enlace, se ignora", root.display()));
                continue;
            }
            Ok(meta) if !meta.is_dir() => {
                warnings.push(format!("{}: no es una carpeta, se ignora", root.display()));
                continue;
            }
            Ok(_) => {}
        }

        match find_expected_executable(root, &rule.deep.executables) {
            Ok(Some(found)) => {
                assessment.anchors = AnchorState::Present;
                assessment.add_signal("install_anchor_present", found.display().to_string());
            }
            Ok(None) => {
                assessment.witnesses.insert(Witness::InstallDirNoExe);
                assessment.add_signal(
                    "install_dir_without_exe",
                    format!("{}: sin ejecutable esperado", root.display()),
                );
                if assessment.anchors != AnchorState::Present {
                    if let Some(candidate) = measure(rule, root, LocationKind::InstallDir, warnings)
                    {
                        candidates.push(candidate);
                    }
                }
            }
            Err(e) => {
                assessment.anchors = AnchorState::Unverifiable;
                warnings.push(format!("{}: {}", root.display(), e));
            }
        }
    }

    // 3. Catalog classic and auxiliary paths.
    for pattern in &rule.paths {
        add_candidate(
            rule,
            pattern,
            LocationKind::Catalog,
            &mut assessment,
            &mut candidates,
            env,
            warnings,
        );
    }
    for location in &rule.deep.locations {
        add_candidate(
            rule,
            &location.path,
            location.kind,
            &mut assessment,
            &mut candidates,
            env,
            warnings,
        );
    }

    // 4. Orphan shortcuts attributed to this app.
    for link in links {
        let Some(target) = &link.target else {
            continue;
        };
        let link_text = link.path.display().to_string();
        if env.is_blocked(&link_text) {
            continue;
        }
        assessment.witnesses.insert(Witness::ShortcutDangling);
        assessment.add_signal(
            "shortcut_dangling",
            format!("{} -> {} (no existe)", link_text, target.display()),
        );
        if let Some(candidate) = measure(rule, &link.path, LocationKind::Shortcut, warnings) {
            candidates.push(candidate);
        }
    }

    if assessment.anchors == AnchorState::Present {
        candidates.retain(|candidate| candidate.source != LocationKind::InstallDir);
    }

    // 5. Avoids duplicates from nesting: keeps the shortest path.
    candidates.sort_by(|a, b| {
        let a_text = safety::normalize_path(&a.path);
        let b_text = safety::normalize_path(&b.path);
        a_text
            .len()
            .cmp(&b_text.len())
            .then_with(|| a.source_rank().cmp(&b.source_rank()))
    });
    let mut kept: Vec<Candidate> = Vec::new();
    for candidate in candidates {
        let text = safety::normalize_path(&candidate.path);
        let nested = kept.iter().any(|existing| {
            let existing_text = safety::normalize_path(&existing.path);
            text == existing_text || is_within_normalized(&text, &existing_text)
        });
        if !nested {
            kept.push(candidate);
        }
    }

    let (status, confidence) = classify(assessment.anchors, assessment.witnesses.len());
    let evidence = build_evidence(&assessment, status);

    kept.into_iter()
        .map(|candidate| DeepFinding {
            rule_id: rule.id.clone(),
            app: rule.app.clone(),
            path: candidate.path.display().to_string(),
            kind: candidate.kind,
            size_bytes: candidate.size_bytes,
            modified: candidate.modified,
            location: candidate.source,
            status,
            confidence,
            risk: rule.risk,
            evidence: evidence.clone(),
        })
        .collect()
}

fn add_candidate(
    rule: &Rule,
    pattern: &str,
    source: LocationKind,
    assessment: &mut Assessment,
    candidates: &mut Vec<Candidate>,
    env: &Env<'_>,
    warnings: &mut Vec<String>,
) {
    let Some(path) = expand_location(pattern, env.vars) else {
        return;
    };
    let path_text = path.display().to_string();
    if env.is_blocked(&path_text) {
        return;
    }
    if let Err(e) = safety::validate_location(&path, env.roots, env.forbidden) {
        warnings.push(format!("{}: {}: {}", rule.app, pattern, e));
        return;
    }
    let Some(candidate) = measure(rule, &path, source, warnings) else {
        return;
    };

    let witness = match source {
        LocationKind::Catalog
        | LocationKind::Data
        | LocationKind::Logs
        | LocationKind::Telemetry => witness_for(&path, env.vars),
        LocationKind::InstallDir => Witness::InstallDirNoExe,
        LocationKind::Shortcut => Witness::ShortcutDangling,
    };
    assessment.witnesses.insert(witness);
    assessment.add_signal(signal_code(source, witness), path_text);
    candidates.push(candidate);
}

fn measure(
    rule: &Rule,
    path: &Path,
    source: LocationKind,
    warnings: &mut Vec<String>,
) -> Option<Candidate> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            warnings.push(format!("{}: es un enlace, se ignora", path.display()));
            return None;
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            warnings.push(format!("{}: {}", path.display(), e));
            return None;
        }
    }

    let finding = scanner::collect(rule, path, warnings)?;
    Some(Candidate {
        path: path.to_path_buf(),
        kind: finding.kind,
        size_bytes: finding.size_bytes,
        modified: finding.modified,
        source,
    })
}

fn signal_code(source: LocationKind, witness: Witness) -> &'static str {
    match source {
        LocationKind::Catalog => "catalog_residue",
        LocationKind::Data => match witness {
            Witness::AppData => "appdata_residue",
            Witness::LocalAppData => "localappdata_residue",
            Witness::ProgramData => "programdata_residue",
            Witness::UserProfile => "userprofile_residue",
            _ => "other_residue",
        },
        LocationKind::Logs => "logs_residue",
        LocationKind::Telemetry => "telemetry_residue",
        LocationKind::InstallDir => "install_dir_without_exe",
        LocationKind::Shortcut => "shortcut_dangling",
    }
}

fn witness_for(path: &Path, vars: &BTreeMap<String, String>) -> Witness {
    let path_text = safety::normalize_path(path);
    let mut best: Option<(usize, Witness)> = None;
    for (key, witness) in [
        ("APPDATA", Witness::AppData),
        ("LOCALAPPDATA", Witness::LocalAppData),
        ("PROGRAMDATA", Witness::ProgramData),
        ("USERPROFILE", Witness::UserProfile),
    ] {
        let Some(value) = vars.get(key) else {
            continue;
        };
        let root = safety::normalize_path(Path::new(value));
        if root.is_empty() || !is_within_or_equal(&path_text, &root) {
            continue;
        }
        let better = best.map(|(length, _)| root.len() > length).unwrap_or(true);
        if better {
            best = Some((root.len(), witness));
        }
    }
    best.map(|(_, witness)| witness).unwrap_or(Witness::Other)
}

fn is_within_or_equal(path: &str, root: &str) -> bool {
    path == root || is_within_normalized(path, root)
}

fn is_within_normalized(path: &str, parent: &str) -> bool {
    !parent.is_empty()
        && path.starts_with(parent)
        && path.as_bytes().get(parent.len()) == Some(&b'\\')
}

fn expand_location(pattern: &str, vars: &BTreeMap<String, String>) -> Option<PathBuf> {
    let expanded = rule::expand_path(pattern, vars);
    if expanded.display().to_string().contains('%') {
        return None;
    }
    Some(expanded)
}

fn classify(anchors: AnchorState, witnesses: usize) -> (OrphanStatus, Confidence) {
    match anchors {
        AnchorState::Present => (OrphanStatus::Residual, Confidence::High),
        AnchorState::Unverifiable => (OrphanStatus::Unverified, Confidence::Low),
        AnchorState::Absent => match witnesses {
            0 | 1 => (OrphanStatus::Unverified, Confidence::Low),
            2 => (OrphanStatus::Orphan, Confidence::Medium),
            _ => (OrphanStatus::Orphan, Confidence::High),
        },
    }
}

fn build_evidence(assessment: &Assessment, status: OrphanStatus) -> Evidence {
    let witness_count = assessment.witnesses.len().min(u8::MAX as usize) as u8;
    let labels: Vec<&str> = assessment
        .witnesses
        .iter()
        .map(|witness| witness.label())
        .collect();
    let summary = match status {
        OrphanStatus::Residual => {
            if assessment.signals.contains_key("shortcut_dangling") {
                "La app está instalada; quedan datos en uso y puede haber un acceso directo roto."
                    .to_string()
            } else {
                "La app está instalada; estos datos están en uso.".to_string()
            }
        }
        OrphanStatus::Orphan => format!(
            "La app no está instalada y quedan {} testigo(s) independiente(s): {}.",
            witness_count,
            labels.join(", ")
        ),
        OrphanStatus::Unverified => format!(
            "No se puede demostrar que la app esté desinstalada ({} testigo(s): {}); no se recomienda borrar.",
            witness_count,
            labels.join(", ")
        ),
    };
    let signals = assessment
        .signals
        .iter()
        .map(|(code, detail)| Signal {
            code: code.clone(),
            detail: detail.clone(),
        })
        .collect();
    Evidence {
        summary,
        witnesses: witness_count,
        signals,
    }
}

fn find_expected_executable(root: &Path, executables: &[String]) -> io::Result<Option<PathBuf>> {
    if executables.is_empty() {
        return Ok(None);
    }
    find_executable_at(root, executables, 0)
}

fn find_executable_at(
    dir: &Path,
    executables: &[String],
    depth: u32,
) -> io::Result<Option<PathBuf>> {
    if depth > 2 {
        return Ok(None);
    }
    let mut subdirs = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                if executables.iter().any(|exe| exe.eq_ignore_ascii_case(name)) {
                    return Ok(Some(path));
                }
            }
        } else if meta.is_dir() {
            subdirs.push(path);
        }
    }
    for subdir in subdirs {
        if let Some(found) = find_executable_at(&subdir, executables, depth + 1)? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

fn collect_shortcuts(env: &Env<'_>, warnings: &mut Vec<String>) -> Vec<LinkInfo> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for pattern in shortcut::scope_patterns() {
        let Some(root) = expand_location(pattern, env.vars) else {
            continue;
        };
        match fs::symlink_metadata(&root) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                warnings.push(format!("{}: {}", root.display(), e));
                continue;
            }
        }
        if let Err(e) = safety::validate_location(&root, env.roots, env.forbidden) {
            warnings.push(format!("{}: {}", root.display(), e));
            continue;
        }
        let mut blocked: Vec<String> = env.excludes.to_vec();
        blocked.extend_from_slice(env.whitelisted);
        shortcut::collect_links(&root, &blocked, warnings, &mut paths);
    }
    paths.sort();
    paths.dedup();

    let mut links = Vec::new();
    for path in paths {
        if env.is_blocked(&path.display().to_string()) {
            continue;
        }
        match shortcut::target(&path) {
            Ok(Some(target)) => links.push(LinkInfo {
                path,
                target: Some(target),
            }),
            // A shortcut without a verifiable absolute target proves nothing.
            Ok(None) => {}
            Err(error) => warnings.push(error),
        }
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::rule::{Category, DeepLocation, DeepRule};
    use crate::engine::safety;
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
                ("PROGRAMFILES", "PF"),
                ("PROGRAMFILES(X86)", "PFx86"),
                ("PROGRAMDATA", "PD"),
                ("PUBLIC", "Publico"),
                ("SYSTEMROOT", "Windows"),
                ("SYSTEMDRIVE", "SD"),
            ] {
                let path = tmp.path().join(dir);
                fs::create_dir_all(&path).unwrap();
                vars.insert(key.to_string(), path.display().to_string());
            }
            Self { _tmp: tmp, vars }
        }

        fn path(&self, key: &str) -> PathBuf {
            PathBuf::from(&self.vars[key])
        }

        fn join(&self, key: &str, rest: &str) -> PathBuf {
            self.path(key).join(rest)
        }

        fn file(&self, path: &Path, contents: &[u8]) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, contents).unwrap();
        }

        fn scan(&self, app: &str, whitelist: &[String]) -> (Vec<DeepFinding>, Vec<String>) {
            let mut warnings = Vec::new();
            let findings = scan_deep(&self.vars, Some(app), &[], whitelist, &mut warnings);
            (findings, warnings)
        }
    }

    #[test]
    fn only_orphans_become_cleanable_findings() {
        let deep_finding = |status: OrphanStatus| DeepFinding {
            rule_id: "discord-residual".into(),
            app: "discord".into(),
            path: r"C:\u\AppData\Roaming\discord".into(),
            kind: Kind::Directory,
            size_bytes: 10,
            modified: None,
            location: LocationKind::Catalog,
            status,
            confidence: Confidence::High,
            risk: Risk::Low,
            evidence: Evidence {
                summary: "test".into(),
                witnesses: 3,
                signals: Vec::new(),
            },
        };
        let findings = orphan_findings(&[
            deep_finding(OrphanStatus::Orphan),
            deep_finding(OrphanStatus::Residual),
            deep_finding(OrphanStatus::Unverified),
        ]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, Some(Category::AppLeftover));
        assert_eq!(findings[0].path, r"C:\u\AppData\Roaming\discord");
        assert!(!findings[0].review);
    }

    #[test]
    fn classification_thresholds() {
        assert_eq!(
            classify(AnchorState::Present, 0),
            (OrphanStatus::Residual, Confidence::High)
        );
        assert_eq!(
            classify(AnchorState::Unverifiable, 9),
            (OrphanStatus::Unverified, Confidence::Low)
        );
        assert_eq!(
            classify(AnchorState::Absent, 1),
            (OrphanStatus::Unverified, Confidence::Low)
        );
        assert_eq!(
            classify(AnchorState::Absent, 2),
            (OrphanStatus::Orphan, Confidence::Medium)
        );
        assert_eq!(
            classify(AnchorState::Absent, 3),
            (OrphanStatus::Orphan, Confidence::High)
        );
    }

    #[test]
    fn detects_discord_orphan_with_evidence() {
        let fx = Fixture::new();
        let install = fx.join("LOCALAPPDATA", "Discord");
        fs::create_dir_all(install.join("app-1.0.9000")).unwrap();
        fx.file(&fx.join("APPDATA", "discord/logs/main.log"), b"x");

        let target = install.join("Discord.exe");
        let link = fx.join(
            "APPDATA",
            "Microsoft/Windows/Start Menu/Programs/Discord.lnk",
        );
        fx.file(
            &link,
            &crate::engine::shortcut::synthetic_ansi_link(&target.display().to_string()),
        );

        let (findings, warnings) = fx.scan("discord", &[]);
        let orphans: Vec<_> = findings
            .iter()
            .filter(|finding| finding.status == OrphanStatus::Orphan)
            .collect();
        assert!(!orphans.is_empty(), "warnings: {warnings:?}");
        assert!(orphans
            .iter()
            .all(|finding| finding.confidence == Confidence::High));
        assert!(findings
            .iter()
            .any(|finding| finding.path == install.display().to_string()));

        let evidence = &orphans[0].evidence;
        let codes: Vec<&str> = evidence
            .signals
            .iter()
            .map(|signal| signal.code.as_str())
            .collect();
        assert!(codes.contains(&"install_dir_without_exe"));
        assert!(codes.contains(&"shortcut_dangling"));
        assert!(evidence.witnesses >= 3);
        assert!(!evidence.summary.is_empty());
    }

    #[test]
    fn installed_app_never_reports_orphan() {
        let fx = Fixture::new();
        fx.file(&fx.join("LOCALAPPDATA", "Discord/Update.exe"), b"MZ");
        fx.file(&fx.join("APPDATA", "discord/logs/main.log"), b"x");

        let (findings, _) = fx.scan("discord", &[]);
        assert!(!findings.is_empty());
        assert!(findings
            .iter()
            .all(|finding| finding.status != OrphanStatus::Orphan));
        assert!(findings
            .iter()
            .any(|finding| finding.status == OrphanStatus::Residual));
    }

    #[test]
    fn single_witness_is_unverified_not_orphan() {
        let fx = Fixture::new();
        fx.file(&fx.join("APPDATA", "discord/settings.json"), b"{}");

        let (findings, _) = fx.scan("discord", &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].status, OrphanStatus::Unverified);
        assert_eq!(findings[0].confidence, Confidence::Low);
        assert_eq!(findings[0].evidence.witnesses, 1);
    }

    #[test]
    fn witnesses_count_by_distinct_root() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.join("PROGRAMDATA", "Docker")).unwrap();
        fs::create_dir_all(fx.join("PROGRAMDATA", "DockerDesktop")).unwrap();

        let (findings, _) = fx.scan("docker", &[]);
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .all(|finding| finding.status == OrphanStatus::Unverified));
        assert!(findings
            .iter()
            .all(|finding| finding.evidence.witnesses == 1));
    }

    #[test]
    fn nested_paths_are_deduped() {
        let fx = Fixture::new();
        fx.file(&fx.join("APPDATA", "discord/logs/main.log"), b"x");

        let (findings, _) = fx.scan("discord", &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].path,
            fx.join("APPDATA", "discord").display().to_string()
        );
    }

    #[test]
    fn whitelist_suppresses_paths_and_shortcuts() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.join("LOCALAPPDATA", "Discord")).unwrap();
        fx.file(&fx.join("APPDATA", "discord/logs/main.log"), b"x");
        let target = fx.join("LOCALAPPDATA", "Discord/Discord.exe");
        let link = fx.join(
            "APPDATA",
            "Microsoft/Windows/Start Menu/Programs/Discord.lnk",
        );
        fx.file(
            &link,
            &crate::engine::shortcut::synthetic_ansi_link(&target.display().to_string()),
        );

        let appdata = fx.join("APPDATA", "discord").display().to_string();
        let (findings, _) = fx.scan("discord", std::slice::from_ref(&appdata));
        assert!(findings
            .iter()
            .all(|finding| !finding.path.starts_with(&appdata)));
        assert!(findings
            .iter()
            .any(|finding| finding.location == LocationKind::Shortcut));
    }

    #[test]
    fn whitelist_target_suppresses_shortcut() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.join("LOCALAPPDATA", "Discord")).unwrap();
        let target = fx.join("LOCALAPPDATA", "Discord/Discord.exe");
        let link = fx.join(
            "APPDATA",
            "Microsoft/Windows/Start Menu/Programs/Discord.lnk",
        );
        fx.file(
            &link,
            &crate::engine::shortcut::synthetic_ansi_link(&target.display().to_string()),
        );

        let (findings, _) = fx.scan("discord", &[target.display().to_string()]);
        assert!(findings
            .iter()
            .all(|finding| finding.location != LocationKind::Shortcut));
    }

    #[test]
    fn system_location_is_rejected() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.join("SYSTEMROOT", "Evil")).unwrap();
        let rule = Rule {
            id: "test".into(),
            app: "test".into(),
            category: Category::AppLeftover,
            description: "test".into(),
            justify: "test".into(),
            paths: Vec::new(),
            risk: Risk::Low,
            class: crate::domain::rule::RuleClass::SystemData,
            value: None,
            native_command: None,
            requires_admin: false,
            protection: crate::domain::rule::Protection::None,
            min_age: None,
            special: None,
            deep: DeepRule {
                install_roots: Vec::new(),
                anchors: Vec::new(),
                executables: vec!["x.exe".into()],
                locations: vec![DeepLocation {
                    path: "%SYSTEMROOT%/Evil".into(),
                    kind: LocationKind::Data,
                    note: "test",
                }],
            },
        };
        let roots = safety::allowed_roots(&fx.vars);
        let forbidden = safety::blocked_roots(&fx.vars);
        let env = Env {
            vars: &fx.vars,
            roots: &roots,
            forbidden: &forbidden,
            excludes: &[],
            whitelisted: &[],
        };
        let mut warnings = Vec::new();
        let findings = scan_rule(&rule, &[], &[], &env, &mut warnings);
        assert!(findings.is_empty());
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("ubicaciones permitidas")));
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let file = fx.join("APPDATA", "discord/settings.json");
        fx.file(&file, b"contenido");
        let before = fs::read(&file).unwrap();

        let _ = fx.scan("discord", &[]);

        assert_eq!(fs::read(&file).unwrap(), before);
    }

    #[test]
    fn unknown_app_returns_warning() {
        let fx = Fixture::new();
        let (findings, warnings) = fx.scan("no-existe", &[]);
        assert!(findings.is_empty());
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("app desconocida")));
    }

    #[test]
    fn deep_finding_json_uses_evidence_field() {
        let fx = Fixture::new();
        fx.file(&fx.join("APPDATA", "discord/settings.json"), b"{}");
        fs::create_dir_all(fx.join("LOCALAPPDATA", "Discord")).unwrap();

        let (findings, warnings) = fx.scan("discord", &[]);
        assert!(!findings.is_empty(), "warnings: {warnings:?}");
        let json = serde_json::to_string(&findings).unwrap();
        assert!(json.contains("\"evidence\":{\"summary\":"));
        assert!(json.contains("\"signals\":["));
        // at least two witnesses: catalog residue + install folder without the exe
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let witnesses = parsed[0]["evidence"]["witnesses"]
            .as_u64()
            .expect("witnesses numérico");
        assert!(witnesses >= 2, "witnesses = {witnesses}");
    }
}
