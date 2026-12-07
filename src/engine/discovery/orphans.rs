//! Generic orphan discovery: leftovers of apps the catalog never names.
//!
//! Every first-level directory in the data trees is one candidate app.
//! A candidate is a leftover only when the inventory cannot match it
//! (no install entry, no shortcut, no process) and at least two
//! independent witnesses prove the absence. Findings never reach
//! `Safe`, and folders with user data stay in `Keep`. Read-only.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::domain::app::normalize_name;
use crate::domain::assessment::{Assessment, Reason, Recommendation, Signal, Value};
use crate::domain::finding::Finding;
use crate::domain::rule::{self, Category};
use crate::engine::inventory::Inventory;
use crate::engine::{protect, safety, scanner, score, sniff};

/// Rule id of every finding produced here.
const RULE_ID: &str = "discovery-orphans";

/// Trees where one first-level folder is one app. `%USERPROFILE%`
/// only contributes dot directories (`.app` style data folders).
const ROOT_PATTERNS: &[&str] = &[
    "%APPDATA%",
    "%LOCALAPPDATA%",
    "%LOCALAPPDATA%/Programs",
    "%PROGRAMDATA%",
    "%USERPROFILE%",
];

const PROFILE_PATTERN: &str = "%USERPROFILE%";

/// Shared vendor and system roots: not one app, catalog territory.
const SHARED_ROOTS: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "programs",
    "common files",
    "systemtemp",
    // Windows Update and installer roots under %PROGRAMDATA%.
    "softwaredistribution",
    "package cache",
    "usoprivate",
    "usoshared",
    "whesvc",
    "ssh",
    // Windows services and virtualized system data.
    "comms",
    "connecteddevicesplatform",
    "elevateddiagnostics",
    "inethistory",
    "peerdistrepub",
    "placeholdertilelogofolder",
    "publishers",
    "toastnotificationmanagercompat",
    "virtualstore",
    // Shared installers and setup data; the installers engine owns them.
    "common",
    "visual studio setup",
    // Shared home roots; catalog rules cover their known caches.
    ".cache",
    ".config",
    ".local",
    ".npm",
    ".cargo",
    ".rustup",
    ".bun",
    ".gradle",
    ".m2",
    ".nuget",
    ".vscode",
    ".vscode-shared",
    ".android",
    ".kube",
    ".docker",
    ".ssh",
    ".gnupg",
    ".git",
];

/// Vendor folders with several products under one name. They are not
/// one app, so the generic walk leaves them to catalog rules.
fn is_shared_root(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SHARED_ROOTS.contains(&lower.as_str())
        || lower.starts_with("microsoft ")
        || lower.starts_with("mozilla-")
        || lower.starts_with("regid.")
}

/// Vendor roots that stay visible but never cleanable: one folder holds the
/// data of several products, so cleaning it would delete too much.
const VENDOR_ROOTS: &[&str] = &[
    "adobe",
    "amd",
    "apple",
    "awstoolkit",
    "e2esoft",
    "electronic arts",
    "hp",
    "hpe",
    "iobit",
    "mozilla",
    "openai",
    "origin",
    "proton",
    "reincubate",
    "samsung",
    "soliddocuments",
    "vs revo group",
    "windows app certification kit",
];

fn is_vendor_root(name: &str) -> bool {
    VENDOR_ROOTS.contains(&normalize_name(name).as_str())
}

/// Data folders of active developer tools. The catalog cleans their known
/// caches; the root folder itself stays. Kept, never cleanable.
const DEV_ROOTS: &[&str] = &[
    "biome",
    "biomejs",
    "cagent",
    "chrome devtools mcp",
    "cloud code",
    "docker secrets engine",
    "go",
    "goimports",
    "gopls",
    "icube remote ssh",
    "mcp auth",
    "ms ad",
    "ms playwright go",
    "ms playwright mcp",
    "ngrok",
    "node addon native custom loader",
    "npm",
    "npm cache",
    "pi",
    "prisma",
    "swc",
    "xdg config",
];

fn is_dev_root(name: &str) -> bool {
    DEV_ROOTS.contains(&normalize_name(name).as_str())
}

/// Reason to keep a shared, multi-product or developer-tool root. `None`
/// leaves the folder in the normal generic assessment.
fn keep_reason(name: &str) -> Option<&'static str> {
    if is_vendor_root(name) {
        Some("Datos de un fabricante con varios productos. Consérvalos y limpia cada app por separado.")
    } else if is_dev_root(name) {
        Some("Datos de una herramienta de desarrollo. Consérvalos; sus cachés se limpian desde el catálogo.")
    } else {
        None
    }
}

/// Updater downloads and per-tool Node caches are not app data. A later
/// `installers` engine owns them; the orphan walk skips them.
fn is_tool_cache(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["-updater", "_updater", "-nodejs", "_nodejs"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// Independent witnesses required to report a leftover.
const MIN_WITNESSES: usize = 2;

/// Weight of each witness in the evidence score. A missing install
/// entry is the strongest proof; each other witness adds less.
const WITNESS_BASE_SCORE: i16 = 15;
const WITNESS_STEP_SCORE: i16 = 15;

/// Extra score when the folder has not been touched for a long time.
const STALE_SCORE: i16 = 10;
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(180 * 24 * 60 * 60);

/// Extensions that mark the content as user data: settings, saves,
/// licenses. The folder keeps its `Keep` recommendation with them.
const USER_DATA_EXTENSIONS: &[&str] = &[
    "json", "xml", "ini", "cfg", "config", "db", "sqlite", "sqlite3", "sav", "dat", "license",
    "lic",
];

/// File names that mark credentials inside the candidate folder.
const CREDENTIAL_NAMES: &[&str] = &["credentials", "cookies", "auth", "token", "license"];

/// Reports generic app leftovers as findings of the `AppLeftover`
/// category. Read-only; problems go to `warnings`.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    catalog: &[String],
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let roots = safety::allowed_roots(ctx.vars);
    let forbidden = safety::blocked_roots(ctx.vars);
    let mut findings = Vec::new();
    for pattern in ROOT_PATTERNS {
        let root = rule::expand_path(pattern, ctx.vars);
        for app_dir in app_dirs(&root, *pattern == PROFILE_PATTERN, warnings) {
            if let Err(e) = safety::validate_location(&app_dir, &roots, &forbidden) {
                warnings.push(format!("{}: {}", app_dir.display(), e));
                continue;
            }
            if catalog_covers(&app_dir, catalog) || is_windows_backup(&app_dir) {
                continue;
            }
            if let Some(finding) = report(ctx, inventory, &app_dir, warnings) {
                findings.push(finding);
            }
        }
    }
    findings.sort_by(|a, b| {
        safety::normalize_path(Path::new(&a.path)).cmp(&safety::normalize_path(Path::new(&b.path)))
    });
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
        if dot_only && !name.starts_with('.') {
            continue;
        }
        if is_shared_root(name) || is_tool_cache(name) {
            continue;
        }
        dirs.push(path);
    }
    dirs
}

/// True when a catalog location is the candidate or lives inside it: the
/// catalog already knows that tree, so the generic walk leaves it alone.
fn catalog_covers(candidate: &Path, catalog: &[String]) -> bool {
    let candidate = candidate.display().to_string();
    catalog
        .iter()
        .any(|path| safety::is_excluded(path, std::slice::from_ref(&candidate)))
}

/// Windows keeps its setup compatibility backup here. It is not app data.
fn is_windows_backup(app_dir: &Path) -> bool {
    app_dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("Backup"))
        && app_dir.join("lastCompatBackupTime.txt").is_file()
}

/// Collects the witnesses of the absence for one candidate folder.
/// The folder name is matched against the inventory exactly as the
/// registry would name the app.
fn witnesses(app_dir: &Path, inventory: &Inventory, name: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let app_text = app_dir.display().to_string();
    let installed = inventory.is_installed(name)
        || inventory.is_installed(&app_text)
        || has_installed_child(app_dir, inventory);
    if !installed {
        out.push((
            "app_absent",
            format!("{name}: sin entrada de desinstalación"),
        ));
    }
    if !inventory.is_running(name) {
        out.push(("not_running", format!("{name}: sin proceso en ejecución")));
    }
    out
}

/// A vendor wrapper folder belongs to the app inside: `aha_doctor/Trae`
/// while `TRAE (User)` is installed. First-level names only.
fn has_installed_child(app_dir: &Path, inventory: &Inventory) -> bool {
    let Ok(entries) = fs::read_dir(app_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|child| inventory.is_installed_exact(child))
    })
}

/// Builds the finding when the evidence reaches the threshold.
fn report(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    app_dir: &Path,
    warnings: &mut Vec<String>,
) -> Option<Finding> {
    let name = app_dir
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.trim_start_matches('.').to_string())?;
    let witnesses = witnesses(app_dir, inventory, &name);
    if witnesses.len() < MIN_WITNESSES {
        return None;
    }
    let kept = keep_reason(&name);

    let (kind, size_bytes, modified) = scanner::measure(app_dir, warnings)?;
    let mut signals = vec![Signal::AppAbsent, Signal::OrphanEvidence];
    if let Some(modified) = modified {
        if ctx
            .now
            .checked_sub(STALE_AFTER)
            .is_some_and(|cutoff| modified <= cutoff)
        {
            signals.push(Signal::Stale);
        }
    }

    let mut finding = Finding {
        rule_id: RULE_ID.into(),
        app: name.clone(),
        category: Some(Category::AppLeftover),
        path: app_dir.display().to_string(),
        kind,
        size_bytes,
        review: scanner::is_review(size_bytes),
        modified,
        assessment: None,
    };
    finding.assessment = Some(assess(&finding, &signals, &witnesses, kept));
    Some(finding)
}

/// Assessment for one discovered leftover. The recommendation never
/// rises above `Review`: generic discovery has no verified anchors.
/// User data inside (settings, saves, credentials) is a hard veto.
fn assess(
    finding: &Finding,
    signals: &[Signal],
    witnesses: &[(&'static str, String)],
    kept: Option<&'static str>,
) -> Assessment {
    let mut assessment = score::assess_generic(finding, signals);
    let user_data = contains_user_data(&PathBuf::from(&finding.path));
    let forbidden = protect::is_forbidden(&finding.path);

    // The generic walk has no verified anchors: cap at `Review`.
    assessment.recommendation = Recommendation::Review.max(assessment.recommendation);

    if let Some(what_if) = kept {
        assessment.recommendation = Recommendation::Keep;
        assessment.what_if = what_if.into();
        assessment.reasons.push(Reason {
            code: Signal::SharedRoot,
            detail: "Raíz compartida de varios productos o de una herramienta: no es una sola app."
                .into(),
            weight: 0,
        });
    }
    let score_value = witnesses_score(witnesses.len())
        + if signals.contains(&Signal::Stale) {
            STALE_SCORE
        } else {
            0
        };
    assessment.score = Some(score_value);

    if user_data || forbidden.is_some() {
        assessment.recommendation = Recommendation::Keep;
        assessment.value = Value::UserData;
        assessment.reasons.push(Reason {
            code: Signal::UserContent,
            detail: "La carpeta contiene datos de usuario (ajustes, partidas o credenciales): consérvala.".into(),
            weight: 0,
        });
    }
    assessment
}

/// Evidence score: base for reaching the witness threshold plus one
/// step per extra witness. Kept separate so tests can pin it.
fn witnesses_score(count: usize) -> i16 {
    WITNESS_BASE_SCORE + WITNESS_STEP_SCORE * (count as i16 - 1)
}

/// First-level probe for user data inside the candidate folder: file
/// names and, when the name says nothing, the content's magic number.
fn contains_user_data(app_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(app_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if CREDENTIAL_NAMES.iter().any(|term| lower.contains(term)) {
            return true;
        }
        if path.is_file() {
            if let Some(extension) = path.extension().and_then(|extension| extension.to_str()) {
                if USER_DATA_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()) {
                    return true;
                }
            }
            // The name says nothing: ask the content itself.
            if sniff::is_user_content(&path) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::app::{AppRecord, AppSource};
    use std::collections::BTreeMap;
    use std::time::{Duration, SystemTime};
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
            self.scan_with_catalog(records, &[])
        }

        fn scan_with_catalog(&self, records: Vec<AppRecord>, catalog: &[String]) -> Vec<Finding> {
            let context = scanner::ScanContext {
                vars: &self.vars,
                // Mid window: fresh enough to avoid the stale signal.
                now: SystemTime::now() + Duration::from_secs(90 * 24 * 60 * 60),
            };
            let inventory = Inventory::build(records);
            scan(&context, &inventory, catalog, &mut Vec::new())
        }
    }

    fn installed_app(name: &str) -> AppRecord {
        AppRecord {
            name: name.into(),
            version: None,
            install_location: None,
            executable: None,
            source: AppSource::Registry,
            uninstall: None,
        }
    }

    #[test]
    fn absent_folder_with_no_conflicts_is_reported() {
        let fx = Fixture::new();
        let dir = fx.app("APPDATA", "leftoverapp");
        fx.file(&dir.join("data.bin"), b"12345");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "discovery-orphans");
        assert_eq!(finding.app, "leftoverapp");
        assert_eq!(finding.category, Some(Category::AppLeftover));
        assert_eq!(finding.path, dir.display().to_string());
        let assessment = finding.assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
    }

    #[test]
    fn installed_app_is_never_reported() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/data.bin"), b"x");

        let findings = fx.scan(vec![installed_app("MyApp")]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn running_app_is_never_reported() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "myapp/data.bin"), b"x");

        let findings = fx.scan(vec![AppRecord {
            name: "myapp".into(),
            version: None,
            install_location: None,
            executable: None,
            source: AppSource::Process,
            uninstall: None,
        }]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn user_data_folder_is_keep() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "leftoverapp/settings.json"), b"{}");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Keep);
        assert_eq!(assessment.value, Value::UserData);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::UserContent));
    }

    #[test]
    fn vendor_root_is_keep_with_a_reason() {
        let fx = Fixture::new();
        fx.file(&fx.app("PROGRAMDATA", "Samsung/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Keep);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::SharedRoot));
    }

    #[test]
    fn installed_vendor_app_hides_its_root() {
        let fx = Fixture::new();
        fx.file(&fx.app("PROGRAMDATA", "Samsung/data.bin"), b"x");

        let findings = fx.scan(vec![installed_app("Samsung Magician")]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn credential_files_are_keep() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "leftoverapp/credentials"), b"x");

        let findings = fx.scan(vec![]);
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Keep);
    }

    #[test]
    fn shared_roots_are_skipped() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "Microsoft/leftoverapp/data.bin"), b"x");
        fx.file(&fx.app("LOCALAPPDATA", "Packages/app/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn system_and_shared_home_roots_are_skipped() {
        let fx = Fixture::new();
        for name in [
            "SoftwareDistribution",
            "Package Cache",
            "USOPrivate",
            "USOShared",
            "Whesvc",
        ] {
            fx.file(&fx.app("PROGRAMDATA", &format!("{name}/data.bin")), b"x");
        }
        for name in [".cache", ".config", ".local", ".ssh"] {
            fx.file(&fx.app("USERPROFILE", &format!("{name}/data.bin")), b"x");
        }

        let findings = fx.scan(vec![]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn updater_and_node_caches_are_skipped() {
        let fx = Fixture::new();
        for name in ["app-updater", "tool_nodejs", "nextjs-nodejs"] {
            fx.file(&fx.app("LOCALAPPDATA", &format!("{name}/data.bin")), b"x");
        }

        let findings = fx.scan(vec![]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn more_vendor_roots_are_keep() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "Adobe/data.bin"), b"x");
        fx.file(&fx.app("APPDATA", "Mozilla/data.bin"), b"x");

        let findings = fx.scan(vec![]);

        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|finding| finding
            .assessment
            .as_ref()
            .is_some_and(|assessment| assessment.recommendation == Recommendation::Keep)));
    }

    #[test]
    fn developer_tool_roots_are_keep() {
        let fx = Fixture::new();
        fx.file(&fx.app("LOCALAPPDATA", "gopls/data.bin"), b"x");
        fx.file(&fx.app("APPDATA", "npm/data.bin"), b"x");

        let findings = fx.scan(vec![]);

        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|finding| finding
            .assessment
            .as_ref()
            .is_some_and(|assessment| assessment.recommendation == Recommendation::Keep)));
    }

    #[test]
    fn system_roots_are_skipped() {
        let fx = Fixture::new();
        for name in [
            "Comms",
            "VirtualStore",
            "PeerDistRepub",
            "ConnectedDevicesPlatform",
        ] {
            fx.file(&fx.app("LOCALAPPDATA", &format!("{name}/data.bin")), b"x");
        }

        let findings = fx.scan(vec![]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn wrapper_folder_with_an_installed_child_is_skipped() {
        let fx = Fixture::new();
        fx.file(&fx.app("LOCALAPPDATA", "aha_doctor/Trae/data.bin"), b"x");

        let findings = fx.scan(vec![installed_app("TRAE (User)")]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn windows_compat_backup_is_skipped() {
        let fx = Fixture::new();
        fx.file(
            &fx.app("LOCALAPPDATA", "Backup/lastCompatBackupTime.txt"),
            b"x",
        );

        let findings = fx.scan(vec![]);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn profile_walk_only_takes_dot_directories() {
        let fx = Fixture::new();
        fx.file(&fx.app("USERPROFILE", ".leftoverapp/data.bin"), b"x");
        fx.file(&fx.app("USERPROFILE", "Documents/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].app, "leftoverapp");
    }

    #[test]
    fn dot_name_is_reported_without_the_dot() {
        let fx = Fixture::new();
        fx.file(&fx.app("USERPROFILE", ".leftoverapp/data.bin"), b"x");

        let findings = fx.scan(vec![]);
        assert_eq!(findings[0].app, "leftoverapp");
    }

    #[test]
    fn catalog_covered_folder_is_skipped() {
        let fx = Fixture::new();
        let dir = fx.app("LOCALAPPDATA", "Yarn");
        fx.file(&dir.join("Cache/data.bin"), b"x");
        let catalog = vec![fx.app("LOCALAPPDATA", "Yarn/Cache").display().to_string()];

        let findings = fx.scan_with_catalog(vec![], &catalog);

        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn catalog_sibling_does_not_hide_the_candidate() {
        let fx = Fixture::new();
        fx.file(&fx.app("LOCALAPPDATA", "npm-cache-extra/data.bin"), b"x");
        let catalog = vec![fx.app("LOCALAPPDATA", "npm-cache").display().to_string()];

        let findings = fx.scan_with_catalog(vec![], &catalog);

        assert_eq!(findings.len(), 1, "{findings:?}");
    }

    #[test]
    fn stale_folder_gains_the_stale_signal() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "leftoverapp/data.bin"), b"x");
        let context = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now() + Duration::from_secs(400 * 24 * 60 * 60),
        };
        let inventory = Inventory::build(vec![]);
        let findings = scan(&context, &inventory, &[], &mut Vec::new());

        let assessment = findings[0].assessment.as_ref().unwrap();
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::Stale));
    }

    #[test]
    fn score_reflects_the_witness_count() {
        // Two witnesses: base + step.
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "leftoverapp/data.bin"), b"x");
        let findings = fx.scan(vec![]);
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(
            assessment.score,
            Some(WITNESS_BASE_SCORE + WITNESS_STEP_SCORE)
        );
    }

    #[test]
    fn sniffed_document_inside_marks_keep() {
        let fx = Fixture::new();
        // No user-data extension: only the magic number reveals it.
        fx.file(
            &fx.app("APPDATA", "leftoverapp/backup.dat"),
            b"%PDF-1.7 texto",
        );

        let findings = fx.scan(vec![]);
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Keep);
        assert_eq!(assessment.value, Value::UserData);
    }

    #[test]
    fn sniffed_executable_inside_is_not_user_data() {
        let fx = Fixture::new();
        fx.file(&fx.app("APPDATA", "leftoverapp/tool.bin"), b"MZ\x90\x00");

        let findings = fx.scan(vec![]);
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let file = fx.app("APPDATA", "leftoverapp/data.bin");
        fx.file(&file, b"contenido");
        let before = fs::read(&file).unwrap();

        let _ = fx.scan(vec![]);

        assert_eq!(fs::read(&file).unwrap(), before);
    }
}
