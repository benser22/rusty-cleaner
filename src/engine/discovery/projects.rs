//! Stale project discovery: build artifacts of development projects the
//! user has not touched for a long time. A project only counts with a
//! manifest, and `bin`/`obj` only with a .NET manifest sibling. Findings
//! never reach `Safe`: rebuilding can cost a lot of time. Read-only.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::domain::assessment::{Assessment, Reason, Recommendation, Signal, Value};
use crate::domain::finding::Finding;
use crate::domain::rule::Category;
use crate::engine::{protect, safety, scanner, score};

/// Rule id of every finding produced here.
const RULE_ID: &str = "discovery-projects";

/// Roots walked for projects. User-declared dev roots come later;
/// the home directory is the default one.
const ROOT_PATTERNS: &[&str] = &["%USERPROFILE%"];

/// How deep the walk follows directories below the root.
const MAX_DEPTH: u32 = 4;

/// A project must be untouched for this long before its build
/// artifacts are reported.
const PROJECT_STALENESS: Duration = Duration::from_secs(120 * 24 * 60 * 60);

/// First-level directory names that hold build artifacts.
const BUILD_DIR_NAMES: &[&str] = &[
    "target",
    "node_modules",
    "library",
    "deriveddatacache",
    ".next",
    ".nx",
    ".turbo",
    "obj",
    "bin",
    ".vs",
    "testresults",
];

/// Manifest files or folders that prove a directory is a project.
const MANIFEST_NAMES: &[&str] = &["cargo.toml", "package.json", "projectsettings"];

/// Extensions of .NET manifests: they unlock `bin` and `obj`, names
/// that many non-.NET projects also use.
const DOTNET_MANIFEST_EXTENSIONS: &[&str] = &["csproj", "sln"];

/// Directories the walk never descends into: version control,
/// sources, assets, the artifact folders themselves, personal folders
/// (they are not dev roots) and tool data directories whose contents
/// are extensions or caches, not user projects.
const SKIPPED_DIR_NAMES: &[&str] = &[
    ".git",
    "src",
    "assets",
    "target",
    "node_modules",
    "library",
    "deriveddatacache",
    ".next",
    ".nx",
    ".turbo",
    "obj",
    "bin",
    ".vs",
    "testresults",
    // Personal folders: never dev roots (plan §10.4).
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "videos",
    "music",
    "saved games",
    "onedrive",
    "dropbox",
    "google drive",
    "icloud drive",
    // Tool data folders: extensions and caches, not user projects.
    ".vscode",
    ".cargo",
    ".rustup",
    ".npm",
    ".bun",
    ".gradle",
    ".m2",
    ".nuget",
    ".android",
    ".docker",
    ".kube",
    ".ssh",
    ".gnupg",
    ".cache",
    ".config",
    ".local",
];

/// Extra score when the project has been untouched for a long time.
const STALE_SCORE: i16 = 10;

/// Reports stale build artifacts as findings of the `DevCache`
/// category. Read-only; problems go to `warnings`.
pub fn scan(ctx: &scanner::ScanContext<'_>, warnings: &mut Vec<String>) -> Vec<Finding> {
    let roots = safety::allowed_roots(ctx.vars);
    let forbidden = safety::blocked_roots(ctx.vars);
    let mut findings = Vec::new();
    for pattern in ROOT_PATTERNS {
        let root = crate::domain::rule::expand_path(pattern, ctx.vars);
        walk(&root, 0, ctx, &roots, &forbidden, &mut findings, warnings);
    }
    findings.sort_by(|a, b| {
        safety::normalize_path(Path::new(&a.path)).cmp(&safety::normalize_path(Path::new(&b.path)))
    });
    findings
}

/// Depth-first walk over candidate project directories. Build
/// artifact directories are reported, never descended into.
fn walk(
    dir: &Path,
    depth: u32,
    ctx: &scanner::ScanContext<'_>,
    roots: &[PathBuf],
    forbidden: &[PathBuf],
    findings: &mut Vec<Finding>,
    warnings: &mut Vec<String>,
) {
    if depth > MAX_DEPTH {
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
    let mut children: Vec<(PathBuf, bool)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        children.push((path, meta.is_dir()));
    }

    if is_project(&children) && is_stale(dir, ctx) {
        for artifact in build_artifacts(&children) {
            if let Err(e) = safety::validate_location(&artifact, roots, forbidden) {
                warnings.push(format!("{}: {}", artifact.display(), e));
                continue;
            }
            if let Some(finding) = report(&artifact, warnings) {
                findings.push(finding);
            }
        }
    }

    for (path, is_dir) in children {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !is_dir || is_skipped_dir(name) {
            continue;
        }
        walk(&path, depth + 1, ctx, roots, forbidden, findings, warnings);
    }
}

/// A directory is a project when a manifest file or folder sits at its
/// first level.
fn is_project(children: &[(PathBuf, bool)]) -> bool {
    children.iter().any(|(path, _)| has_manifest(path))
}

fn has_manifest(path: &Path) -> bool {
    if let Some(name) = file_name_lower(path) {
        if MANIFEST_NAMES.contains(&name.as_str()) {
            return true;
        }
    }
    is_dotnet_manifest(path)
}

fn is_dotnet_manifest(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            DOTNET_MANIFEST_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str())
        })
}

fn file_name_lower(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.to_ascii_lowercase())
}

fn is_stale(project: &Path, ctx: &scanner::ScanContext<'_>) -> bool {
    let Ok(meta) = fs::symlink_metadata(project) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    ctx.now
        .checked_sub(PROJECT_STALENESS)
        .is_some_and(|cutoff| modified <= cutoff)
}

/// First-level children that are build artifact directories.
fn build_artifacts(children: &[(PathBuf, bool)]) -> Vec<PathBuf> {
    let dotnet = children.iter().any(|(path, _)| is_dotnet_manifest(path));
    children
        .iter()
        .filter(|(path, is_dir)| *is_dir && is_build_dir(path, dotnet))
        .map(|(path, _)| path.clone())
        .collect()
}

fn is_build_dir(path: &Path, dotnet: bool) -> bool {
    let Some(name) = file_name_lower(path) else {
        return false;
    };
    if !BUILD_DIR_NAMES.contains(&name.as_str()) {
        return false;
    }
    if name == "bin" || name == "obj" {
        return dotnet;
    }
    true
}

fn is_skipped_dir(name: &str) -> bool {
    SKIPPED_DIR_NAMES.contains(&name.to_ascii_lowercase().as_str())
}

/// Builds one finding for a build artifact directory. The
/// recommendation never rises above `Review`.
fn report(path: &Path, warnings: &mut Vec<String>) -> Option<Finding> {
    let name = file_name_lower(path)?;
    let (kind, size_bytes, modified) = scanner::measure(path, warnings)?;

    let mut finding = Finding {
        rule_id: RULE_ID.into(),
        app: name,
        category: Some(Category::DevCache),
        path: path.display().to_string(),
        kind,
        size_bytes,
        review: scanner::is_review(size_bytes),
        modified,
        assessment: None,
    };
    finding.assessment = Some(assess(&finding));
    Some(finding)
}

/// Assessment for one stale build artifact. Always `Review` unless a
/// veto applies, with the staleness as the visible reason.
fn assess(finding: &Finding) -> Assessment {
    let mut assessment = score::assess_generic(finding, &[Signal::Stale]);
    if protect::is_forbidden(&finding.path).is_some() {
        return assessment;
    }
    assessment.recommendation = Recommendation::Review;
    assessment.value = Value::RegeneratesOnRebuild;
    assessment.what_if = "Es un artefacto de build de un proyecto sin cambios hace mucho. Se regenera al compilar de nuevo, pero la primera compilación puede tardar.".into();
    assessment.reasons.push(Reason {
        code: Signal::Stale,
        detail: "El proyecto lleva más de 120 días sin cambios y tiene manifiesto.".into(),
        weight: STALE_SCORE,
    });
    assessment
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    struct Fixture {
        _tmp: TempDir,
        vars: BTreeMap<String, String>,
    }

    /// Offset applied to `now` so fixtures can create old projects
    /// without touching file times.
    const NOW_OFFSET: Duration = Duration::from_secs(1000 * 24 * 60 * 60);

    impl Fixture {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let mut vars = BTreeMap::new();
            let home = tmp.path().join("Perfil");
            fs::create_dir_all(&home).unwrap();
            vars.insert("USERPROFILE".to_string(), home.display().to_string());
            Self { _tmp: tmp, vars }
        }

        fn project(&self, rest: &str) -> PathBuf {
            PathBuf::from(&self.vars["USERPROFILE"]).join(rest)
        }

        fn file(&self, path: &Path, contents: &[u8]) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, contents).unwrap();
        }

        fn scan(&self) -> Vec<Finding> {
            let context = scanner::ScanContext {
                vars: &self.vars,
                // Far in the future so freshly created projects look stale.
                now: SystemTime::now() + NOW_OFFSET,
            };
            scan(&context, &mut Vec::new())
        }
    }

    #[test]
    fn stale_rust_project_reports_its_target_dir() {
        let fx = Fixture::new();
        let project = fx.project("codigos\\demo");
        fx.file(&project.join("Cargo.toml"), b"[package]");
        fx.file(&project.join("target/debug/demo.exe"), b"x");

        let findings = fx.scan();
        assert_eq!(findings.len(), 1, "{findings:?}");
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "discovery-projects");
        assert_eq!(finding.path, project.join("target").display().to_string());
        assert_eq!(finding.category, Some(Category::DevCache));
        let assessment = finding.assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert_eq!(assessment.value, Value::RegeneratesOnRebuild);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::Stale));
    }

    #[test]
    fn fresh_project_is_not_reported() {
        let fx = Fixture::new();
        let project = fx.project("codigos\\fresh");
        fx.file(&project.join("package.json"), b"{}");
        fx.file(&project.join("node_modules/pkg/index.js"), b"x");

        let context = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now(),
        };
        let findings = scan(&context, &mut Vec::new());
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn project_without_manifest_is_not_reported() {
        let fx = Fixture::new();
        let project = fx.project("codigos\\sin-manifiesto");
        fx.file(&project.join("target/debug/app.exe"), b"x");

        let findings = fx.scan();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn node_modules_of_a_stale_js_project_is_reported() {
        let fx = Fixture::new();
        let project = fx.project("codigos\\web");
        fx.file(&project.join("package.json"), b"{}");
        fx.file(&project.join("node_modules/left-pad/index.js"), b"x");

        let findings = fx.scan();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].path.ends_with("node_modules"));
        assert_eq!(findings[0].rule_id, "discovery-projects");
    }

    #[test]
    fn bin_and_obj_need_a_dotnet_manifest() {
        let fx = Fixture::new();
        let with = fx.project("codigos\\net");
        fx.file(&with.join("App.csproj"), b"<Project />");
        fx.file(&with.join("bin/Debug/app.dll"), b"x");
        fx.file(&with.join("obj/app.pdb"), b"x");

        let without = fx.project("codigos\\plain");
        fx.file(&without.join("package.json"), b"{}");
        fx.file(&without.join("bin/tool.exe"), b"x");

        let findings = fx.scan();
        let paths: Vec<&str> = findings
            .iter()
            .map(|finding| finding.path.as_str())
            .collect();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(paths.iter().all(|path| path.contains("codigos\\net")));
    }

    #[test]
    fn source_and_git_directories_are_never_reported() {
        let fx = Fixture::new();
        let project = fx.project("codigos\\app");
        fx.file(&project.join("Cargo.toml"), b"[package]");
        for name in [".git", "src", "assets", "bin"] {
            // `bin` has no .csproj sibling here: it must not appear.
            fx.file(&project.join(format!("{name}/data.bin")), b"x");
        }

        let findings = fx.scan();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn build_dirs_are_not_descended_into() {
        let fx = Fixture::new();
        let project = fx.project("codigos\\app");
        fx.file(&project.join("Cargo.toml"), b"[package]");
        // A project-looking tree inside `target/` must be ignored.
        fx.file(&project.join("target/inner/Cargo.toml"), b"[package]");
        fx.file(&project.join("target/inner/target/debug.exe"), b"x");

        let findings = fx.scan();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].path.ends_with("target"));
    }

    #[test]
    fn staleness_clock_comes_from_the_context() {
        let fx = Fixture::new();
        let project = fx.project("codigos\\app");
        fx.file(&project.join("Cargo.toml"), b"[package]");
        fx.file(&project.join("target/debug.exe"), b"x");

        // `now` inside the 120-day window: the project is still fresh.
        let soon = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now() + Duration::from_secs(60 * 24 * 60 * 60),
        };
        assert!(scan(&soon, &mut Vec::new()).is_empty());
    }

    #[test]
    fn personal_folders_and_tool_dirs_are_not_dev_roots() {
        let fx = Fixture::new();
        // An extension folder inside .vscode is not a user project.
        let ext = fx.project(".vscode\\extensions\\acme.tool-1.2");
        fx.file(&ext.join("package.json"), b"{}");
        fx.file(&ext.join("node_modules/pkg/index.js"), b"x");
        // A project inside Downloads is personal territory.
        let dl = fx.project("Downloads\\Electron\\temp-cleaner");
        fx.file(&dl.join("package.json"), b"{}");
        fx.file(&dl.join("node_modules/pkg/index.js"), b"x");
        // Documents stay out too (plan: never touches documents).
        let doc = fx.project("Documents\\codigos\\app");
        fx.file(&doc.join("Cargo.toml"), b"[package]");
        fx.file(&doc.join("target/debug.exe"), b"x");

        let findings = fx.scan();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let file = fx.project("codigos\\app\\target\\debug.exe");
        fx.file(&fx.project("codigos\\app\\Cargo.toml"), b"[package]");
        fx.file(&file, b"contenido");
        let before = fs::read(&file).unwrap();

        let _ = fx.scan();

        assert_eq!(fs::read(&file).unwrap(), before);
    }
}
