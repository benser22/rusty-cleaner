//! Old installer discovery: setup files in the user's `Downloads` and
//! `Desktop` folders. They are personal files, so the recommendation
//! never rises above `Review`. Read-only.

use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;

use crate::domain::assessment::{Assessment, Confidence, Reason, Recommendation, Signal, Value};
use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::Category;
use crate::engine::inventory::Inventory;
use crate::engine::{safety, scanner};

/// Rule id of every finding produced here.
const RULE_ID: &str = "discovery-installers";

/// Personal folders walked for installers. First level only: the user
/// organizes the rest, and the catalog rule shares that limit.
const ROOT_PATTERNS: &[&str] = &["%USERPROFILE%/Downloads", "%USERPROFILE%/Desktop"];

/// Installer file extensions.
const INSTALLER_EXTENSIONS: &[&str] = &["exe", "msi", "msix", "msixbundle", "appx", "appxbundle"];

/// Archives count as installers only when they are big; a small zip is
/// more likely a document or a backup.
const ARCHIVE_EXTENSION: &str = "zip";
const ARCHIVE_MIN_SIZE: u64 = 50 * 1024 * 1024;

/// An installer must be this old before it is reported.
const MIN_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// Reports old installers as findings of the `AppCache` category.
/// Read-only; problems go to `warnings`.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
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
            let path = entry.path();
            if let Err(e) = safety::validate_location(&path, &roots, &forbidden) {
                warnings.push(format!("{}: {}", path.display(), e));
                continue;
            }
            if let Some(finding) = report(ctx, inventory, &path, warnings) {
                findings.push(finding);
            }
        }
    }
    findings.sort_by(|a, b| {
        safety::normalize_path(Path::new(&a.path)).cmp(&safety::normalize_path(Path::new(&b.path)))
    });
    findings
}

/// True when the file is an old installer candidate.
fn is_installer(path: &Path, size_bytes: u64) -> bool {
    let Some(extension) = path.extension().and_then(|extension| extension.to_str()) else {
        return false;
    };
    let lower = extension.to_ascii_lowercase();
    if INSTALLER_EXTENSIONS.contains(&lower.as_str()) {
        return true;
    }
    lower == ARCHIVE_EXTENSION && size_bytes >= ARCHIVE_MIN_SIZE
}

/// Builds the finding when the file is an old installer.
fn report(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    path: &Path,
    warnings: &mut Vec<String>,
) -> Option<Finding> {
    let name = path.file_name().and_then(|name| name.to_str())?.to_string();
    let (kind, size_bytes, modified) = scanner::measure(path, warnings)?;
    if kind != Kind::File || !is_installer(path, size_bytes) {
        return None;
    }
    let modified = modified?;
    if ctx
        .now
        .checked_sub(MIN_AGE)
        .is_some_and(|cutoff| modified > cutoff)
    {
        return None;
    }

    let stem = name
        .split_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(&name)
        .to_string();
    let used = inventory.matches_installer(&stem);

    let mut finding = Finding {
        rule_id: RULE_ID.into(),
        app: stem,
        category: Some(Category::AppCache),
        path: path.display().to_string(),
        kind,
        size_bytes,
        review: scanner::is_review(size_bytes),
        modified: Some(modified),
        assessment: None,
    };
    finding.assessment = Some(assess(used));
    Some(finding)
}

/// Assessment for one old installer. Always `Review`; a matching
/// installed app says the installer was already used.
fn assess(used: bool) -> Assessment {
    let mut reasons = vec![Reason {
        code: Signal::Stale,
        detail: "Instalador con más de 90 días en Descargas o Escritorio.".into(),
        weight: 10,
    }];
    let mut what_if = "Es la carpeta personal: los instaladores no se marcan solos. Puede ser tu única copia del instalador; bórralo solo si puedes descargarlo de nuevo.".into();
    if used {
        reasons.push(Reason {
            code: Signal::AppInstalled,
            detail: "El nombre coincide con una app instalada: el instalador ya se usó.".into(),
            weight: 0,
        });
        what_if = "El nombre coincide con una app ya instalada, así que el instalador ya se usó. Puedes borrarlo; siempre puede descargarse de nuevo si hace falta.".into();
    }
    Assessment {
        recommendation: Recommendation::Review,
        confidence: Confidence::Medium,
        value: Value::RegeneratesOnDownload,
        score: Some(10),
        reasons,
        what_if,
        regenerate: None,
        native_command: None,
        requires_admin: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    struct Fixture {
        _tmp: TempDir,
        vars: BTreeMap<String, String>,
    }

    /// Offset applied to `now` so freshly created files look old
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

        fn downloads(&self) -> PathBuf {
            PathBuf::from(&self.vars["USERPROFILE"]).join("Downloads")
        }

        fn file(&self, path: &Path, size: usize) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, vec![0u8; size]).unwrap();
        }

        fn scan(&self, records: Vec<crate::domain::app::AppRecord>) -> Vec<Finding> {
            let context = scanner::ScanContext {
                vars: &self.vars,
                now: SystemTime::now() + NOW_OFFSET,
            };
            let inventory = Inventory::build(records);
            scan(&context, &inventory, &mut Vec::new())
        }
    }

    fn installed_app(name: &str) -> crate::domain::app::AppRecord {
        crate::domain::app::AppRecord {
            name: name.into(),
            version: None,
            install_location: None,
            executable: None,
            source: crate::domain::app::AppSource::Registry,
            uninstall: None,
        }
    }

    #[test]
    fn old_installer_in_downloads_is_review() {
        let fx = Fixture::new();
        let installer = fx.downloads().join("setup.exe");
        fx.file(&installer, 10);

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "discovery-installers");
        assert_eq!(finding.path, installer.display().to_string());
        assert_eq!(finding.category, Some(Category::AppCache));
        let assessment = finding.assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert_eq!(assessment.value, Value::RegeneratesOnDownload);
    }

    #[test]
    fn installer_on_desktop_is_reported_too() {
        let fx = Fixture::new();
        let installer = PathBuf::from(&fx.vars["USERPROFILE"])
            .join("Desktop")
            .join("app.msi");
        fx.file(&installer, 10);

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
    }

    #[test]
    fn fresh_installer_is_not_reported() {
        let fx = Fixture::new();
        fx.file(&fx.downloads().join("setup.exe"), 10);

        let context = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now(),
        };
        let inventory = Inventory::build(vec![]);
        let findings = scan(&context, &inventory, &mut Vec::new());
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn non_installer_files_are_ignored() {
        let fx = Fixture::new();
        fx.file(&fx.downloads().join("notes.txt"), 10);
        fx.file(&fx.downloads().join("photo.jpg"), 10);
        fx.file(&fx.downloads().join("small.zip"), 10);

        let findings = fx.scan(vec![]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn big_old_zip_counts_as_installer() {
        let fx = Fixture::new();
        fx.file(&fx.downloads().join("paquete.zip"), 60 * 1024 * 1024);

        let findings = fx.scan(vec![]);
        assert_eq!(findings.len(), 1, "{findings:?}");
    }

    #[test]
    fn installed_app_marks_the_installer_as_used() {
        let fx = Fixture::new();
        fx.file(&fx.downloads().join("Firefox-Installer.exe"), 10);

        let findings = fx.scan(vec![installed_app("Mozilla Firefox")]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let assessment = findings[0].assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::AppInstalled));
        assert!(assessment.what_if.contains("ya se usó"));
    }

    #[test]
    fn subfolders_are_not_walked() {
        let fx = Fixture::new();
        fx.file(&fx.downloads().join("viejo/setup.exe"), 10);

        let findings = fx.scan(vec![]);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let installer = fx.downloads().join("setup.exe");
        fx.file(&installer, 10);
        let before = fs::read(&installer).unwrap();

        let _ = fx.scan(vec![]);

        assert_eq!(fs::read(&installer).unwrap(), before);
    }
}
