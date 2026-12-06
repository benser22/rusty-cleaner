//! Broken shortcut discovery: `.lnk` files whose target no longer
//! exists. The shortcut itself is the finding; the recommendation
//! never rises above `Review` because the app may live somewhere the
//! scanner cannot see. Read-only.

use std::path::Path;

use crate::domain::assessment::{Assessment, Confidence, Reason, Recommendation, Signal, Value};
use crate::domain::finding::Finding;
use crate::domain::rule::Category;
use crate::engine::{safety, scanner, shortcut};

/// Rule id of every finding produced here.
const RULE_ID: &str = "discovery-shortcuts";

/// Reports broken shortcuts as findings of the `AppLeftover` category.
/// `excludes` filters paths as typed by the user. Read-only; problems
/// go to `warnings`.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    excludes: &[String],
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let roots = safety::allowed_roots(ctx.vars);
    let forbidden = safety::blocked_roots(ctx.vars);
    let mut findings = Vec::new();
    for pattern in shortcut::scope_patterns() {
        let root = crate::domain::rule::expand_path(pattern, ctx.vars);
        if let Err(e) = safety::validate_location(&root, &roots, &forbidden) {
            warnings.push(format!("{}: {}", root.display(), e));
            continue;
        }
        let mut links = Vec::new();
        shortcut::collect_links(&root, excludes, warnings, &mut links);
        for link in links {
            if let Some(finding) = report(&link, warnings) {
                findings.push(finding);
            }
        }
    }
    findings.sort_by(|a, b| {
        safety::normalize_path(Path::new(&a.path)).cmp(&safety::normalize_path(Path::new(&b.path)))
    });
    findings
}

/// Builds the finding when the shortcut target is gone.
fn report(lnk: &Path, warnings: &mut Vec<String>) -> Option<Finding> {
    let target = shortcut::target(lnk).ok()??;
    if target.exists() {
        return None;
    }
    let app = lnk.file_stem().and_then(|stem| stem.to_str())?.to_string();
    let (kind, size_bytes, modified) = scanner::measure(lnk, warnings)?;

    let mut finding = Finding {
        rule_id: RULE_ID.into(),
        app,
        category: Some(Category::AppLeftover),
        path: lnk.display().to_string(),
        kind,
        size_bytes,
        review: scanner::is_review(size_bytes),
        modified,
        assessment: None,
    };
    finding.assessment = Some(assess(&target));
    Some(finding)
}

/// Assessment for one broken shortcut. Always `Review`.
fn assess(target: &Path) -> Assessment {
    Assessment {
        recommendation: Recommendation::Review,
        confidence: Confidence::Medium,
        value: Value::Unknown,
        score: Some(10),
        reasons: vec![Reason {
            code: Signal::AppAbsent,
            detail: format!(
                "El destino del acceso directo ya no existe: {}.",
                target.display()
            ),
            weight: 10,
        }],
        what_if: "El programa al que apunta este acceso directo ya no está donde estaba. Puede ser un resto de desinstalación o una unidad desconectada: revísalo antes de borrarlo.".into(),
        regenerate: None,
        native_command: None,
        requires_admin: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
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
                ("PROGRAMDATA", "PD"),
                ("USERPROFILE", "Perfil"),
                ("PUBLIC", "Public"),
            ] {
                let path = tmp.path().join(dir);
                fs::create_dir_all(&path).unwrap();
                vars.insert(key.to_string(), path.display().to_string());
            }
            Self { _tmp: tmp, vars }
        }

        fn start_menu(&self) -> std::path::PathBuf {
            PathBuf::from(&self.vars["APPDATA"])
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
        }

        /// Writes a minimal valid `.lnk` with a local base path target.
        fn lnk(&self, dir: &std::path::Path, name: &str, target: &str) -> std::path::PathBuf {
            fs::create_dir_all(dir).unwrap();
            let path = dir.join(format!("{name}.lnk"));
            fs::write(&path, shortcut::synthetic_ansi_link(target)).unwrap();
            path
        }

        fn scan(&self) -> Vec<Finding> {
            let context = scanner::ScanContext {
                vars: &self.vars,
                now: SystemTime::now(),
            };
            scan(&context, &[], &mut Vec::new())
        }
    }

    use std::path::PathBuf;

    fn target_exists_case(fx: &Fixture) {
        // Target present: nothing to report.
        let real = PathBuf::from(&fx.vars["USERPROFILE"]).join("app.exe");
        fs::write(&real, b"x").unwrap();
        fx.lnk(&fx.start_menu(), "real", &real.display().to_string());
    }

    #[test]
    fn broken_shortcut_is_reported_as_review() {
        let fx = Fixture::new();
        let lnk = fx.lnk(&fx.start_menu(), "vieja", "C:\\no\\existe\\app.exe");

        let findings = fx.scan();
        assert_eq!(findings.len(), 1, "{findings:?}");
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "discovery-shortcuts");
        assert_eq!(finding.path, lnk.display().to_string());
        assert_eq!(finding.category, Some(Category::AppLeftover));
        let assessment = finding.assessment.as_ref().unwrap();
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::AppAbsent));
    }

    #[test]
    fn shortcut_with_a_live_target_is_not_reported() {
        let fx = Fixture::new();
        target_exists_case(&fx);

        let findings = fx.scan();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn desktop_shortcuts_are_checked_too() {
        let fx = Fixture::new();
        let desktop = PathBuf::from(&fx.vars["USERPROFILE"]).join("Desktop");
        fx.lnk(&desktop, "roto", "C:\\no\\existe\\app.exe");

        let findings = fx.scan();
        assert_eq!(findings.len(), 1, "{findings:?}");
    }

    #[test]
    fn excluded_paths_are_skipped() {
        let fx = Fixture::new();
        let lnk = fx.lnk(&fx.start_menu(), "roto", "C:\\no\\existe\\app.exe");
        let excludes = vec![lnk.display().to_string()];

        let context = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now(),
        };
        let findings = scan(&context, &excludes, &mut Vec::new());
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn scan_is_read_only() {
        let fx = Fixture::new();
        let lnk = fx.lnk(&fx.start_menu(), "roto", "C:\\no\\existe\\app.exe");
        let before = fs::read(&lnk).unwrap();

        let _ = fx.scan();

        assert_eq!(fs::read(&lnk).unwrap(), before);
    }
}
