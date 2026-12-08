//! Pre-validation and move to the Recycle Bin during a clean.
//! Actual deletion is delegated to `ports::trash::TrashOps`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::domain::assessment::Recommendation;
use crate::domain::cleaning::MoveResult;
use crate::domain::finding::{Finding, Kind};
use crate::engine::safety::{is_excluded, validate_clean_target};
use crate::ports::trash::TrashOps;

/// Rechecks every finding right before cleaning: existence, kind,
/// no links, path inside the allowed roots and not whitelisted.
/// Returns the still-valid findings and the reason for each rejection.
pub fn revalidate(
    findings: &[Finding],
    roots: &[PathBuf],
    forbidden: &[PathBuf],
    whitelisted: &[String],
) -> (Vec<Finding>, Vec<MoveResult>) {
    let mut valid = Vec::new();
    let mut rejected = Vec::new();

    for finding in findings {
        let path = PathBuf::from(&finding.path);
        let reject = |reason: &str| MoveResult {
            path: finding.path.clone(),
            status: "omitted".into(),
            error: Some(reason.into()),
        };

        if finding.kind == Kind::Registry {
            rejected.push(reject(
                "entrada del sistema: todavía no se limpia desde aquí",
            ));
            continue;
        }
        if let Err(reason) = validate_clean_target(&path, roots, forbidden) {
            rejected.push(reject(&reason));
            continue;
        }
        if is_excluded(&finding.path, whitelisted) {
            rejected.push(reject("la ruta está en la whitelist"));
            continue;
        }
        if finding.recommendation() == Recommendation::Keep {
            rejected.push(reject(
                "la recomendación es Conservar: datos de usuario o ruta protegida",
            ));
            continue;
        }
        match fs::symlink_metadata(&path) {
            Err(_) => rejected.push(reject("ya no existe")),
            Ok(meta) if meta.file_type().is_symlink() => {
                rejected.push(reject("es un enlace"));
            }
            Ok(meta) => {
                let is_dir = meta.is_dir();
                let expected_dir = finding.kind == Kind::Directory;
                if is_dir != expected_dir {
                    rejected.push(reject("el tipo cambió desde el informe"));
                } else {
                    valid.push(finding.clone());
                }
            }
        }
    }

    (valid, rejected)
}

/// Moves the given findings to the Recycle Bin. Returns (moved paths,
/// bytes moved, per-path errors). It does not abort at the first error:
/// each item is attempted independently.
pub fn move_to_trash(
    findings: &[Finding],
    trash: &dyn TrashOps,
) -> (Vec<String>, u64, Vec<MoveResult>) {
    move_to_trash_with_progress(findings, trash, |_| {})
}

/// Same as `move_to_trash`, reporting progress after every item: the
/// callback receives how many items have been moved so far (moved and
/// failed ones together), so a caller can render a live counter.
pub fn move_to_trash_with_progress(
    findings: &[Finding],
    trash: &dyn TrashOps,
    mut progress: impl FnMut(usize),
) -> (Vec<String>, u64, Vec<MoveResult>) {
    let mut moved_paths = Vec::new();
    let mut moved_bytes = 0u64;
    let mut errors = Vec::new();

    let mut processed = 0usize;
    for finding in findings {
        match trash.delete(Path::new(&finding.path)) {
            Ok(()) => {
                moved_bytes += finding.size_bytes;
                moved_paths.push(finding.path.clone());
            }
            Err(e) => errors.push(MoveResult {
                path: finding.path.clone(),
                status: "error".into(),
                error: Some(lock_note(&finding.path, e.to_string())),
            }),
        }
        processed += 1;
        progress(processed);
    }

    if !moved_paths.is_empty() {
        // Raw moves bypass the shell: the bin icon stays stale.
        crate::ports::shell_notify::notify_bin_icon_changed();
    }

    (moved_paths, moved_bytes, errors)
}

/// Appends the locking process to a failed move, when the Restart
/// Manager can name it: "archivo en uso por X".
fn lock_note(path: &str, error: String) -> String {
    match crate::ports::winrm::lock_owner(Path::new(path)) {
        Some(owner) => format!("{error} (archivo en uso por {owner})"),
        None => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::trash::FakeTrash;
    use std::time::SystemTime;
    use tempfile::TempDir;

    fn finding(path: &Path, kind: Kind) -> Finding {
        Finding {
            rule_id: "test".into(),
            app: "test".into(),
            category: None,
            path: path.display().to_string(),
            kind,
            size_bytes: 10,
            review: false,
            modified: None,
            assessment: None,
        }
    }

    #[test]
    fn revalidate_filters_missing_and_outside_roots() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("residual");
        fs::create_dir(&dir).unwrap();
        let file = tmp.path().join("residual.txt");
        fs::write(&file, "x").unwrap();

        let findings = vec![
            finding(&dir, Kind::Directory),                      // válido
            finding(&file, Kind::Directory),                     // tipo cambió
            finding(&tmp.path().join("ghost"), Kind::Directory), // ya no existe
            finding(Path::new(r"C:\Windows\System32\x"), Kind::Directory), // fuera
        ];

        let (valid, rejected) = revalidate(&findings, &[tmp.path().to_path_buf()], &[], &[]);
        assert_eq!(valid.len(), 1);
        assert_eq!(rejected.len(), 3);
    }

    #[test]
    fn revalidate_rejects_parent_components() {
        let tmp = TempDir::new().unwrap();
        let secret = tmp.path().join("secret");
        fs::create_dir(&secret).unwrap();
        let forged = tmp.path().join("cache").join("..").join("secret");

        let (valid, rejected) = revalidate(
            &[finding(&forged, Kind::Directory)],
            &[tmp.path().to_path_buf()],
            &[],
            &[],
        );
        assert!(valid.is_empty());
        assert_eq!(rejected.len(), 1);
        assert!(rejected[0]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("absoluta segura")));
    }

    #[test]
    fn revalidate_rejects_keep_recommendations() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("Documents").join("resto");
        fs::create_dir_all(&dir).unwrap();

        let mut finding = finding(&dir, Kind::Directory);
        finding.assessment = Some(crate::engine::score::assess_orphan(
            &finding,
            crate::domain::assessment::Confidence::High,
            3,
        ));
        assert_eq!(
            finding.recommendation(),
            crate::domain::assessment::Recommendation::Keep
        );

        let (valid, rejected) = revalidate(&[finding], &[tmp.path().to_path_buf()], &[], &[]);
        assert!(valid.is_empty());
        assert_eq!(rejected.len(), 1);
        assert!(rejected[0]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("Conservar")));
    }

    #[test]
    fn revalidate_respects_whitelist() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("residual");
        fs::create_dir(&dir).unwrap();
        let findings = vec![finding(&dir, Kind::Directory)];

        let (valid, rejected) = revalidate(
            &findings,
            &[tmp.path().to_path_buf()],
            &[],
            &[dir.display().to_string()],
        );
        assert!(valid.is_empty());
        assert_eq!(rejected.len(), 1);
        assert_eq!(
            rejected[0].error.as_deref(),
            Some("la ruta está en la whitelist")
        );
    }

    #[test]
    fn full_clean_flow_with_fake_trash() {
        let tmp = TempDir::new().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();

        let findings = vec![finding(&a, Kind::Directory), finding(&b, Kind::Directory)];
        let (valid, rejected) = revalidate(&findings, &[tmp.path().to_path_buf()], &[], &[]);
        assert!(rejected.is_empty());

        let trash = FakeTrash::default();
        let (moved, bytes, errors) = move_to_trash(&valid, &trash);
        assert_eq!(moved.len(), 2);
        assert_eq!(bytes, 20);
        assert!(errors.is_empty());
        assert_eq!(trash.deleted().len(), 2);
    }

    #[test]
    fn full_flow_scan_select_clean_log_with_whitelist() {
        use crate::domain::rule::Category;
        use crate::domain::rule::{DeepRule, Rule};
        use crate::engine::scanner;

        let tmp = TempDir::new().unwrap();
        let vars = std::collections::BTreeMap::from([
            ("TEMP".to_string(), tmp.path().display().to_string()),
            ("LOCALAPPDATA".to_string(), tmp.path().display().to_string()),
        ]);
        let rule = |id: &str, category: Category, paths: &[&str]| Rule {
            id: id.into(),
            app: "test".into(),
            category,
            description: "prueba".into(),
            justify: "prueba".into(),
            paths: paths.iter().map(|p| p.to_string()).collect(),
            risk: crate::domain::rule::Risk::Low,
            class: crate::domain::rule::RuleClass::InstantCache,
            value: None,
            native_command: None,
            requires_admin: false,
            protection: crate::domain::rule::Protection::None,
            min_age: None,
            deep: DeepRule::default(),
            special: None,
        };

        // "Scan": several categories at once, one of them whitelisted.
        let temp_file = tmp.path().join("basura.tmp");
        fs::write(&temp_file, "x").unwrap();
        let npm = tmp.path().join("npm-cache");
        fs::create_dir_all(&npm).unwrap();
        fs::write(npm.join("pkg.tgz"), "x").unwrap();
        let browser = tmp.path().join("navegador/Cache");
        fs::create_dir_all(&browser).unwrap();
        fs::write(browser.join("f"), "x").unwrap();
        let wl_path = tmp.path().join("npm-cache");

        let rules = vec![
            rule("test-temp", Category::Temp, &["%TEMP%/*.tmp"]),
            rule(
                "test-dev",
                Category::DevCache,
                &["%LOCALAPPDATA%/npm-cache"],
            ),
            rule(
                "test-browser",
                Category::BrowserCache,
                &["%LOCALAPPDATA%/navegador/*"],
            ),
        ];
        let context = scanner::ScanContext {
            vars: &vars,
            now: SystemTime::now(),
        };
        let mut warnings = Vec::new();
        let mut findings = scanner::collect_categories(
            &context,
            &rules,
            &[Category::Temp, Category::DevCache, Category::BrowserCache],
            &mut warnings,
        );
        assert_eq!(findings.len(), 3, "warnings: {warnings:?}");

        // The whitelist wins over any rule, in every category.
        let whitelisted = vec![wl_path.display().to_string()];
        findings.retain(|f| !is_excluded(&f.path, &whitelisted));
        assert_eq!(findings.len(), 2);

        // Selection + confirmation: revalidate and move with FakeTrash.
        let roots = vec![tmp.path().to_path_buf()];
        let (valid, rejected) = revalidate(&findings, &roots, &[], &whitelisted);
        assert_eq!(valid.len(), 2);
        assert!(rejected.is_empty());

        let trash = FakeTrash::default();
        let (moved, bytes, errors) = move_to_trash(&valid, &trash);
        assert_eq!(moved.len(), 2);
        assert_eq!(bytes, 2);
        assert!(errors.is_empty());
        assert!(trash.deleted().iter().any(|p| p.ends_with("basura.tmp")));

        // Log next to the "report".
        let log = crate::domain::cleaning::CleanLog {
            schema_version: 1,
            from: "informe.json".into(),
            moved_bytes: bytes,
            results: moved
                .iter()
                .map(|path| MoveResult {
                    path: path.clone(),
                    status: "moved".into(),
                    error: None,
                })
                .collect(),
        };
        let log_path = tmp.path().join("informe.clean.json");
        let written = crate::storage::report_io::write_log(&log, &log_path).unwrap();
        assert_eq!(written, log_path);
        let saved = fs::read_to_string(&log_path).unwrap();
        assert!(saved.contains("\"moved_bytes\": 2"));
        assert_eq!(saved.matches("\"status\": \"moved\"").count(), 2);
    }

    #[test]
    fn move_to_trash_reports_progress_per_item() {
        let tmp = TempDir::new().unwrap();
        let a = tmp.path().join("a");
        fs::create_dir(&a).unwrap();
        let findings = vec![finding(&a, Kind::Directory)];

        let mut calls = Vec::new();
        let (_, _, errors) =
            move_to_trash_with_progress(&findings, &FakeTrash::default(), |done| {
                calls.push(done);
            });
        assert!(errors.is_empty());
        assert_eq!(calls, vec![1]);
    }

    #[test]
    fn clean_flow_continues_on_partial_failure() {
        let tmp = TempDir::new().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();

        let findings = vec![finding(&a, Kind::Directory), finding(&b, Kind::Directory)];
        let trash = FakeTrash {
            fail_paths: vec![b.display().to_string()],
            ..FakeTrash::default()
        };
        let (moved, _, errors) = move_to_trash(&findings, &trash);
        assert_eq!(moved, vec![a.display().to_string()]);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].status, "error");
    }
}
