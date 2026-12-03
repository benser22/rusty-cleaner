//! Pre-validation and move to the Recycle Bin during a clean.
//! Actual deletion is delegated to `ports::trash::TrashOps`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::domain::cleaning::MoveResult;
use crate::domain::finding::{Finding, Kind};
use crate::engine::safety::{inside_roots, is_excluded};
use crate::ports::trash::TrashOps;

/// Rechecks every finding right before cleaning: existence, kind,
/// no links, path inside the allowed roots and not whitelisted.
/// Returns the still-valid findings and the reason for each rejection.
pub fn revalidate(
    findings: &[Finding],
    roots: &[PathBuf],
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

        if !inside_roots(&path, roots) {
            rejected.push(reject("ruta fuera del perfil del usuario"));
            continue;
        }
        if is_excluded(&finding.path, whitelisted) {
            rejected.push(reject("la ruta está en la whitelist"));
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
    let mut moved_paths = Vec::new();
    let mut moved_bytes = 0u64;
    let mut errors = Vec::new();

    for finding in findings {
        match trash.delete(Path::new(&finding.path)) {
            Ok(()) => {
                moved_bytes += finding.size_bytes;
                moved_paths.push(finding.path.clone());
            }
            Err(e) => errors.push(MoveResult {
                path: finding.path.clone(),
                status: "error".into(),
                error: Some(e.to_string()),
            }),
        }
    }

    (moved_paths, moved_bytes, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::trash::FakeTrash;
    use tempfile::TempDir;

    fn finding(path: &Path, kind: Kind) -> Finding {
        Finding {
            rule_id: "test".into(),
            app: "test".into(),
            path: path.display().to_string(),
            kind,
            size_bytes: 10,
            modified: None,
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

        let (valid, rejected) = revalidate(&findings, &[tmp.path().to_path_buf()], &[]);
        assert_eq!(valid.len(), 1);
        assert_eq!(rejected.len(), 3);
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
        let (valid, rejected) = revalidate(&findings, &[tmp.path().to_path_buf()], &[]);
        assert!(rejected.is_empty());

        let trash = FakeTrash::default();
        let (moved, bytes, errors) = move_to_trash(&valid, &trash);
        assert_eq!(moved.len(), 2);
        assert_eq!(bytes, 20);
        assert!(errors.is_empty());
        assert_eq!(trash.deleted().len(), 2);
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
