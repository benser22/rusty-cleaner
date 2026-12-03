//! Read-only walk over catalog locations.
//! It never creates, modifies or deletes anything; problems go to `warnings`.

use std::fs;
use std::io;
use std::path::Path;
use std::time::SystemTime;

use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::Rule;

const MAX_DEPTH: u32 = 24;

/// Measures a catalog location and returns a finding if it exists.
/// `None` with empty warnings means "does not exist": normal absence.
pub fn collect(rule: &Rule, base: &Path, warnings: &mut Vec<String>) -> Option<Finding> {
    let meta = match fs::symlink_metadata(base) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            warnings.push(format!("{}: {}", base.display(), e));
            return None;
        }
    };

    if meta.file_type().is_symlink() {
        warnings.push(format!("{}: es un enlace, se ignora", base.display()));
        return None;
    }

    let kind = if meta.is_dir() {
        Kind::Directory
    } else {
        Kind::File
    };

    let (size_bytes, modified) = match kind {
        Kind::File => (meta.len(), meta.modified().ok()),
        Kind::Directory => walk(base, warnings, 0).unwrap_or((0, meta.modified().ok())),
    };

    Some(Finding {
        rule_id: rule.id.clone(),
        app: rule.app.clone(),
        path: base.display().to_string(),
        kind,
        size_bytes,
        modified,
    })
}

/// Size and most recent date of a tree, without following links.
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
    use crate::domain::rule::DeepRule;
    use crate::domain::rule::Risk;
    use tempfile::TempDir;

    fn sample_rule(root: &Path) -> Rule {
        Rule {
            id: "test".into(),
            app: "test".into(),
            description: "prueba".into(),
            paths: vec![root.display().to_string()],
            risk: Risk::Low,
            deep: DeepRule::default(),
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
}
