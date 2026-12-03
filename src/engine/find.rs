//! Find files by size and age under a chosen path.
//! Read-only; never follows links nor enters excluded paths.

use std::fs;
use std::path::Path;
use std::time::SystemTime;

use crate::domain::finding::{Finding, Kind};
use crate::engine::safety::is_excluded;

const MAX_DEPTH: u32 = 24;

/// Filters applicable to the search.
#[derive(Default, Debug, Clone, Copy)]
pub struct FindOptions {
    /// Minimum size in bytes.
    pub min_size: Option<u64>,
    /// Only files with `modified` before this instant.
    pub older_than: Option<SystemTime>,
}

/// Finds files under `base` according to the filters. Read-only.
pub fn find_files(
    base: &Path,
    opts: &FindOptions,
    excludes: &[String],
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let meta = match fs::symlink_metadata(base) {
        Ok(meta) => meta,
        Err(e) => {
            warnings.push(format!("{}: {}", base.display(), e));
            return findings;
        }
    };
    if meta.file_type().is_symlink() {
        warnings.push(format!("{}: es un enlace, se ignora", base.display()));
        return findings;
    }

    if meta.is_file() {
        if let Some(finding) = match_file(base, &meta, opts) {
            findings.push(finding);
        }
        return findings;
    }

    if meta.is_dir() {
        find_walk(base, opts, excludes, warnings, 0, &mut findings);
    } else {
        warnings.push(format!("{}: tipo no soportado, se ignora", base.display()));
    }

    findings
}

fn matches_filters(meta: &fs::Metadata, opts: &FindOptions) -> bool {
    if let Some(min_size) = opts.min_size {
        if meta.len() < min_size {
            return false;
        }
    }
    if let Some(cutoff) = opts.older_than {
        match meta.modified() {
            Ok(mtime) if mtime <= cutoff => {}
            _ => return false,
        }
    }
    true
}

fn match_file(path: &Path, meta: &fs::Metadata, opts: &FindOptions) -> Option<Finding> {
    if !matches_filters(meta, opts) {
        return None;
    }
    Some(Finding {
        rule_id: "find".into(),
        app: "find".into(),
        path: path.display().to_string(),
        kind: Kind::File,
        size_bytes: meta.len(),
        modified: meta.modified().ok(),
    })
}

fn find_walk(
    dir: &Path,
    opts: &FindOptions,
    excludes: &[String],
    warnings: &mut Vec<String>,
    depth: u32,
    findings: &mut Vec<Finding>,
) {
    if depth > MAX_DEPTH {
        warnings.push(format!("{}: profundidad máxima, se omite", dir.display()));
        return;
    }

    for entry in match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            warnings.push(format!("{}: {}", dir.display(), e));
            return;
        }
    } {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warnings.push(format!("{}: {}", dir.display(), e));
                continue;
            }
        };
        let child = entry.path();
        if is_excluded(&child.display().to_string(), excludes) {
            continue;
        }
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
        if meta.is_dir() {
            find_walk(&child, opts, excludes, warnings, depth + 1, findings);
        } else if meta.is_file() {
            if let Some(finding) = match_file(&child, &meta, opts) {
                findings.push(finding);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn finds_by_size_and_age_and_respects_excludes() {
        let tmp = TempDir::new().unwrap();
        let big = tmp.path().join("grande.bin");
        fs::write(&big, vec![0u8; 2048]).unwrap();
        let small = tmp.path().join("peque.bin");
        fs::write(&small, b"x").unwrap();
        let inside = tmp.path().join("excluido");
        fs::create_dir(&inside).unwrap();
        fs::write(inside.join("dato.bin"), vec![0u8; 2048]).unwrap();

        let opts = FindOptions {
            min_size: Some(1024),
            older_than: None,
        };
        let excludes = vec![inside.display().to_string()];
        let mut warnings = Vec::new();
        let findings = find_files(tmp.path(), &opts, &excludes, &mut warnings);

        let paths: Vec<&str> = findings.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&big.display().to_string().as_str()));
        assert!(!paths.contains(&small.display().to_string().as_str()));
        assert!(!paths.contains(&inside.display().to_string().as_str()));
        assert!(warnings.is_empty());
    }

    #[test]
    fn old_files_only_when_requested() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("viejo.bin");
        fs::write(&file, b"contenido").unwrap();

        let cutoff = SystemTime::now() - Duration::from_secs(3600);
        let opts = FindOptions {
            min_size: None,
            older_than: Some(cutoff),
        };
        let mut warnings = Vec::new();
        assert!(find_files(tmp.path(), &opts, &[], &mut warnings).is_empty());
    }
}
