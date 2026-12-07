//! Disk analysis: large and old files inside the user profile.
//!
//! Read-only listing, never a cleaning list: every result is
//! `Review`, nothing is preselected. Cleaning goes through the same
//! reversible Recycle Bin flow as everything else.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::domain::assessment::{Assessment, Confidence, Recommendation, Value};
use crate::domain::finding::{Finding, Kind};

/// Walk limits; the test suite shrinks them to toy values.
#[derive(Debug, Clone, Copy)]
pub struct AnalysisLimits {
    /// A file this big is listed as «Grande» (bytes).
    pub large_min: u64,
    /// A file this big AND this old is listed as «Viejo» (bytes).
    pub old_min: u64,
    /// Age in seconds for the «Viejo» list.
    pub old_age: u64,
    /// Recursion depth under each root.
    pub max_depth: usize,
    /// Hard cap so a big profile cannot freeze the listing.
    pub max_items: usize,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            large_min: 1024 * 1024 * 1024, // 1 GiB
            old_min: 100 * 1024 * 1024,    // 100 MiB
            old_age: 365 * 24 * 60 * 60,   // one year
            max_depth: 5,
            max_items: 200,
        }
    }
}

/// Directories the analysis never enters: app data lives in its own
/// categories, dotfolders are tools' data.
pub(crate) fn skip_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case("AppData")
        || name.starts_with('.')
        || name.eq_ignore_ascii_case("node_modules")
        || name.eq_ignore_ascii_case("target")
        || name.eq_ignore_ascii_case("$RECYCLE.BIN")
        || name.eq_ignore_ascii_case("System Volume Information")
}

/// Lists large and old files under the roots, biggest first. Only
/// the user profile should be passed; system areas are out of scope.
pub fn analyze(roots: &[PathBuf], now: SystemTime, limits: &AnalysisLimits) -> Vec<Finding> {
    let mut results = Vec::new();
    for root in roots {
        walk(root, 0, now, limits, &mut results);
        if results.len() >= limits.max_items {
            break;
        }
    }
    results.sort_by_key(|finding| std::cmp::Reverse(finding.size_bytes));
    results.truncate(limits.max_items);
    results
}

fn walk(
    dir: &Path,
    depth: usize,
    now: SystemTime,
    limits: &AnalysisLimits,
    results: &mut Vec<Finding>,
) {
    if depth > limits.max_depth || results.len() >= limits.max_items {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return, // unreadable: silently skipped, read-only walk
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // symlink_metadata: does not follow junctions or links, so
        // reparse loops cannot recurse forever.
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !skip_dir(&name) {
                walk(&path, depth + 1, now, limits, results);
            }
            continue;
        }
        let size = meta.len();
        let large = size >= limits.large_min;
        let modified = meta.modified().ok();
        let age = modified
            .and_then(|at| now.duration_since(at).ok())
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        let old = size >= limits.old_min && age >= limits.old_age;
        if !large && !old {
            continue;
        }
        results.push(finding(
            &path.display().to_string(),
            size,
            modified,
            if large { "Grande" } else { "Viejo" },
        ));
        if results.len() >= limits.max_items {
            return;
        }
    }
}

fn finding(path: &str, size: u64, modified: Option<SystemTime>, tag: &str) -> Finding {
    Finding {
        rule_id: "analyze".into(),
        app: format!("Análisis: {tag}"),
        category: None,
        path: path.into(),
        kind: Kind::File,
        size_bytes: size,
        review: tag == "Grande",
        modified,
        assessment: Some(Assessment {
            recommendation: Recommendation::Review,
            confidence: Confidence::High,
            value: if tag == "Grande" {
                Value::Unknown
            } else {
                Value::UserData
            },
            score: None,
            reasons: Vec::new(),
            what_if: if tag == "Grande" {
                "Revisa de qué se trata antes de decidir: un fichero grande puede ser una máquina virtual, una película o un respaldo.".into()
            } else {
                "Lleva más de un año sin modificarse y pesa bastante; comprueba que ya no lo necesitas.".into()
            },
            regenerate: None,
            native_command: None,
            requires_admin: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limits_for_test() -> AnalysisLimits {
        AnalysisLimits {
            large_min: 1_000,
            old_min: 500,
            old_age: 60,
            max_depth: 3,
            max_items: 50,
        }
    }

    fn touch(path: &Path, size: u64, age_secs: u64) {
        fs::write(path, vec![0u8; size as usize]).expect("write");
        let past = SystemTime::now() - Duration::from_secs(age_secs);
        fs::File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(past)
            .expect("set_modified");
    }

    #[test]
    fn lists_large_and_old_files() {
        let dir = tempfile::TempDir::new().expect("temp");
        touch(&dir.path().join("big.bin"), 2_000, 10);
        touch(&dir.path().join("old.bin"), 600, 120);
        touch(&dir.path().join("small.bin"), 10, 10);

        let results = analyze(
            &[dir.path().to_path_buf()],
            SystemTime::now(),
            &limits_for_test(),
        );
        assert_eq!(results.len(), 2);
        assert!(results.iter().any(|f| f.path.ends_with("big.bin")));
        assert!(results.iter().any(|f| f.path.ends_with("old.bin")));
        // Both are Review, never preselected.
        assert!(results
            .iter()
            .all(|f| f.recommendation() == Recommendation::Review));
    }

    #[test]
    fn skips_hidden_and_appdata_folders() {
        let dir = tempfile::TempDir::new().expect("temp");
        fs::create_dir(dir.path().join(".hidden")).expect("dir");
        fs::create_dir(dir.path().join("AppData")).expect("dir");
        touch(&dir.path().join(".hidden").join("a.bin"), 2_000, 10);
        touch(&dir.path().join("AppData").join("b.bin"), 2_000, 10);

        let results = analyze(
            &[dir.path().to_path_buf()],
            SystemTime::now(),
            &limits_for_test(),
        );
        assert!(results.is_empty());
    }

    #[test]
    fn respects_the_item_cap_and_orders_by_size() {
        let dir = tempfile::TempDir::new().expect("temp");
        for index in 0..10 {
            touch(&dir.path().join(format!("f{index}.bin")), 1_000 + index, 10);
        }
        let mut limits = limits_for_test();
        limits.max_items = 5;
        let results = analyze(&[dir.path().to_path_buf()], SystemTime::now(), &limits);
        assert_eq!(results.len(), 5);
        let sizes: Vec<u64> = results.iter().map(|f| f.size_bytes).collect();
        let mut sorted = sizes.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(sizes, sorted);
    }
}
