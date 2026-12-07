//! Duplicate file detection inside the user profile.
//!
//! Size prefilter first: only files that share a size are hashed,
//! and the hash is SHA-256 read in chunks. Results are groups, not a
//! cleaning list: every copy is `Review` and cleaning goes through
//! the same reversible Recycle Bin flow as everything else.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::domain::assessment::{Assessment, Confidence, Recommendation, Value};
use crate::domain::finding::{Finding, Kind};
use crate::engine::analysis::skip_dir;

/// Walk and hash limits; the test suite shrinks them.
#[derive(Debug, Clone, Copy)]
pub struct DuplicateLimits {
    /// Files smaller than this are never candidates (bytes). Only
    /// empty files are skipped by default: the size prefilter keeps
    /// hashing cheap without a real size floor.
    pub min_size: u64,
    /// Recursion depth under each root.
    pub max_depth: usize,
    /// Hard cap on collected candidates so a big profile cannot
    /// freeze the listing.
    pub max_files: usize,
}

impl Default for DuplicateLimits {
    fn default() -> Self {
        Self {
            min_size: 1,
            max_depth: 5,
            max_files: 200_000,
        }
    }
}

/// One copy inside a duplicate group.
#[derive(Debug, Clone)]
pub struct DupFile {
    pub path: String,
    pub modified: Option<SystemTime>,
}

/// Files that share the exact same content. The first path in
/// `files` is the suggested keeper.
#[derive(Debug, Clone)]
pub struct DuplicateGroup {
    pub size_bytes: u64,
    pub files: Vec<DupFile>,
}

impl DuplicateGroup {
    /// Bytes that would be freed by keeping one copy.
    pub fn wasted(&self) -> u64 {
        self.size_bytes * (self.files.len().saturating_sub(1) as u64)
    }
}

/// The full duplicate report for the scanned roots.
#[derive(Debug, Clone, Default)]
pub struct DuplicateReport {
    pub groups: Vec<DuplicateGroup>,
    /// Candidate files inspected before hashing.
    pub candidates: usize,
}

impl DuplicateReport {
    /// Total bytes recoverable by keeping one copy per group.
    pub fn wasted_bytes(&self) -> u64 {
        self.groups.iter().map(DuplicateGroup::wasted).sum()
    }

    /// Drops files the caller must not offer (whitelist, excluded
    /// paths) and the groups that stop being duplicates because of
    /// it. Wasted bytes are recomputed from the surviving groups.
    pub fn filtered(self, keep: impl Fn(&str) -> bool) -> Self {
        let mut groups = Vec::new();
        for mut group in self.groups {
            group.files.retain(|file| keep(&file.path));
            if group.files.len() > 1 {
                groups.push(group);
            }
        }
        Self {
            groups,
            candidates: self.candidates,
        }
    }
}

/// Finds duplicate files under the roots by content hash. Only the
/// user profile should be passed; system areas are out of scope.
pub fn find_duplicates(roots: &[PathBuf], limits: &DuplicateLimits) -> DuplicateReport {
    let mut candidates: Vec<(String, u64, Option<SystemTime>)> = Vec::new();
    for root in roots {
        walk(root, 0, limits, &mut candidates);
        if candidates.len() >= limits.max_files {
            break;
        }
    }
    candidates.truncate(limits.max_files);
    let report = DuplicateReport {
        candidates: candidates.len(),
        groups: Vec::new(),
    };

    // Size prefilter: hash only files that share a size with
    // at least one other candidate.
    let mut by_size: std::collections::HashMap<u64, Vec<usize>> = std::collections::HashMap::new();
    for (index, (_, size, _)) in candidates.iter().enumerate() {
        by_size.entry(*size).or_default().push(index);
    }

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut hashes: std::collections::HashMap<Vec<u8>, Vec<usize>> =
        std::collections::HashMap::new();
    for (size, indices) in by_size {
        if indices.len() < 2 {
            continue;
        }
        hashes.clear();
        for index in indices {
            let (path, _, _) = &candidates[index];
            if let Some(hash) = file_hash(path) {
                hashes.entry(hash).or_default().push(index);
            }
        }
        let mut same: Vec<Vec<usize>> = std::mem::take(&mut hashes)
            .into_values()
            .filter(|members| members.len() > 1)
            .collect();
        // Deterministic report: groups and copies in path order.
        for members in &mut same {
            members.sort_by(|a, b| candidates[*a].0.cmp(&candidates[*b].0));
        }
        same.sort_by(|a, b| candidates[a[0]].0.cmp(&candidates[b[0]].0));
        for members in same {
            groups.push(DuplicateGroup {
                size_bytes: size,
                files: members
                    .into_iter()
                    .map(|index| DupFile {
                        path: candidates[index].0.clone(),
                        modified: candidates[index].2,
                    })
                    .collect(),
            });
        }
    }
    groups.sort_by_key(|group| std::cmp::Reverse(group.wasted()));
    DuplicateReport { groups, ..report }
}

/// Depth-first collection of candidate files. `symlink_metadata`
/// does not follow junctions or links, so reparse loops cannot
/// recurse forever.
fn walk(
    dir: &Path,
    depth: usize,
    limits: &DuplicateLimits,
    candidates: &mut Vec<(String, u64, Option<SystemTime>)>,
) {
    if depth > limits.max_depth || candidates.len() >= limits.max_files {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return, // unreadable: silently skipped, read-only walk
    };
    for entry in entries.flatten() {
        let path = entry.path();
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
                walk(&path, depth + 1, limits, candidates);
            }
            continue;
        }
        let size = meta.len();
        if size < limits.min_size {
            continue;
        }
        candidates.push((path.display().to_string(), size, meta.modified().ok()));
        if candidates.len() >= limits.max_files {
            return;
        }
    }
}

/// SHA-256 of a file, read in chunks; `None` on any read error.
fn file_hash(path: &str) -> Option<Vec<u8>> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            return Some(hasher.finalize().to_vec());
        }
        hasher.update(&buffer[..read]);
    }
}

/// Builds one `Review` finding per copy, plus the group each finding
/// belongs to (parallel to the returned findings).
pub fn findings(report: &DuplicateReport) -> (Vec<Finding>, Vec<Vec<usize>>) {
    let mut findings = Vec::new();
    let mut groups = Vec::new();
    for group in &report.groups {
        let mut members = Vec::new();
        for file in &group.files {
            members.push(findings.len());
            findings.push(one_finding(file, group.size_bytes));
        }
        groups.push(members);
    }
    (findings, groups)
}

fn one_finding(file: &DupFile, size: u64) -> Finding {
    Finding {
        rule_id: "analyze-dup".into(),
        app: "Análisis: duplicado".into(),
        category: None,
        path: file.path.clone(),
        kind: Kind::File,
        size_bytes: size,
        review: true,
        modified: file.modified,
        assessment: Some(Assessment {
            recommendation: Recommendation::Review,
            confidence: Confidence::High,
            value: Value::UserData,
            score: None,
            reasons: Vec::new(),
            what_if: "Es una copia exacta de otro fichero (mismo contenido, comprobado por hash). Conserva una y manda el resto a la Papelera.".into(),
            regenerate: None,
            native_command: None,
            requires_admin: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits_for_test() -> DuplicateLimits {
        DuplicateLimits {
            min_size: 4,
            max_depth: 3,
            max_files: 100,
        }
    }

    fn write(path: &Path, content: &[u8]) {
        fs::write(path, content).expect("write");
    }

    #[test]
    fn groups_identical_files_and_keeps_one() {
        let dir = tempfile::TempDir::new().expect("temp");
        write(&dir.path().join("a.bin"), b"same-content");
        write(&dir.path().join("b.bin"), b"same-content");
        write(&dir.path().join("c.bin"), b"other-content");

        let report = find_duplicates(&[dir.path().to_path_buf()], &limits_for_test());
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.files.len(), 2);
        assert!(group.files.iter().all(|f| f.path.ends_with(".bin")));
        assert_eq!(group.wasted(), 12);
        assert_eq!(report.wasted_bytes(), 12);
    }

    #[test]
    fn same_size_but_different_content_is_not_a_duplicate() {
        let dir = tempfile::TempDir::new().expect("temp");
        write(&dir.path().join("x.bin"), b"aaaa");
        write(&dir.path().join("y.bin"), b"bbbb");

        let report = find_duplicates(&[dir.path().to_path_buf()], &limits_for_test());
        assert!(report.groups.is_empty());
    }

    #[test]
    fn sizes_below_the_threshold_are_ignored() {
        let dir = tempfile::TempDir::new().expect("temp");
        write(&dir.path().join("p.bin"), b"tiny");
        write(&dir.path().join("q.bin"), b"tiny");
        // "tiny" is exactly 4 bytes: a 5-byte threshold leaves both
        // files out.
        let limits = DuplicateLimits {
            min_size: 5,
            ..limits_for_test()
        };
        let report = find_duplicates(&[dir.path().to_path_buf()], &limits);
        assert!(report.groups.is_empty());
        assert_eq!(report.candidates, 0);
    }

    #[test]
    fn skips_hidden_and_appdata_folders() {
        let dir = tempfile::TempDir::new().expect("temp");
        fs::create_dir(dir.path().join(".hidden")).expect("dir");
        fs::create_dir(dir.path().join("AppData")).expect("dir");
        write(&dir.path().join(".hidden").join("a.bin"), b"duplicate");
        write(&dir.path().join("AppData").join("b.bin"), b"duplicate");

        let report = find_duplicates(&[dir.path().to_path_buf()], &limits_for_test());
        assert!(report.groups.is_empty());
    }

    #[test]
    fn findings_are_review_and_map_back_to_their_group() {
        let dir = tempfile::TempDir::new().expect("temp");
        write(&dir.path().join("a.bin"), b"same-content");
        write(&dir.path().join("b.bin"), b"same-content");

        let report = find_duplicates(&[dir.path().to_path_buf()], &limits_for_test());
        let (findings, groups) = findings(&report);
        assert_eq!(findings.len(), 2);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 2);
        assert!(findings
            .iter()
            .all(|f| f.recommendation() == Recommendation::Review));
        assert!(findings.iter().all(|f| f.path.ends_with(".bin")));
    }

    #[test]
    fn filter_drops_whitelisted_files_and_lonely_groups() {
        let dir = tempfile::TempDir::new().expect("temp");
        write(&dir.path().join("keep.bin"), b"same-content");
        write(&dir.path().join("gone.bin"), b"same-content");
        write(&dir.path().join("solo.bin"), b"only-one");

        let report = find_duplicates(&[dir.path().to_path_buf()], &limits_for_test());
        let filtered = report.filtered(|path| !path.ends_with("gone.bin"));
        assert!(filtered.groups.is_empty());
        assert_eq!(filtered.wasted_bytes(), 0);
    }

    #[test]
    fn the_first_copy_of_a_group_is_the_lowest_path() {
        let dir = tempfile::TempDir::new().expect("temp");
        write(&dir.path().join("z.bin"), b"same-content");
        write(&dir.path().join("a.bin"), b"same-content");

        let report = find_duplicates(&[dir.path().to_path_buf()], &limits_for_test());
        assert!(report.groups[0].files[0].path.ends_with("a.bin"));
    }
}
