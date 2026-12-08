//! Single source of truth for path safety: allowed roots,
//! blocked roots, exclusion by subpath and candidate validation.
//! Every Windows path comparison goes through `normalize_path`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

/// Roots where the catalog may look for leftovers.
const ROOT_VARS: &[&str] = &[
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMDATA",
    "PUBLIC",
];

/// Standard allowed roots for the deep scan, derived from the
/// given variables.
pub fn allowed_roots(vars: &BTreeMap<String, String>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ROOT_VARS {
        if let Some(value) = vars.get(*key) {
            let path = PathBuf::from(value);
            if is_absolute_safe(&path) {
                push_unique(&mut roots, path);
            }
        }
    }
    roots
}

/// Paths never scanned nor reported, even if a rule asks for them.
/// The list is explicit and reviewed; it does not rely on heuristics.
pub fn blocked_roots(vars: &BTreeMap<String, String>) -> Vec<PathBuf> {
    let mut blocked = vec![PathBuf::from(r"C:\Windows")];

    if let Some(system_root) = vars.get("SYSTEMROOT") {
        push_unique(&mut blocked, PathBuf::from(system_root));
    }
    if let Some(system_drive) = vars.get("SYSTEMDRIVE") {
        let drive = PathBuf::from(system_drive);
        push_unique(&mut blocked, drive.join("Windows"));
        push_unique(&mut blocked, drive.join("$Recycle.Bin"));
        push_unique(&mut blocked, drive.join("System Volume Information"));
    }
    for key in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
        if let Some(base) = vars.get(key) {
            let base = PathBuf::from(base);
            for name in [
                "WindowsApps",
                "Common Files",
                "Windows Defender",
                "Internet Explorer",
            ] {
                push_unique(&mut blocked, base.join(name));
            }
        }
    }
    // Fixed literals in case the environment is tampered with.
    for literal in [
        r"C:\Program Files\WindowsApps",
        r"C:\Program Files (x86)\WindowsApps",
        r"C:\Program Files\Common Files",
        r"C:\Program Files (x86)\Common Files",
    ] {
        push_unique(&mut blocked, PathBuf::from(literal));
    }
    blocked
}

/// Validates a candidate against the allowed roots and the blocklist.
/// Returns a readable reason when the path is unsafe.
pub fn validate_location(
    candidate: &Path,
    roots: &[PathBuf],
    forbidden: &[PathBuf],
) -> Result<(), String> {
    if !is_absolute_safe(candidate) {
        return Err("no es una ruta absoluta segura (sin «..», UNC ni comodines)".into());
    }

    let candidate_norm = normalize_path(candidate);

    if roots
        .iter()
        .any(|root| candidate_norm == normalize_path(root))
    {
        return Err("la raíz permitida no es un hallazgo".into());
    }

    let Some(root) = matching_root(&candidate_norm, roots, false) else {
        return Err("ruta fuera de las ubicaciones permitidas".into());
    };

    for bad in forbidden {
        let bad_norm = normalize_path(bad);
        if bad_norm.is_empty() {
            continue;
        }
        if candidate_norm == bad_norm || is_under_normalized(&candidate_norm, &bad_norm) {
            return Err(format!("ruta bloqueada por seguridad: {}", bad.display()));
        }
    }

    check_no_reparse(candidate, root)
}

/// Validates a clean target: absolute, no ambiguous components, inside one
/// of the roots and outside the blocked subtrees. Unlike `validate_location`,
/// the root itself is allowed, because external cache roots are exact folders.
pub fn validate_clean_target(
    candidate: &Path,
    roots: &[PathBuf],
    forbidden: &[PathBuf],
) -> Result<(), String> {
    if !is_absolute_safe(candidate) {
        return Err("no es una ruta absoluta segura (sin «..», UNC ni comodines)".into());
    }

    let candidate_norm = normalize_path(candidate);
    let Some(root) = matching_root(&candidate_norm, roots, true) else {
        return Err("ruta fuera de las ubicaciones permitidas".into());
    };

    for bad in forbidden {
        let bad_norm = normalize_path(bad);
        if bad_norm.is_empty() {
            continue;
        }
        if candidate_norm == bad_norm || is_under_normalized(&candidate_norm, &bad_norm) {
            return Err(format!("ruta bloqueada por seguridad: {}", bad.display()));
        }
    }

    check_no_reparse(candidate, root)
}

/// Most specific root containing the normalized candidate.
fn matching_root<'a>(
    candidate_norm: &str,
    roots: &'a [PathBuf],
    allow_equal: bool,
) -> Option<&'a PathBuf> {
    let mut matching: Option<&PathBuf> = None;
    for root in roots {
        let root_norm = normalize_path(root);
        if root_norm.is_empty() {
            continue;
        }
        let inside = (allow_equal && candidate_norm == root_norm)
            || is_under_normalized(candidate_norm, &root_norm);
        if inside
            && matching
                .map(|current| normalize_path(current).len() < root_norm.len())
                .unwrap_or(true)
        {
            matching = Some(root);
        }
    }
    matching
}

/// Checks that the path and its ancestors up to the root are not links.
fn check_no_reparse(candidate: &Path, root: &Path) -> Result<(), String> {
    let root_norm = normalize_path(root);
    let mut current = candidate.to_path_buf();

    loop {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "ruta con enlace o punto de reanálisis: {}",
                    current.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("no se pudo comprobar {}: {e}", current.display()));
            }
        }

        let current_norm = normalize_path(&current);
        if current_norm == root_norm {
            return Ok(());
        }
        if !is_under_normalized(&current_norm, &root_norm) {
            return Err("la ruta no desciende de la raíz permitida".into());
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent.to_path_buf(),
            _ => return Err("la ruta no desciende de la raíz permitida".into()),
        }
    }
}

/// True if the path equals or is inside any excluded path.
/// Case-insensitive comparison, like Windows paths.
pub fn is_excluded(path: &str, excludes: &[String]) -> bool {
    let norm = normalize_path(Path::new(path));
    excludes.iter().any(|excluded| {
        let base = normalize_path(Path::new(excluded));
        norm == base || norm.starts_with(&format!("{base}\\"))
    })
}

/// True if `path` equals or is inside any of the roots.
/// Like `is_excluded`, but on filesystem paths.
pub fn inside_roots(path: &Path, roots: &[PathBuf]) -> bool {
    let candidate = normalize_path(path);
    roots.iter().any(|root| {
        candidate == normalize_path(root) || is_within_normalized(&candidate, &normalize_path(root))
    })
}

/// Absolute path with a local drive and no ambiguous components.
pub fn is_absolute_safe(path: &Path) -> bool {
    let mut has_prefix = false;
    let mut has_root = false;

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                if has_prefix || has_root {
                    return false;
                }
                match prefix.kind() {
                    Prefix::Disk(_) => has_prefix = true,
                    _ => return false,
                }
            }
            Component::RootDir => {
                if !has_prefix || has_root {
                    return false;
                }
                has_root = true;
            }
            Component::CurDir | Component::ParentDir => return false,
            Component::Normal(name) => {
                if !has_root || !component_is_safe(name) {
                    return false;
                }
            }
        }
    }

    has_prefix && has_root
}

fn component_is_safe(name: &std::ffi::OsStr) -> bool {
    let text = name.to_string_lossy();
    if text.is_empty() {
        return false;
    }
    text.chars()
        .all(|c| !c.is_control() && !matches!(c, '%' | '*' | '?' | '<' | '>' | '|' | '"' | ':'))
}

/// Normalizes for Windows path comparison: separators, lowercase and no
/// final separator.
pub fn normalize_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// True if `path` is strictly inside `root` (not equal).
pub fn path_under(path: &Path, root: &Path) -> bool {
    let path = normalize_path(path);
    let root = normalize_path(root);
    is_within_normalized(&path, &root)
}

fn is_under_normalized(path: &str, root: &str) -> bool {
    is_within_normalized(path, root)
}

/// True if `path` is `root` or descends from it (normalized).
fn is_within_normalized(path: &str, root: &str) -> bool {
    !root.is_empty()
        && (path == root
            || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'\\')))
}

fn push_unique(list: &mut Vec<PathBuf>, path: PathBuf) {
    let normalized = normalize_path(&path);
    if normalized.is_empty() {
        return;
    }
    if !list
        .iter()
        .any(|existing| normalize_path(existing) == normalized)
    {
        list.push(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn roots(tmp: &TempDir) -> Vec<PathBuf> {
        vec![tmp.path().to_path_buf()]
    }

    #[test]
    fn rejects_ambiguous_components() {
        assert!(!is_absolute_safe(Path::new(r"relative\path")));
        assert!(!is_absolute_safe(Path::new(r"C:\Users\..\Windows")));
        assert!(!is_absolute_safe(Path::new(r"\\server\share")));
        assert!(!is_absolute_safe(Path::new(r"\\?\C:\Users")));
        assert!(!is_absolute_safe(Path::new(r"C:\Users\a:b")));
        assert!(!is_absolute_safe(Path::new(r"C:\Users\*")));
        assert!(is_absolute_safe(Path::new(r"C:\Users")));
    }

    #[test]
    fn rejects_root_itself_and_outside() {
        let tmp = TempDir::new().unwrap();
        assert!(validate_location(tmp.path(), &roots(&tmp), &[]).is_err());
        assert!(validate_location(Path::new(r"C:\Users\otro"), &roots(&tmp), &[]).is_err());
    }

    #[test]
    fn accepts_child_without_links() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("AppData").join("discord");
        fs::create_dir_all(&dir).unwrap();
        assert!(validate_location(&dir, &roots(&tmp), &[]).is_ok());
    }

    #[test]
    fn clean_target_allows_the_exact_root() {
        let tmp = TempDir::new().unwrap();
        assert!(validate_clean_target(tmp.path(), &roots(&tmp), &[]).is_ok());
    }

    #[test]
    fn clean_target_rejects_traversal_outside_and_blocked_paths() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("..").join("otro");
        assert!(validate_clean_target(&outside, &roots(&tmp), &[]).is_err());
        assert!(validate_clean_target(Path::new(r"C:\Users\otro"), &roots(&tmp), &[]).is_err());

        let blocked = tmp.path().join("Windows");
        fs::create_dir_all(&blocked).unwrap();
        assert!(
            validate_clean_target(&blocked, &roots(&tmp), std::slice::from_ref(&blocked)).is_err()
        );
    }

    #[test]
    fn rejects_blocked_subtree() {
        let tmp = TempDir::new().unwrap();
        let windows = tmp.path().join("Windows");
        let inside = windows.join("System32");
        fs::create_dir_all(&inside).unwrap();
        let blocked = vec![windows];
        assert!(validate_location(&inside, &roots(&tmp), &blocked).is_err());
    }

    #[test]
    fn blocked_roots_cover_system_and_windows_apps() {
        let vars = BTreeMap::from([
            ("SYSTEMROOT".to_string(), r"D:\Windows".to_string()),
            ("SYSTEMDRIVE".to_string(), r"D:".to_string()),
            ("PROGRAMFILES".to_string(), r"D:\PF".to_string()),
            ("PROGRAMFILES(X86)".to_string(), r"D:\PFx86".to_string()),
        ]);
        let blocked = blocked_roots(&vars);
        let check = |path: &str| {
            let normalized = normalize_path(Path::new(path));
            blocked.iter().any(|b| {
                let b = normalize_path(b);
                normalized == b || is_under_normalized(&normalized, &b)
            })
        };
        assert!(check(r"D:\Windows\System32"));
        assert!(check(r"D:\PF\WindowsApps\Claude"));
        assert!(!check(r"D:\PF\Discord"));
        assert!(check(r"C:\Windows\System32"));
    }

    #[test]
    fn exclusions_match_exact_and_subpaths() {
        let excludes = vec![r"C:\u\AppData\Roaming\Kiro".to_string()];
        assert!(is_excluded(r"C:\u\AppData\Roaming\Kiro", &excludes));
        assert!(is_excluded(
            r"C:\u\AppData\Roaming\Kiro\cache\x.tmp",
            &excludes
        ));
        assert!(is_excluded(r"c:/u/appdata/roaming/kiro", &excludes));
        assert!(!is_excluded(r"C:\u\AppData\Roaming\Kirofan", &excludes));
        assert!(!is_excluded(r"C:\u\AppData\Roaming\Other", &excludes));
    }

    #[test]
    fn inside_roots_accepts_equal_and_child_rejects_sibling() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let child = root.join("sub");
        fs::create_dir(&child).unwrap();
        let roots = vec![root.to_path_buf()];
        assert!(inside_roots(root, &roots));
        assert!(inside_roots(&child, &roots));
        assert!(!inside_roots(&root.with_file_name("otro"), &roots));
    }

    #[cfg(windows)]
    #[test]
    fn rejects_symlink_ancestor_when_possible() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("link");
        if std::os::windows::fs::symlink_dir(&real, &link).is_err() {
            return; // sin privilegio no se puede comprobar
        }
        let child = link.join("cache");
        fs::create_dir(&child).unwrap();
        assert!(validate_location(&child, &roots(&tmp), &[]).is_err());
    }
}
