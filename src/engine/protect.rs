//! Hard vetoes: paths and names that must never be cleaned.
//!
//! These checks are deliberately independent from the catalog. A catalog rule
//! can still be marked with `Protection`, but a generic or orphan candidate
//! must pass these checks before it can be reported.

use std::path::Path;

const PERSONAL_DIRS: &[&str] = &[
    "documents",
    "desktop",
    "pictures",
    "videos",
    "music",
    "saved games",
    "onedrive",
    "dropbox",
    "google drive",
    "icloud drive",
];

const SECRET_NAMES: &[&str] = &[
    "login data",
    "web data",
    "key4.db",
    "logins.json",
    "local state",
    "wallet.dat",
    ".git",
    ".ssh",
    ".gnupg",
];

const SECRET_EXTENSIONS: &[&str] = &["kdbx", "pem", "key", "pfx", "pst", "ost"];

const PROJECT_EXTENSIONS: &[&str] = &[
    "sln", "uproject", "unity", "blend", "psd", "sav", "mdb", "db", "sqlite",
];

const VIRTUAL_DISK_EXTENSIONS: &[&str] = &["vhdx", "vhd", "vmdk", "vdi"];

const SYSTEM_SEGMENTS: &[&str] = &[
    "windows",
    "winsxs",
    "windowsapps",
    "system32",
    "installer",
    "system volume information",
    "$recycle.bin",
];

/// Returns the reason when the path is a hard veto; `None` otherwise.
pub fn is_forbidden(path: &str) -> Option<&'static str> {
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    let segments: Vec<&str> = normalized
        .split('\\')
        .filter(|segment| !segment.is_empty())
        .collect();

    if segments
        .iter()
        .any(|segment| PERSONAL_DIRS.contains(segment))
    {
        return Some("carpeta personal del usuario");
    }
    if segments
        .iter()
        .any(|segment| SECRET_NAMES.contains(segment))
    {
        return Some("credenciales o secretos");
    }
    if segments.iter().any(|segment| {
        segment == &"indexeddb" || segment == &"local storage" || segment == &"session storage"
    }) {
        return Some("datos de sesión del navegador");
    }
    if segments
        .iter()
        .any(|segment| SYSTEM_SEGMENTS.contains(segment))
    {
        return Some("ruta del sistema");
    }

    // A drive-qualified path under Program Files or Windows is system
    // territory even when the vendor folder is not in the list above.
    // ProgramData is not a hard veto: leftovers there are shared data and
    // stay in `Review`.
    if normalized.starts_with("c:\\program files") || normalized.starts_with("c:\\windows") {
        return Some("ruta del sistema");
    }

    for segment in &segments {
        let Some(extension) = extension(segment) else {
            continue;
        };
        if SECRET_EXTENSIONS.contains(&extension.as_str()) {
            return Some("credenciales o secretos");
        }
        if PROJECT_EXTENSIONS.contains(&extension.as_str()) {
            return Some("proyecto o datos de usuario");
        }
        if VIRTUAL_DISK_EXTENSIONS.contains(&extension.as_str()) {
            return Some("disco virtual");
        }
    }

    None
}

fn extension(name: &str) -> Option<String> {
    let name = Path::new(name).file_name()?.to_string_lossy();
    name.rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .filter(|extension| !extension.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_folders_are_forbidden() {
        assert!(is_forbidden(r"C:\Users\ana\Documents\notas.txt").is_some());
        assert!(is_forbidden(r"C:\Users\ana\Desktop").is_some());
    }

    #[test]
    fn credentials_and_projects_are_forbidden() {
        assert!(is_forbidden(r"C:\Users\ana\.ssh\id_ed25519").is_some());
        assert!(is_forbidden(r"C:\Users\ana\AppData\Roaming\Code\User\settings.json").is_none());
        assert!(is_forbidden(r"C:\Users\ana\proyecto\datos.sqlite").is_some());
        assert!(is_forbidden(r"C:\Users\ana\proyecto\app.sln").is_some());
    }

    #[test]
    fn virtual_disks_are_forbidden() {
        assert!(is_forbidden(r"C:\Users\ana\AppData\Local\Docker\wsl\docker_data.vhdx").is_some());
    }

    #[test]
    fn system_roots_are_forbidden() {
        assert!(is_forbidden(r"C:\Windows\Temp\a.tmp").is_some());
        assert!(is_forbidden(r"C:\Program Files\App\cache").is_some());
    }

    #[test]
    fn ordinary_cache_is_allowed() {
        assert!(is_forbidden(r"C:\Users\ana\AppData\Local\npm-cache\_cacache").is_none());
        assert!(is_forbidden(r"C:\ProgramData\Vendor\Cache").is_none());
    }
}
