//! Read-only registry access for the installed-app inventory.
//!
//! Only reads. Missing or denied keys degrade to a warning; the scan keeps
//! working with the sources it could read.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use winreg::enums::*;
use winreg::RegKey;

use crate::domain::app::{AppRecord, AppSource};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const APP_PATHS: &str = r"Software\Microsoft\Windows\CurrentVersion\App Paths";
const APP_MODEL_PACKAGES: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

/// Apps registered in HKLM/HKCU, both 64-bit and 32-bit views.
pub fn installed_apps(
    vars: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Vec<AppRecord> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let windows_dirs: Vec<&str> = ["WINDIR", "SYSTEMROOT"]
        .iter()
        .filter_map(|key| vars.get(*key))
        .map(String::as_str)
        .collect();
    let mut records = Vec::new();

    for (hive, label, view) in [
        (&hklm, "HKLM", KEY_READ | KEY_WOW64_64KEY),
        (&hklm, "HKLM", KEY_READ | KEY_WOW64_32KEY),
        (&hkcu, "HKCU", KEY_READ | KEY_WOW64_64KEY),
        (&hkcu, "HKCU", KEY_READ | KEY_WOW64_32KEY),
    ] {
        read_uninstall(hive, label, view, &mut records, warnings);
        read_app_paths(hive, label, view, &windows_dirs, &mut records, warnings);
    }
    records
}

/// MSIX and Microsoft Store packages installed for the current user.
pub fn store_apps(warnings: &mut Vec<String>) -> Vec<AppRecord> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Some(key) = open(&hkcu, APP_MODEL_PACKAGES, KEY_READ, "HKCU", warnings) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for subkey_name in key.enum_keys().filter_map(Result::ok) {
        let Ok(subkey) = key.open_subkey(&subkey_name) else {
            continue;
        };
        if let Some(record) = store_record(&subkey, &subkey_name) {
            records.push(record);
        }
    }
    records
}

fn store_record(key: &RegKey, subkey_name: &str) -> Option<AppRecord> {
    let family = string_value(key, "PackageFamilyName")
        .or_else(|| string_value(key, "PackageFullName"))
        .unwrap_or_else(|| subkey_name.to_string());
    // The identity is the part before the publisher hash. Package names
    // cannot contain `_`, so the first segment is the identity.
    let identity = family.split('_').next()?;
    if looks_like_guid(identity) {
        return None;
    }
    let name = humanize_package_name(identity);
    if name.is_empty() {
        return None;
    }
    let install_location =
        string_value(key, "PackageRootFolder").and_then(|text| clean_path(&text));
    Some(AppRecord {
        name,
        version: None,
        install_location,
        executable: None,
        source: AppSource::Store,
        uninstall: None,
    })
}

/// Turns `SamsungElectronics.QuickShare` into `Samsung Electronics Quick Share`
/// and `HPPrinterControl` into `HP Printer Control`, so whole-word matching
/// finds `Samsung` and `HP`.
fn humanize_package_name(identity: &str) -> String {
    let chars: Vec<char> = identity.chars().collect();
    let mut out = String::new();
    for (index, &ch) in chars.iter().enumerate() {
        if matches!(ch, '.' | '_' | '-') {
            push_space(&mut out);
            continue;
        }
        if ch.is_uppercase() {
            let previous = index.checked_sub(1).map(|i| chars[i]);
            let next = chars.get(index + 1);
            let after_lower = previous.is_some_and(|ch| ch.is_lowercase());
            let after_acronym = previous.is_some_and(|ch| ch.is_uppercase() || ch.is_ascii_digit())
                && next.is_some_and(|ch| ch.is_lowercase());
            if after_lower || after_acronym {
                push_space(&mut out);
            }
        }
        out.push(ch);
    }
    out.trim().to_string()
}

/// Store identities that start with a GUID carry no app name.
fn looks_like_guid(identity: &str) -> bool {
    identity.len() == 36
        && identity.chars().enumerate().all(|(index, ch)| match index {
            8 | 13 | 18 | 23 => ch == '-',
            _ => ch.is_ascii_hexdigit(),
        })
}

fn push_space(out: &mut String) {
    if !out.is_empty() && !out.ends_with(' ') {
        out.push(' ');
    }
}

fn read_uninstall(
    hive: &RegKey,
    hive_label: &str,
    view: u32,
    records: &mut Vec<AppRecord>,
    warnings: &mut Vec<String>,
) {
    let Some(key) = open(hive, UNINSTALL, view, hive_label, warnings) else {
        return;
    };
    for subkey_name in key.enum_keys().filter_map(Result::ok) {
        let Ok(subkey) = key.open_subkey(&subkey_name) else {
            continue;
        };
        if let Some(record) = uninstall_record(&subkey) {
            records.push(record);
        }
    }
}

fn uninstall_record(key: &RegKey) -> Option<AppRecord> {
    let name = string_value(key, "DisplayName")?;
    // Updates, patches and components are not apps the user installed.
    if flag_set(key, "SystemComponent")
        || string_value(key, "ParentKeyName").is_some()
        || string_value(key, "ParentDisplayName").is_some()
    {
        return None;
    }
    let install_location = string_value(key, "InstallLocation").and_then(|text| clean_path(&text));
    let executable = string_value(key, "DisplayIcon").and_then(|text| icon_executable(&text));
    // The command Programas y características would run; empty
    // strings are as good as absent.
    let uninstall = string_value(key, "UninstallString").filter(|text| !text.trim().is_empty());
    Some(AppRecord {
        name,
        version: string_value(key, "DisplayVersion"),
        install_location,
        executable,
        source: AppSource::Registry,
        uninstall,
    })
}

fn read_app_paths(
    hive: &RegKey,
    hive_label: &str,
    view: u32,
    windows_dirs: &[&str],
    records: &mut Vec<AppRecord>,
    warnings: &mut Vec<String>,
) {
    let Some(key) = open(hive, APP_PATHS, view, hive_label, warnings) else {
        return;
    };
    for subkey_name in key.enum_keys().filter_map(Result::ok) {
        let Ok(subkey) = key.open_subkey(&subkey_name) else {
            continue;
        };
        let Ok(value) = subkey.get_value::<String, _>("") else {
            continue;
        };
        let Some(executable) = clean_path(&value) else {
            continue;
        };
        if !is_executable(&executable) {
            continue;
        }
        if under_any(&executable, windows_dirs) {
            continue;
        }
        records.push(AppRecord {
            name: subkey_name
                .strip_suffix(".exe")
                .unwrap_or(&subkey_name)
                .to_string(),
            version: None,
            install_location: None,
            executable: Some(executable),
            source: AppSource::AppPath,
            uninstall: None,
        });
    }
}

fn open(
    hive: &RegKey,
    path: &str,
    view: u32,
    hive_label: &str,
    warnings: &mut Vec<String>,
) -> Option<RegKey> {
    match hive.open_subkey_with_flags(path, view) {
        Ok(key) => Some(key),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => {
            warnings.push(format!(
                "registro {hive_label}\\{path} no accesible: {error}"
            ));
            None
        }
    }
}

fn string_value(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn flag_set(key: &RegKey, name: &str) -> bool {
    key.get_value::<u32, _>(name)
        .ok()
        .is_some_and(|value| value != 0)
}

/// A registry path may arrive quoted or with surrounding spaces.
fn clean_path(value: &str) -> Option<PathBuf> {
    let trimmed = value.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// Steam install folder from the registry, when present. Read-only.
pub fn steam_install_root() -> Option<PathBuf> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let keys = [
        (&hklm, r"SOFTWARE\Valve\Steam", KEY_READ | KEY_WOW64_32KEY),
        (&hklm, r"SOFTWARE\Valve\Steam", KEY_READ | KEY_WOW64_64KEY),
        (&hkcu, r"Software\Valve\Steam", KEY_READ),
    ];

    for (hive, subkey, flags) in keys {
        let Ok(key) = hive.open_subkey_with_flags(subkey, flags) else {
            continue;
        };
        for name in ["InstallPath", "SteamPath"] {
            if let Ok(value) = key.get_value::<String, _>(name) {
                if let Some(path) = clean_path(&value) {
                    return Some(path);
                }
            }
        }
    }
    None
}

/// `DisplayIcon` may be `"C:\App\app.exe",0` or a bare executable path.
fn icon_executable(value: &str) -> Option<PathBuf> {
    let first = value.split(',').next()?.trim().trim_matches('"').trim();
    let path = PathBuf::from(first);
    if is_executable(&path) {
        Some(path)
    } else {
        None
    }
}

fn is_executable(path: &std::path::Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
}

fn under_any(path: &std::path::Path, roots: &[&str]) -> bool {
    let path = path.to_string_lossy().replace('/', "\\").to_lowercase();
    roots.iter().any(|root| {
        let root = root
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        !root.is_empty()
            && (path == root
                || (path.starts_with(&root) && path.as_bytes().get(root.len()) == Some(&b'\\')))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_path_drops_the_index_and_quotes() {
        assert_eq!(
            icon_executable(r#""C:\Apps\Thing\thing.exe",0"#),
            Some(PathBuf::from(r"C:\Apps\Thing\thing.exe"))
        );
        assert_eq!(
            icon_executable(r"C:\Apps\Thing\thing.exe"),
            Some(PathBuf::from(r"C:\Apps\Thing\thing.exe"))
        );
    }

    #[test]
    fn non_executable_icons_are_ignored() {
        assert_eq!(icon_executable(r"C:\Apps\Thing\thing.ico"), None);
    }

    #[test]
    fn package_names_split_camel_case_and_dots() {
        assert_eq!(
            humanize_package_name("SamsungElectronics.QuickShare"),
            "Samsung Electronics Quick Share"
        );
        assert_eq!(
            humanize_package_name("Microsoft.WindowsCalculator"),
            "Microsoft Windows Calculator"
        );
        assert_eq!(
            humanize_package_name("MicrosoftWindows.Client.CBS"),
            "Microsoft Windows Client CBS"
        );
        assert_eq!(
            humanize_package_name("AD2F1837.HPPrinterControl"),
            "AD2F1837 HP Printer Control"
        );
        assert_eq!(
            humanize_package_name("Microsoft.AV1VideoExtension"),
            "Microsoft AV1 Video Extension"
        );
    }

    #[test]
    fn guid_store_identities_are_ignored() {
        assert!(looks_like_guid("1527c705-839a-4832-9118-54d4bd6a0c89"));
        assert!(!looks_like_guid("SamsungElectronics.QuickShare"));
    }

    #[test]
    fn quoted_paths_are_cleaned() {
        assert_eq!(
            clean_path(r#"  "C:\Apps\Thing"  "#),
            Some(PathBuf::from(r"C:\Apps\Thing"))
        );
        assert_eq!(clean_path("   "), None);
    }
}
