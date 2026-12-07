//! Read-only reads of autostart entries: registry Run/RunOnce, Startup
//! folders, scheduled tasks, services and uninstall entries.
//!
//! Only reads. Missing or denied sources degrade to a warning; the caller
//! keeps working with whatever could be read.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use winreg::enums::*;
use winreg::types::FromRegValue;
use winreg::RegKey;

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUNONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const STARTUP_RELATIVE: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";
const TASKS_RELATIVE: &str = r"System32\Tasks";
/// Scheduled task files are small XML documents; anything bigger is
/// not a task definition we can parse.
const TASK_FILE_LIMIT: u64 = 1024 * 1024;
const TASKS_MAX_DEPTH: u32 = 4;

/// One Run/RunOnce value.
pub struct RunEntry {
    /// `HKCU` or `HKLM`.
    pub hive: &'static str,
    /// Registry path of the key holding the value.
    pub key_path: String,
    /// Value name inside Run/RunOnce.
    pub value_name: String,
    /// Raw command line of the value.
    pub command: String,
}

/// One file in a Startup folder.
pub struct StartupItem {
    pub path: PathBuf,
}

/// One service registered under `CurrentControlSet\Services`.
pub struct ServiceEntry {
    pub name: String,
    /// Raw `ImagePath` value; may hold `%SystemRoot%` or `\??\` forms.
    pub image_path: String,
}

/// One scheduled-task definition file with its action commands.
pub struct TaskFile {
    pub path: PathBuf,
    pub commands: Vec<String>,
}

/// One uninstall entry with a display name and an uninstall command.
pub struct UninstallEntry {
    /// `HKCU` or `HKLM`.
    pub hive: &'static str,
    /// Registry path of the entry key.
    pub key_path: String,
    pub display_name: String,
    /// Raw uninstall command line.
    pub uninstall_command: String,
}

/// Run and RunOnce values of HKCU and HKLM, both registry views.
pub fn run_entries(warnings: &mut Vec<String>) -> Vec<RunEntry> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut entries = Vec::new();
    for (hive, hive_name, key_path) in [
        (&hkcu, "HKCU", RUN),
        (&hkcu, "HKCU", RUNONCE),
        (&hklm, "HKLM", RUN),
        (&hklm, "HKLM", RUNONCE),
    ] {
        for view in [KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY] {
            let Some(key) = open(hive, key_path, view, hive_name, warnings) else {
                continue;
            };
            for (value_name, value) in key.enum_values().filter_map(Result::ok) {
                if !matches!(value.vtype, REG_SZ | REG_EXPAND_SZ) {
                    continue;
                }
                let Ok(command) = String::from_reg_value(&value) else {
                    continue;
                };
                if command.trim().is_empty() {
                    continue;
                }
                entries.push(RunEntry {
                    hive: hive_name,
                    key_path: key_path.to_string(),
                    value_name,
                    command,
                });
            }
        }
    }
    entries
}

/// Files in the per-user and common Startup folders.
pub fn startup_files(
    vars: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Vec<StartupItem> {
    let mut items = Vec::new();
    for var in ["APPDATA", "PROGRAMDATA"] {
        let Some(root) = vars.get(var) else {
            continue;
        };
        let folder = PathBuf::from(root).join(STARTUP_RELATIVE);
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                continue;
            }
            items.push(StartupItem { path: entry.path() });
        }
    }
    if items.is_empty() {
        // The folders themselves should exist; a miss is worth a note.
        warnings.push("No se pudo leer alguna carpeta de Inicio.".into());
    }
    items
}

/// Services under `CurrentControlSet\Services` with an `ImagePath`.
pub fn services(warnings: &mut Vec<String>) -> Vec<ServiceEntry> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Some(key) = open(
        &hklm,
        SERVICES,
        KEY_READ | KEY_WOW64_64KEY,
        "HKLM",
        warnings,
    ) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for subkey_name in key.enum_keys().filter_map(Result::ok) {
        let Ok(subkey) = key.open_subkey(&subkey_name) else {
            continue;
        };
        let Some(image_path) = string_value(&subkey, "ImagePath") else {
            continue;
        };
        entries.push(ServiceEntry {
            name: subkey_name,
            image_path,
        });
    }
    entries
}

/// Scheduled task files under `%WINDIR%\System32\Tasks`, with the
/// commands of every `<Exec>` action. Needs no elevation to read.
pub fn task_files(vars: &BTreeMap<String, String>, warnings: &mut Vec<String>) -> Vec<TaskFile> {
    let Some(windir) = vars.get("WINDIR").or_else(|| vars.get("SYSTEMROOT")) else {
        return Vec::new();
    };
    let root = PathBuf::from(windir).join(TASKS_RELATIVE);
    let mut files = Vec::new();
    walk_tasks(&root, 0, &mut files, warnings);
    files
}

fn walk_tasks(dir: &PathBuf, depth: u32, files: &mut Vec<TaskFile>, warnings: &mut Vec<String>) {
    if depth > TASKS_MAX_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        if depth == 0 {
            warnings.push(format!(
                "No se pudo leer la carpeta de tareas: {}",
                dir.display()
            ));
        }
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            walk_tasks(&entry.path(), depth + 1, files, warnings);
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.len() > TASK_FILE_LIMIT {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let commands = extract_commands(&text);
        if !commands.is_empty() {
            files.push(TaskFile { path, commands });
        }
    }
}

/// `<Command>…</Command>` texts of a task definition, unescaped just
/// enough for target checks. Not a full XML parser on purpose.
fn extract_commands(text: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<Command>") {
        rest = &rest[start + "<Command>".len()..];
        let Some(end) = rest.find("</Command>") else {
            break;
        };
        let raw = &rest[..end];
        rest = &rest[end..];
        let command = raw
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#x4;", " ")
            .trim()
            .to_string();
        if !command.is_empty() {
            commands.push(command);
        }
    }
    commands
}

/// Uninstall entries with a display name and an uninstall command,
/// from HKLM and HKCU in both views.
pub fn uninstall_entries(warnings: &mut Vec<String>) -> Vec<UninstallEntry> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut entries = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    for (hive, hive_name, view) in [
        (&hklm, "HKLM", KEY_READ | KEY_WOW64_64KEY),
        (&hklm, "HKLM", KEY_READ | KEY_WOW64_32KEY),
        (&hkcu, "HKCU", KEY_READ | KEY_WOW64_64KEY),
        (&hkcu, "HKCU", KEY_READ | KEY_WOW64_32KEY),
    ] {
        let Some(key) = open(hive, UNINSTALL, view, hive_name, warnings) else {
            continue;
        };
        for subkey_name in key.enum_keys().filter_map(Result::ok) {
            let Ok(subkey) = key.open_subkey(&subkey_name) else {
                continue;
            };
            let Some(display_name) = string_value(&subkey, "DisplayName") else {
                continue;
            };
            let Some(uninstall_command) = string_value(&subkey, "UninstallString") else {
                continue;
            };
            let key_path = format!(r"{UNINSTALL}\{subkey_name}");
            let id = (hive_name.to_string(), key_path.clone());
            if seen.contains(&id) {
                continue;
            }
            seen.push(id);
            entries.push(UninstallEntry {
                hive: hive_name,
                key_path,
                display_name,
                uninstall_command,
            });
        }
    }
    entries
}

fn open(
    hive: &RegKey,
    path: &str,
    rights: u32,
    label: &str,
    warnings: &mut Vec<String>,
) -> Option<RegKey> {
    match hive.open_subkey_with_flags(path, rights) {
        Ok(key) => Some(key),
        Err(error) => {
            warnings.push(format!("{label}\\{path}: no se pudo leer ({error})"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_extracted_from_task_xml() {
        let text = r#"<Actions><Exec><Command>C:\Program Files\App\App.exe</Command><Arguments>/tray</Arguments></Exec><Exec><Command>C:\old\gone.exe</Command></Exec></Actions>"#;
        let commands = extract_commands(text);
        assert_eq!(
            commands,
            vec![
                r"C:\Program Files\App\App.exe".to_string(),
                r"C:\old\gone.exe".to_string()
            ]
        );
    }

    #[test]
    fn entities_are_unescaped_in_commands() {
        let commands = extract_commands("<Command>C:\\a&#x4;b&amp;c.exe</Command>");
        assert_eq!(commands, vec![r"C:\a b&c.exe".to_string()]);
    }

    #[test]
    fn empty_or_broken_xml_yields_no_commands() {
        assert!(extract_commands("<Actions><Exec>").is_empty());
        assert!(extract_commands("<Command></Command>").is_empty());
    }
}
