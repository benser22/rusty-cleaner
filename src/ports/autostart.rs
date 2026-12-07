//! Read-only reads of autostart entries plus the reversible write
//! side of «Deshabilitar»: `.reg` exports, value/key removal, service
//! `Start` changes, `schtasks` toggles and Startup file moves.
//!
//! Reads never fail hard: missing or denied sources degrade to a
//! warning. Writes return the OS error so the caller can explain it.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use winreg::enums::*;
use winreg::types::FromRegValue;
use winreg::{RegKey, RegValue};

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
    let mut seen: Vec<(String, String, String)> = Vec::new();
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
                // The same HKCU key read through both views yields
                // the same values twice: keep one.
                let id = (
                    hive_name.to_string(),
                    key_path.to_string(),
                    value_name.clone(),
                );
                if seen.contains(&id) {
                    continue;
                }
                if !matches!(value.vtype, REG_SZ | REG_EXPAND_SZ) {
                    continue;
                }
                let Ok(command) = String::from_reg_value(&value) else {
                    continue;
                };
                if command.trim().is_empty() {
                    continue;
                }
                seen.push(id);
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

/// Full registry path of a hive label for `.reg` files.
fn reg_hive_prefix(hive: &str) -> String {
    match hive {
        "HKCU" => "HKEY_CURRENT_USER".to_string(),
        "HKLM" => "HKEY_LOCAL_MACHINE".to_string(),
        _ => hive.to_string(),
    }
}

/// Escapes a string for a quoted `.reg` value.
fn escape_reg_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    out
}

/// `hex(n):` body of a binary value: comma-separated hex bytes with
/// line continuations every 25 bytes, like `regedit` writes.
fn hex_reg_body(bytes: &[u8], type_code: Option<u8>) -> String {
    let mut out = String::new();
    match type_code {
        Some(code) => out.push_str(&format!("hex({code}):")),
        None => out.push_str("hex:"),
    }
    for (index, byte) in bytes.iter().enumerate() {
        if index == bytes.len() - 1 {
            out.push_str(&format!("{byte:02x}"));
        } else if (index + 1) % 25 == 0 {
            out.push_str(&format!("{byte:02x},\\\r\n  "));
        } else {
            out.push_str(&format!("{byte:02x},"));
        }
    }
    out
}

/// One `value=...` line of a `.reg` file for the given raw value.
fn reg_value_line(name: &str, value: &RegValue<'_>) -> Result<String, String> {
    let quoted_name = escape_reg_string(name);
    match value.vtype {
        REG_SZ => {
            let text = String::from_reg_value(value).map_err(|error| error.to_string())?;
            Ok(format!(r#""{quoted_name}"="{}""#, escape_reg_string(&text)))
        }
        REG_EXPAND_SZ => Ok(format!(
            r#""{quoted_name}"={}"#,
            hex_reg_body(&value.bytes, Some(2))
        )),
        REG_MULTI_SZ => Ok(format!(
            r#""{quoted_name}"={}"#,
            hex_reg_body(&value.bytes, Some(7))
        )),
        REG_DWORD => {
            let raw: [u8; 4] = value
                .bytes
                .as_ref()
                .try_into()
                .map_err(|_| "DWORD corto".to_string())?;
            let number = u32::from_le_bytes(raw);
            Ok(format!(r#""{quoted_name}"=dword:{number:08x}"#))
        }
        REG_QWORD => Ok(format!(
            r#""{quoted_name}"={}"#,
            hex_reg_body(&value.bytes, Some(11))
        )),
        _ => Ok(format!(
            r#""{quoted_name}"={}"#,
            hex_reg_body(&value.bytes, None)
        )),
    }
}

/// Exports every value of one registry key to a UTF-16 `.reg` file,
/// the same format `regedit` writes and `reg import` accepts.
pub fn export_key_reg(
    hive_name: &str,
    key_path: &str,
    view: u32,
    out: &Path,
) -> std::io::Result<()> {
    let hive = hive_handle(hive_name)?;
    let key = hive
        .open_subkey_with_flags(key_path, KEY_READ | view)
        .map_err(|error| std::io::Error::new(error.kind(), error.to_string()))?;

    let mut body = String::new();
    body.push_str("Windows Registry Editor Version 5.00\r\n\r\n");
    body.push_str(&format!(
        "[{}\\{}]\r\n",
        reg_hive_prefix(hive_name),
        key_path
    ));
    for (name, value) in key.enum_values().filter_map(Result::ok) {
        match reg_value_line(&name, &value) {
            Ok(line) => body.push_str(&line),
            Err(_) => continue,
        }
        body.push_str("\r\n");
    }

    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::File::create(out)?;
    file.write_all(&[0xFF, 0xFE])?; // UTF-16 LE BOM
    let encoded: Vec<u8> = body
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    file.write_all(&encoded)?;
    file.flush()?;
    Ok(())
}

fn hive_handle(hive_name: &str) -> std::io::Result<RegKey> {
    match hive_name {
        "HKCU" => Ok(RegKey::predef(HKEY_CURRENT_USER)),
        "HKLM" => Ok(RegKey::predef(HKEY_LOCAL_MACHINE)),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("hive desconocido: {other}"),
        )),
    }
}

/// Deletes one registry value.
pub fn delete_reg_value(
    hive_name: &str,
    key_path: &str,
    value_name: &str,
    view: u32,
) -> std::io::Result<()> {
    let hive = hive_handle(hive_name)?;
    let key = hive.open_subkey_with_flags(key_path, KEY_SET_VALUE | view)?;
    key.delete_value(value_name)
}

/// Sets a string registry value (`REG_SZ`, or `REG_EXPAND_SZ` when
/// `expand` is true). Used to restore Run values.
pub fn set_reg_value_string(
    hive_name: &str,
    key_path: &str,
    value_name: &str,
    data: &str,
    expand: bool,
    view: u32,
) -> std::io::Result<()> {
    let hive = hive_handle(hive_name)?;
    let key = hive.open_subkey_with_flags(key_path, KEY_SET_VALUE | view)?;
    let vtype = if expand { REG_EXPAND_SZ } else { REG_SZ };
    let mut bytes: Vec<u8> = data
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    bytes.extend_from_slice(&[0, 0]);
    key.set_raw_value(
        value_name,
        &RegValue {
            bytes: bytes.into(),
            vtype,
        },
    )
}

/// Deletes one registry key. The caller must have exported it first.
pub fn delete_reg_key(hive_name: &str, key_path: &str, view: u32) -> std::io::Result<()> {
    let hive = hive_handle(hive_name)?;
    hive.delete_subkey_with_flags(key_path, view)
}

/// Reads the `Start` value of a service (the boot type: 3 manual,
/// 2 automatic, 4 disabled).
pub fn service_start(service: &str) -> std::io::Result<Option<u32>> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey_with_flags(
        format!(r"SYSTEM\CurrentControlSet\Services\{service}"),
        KEY_READ | KEY_WOW64_64KEY,
    )?;
    Ok(key.get_value::<u32, _>("Start").ok())
}

/// Sets the `Start` value of a service. Restoring writes the old
/// value back.
pub fn set_service_start(service: &str, start: u32) -> std::io::Result<()> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey_with_flags(
        format!(r"SYSTEM\CurrentControlSet\Services\{service}"),
        KEY_SET_VALUE | KEY_WOW64_64KEY,
    )?;
    key.set_value("Start", &start)
}

/// Enables or disables a scheduled task through `schtasks`. The task
/// name is its path under the Tasks folder without `.xml`.
pub fn set_task_enabled(task_name: &str, enabled: bool) -> Result<(), String> {
    let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
    let mut command = std::process::Command::new("schtasks");
    command.args(["/Change", "/TN", task_name, flag]);
    crate::ports::sysproc::hidden(&mut command);
    let output = command
        .output()
        .map_err(|error| format!("no se pudo ejecutar schtasks: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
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

#[test]
fn reg_strings_are_escaped() {
    assert_eq!(escape_reg_string("C:\\a\"b"), "C:\\\\a\\\"b");
}

#[test]
fn hex_bodies_chunk_like_regedit() {
    let bytes: Vec<u8> = (0..30u8).collect();
    let body = hex_reg_body(&bytes, Some(2));
    assert!(body.starts_with("hex(2):"));
    assert!(body.contains(",\\\r\n  "));
}

#[test]
fn dword_values_render_as_dword_lines() {
    let value = RegValue {
        bytes: std::borrow::Cow::Owned(vec![0x39, 0x05, 0x00, 0x00]),
        vtype: REG_DWORD,
    };
    let line = reg_value_line("Start", &value).unwrap();
    assert_eq!(line, "\"Start\"=dword:00000539");
}

#[test]
fn sz_values_render_as_quoted_lines() {
    use winreg::types::ToRegValue;
    let text = String::from(r#"C:\Program Files\a"b"#);
    let value = text.to_reg_value();
    let line = reg_value_line("Path", &value).unwrap();
    assert_eq!(line, "\"Path\"=\"C:\\\\Program Files\\\\a\\\"b\"");
}

#[test]
fn hive_prefixes_expand_for_reg_files() {
    assert_eq!(reg_hive_prefix("HKCU"), "HKEY_CURRENT_USER");
    assert_eq!(reg_hive_prefix("HKLM"), "HKEY_LOCAL_MACHINE");
}
