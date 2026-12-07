//! Reversible «Deshabilitar» for system findings: Run/RunOnce values,
//! Startup files, scheduled tasks, services and orphan uninstall
//! entries. Nothing is lost: every registry change exports a `.reg`
//! backup first, Startup files move to a backup folder, and every
//! action lands in the manifest so «Restaurar» can undo it.
//!
//! Deleting a Run value is the only way Windows stops loading it:
//! values are executed by name-in-key, so renames do not disable.
//! The backup plus the manifest make the deletion reversible.

use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use chrono::Local;
use serde_json::json;
use winreg::enums::KEY_WOW64_64KEY;

use crate::domain::finding::Finding;
use crate::ports::autostart;
use crate::storage::system_actions::{self, ActionEntry, ActionKind, Batch};

/// What one disable produced, for the caller to show.
pub struct DisableOutcome {
    pub target: String,
    pub backup: Option<PathBuf>,
}

/// What one restore pass did, for the caller to show.
pub struct RestoreOutcome {
    pub target: String,
    pub error: Option<String>,
}

/// Classifies a finding into the action it maps to, with the registry
/// view it needs. `None` when the finding is not a system entry.
pub fn action_kind(finding: &Finding) -> Option<(ActionKind, u32)> {
    match finding.rule_id.as_str() {
        "discovery-tasks" => Some((ActionKind::Task, 0)),
        "discovery-services" => Some((ActionKind::Service, KEY_WOW64_64KEY)),
        "discovery-uninstall" => Some((ActionKind::UninstallEntry, KEY_WOW64_64KEY)),
        "discovery-startup" => {
            if finding.path.starts_with("HKCU\\") || finding.path.starts_with("HKLM\\") {
                Some((ActionKind::RunValue, KEY_WOW64_64KEY))
            } else {
                Some((ActionKind::StartupFile, 0))
            }
        }
        _ => None,
    }
}

/// Disables one finding, recording enough information in the entry to
/// restore it later. The caller groups entries into one batch.
pub fn disable(finding: &Finding, batch_dir: &std::path::Path) -> Result<ActionEntry, String> {
    let (kind, view) = action_kind(finding)
        .ok_or_else(|| "el hallazgo no es una entrada del sistema deshabilitable".to_string())?;
    match kind {
        ActionKind::RunValue => disable_run_value(finding, batch_dir),
        ActionKind::StartupFile => disable_startup_file(finding, batch_dir),
        ActionKind::Task => disable_task(finding),
        ActionKind::Service => disable_service(finding),
        ActionKind::UninstallEntry => disable_uninstall_entry(finding, view, batch_dir),
    }
}

/// Splits `HKCU\...\Run\<value name>` into hive, key path and value.
fn run_value_parts(path: &str) -> Result<(String, String, String), String> {
    let (hive, rest) = path
        .split_once('\\')
        .ok_or_else(|| format!("ruta de registro no reconocida: {path}"))?;
    let (key_path, value_name) = rest
        .rsplit_once('\\')
        .ok_or_else(|| format!("ruta de registro no reconocida: {path}"))?;
    Ok((
        hive.to_string(),
        key_path.to_string(),
        value_name.to_string(),
    ))
}

/// Reads the command of a Run value from any view; the found view is
/// returned so export and delete target the same registry location.
fn read_reg_string_any_view(
    hive: &str,
    key_path: &str,
    value_name: &str,
) -> Result<(String, bool, u32), String> {
    use winreg::enums::{KEY_READ, KEY_WOW64_32KEY, REG_EXPAND_SZ};
    use winreg::types::FromRegValue;
    use winreg::RegKey;
    let handle = match hive {
        "HKCU" => RegKey::predef(winreg::enums::HKEY_CURRENT_USER),
        "HKLM" => RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE),
        other => return Err(format!("hive desconocido: {other}")),
    };
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(key) = handle.open_subkey_with_flags(key_path, KEY_READ | view) {
            if let Ok(value) = key.get_raw_value(value_name) {
                let expand = value.vtype == REG_EXPAND_SZ;
                let text = String::from_reg_value(&value).map_err(|error| error.to_string())?;
                return Ok((text, expand, view));
            }
        }
    }
    Err("el valor ya no existe en el registro".into())
}

/// Backs up and deletes a Run value. The command is read first so the
/// manifest can restore it without parsing the `.reg`.
fn disable_run_value(
    finding: &Finding,
    batch_dir: &std::path::Path,
) -> Result<ActionEntry, String> {
    let (hive, key_path, value_name) = run_value_parts(&finding.path)?;
    // RunOnce values are deleted by Windows after the next boot: a
    // restore would be misleading. Do not disable them.
    if !key_path.ends_with("Run") {
        return Err(
            "las entradas RunOnce se borran solas tras el arranque: no se deshabilitan".into(),
        );
    }
    let (command, expand, view) = read_reg_string_any_view(&hive, &key_path, &value_name)?;
    let backup = batch_dir.join(safe_file_name(&finding.path));
    autostart::export_key_reg(&hive, &key_path, view, &backup)
        .map_err(|error| format!("no se pudo crear el backup .reg: {error}"))?;
    autostart::delete_reg_value(&hive, &key_path, &value_name, view)
        .map_err(|error| format!("no se pudo deshabilitar el valor: {error}"))?;
    Ok(ActionEntry {
        kind: ActionKind::RunValue,
        target: finding.path.clone(),
        backup: Some(backup.display().to_string()),
        detail: Some(json!({ "command": command, "expand": expand, "view": view }).to_string()),
    })
}

fn disable_startup_file(
    finding: &Finding,
    batch_dir: &std::path::Path,
) -> Result<ActionEntry, String> {
    let original = std::path::PathBuf::from(&finding.path);
    fs::create_dir_all(batch_dir)
        .map_err(|error| format!("no se pudo crear la carpeta de backup: {error}"))?;
    let backup = batch_dir.join(safe_file_name(&finding.path));
    fs::rename(&original, &backup)
        .map_err(|error| format!("no se pudo mover el archivo a la carpeta de backup: {error}"))?;
    Ok(ActionEntry {
        kind: ActionKind::StartupFile,
        target: finding.path.clone(),
        backup: Some(backup.display().to_string()),
        detail: None,
    })
}

/// Task name = path under the Tasks folder without the `.xml`
/// suffix, exactly what `schtasks /TN` expects.
pub fn task_name(path: &str) -> String {
    const TASKS_ROOT: &str = "System32\\Tasks\\";
    match path.find(TASKS_ROOT) {
        Some(position) => path[position + TASKS_ROOT.len()..]
            .trim_end_matches(".xml")
            .to_string(),
        None => path.to_string(),
    }
}

fn disable_task(finding: &Finding) -> Result<ActionEntry, String> {
    let name = task_name(&finding.path);
    autostart::set_task_enabled(&name, false)?;
    Ok(ActionEntry {
        kind: ActionKind::Task,
        target: finding.path.clone(),
        backup: None,
        detail: Some(json!({ "task": name }).to_string()),
    })
}

fn disable_service(finding: &Finding) -> Result<ActionEntry, String> {
    let service = finding
        .path
        .rsplit('\\')
        .next()
        .ok_or_else(|| format!("servicio no reconocido: {}", finding.path))?;
    let old_start = autostart::service_start(service)
        .map_err(|error| format!("no se pudo leer el estado del servicio: {error}"))?
        .ok_or_else(|| "el servicio no tiene valor Start".to_string())?;
    autostart::set_service_start(service, 4)
        .map_err(|error| format!("no se pudo deshabilitar el servicio: {error}"))?;
    Ok(ActionEntry {
        kind: ActionKind::Service,
        target: finding.path.clone(),
        backup: None,
        detail: Some(json!({ "service": service, "old_start": old_start }).to_string()),
    })
}

fn disable_uninstall_entry(
    finding: &Finding,
    view: u32,
    batch_dir: &std::path::Path,
) -> Result<ActionEntry, String> {
    // `HKLM\Software\...\Uninstall\<key>`: first component is the hive.
    let (hive, key_path) = finding
        .path
        .split_once('\\')
        .ok_or_else(|| format!("ruta de registro no reconocida: {}", finding.path))?;
    let backup = batch_dir.join(safe_file_name(&finding.path));
    autostart::export_key_reg(hive, key_path, view, &backup)
        .map_err(|error| format!("no se pudo crear el backup .reg: {error}"))?;
    autostart::delete_reg_key(hive, key_path, view)
        .map_err(|error| format!("no se pudo borrar la entrada de desinstalación: {error}"))?;
    Ok(ActionEntry {
        kind: ActionKind::UninstallEntry,
        target: finding.path.clone(),
        backup: Some(backup.display().to_string()),
        detail: None,
    })
}

/// Restores one manifest entry, best effort.
pub fn restore(entry: &ActionEntry) -> RestoreOutcome {
    let error = match entry.kind {
        ActionKind::RunValue => restore_run_value(entry),
        ActionKind::StartupFile => restore_startup_file(entry),
        ActionKind::Task => restore_task(entry),
        ActionKind::Service => restore_service(entry),
        ActionKind::UninstallEntry => restore_uninstall_entry(entry),
    }
    .err();
    RestoreOutcome {
        target: entry.target.clone(),
        error,
    }
}

fn restore_run_value(entry: &ActionEntry) -> Result<(), String> {
    let (hive, key_path, value_name) = run_value_parts(&entry.target)?;
    if !key_path.ends_with("Run") {
        return Err("las entradas RunOnce no se restauran".into());
    }
    // Manifest detail first: it carries the exact command and view.
    // The `.reg` file stays on disk either way for manual re-import.
    let detail = entry
        .detail
        .as_deref()
        .ok_or_else(|| "sin datos de restauración en el manifiesto".to_string())?;
    let parsed: serde_json::Value =
        serde_json::from_str(detail).map_err(|error| format!("detalle corrupto: {error}"))?;
    let command = parsed["command"]
        .as_str()
        .ok_or_else(|| "detalle sin comando".to_string())?;
    let expand = parsed["expand"].as_bool().unwrap_or(false);
    let view = parsed["view"].as_u64().unwrap_or(0) as u32;
    autostart::set_reg_value_string(&hive, &key_path, &value_name, command, expand, view)
        .map_err(|error| format!("no se pudo restaurar el valor: {error}"))
}

fn restore_startup_file(entry: &ActionEntry) -> Result<(), String> {
    let backup = entry.backup.as_deref().ok_or("sin backup registrado")?;
    let original = std::path::PathBuf::from(&entry.target);
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::rename(backup, &original).map_err(|error| error.to_string())
}

fn restore_task(entry: &ActionEntry) -> Result<(), String> {
    let detail = entry.detail.as_deref().ok_or("sin datos de tarea")?;
    let parsed: serde_json::Value =
        serde_json::from_str(detail).map_err(|error| format!("detalle corrupto: {error}"))?;
    let name = parsed["task"]
        .as_str()
        .ok_or_else(|| "detalle sin nombre de tarea".to_string())?;
    autostart::set_task_enabled(name, true)
}

fn restore_service(entry: &ActionEntry) -> Result<(), String> {
    let detail = entry.detail.as_deref().ok_or("sin datos de servicio")?;
    let parsed: serde_json::Value =
        serde_json::from_str(detail).map_err(|error| format!("detalle corrupto: {error}"))?;
    let service = parsed["service"]
        .as_str()
        .ok_or_else(|| "detalle sin servicio".to_string())?;
    let old_start = parsed["old_start"]
        .as_u64()
        .ok_or_else(|| "detalle sin Start anterior".to_string())?;
    autostart::set_service_start(service, old_start as u32)
        .map_err(|error| format!("no se pudo restaurar el servicio: {error}"))
}

fn restore_uninstall_entry(entry: &ActionEntry) -> Result<(), String> {
    let backup = entry.backup.as_deref().ok_or("sin backup registrado")?;
    let mut command = std::process::Command::new("reg");
    command.args(["import", backup]);
    crate::ports::sysproc::hidden(&mut command);
    let output = command
        .output()
        .map_err(|error| format!("no se pudo ejecutar reg import: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// A collision-free file name for backups, from a registry id or a
/// real path: a millisecond stamp plus a process-local counter.
fn safe_file_name(target: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let cleaned: String = target
        .chars()
        .map(|ch| match ch {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            _ => ch,
        })
        .collect();
    let stamp = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{stamp}_{sequence}_{cleaned}.reg")
}

/// Disables a set of findings and appends one manifest batch. Failed
/// items are reported and left untouched.
pub fn disable_all(
    findings: &[Finding],
    manifest_path: &std::path::Path,
) -> (Vec<DisableOutcome>, Vec<RestoreOutcome>) {
    let stamp = Local::now().format("%Y%m%d_%H%M%S");
    let backup_root = manifest_path
        .parent()
        .map(|parent| parent.join("disabled"))
        .unwrap_or_else(|| PathBuf::from("disabled"));
    let batch_dir = backup_root.join(stamp.to_string());

    let mut done = Vec::new();
    let mut failed = Vec::new();
    let mut entries = Vec::new();
    for finding in findings {
        match disable(finding, &batch_dir) {
            Ok(entry) => {
                done.push(DisableOutcome {
                    target: entry.target.clone(),
                    backup: entry.backup.as_deref().map(PathBuf::from),
                });
                entries.push(entry);
            }
            Err(error) => failed.push(RestoreOutcome {
                target: finding.path.clone(),
                error: Some(error),
            }),
        }
    }
    if !entries.is_empty() {
        let batch = Batch {
            done_at: Local::now().to_rfc3339(),
            entries,
        };
        if let Err(error) = system_actions::append(manifest_path, &batch) {
            failed.push(RestoreOutcome {
                target: "<manifiesto>".into(),
                error: Some(format!("no se pudo escribir el manifiesto: {error}")),
            });
        }
    }
    (done, failed)
}

/// Restores the last batch, in reverse order, and drops it from the
/// manifest only when every entry succeeded.
pub fn restore_last(manifest_path: &std::path::Path) -> Result<Vec<RestoreOutcome>, String> {
    let batches = system_actions::load(manifest_path)
        .map_err(|error| format!("no se pudo leer el manifiesto: {error}"))?;
    let Some(last) = batches.last() else {
        return Err("no hay deshabilitaciones que restaurar".into());
    };
    let mut outcomes = Vec::new();
    for entry in last.entries.iter().rev() {
        outcomes.push(restore(entry));
    }
    if outcomes.iter().all(|outcome| outcome.error.is_none()) {
        system_actions::drop_last(manifest_path)
            .map_err(|error| format!("no se pudo actualizar el manifiesto: {error}"))?;
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::finding::Kind;

    fn finding(rule_id: &str, path: &str) -> Finding {
        Finding {
            rule_id: rule_id.into(),
            app: "test".into(),
            category: Some(crate::domain::rule::Category::AppLeftover),
            path: path.into(),
            kind: Kind::Registry,
            size_bytes: 0,
            review: false,
            modified: None,
            assessment: None,
        }
    }

    #[test]
    fn findings_classify_into_action_kinds() {
        let run = finding(
            "discovery-startup",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\App",
        );
        let (kind, _) = action_kind(&run).unwrap();
        assert_eq!(kind, ActionKind::RunValue);

        let startup_file = finding(
            "discovery-startup",
            r"C:\Users\x\AppData\...\Startup\app.lnk",
        );
        let (kind, _) = action_kind(&startup_file).unwrap();
        assert_eq!(kind, ActionKind::StartupFile);

        let task = finding("discovery-tasks", r"C:\Windows\System32\Tasks\V\T.xml");
        let (kind, _) = action_kind(&task).unwrap();
        assert_eq!(kind, ActionKind::Task);

        let service = finding(
            "discovery-services",
            r"HKLM\SYSTEM\CurrentControlSet\Services\svc",
        );
        let (kind, _) = action_kind(&service).unwrap();
        assert_eq!(kind, ActionKind::Service);

        let uninstall = finding(
            "discovery-uninstall",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Key",
        );
        let (kind, _) = action_kind(&uninstall).unwrap();
        assert_eq!(kind, ActionKind::UninstallEntry);

        let file = finding("discovery-orphans", r"C:\Users\x\AppData\Local\gone");
        assert!(action_kind(&file).is_none());
    }

    #[test]
    fn run_values_split_into_hive_key_and_value() {
        let (hive, key, value) =
            run_value_parts(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\My App").unwrap();
        assert_eq!(hive, "HKCU");
        assert_eq!(key, r"Software\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(value, "My App");
        assert!(run_value_parts("HKCU").is_err());
    }

    #[test]
    fn task_names_strip_the_tasks_root_and_suffix() {
        assert_eq!(
            task_name(r"C:\WINDOWS\System32\Tasks\MyVendor\My Task.xml"),
            r"MyVendor\My Task"
        );
        assert_eq!(task_name(r"C:\WINDOWS\System32\Tasks\Simple"), "Simple");
        assert_eq!(task_name("sin raiz"), "sin raiz");
    }

    #[test]
    fn backup_file_names_are_safe_and_unique() {
        let first = safe_file_name(r"HKCU\Software\Run:my*app?");
        let second = safe_file_name(r"HKCU\Software\Run:my*app?");
        assert!(first.ends_with(".reg"));
        assert!(!first.contains(':'));
        assert_ne!(first, second);
    }
}
