//! Autostart and orphan system-entry discovery: Run/RunOnce values,
//! Startup folder items, scheduled tasks, services and uninstall
//! entries whose target no longer exists. Everything is read-only and
//! always `Review`: system actions come later, as reversible disables.
//!
//! A command counts as dead only when its absence can be proven: an
//! absolute path that no longer exists. Bare names resolved through
//! `PATH` and commands with unresolvable variables are never reported.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::domain::assessment::{Assessment, Confidence, Reason, Recommendation, Signal, Value};
use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::Category;
use crate::engine::inventory::Inventory;
use crate::engine::{safety, scanner, shortcut};
use crate::ports::autostart::{RunEntry, ServiceEntry, StartupItem, TaskFile, UninstallEntry};

/// Rule ids, one per system source so filters can target them.
const RUN_ID: &str = "discovery-startup";
const TASKS_ID: &str = "discovery-tasks";
const SERVICES_ID: &str = "discovery-services";
const UNINSTALL_ID: &str = "discovery-uninstall";

/// What a command-line target check concluded.
enum Verdict {
    /// At least one candidate path exists.
    Alive,
    /// No candidate exists and the best one is an absolute path.
    Missing(PathBuf),
    /// Absence cannot be proven (bare name, unresolvable variable).
    Unverifiable,
}

/// Scan the five system sources. Read-only; problems go to `warnings`.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    excludes: &[String],
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let runs = crate::ports::autostart::run_entries(warnings);
    let startup = crate::ports::autostart::startup_files(ctx.vars, warnings);
    let tasks = crate::ports::autostart::task_files(ctx.vars, warnings);
    let services = crate::ports::autostart::services(warnings);
    let uninstall = crate::ports::autostart::uninstall_entries(warnings);

    let mut findings = Vec::new();
    findings.extend(run_findings(&runs, ctx.vars, excludes));
    findings.extend(startup_findings(&startup, excludes, warnings));
    findings.extend(task_findings(&tasks, ctx.vars, excludes));
    findings.extend(service_findings(&services, ctx.vars, excludes));
    findings.extend(uninstall_findings(
        &uninstall, ctx.vars, inventory, excludes,
    ));
    findings
}

/// Run/RunOnce values whose command target is gone.
fn run_findings(
    entries: &[RunEntry],
    vars: &BTreeMap<String, String>,
    excludes: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in entries {
        if !matches!(check_command(&entry.command, vars), Verdict::Missing(_)) {
            continue;
        }
        let path = format!(r"{}\{}\{}", entry.hive, entry.key_path, entry.value_name);
        if safety::is_excluded(&path, excludes) {
            continue;
        }
        findings.push(Finding {
            rule_id: RUN_ID.into(),
            app: entry.value_name.clone(),
            category: Some(Category::AppLeftover),
            path,
            kind: Kind::Registry,
            size_bytes: 0,
            review: false,
            modified: None,
            assessment: Some(assess(
                &entry.command,
                "Esta entrada de arranque apunta a un programa que ya no existe.",
            )),
        });
    }
    findings
}

/// Startup folder items whose shortcut target is gone.
fn startup_findings(
    items: &[StartupItem],
    excludes: &[String],
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for item in items {
        let Ok(Some(target)) = shortcut::target(&item.path) else {
            continue;
        };
        if target.exists() {
            continue;
        }
        let path = item.path.display().to_string();
        if safety::is_excluded(&path, excludes) {
            continue;
        }
        let Some((kind, size_bytes, modified)) = scanner::measure(&item.path, warnings) else {
            continue;
        };
        let app = item
            .path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("Inicio")
            .to_string();
        findings.push(Finding {
            rule_id: RUN_ID.into(),
            app,
            category: Some(Category::AppLeftover),
            path,
            kind,
            size_bytes,
            review: scanner::is_review(size_bytes),
            modified,
            assessment: Some(assess(
                &target.display().to_string(),
                "Un elemento de la carpeta Inicio apunta a un programa que ya no existe.",
            )),
        });
    }
    findings
}

/// Scheduled tasks with one action command whose target is gone.
fn task_findings(
    files: &[TaskFile],
    vars: &BTreeMap<String, String>,
    excludes: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in files {
        let Some(Verdict::Missing(target)) = file
            .commands
            .iter()
            .map(|command| check_command(command, vars))
            .find(|verdict| !matches!(verdict, Verdict::Alive | Verdict::Unverifiable))
        else {
            continue;
        };
        let path = file.path.display().to_string();
        if safety::is_excluded(&path, excludes) {
            continue;
        }
        let app = file
            .path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("Tarea")
            .to_string();
        findings.push(Finding {
            rule_id: TASKS_ID.into(),
            app,
            category: Some(Category::AppLeftover),
            path,
            kind: Kind::Registry,
            size_bytes: 0,
            review: false,
            modified: None,
            assessment: Some(assess(
                &target.display().to_string(),
                "Una tarea programada apunta a un programa que ya no existe.",
            )),
        });
    }
    findings
}

/// Services whose `ImagePath` target is gone.
fn service_findings(
    entries: &[ServiceEntry],
    vars: &BTreeMap<String, String>,
    excludes: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in entries {
        let verdict = check_command(&normalize_service_image(&entry.image_path, vars), vars);
        if !matches!(verdict, Verdict::Missing(_)) {
            continue;
        }
        let path = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", entry.name);
        if safety::is_excluded(&path, excludes) {
            continue;
        }
        findings.push(Finding {
            rule_id: SERVICES_ID.into(),
            app: entry.name.clone(),
            category: Some(Category::AppLeftover),
            path,
            kind: Kind::Registry,
            size_bytes: 0,
            review: false,
            modified: None,
            assessment: Some(assess(
                &entry.image_path,
                "Un servicio apunta a un ejecutable que ya no existe.",
            )),
        });
    }
    findings
}

/// Uninstall entries of apps that are no longer installed and whose
/// uninstaller is gone. MSI entries are managed by Windows Installer
/// and never reported.
fn uninstall_findings(
    entries: &[UninstallEntry],
    vars: &BTreeMap<String, String>,
    inventory: &Inventory,
    excludes: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in entries {
        if inventory.is_installed(&entry.display_name) {
            continue;
        }
        if entry.uninstall_command.to_lowercase().contains("msiexec") {
            continue;
        }
        if !matches!(
            check_command(&entry.uninstall_command, vars),
            Verdict::Missing(_)
        ) {
            continue;
        }
        let path = format!(r"{}\{}", entry.hive, entry.key_path);
        if safety::is_excluded(&path, excludes) {
            continue;
        }
        findings.push(Finding {
            rule_id: UNINSTALL_ID.into(),
            app: entry.display_name.clone(),
            category: Some(Category::AppLeftover),
            path,
            kind: Kind::Registry,
            size_bytes: 0,
            review: false,
            modified: None,
            assessment: Some(assess(
                &entry.uninstall_command,
                "Una entrada de «Aplicaciones instaladas» apunta a un desinstalador que ya no existe y la app ya no está instalada.",
            )),
        });
    }
    findings
}

/// Turns a service `ImagePath` into a plain command line: drops the
/// `\??\` prefix and rewrites `\SystemRoot\` to the Windows directory.
fn normalize_service_image(image_path: &str, vars: &BTreeMap<String, String>) -> String {
    let mut text = image_path.trim();
    if let Some(rest) = text.strip_prefix(r"\??\") {
        text = rest.trim_start();
    }
    match text.strip_prefix(r"\SystemRoot\") {
        Some(rest) => {
            let windir = vars.get("WINDIR").or_else(|| vars.get("SYSTEMROOT"));
            match windir {
                Some(windir) => format!(r"{windir}\{rest}"),
                None => rest.to_string(),
            }
        }
        None => text.to_string(),
    }
}

/// Checks the program a command line would launch. Unquoted paths with
/// spaces are tested prefix by prefix, longest first, so only a fully
/// missing absolute path counts as `Missing`.
fn check_command(command: &str, vars: &BTreeMap<String, String>) -> Verdict {
    let command = command.trim();
    let quoted = command.strip_prefix('"').map(|rest| match rest.find('"') {
        Some(end) => rest[..end].trim().to_string(),
        None => rest.trim().to_string(),
    });
    let words: Vec<&str> = command.split_whitespace().collect();

    let mut candidates: Vec<String> = Vec::new();
    if let Some(token) = quoted {
        candidates.push(token);
    } else {
        // Progressively longer prefixes cover unquoted paths with
        // spaces; the flags at the end resolve to nothing and are
        // ignored by the existence check.
        for take in 1..=words.len() {
            candidates.push(words[..take].join(" "));
        }
    }

    let mut verifiable: Vec<PathBuf> = Vec::new();
    let mut unverifiable = false;
    for candidate in candidates {
        let expanded = expand_vars(&candidate, vars);
        if expanded.contains('%') {
            // An unknown variable: the real location cannot be known.
            unverifiable = true;
            continue;
        }
        let path = PathBuf::from(&expanded);
        if !path.is_absolute() {
            // A bare name goes through PATH; absence cannot be proven.
            unverifiable = true;
            continue;
        }
        if path.exists() {
            return Verdict::Alive;
        }
        verifiable.push(path);
    }
    if let Some(missing) = verifiable.pop() {
        Verdict::Missing(missing)
    } else {
        debug_assert!(unverifiable);
        Verdict::Unverifiable
    }
}

/// `%VAR%` expansion with case-insensitive names; unknown variables
/// are left in place for the caller to detect.
fn expand_vars(text: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    let mut name = String::new();
    let mut in_var = false;
    for ch in text.chars() {
        if ch == '%' {
            if in_var {
                let found = vars
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(&name))
                    .map(|(_, value)| value.clone());
                match found {
                    Some(value) => out.push_str(&value),
                    None => out.push_str(&format!("%{name}%")),
                }
                name.clear();
            }
            in_var = !in_var;
        } else if in_var {
            name.push(ch);
        } else {
            out.push(ch);
        }
    }
    // An unterminated `%` is left as written.
    if in_var {
        out.push_str(&format!("%{name}"));
    }
    out
}

/// Assessment for one dead system entry. Always `Review`; the user
/// decides, and no automatic cleaning touches system state.
fn assess(target: &str, headline: &str) -> Assessment {
    Assessment {
        recommendation: Recommendation::Review,
        confidence: Confidence::Medium,
        value: Value::Unknown,
        score: Some(10),
        reasons: vec![Reason {
            code: Signal::AppAbsent,
            detail: format!("El destino ya no existe: {target}."),
            weight: 10,
        }],
        what_if: format!(
            "{headline} Si la app se desinstaló, la entrada sobra; si se movió, el sistema la ignora. Revísala antes de tocarla."
        ),
        regenerate: None,
        native_command: None,
        requires_admin: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::finding::Kind;
    use std::collections::BTreeMap;

    fn vars() -> BTreeMap<String, String> {
        let mut vars = BTreeMap::new();
        vars.insert("WINDIR".to_string(), r"C:\Windows".to_string());
        vars.insert("PROGRAMFILES".to_string(), r"C:\Program Files".to_string());
        vars
    }

    fn run_entry(command: &str) -> RunEntry {
        RunEntry {
            hive: "HKCU",
            key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
            value_name: "TestApp".into(),
            command: command.into(),
        }
    }

    #[test]
    fn missing_absolute_target_is_reported() {
        let findings = run_findings(&[run_entry(r"C:\gone\app.exe /flag")], &vars(), &[]);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "discovery-startup");
        assert_eq!(finding.app, "TestApp");
        assert_eq!(finding.kind, Kind::Registry);
        assert_eq!(
            finding.path,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TestApp"
        );
        assert_eq!(finding.recommendation(), Recommendation::Review);
        assert!(!finding.is_selectable());
        assert!(finding
            .assessment
            .as_ref()
            .unwrap()
            .what_if
            .contains("arranque"));
    }

    #[test]
    fn alive_targets_are_not_reported() {
        let findings = run_findings(
            &[run_entry(r"C:\Windows\System32\cmd.exe /c echo hi")],
            &vars(),
            &[],
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn unquoted_paths_with_spaces_are_not_false_positives() {
        // "<tmp>\spaced" and "<tmp>\spaced dir" do not exist, but the
        // full prefix does.
        let tmp = tempfile::TempDir::new().unwrap();
        let tool = tmp.path().join("spaced dir").join("tool.exe");
        std::fs::create_dir_all(tool.parent().unwrap()).unwrap();
        std::fs::write(&tool, b"x").unwrap();
        let findings = run_findings(
            &[run_entry(&format!(r"{} -x", tool.display()))],
            &vars(),
            &[],
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn bare_names_and_unknown_vars_are_unverifiable() {
        // `PATH`-resolved bare names cannot be proven missing.
        let findings = run_findings(&[run_entry("someapp.exe /quiet")], &vars(), &[]);
        assert!(findings.is_empty());
        // Unknown variables stay unexpanded and are skipped too.
        let findings = run_findings(&[run_entry(r"%UNKNOWVAR%\app.exe")], &vars(), &[]);
        assert!(findings.is_empty());
    }

    #[test]
    fn lowercase_vars_are_expanded() {
        let tmp = tempfile::TempDir::new().unwrap();
        let tool = tmp.path().join("app").join("tool.exe");
        std::fs::create_dir_all(tool.parent().unwrap()).unwrap();
        std::fs::write(&tool, b"x").unwrap();
        let mut local = vars();
        local.insert("PROGRAMFILES".to_string(), tmp.path().display().to_string());
        let findings = run_findings(&[run_entry(r"%programfiles%\app\tool.exe")], &local, &[]);
        assert!(findings.is_empty());
    }

    #[test]
    fn excluded_run_values_are_skipped() {
        let excludes =
            vec![r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TestApp".to_string()];
        let findings = run_findings(&[run_entry(r"C:\gone\app.exe")], &vars(), &excludes);
        assert!(findings.is_empty());
    }

    #[test]
    fn broken_tasks_are_reported_once() {
        let file = TaskFile {
            path: r"C:\Windows\System32\Tasks\MyVendor\MyTask".into(),
            commands: vec![
                r"C:\Windows\System32\cmd.exe".into(),
                r"C:\gone\taskapp.exe".into(),
            ],
        };
        let findings = task_findings(&[file], &vars(), &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "discovery-tasks");
        assert_eq!(findings[0].app, "MyTask");
        assert!(findings[0].assessment.as_ref().unwrap().reasons[0]
            .detail
            .contains(r"C:\gone\taskapp.exe"));
    }

    #[test]
    fn services_understand_systemroot_and_device_prefixes() {
        let mut entries = Vec::new();
        for image in [
            r"\SystemRoot\System32\drivers\gone.sys",
            r"\??\C:\gone\svc.exe",
            r"%SystemRoot%\system32\svchost.exe -k netsvcs",
        ] {
            entries.push(ServiceEntry {
                name: "svc".into(),
                image_path: image.into(),
            });
        }
        let findings = service_findings(&entries, &vars(), &[]);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.rule_id == "discovery-services"));
        assert!(findings.iter().all(|f| f
            .path
            .starts_with(r"HKLM\SYSTEM\CurrentControlSet\Services\")));
    }

    #[test]
    fn uninstalled_apps_with_dead_uninstallers_are_reported() {
        let inventory = Inventory::build(Vec::new());
        let entry = UninstallEntry {
            hive: "HKLM",
            key_path: r"Software\Microsoft\Windows\CurrentVersion\Uninstall\GoneApp".into(),
            display_name: "GoneApp 1.0".into(),
            uninstall_command: r"C:\gone\unins000.exe".into(),
        };
        let findings = uninstall_findings(&[entry], &vars(), &inventory, &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "discovery-uninstall");
        assert_eq!(findings[0].app, "GoneApp 1.0");
    }

    #[test]
    fn installed_apps_and_msi_entries_are_not_reported() {
        let inventory = Inventory::build(vec![crate::domain::app::AppRecord {
            name: "GoneApp 1.0".into(),
            source: crate::domain::app::AppSource::Registry,
            uninstall: None,
            version: None,
            install_location: None,
            executable: None,
        }]);

        let msi = UninstallEntry {
            hive: "HKLM",
            key_path: r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{GUID}".into(),
            display_name: "MSI Thing".into(),
            uninstall_command: r"MsiExec.exe /I{GUID}".into(),
        };
        let installed = UninstallEntry {
            hive: "HKLM",
            key_path: r"Software\Microsoft\Windows\CurrentVersion\Uninstall\GoneApp".into(),
            display_name: "GoneApp 1.0".into(),
            uninstall_command: r"C:\gone\unins000.exe".into(),
        };
        let findings = uninstall_findings(&[msi, installed], &vars(), &inventory, &[]);
        assert!(findings.is_empty());
    }
}
