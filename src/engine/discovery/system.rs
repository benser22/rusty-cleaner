//! Admin-only system locations: the opt-in admin mode scan.
//!
//! Fixed, documented locations (`%SYSTEMROOT%\Temp`, Windows Update
//! download cache, Delivery Optimization, previous installations,
//! servicing logs and crash dumps). Everything is `Review` with
//! `requires_admin`, nothing is ever preselected, and `WinSxS`,
//! `Windows\Installer`, `System32` or `WindowsApps` are never listed.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::domain::assessment::{Assessment, Confidence, Reason, Recommendation, Signal, Value};
use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::Category;
use crate::engine::scanner;

/// Rule id of every finding reported here.
const RULE_ID: &str = "discovery-system";

/// Files younger than this are left alone: the system may still be
/// using them.
const MIN_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Locations of the previous installations, on the system drive root.
const OLD_INSTALLS: &[&str] = &["Windows.old", "$WINDOWS.~BT", "$WINDOWS.~WS"];

/// Servicing log folders under `%SYSTEMROOT%\Logs`.
const SERVICING_LOGS: &[&str] = &["CBS", "DISM", "WindowsUpdate"];

/// One fixed location with its user-facing app name.
struct Place {
    app: &'static str,
    path: String,
    headline: &'static str,
    /// Whether children younger than `MIN_AGE` are skipped.
    aged: bool,
}

/// Reports the admin-only locations as `System` findings. The caller
/// must only invoke this with elevated rights; when the Windows
/// Update service is running its download cache is skipped and the
/// manual command is surfaced instead. Read-only.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    wuauserv_running: bool,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let windir = ctx
        .vars
        .get("WINDIR")
        .or_else(|| ctx.vars.get("SYSTEMROOT"))
        .cloned();
    let Some(windir) = windir else {
        warnings
            .push("no se pudo resolver %SYSTEMROOT%: no se exploran las rutas de sistema".into());
        return Vec::new();
    };
    let system_root = Path::new(&windir)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("C:\\"));

    let mut places = vec![
        Place {
            app: "Temp del sistema",
            path: format!(r"{windir}\Temp"),
            headline:
                "Temporales del sistema: se pueden regenerar, pero Windows los usa en marcha.",
            aged: true,
        },
        Place {
            app: "Delivery Optimization",
            path: format!(
                r"{windir}\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"
            ),
            headline: "Caché de Delivery Optimization: se re-descarga si falta.",
            aged: true,
        },
        Place {
            app: "Logs de mantenimiento",
            path: String::new(), // filled below: one place per log folder
            headline: "Logs de mantenimiento (CBS/DISM): solo diagnóstico.",
            aged: true,
        },
    ];
    // The servicing logs place expands to one entry per folder.
    let servicing = places.len() - 1;

    if wuauserv_running {
        warnings.push(
            "wuauserv está en ejecución: no se explora la caché de Windows Update. \
Comando manual: `net stop wuauserv`, limpiar y `net start wuauserv`."
                .into(),
        );
    } else {
        places.push(Place {
            app: "Windows Update",
            path: format!(r"{windir}\SoftwareDistribution\Download"),
            headline: "Caché de descargas de Windows Update: se vuelve a descargar si hace falta.",
            aged: true,
        });
    }

    let mut findings = Vec::new();
    for (index, place) in places.iter().enumerate() {
        if index == servicing {
            for folder in SERVICING_LOGS {
                let path = format!(r"{windir}\Logs\{folder}");
                findings.extend(children(
                    &path,
                    "Logs de mantenimiento",
                    place.headline,
                    place.aged,
                    ctx,
                    warnings,
                ));
            }
            continue;
        }
        findings.extend(children(
            &place.path,
            place.app,
            place.headline,
            place.aged,
            ctx,
            warnings,
        ));
    }

    // Previous installations: one finding per existing folder.
    for name in OLD_INSTALLS {
        let path = system_root.join(name);
        if !path.exists() {
            continue;
        }
        let Some((kind, size, modified)) = scanner::measure(&path, warnings) else {
            continue;
        };
        findings.push(finding(
            &path.display().to_string(),
            name.trim_start_matches('$').trim_start_matches('.'),
            kind,
            size,
            modified,
            "Instalación anterior de Windows: borrarla elimina la vuelta atrás de la actualización.",
        ));
    }

    // Crash dumps: no age gate, they are rare and each one matters.
    let minidump = format!(r"{windir}\Minidump");
    findings.extend(children(
        &minidump,
        "Volcados de memoria",
        "Minivolcados de pantallazos azules: útiles para soporte y diagnóstico.",
        false,
        ctx,
        warnings,
    ));
    let memory_dmp = format!(r"{windir}\MEMORY.DMP");
    if Path::new(&memory_dmp).exists() {
        if let Some((kind, size, modified)) = scanner::measure(Path::new(&memory_dmp), warnings) {
            findings.push(finding(
                &memory_dmp,
                "Volcados de memoria",
                kind,
                size,
                modified,
                "Volcado completo de memoria: el más útil para depurar, el más pesado.",
            ));
        }
    }

    scanner::dedupe_findings(&mut findings);
    findings
}

/// Every child of `dir` old enough, as one finding each.
fn children(
    dir: &str,
    app: &str,
    headline: &str,
    aged: bool,
    ctx: &scanner::ScanContext<'_>,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            warnings.push(format!("{dir}: {e}"));
            return Vec::new();
        }
    };
    let mut findings = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some((kind, size, modified)) = scanner::measure(&path, warnings) else {
            continue;
        };
        if aged {
            let age = modified
                .map(|stamp| ctx.now.duration_since(stamp).unwrap_or_default())
                .unwrap_or_default();
            if age < MIN_AGE {
                continue;
            }
        }
        findings.push(finding(
            &path.display().to_string(),
            app,
            kind,
            size,
            modified,
            headline,
        ));
    }
    findings
}

/// A `Review` finding that always requires admin and never preselects.
fn finding(
    path: &str,
    app: &str,
    kind: Kind,
    size_bytes: u64,
    modified: Option<std::time::SystemTime>,
    headline: &str,
) -> Finding {
    Finding {
        rule_id: RULE_ID.into(),
        app: app.into(),
        category: Some(Category::System),
        path: path.into(),
        kind,
        size_bytes,
        review: false,
        modified,
        assessment: Some(Assessment {
            recommendation: Recommendation::Review,
            confidence: Confidence::Medium,
            value: Value::Unknown,
            score: Some(10),
            reasons: vec![Reason {
                code: Signal::RequiresAdmin,
                detail: "Ruta de sistema: requiere permisos de administrador y revisión manual."
                    .into(),
                weight: 10,
            }],
            what_if: format!("{headline} Nada se marca solo: revisa y decide antes de tocar nada."),
            regenerate: None,
            native_command: None,
            requires_admin: true,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::time::SystemTime;

    /// Fixture with a fake `%SYSTEMROOT%` tree; `old` files get their
    /// mtime shifted back so the age gate tells them apart.
    struct Fixture {
        _tmp: tempfile::TempDir,
        windir: PathBuf,
        vars: BTreeMap<String, String>,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::TempDir::new().unwrap();
            let windir = tmp.path().join("Windows");
            let mut vars = BTreeMap::new();
            vars.insert("SYSTEMROOT".to_string(), windir.display().to_string());
            Self {
                _tmp: tmp,
                windir,
                vars,
            }
        }

        fn file(&self, relative: &str) {
            let path = self.windir.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, b"x").unwrap();
        }

        /// Same as `file`, with a 30-day-old modification stamp.
        fn old_file(&self, relative: &str) {
            self.file(relative);
            let path = self.windir.join(relative);
            let stamp = SystemTime::now() - Duration::from_secs(30 * 24 * 60 * 60);
            fs::File::options()
                .append(true)
                .open(path)
                .unwrap()
                .set_modified(stamp)
                .unwrap();
        }

        fn scan(&self, wuauserv_running: bool, warnings: &mut Vec<String>) -> Vec<Finding> {
            let ctx = scanner::ScanContext {
                vars: &self.vars,
                now: SystemTime::now(),
            };
            scan(&ctx, wuauserv_running, warnings)
        }
    }

    #[test]
    fn old_system_files_are_review_and_require_admin() {
        let fx = Fixture::new();
        fx.old_file(r"Temp\old.log");
        fx.file(r"Temp\fresh.log");
        fx.old_file(r"SoftwareDistribution\Download\old.bin");
        fx.old_file(r"Logs\CBS\CbsPersist_old.cab");
        fx.file(r"Minidump\071226-01.dmp");
        fx.file("MEMORY.DMP");

        let findings = fx.scan(false, &mut Vec::new());
        let paths: Vec<&str> = findings.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.iter().any(|p| p.ends_with(r"Temp\old.log")));
        // Younger than the gate: not reported.
        assert!(!paths.iter().any(|p| p.ends_with(r"Temp\fresh.log")));
        assert!(paths.iter().any(|p| p.ends_with("old.bin")));
        assert!(paths.iter().any(|p| p.ends_with(".cab")));
        assert!(paths.iter().any(|p| p.ends_with(".dmp")));
        assert!(paths.iter().any(|p| p.ends_with("MEMORY.DMP")));
        for finding in &findings {
            assert_eq!(finding.category, Some(Category::System));
            let assessment = finding.assessment.as_ref().unwrap();
            assert_eq!(assessment.recommendation, Recommendation::Review);
            assert!(assessment.requires_admin);
        }
    }

    #[test]
    fn wuauserv_running_skips_the_update_cache() {
        let fx = Fixture::new();
        fx.old_file(r"SoftwareDistribution\Download\old.bin");
        let mut warnings = Vec::new();
        let findings = fx.scan(true, &mut warnings);
        assert!(findings.is_empty());
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("net stop wuauserv")));
    }

    #[test]
    fn previous_installs_are_reported_when_present() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.windir.parent().unwrap().join(r"Windows.old\\Users")).unwrap();
        let findings = fx.scan(false, &mut Vec::new());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].path.ends_with("Windows.old"));
        assert_eq!(findings[0].kind, Kind::Directory);
    }
}
