//! External game launcher caches: Steam, Battle.net and GOG.
//!
//! The profile discovery cannot reach these folders. Every finding is
//! `Review`: nothing outside the user profile is preselected. Read-only;
//! problems go to `warnings`.

use std::path::PathBuf;
use std::time::Duration;

use crate::domain::assessment::{Assessment, Confidence, Reason, Recommendation, Signal, Value};
use crate::domain::finding::Finding;
use crate::domain::rule::Category;
use crate::engine::inventory::Inventory;
use crate::engine::{safety, scanner};

/// Logs younger than this are not candidates.
const MIN_LOG_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// Folders bigger than this get the `size_high` signal.
const SIZE_HIGH: u64 = 100 * 1024 * 1024;

struct Candidate {
    rule_id: &'static str,
    app: &'static str,
    path: PathBuf,
    value: Value,
    min_age: Option<Duration>,
    detail: &'static str,
    what_if: &'static str,
}

/// Reports the known external game caches as `Review` findings.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut roots = safety::allowed_roots(ctx.vars);
    if let Some(root) = steam_root(inventory) {
        // Keep the broadest existing root so the ancestor check still runs.
        if !safety::inside_roots(&root, &roots) {
            if let Some(parent) = root.parent() {
                roots.push(parent.to_path_buf());
            }
        }
    }
    let forbidden = safety::blocked_roots(ctx.vars);

    let mut findings = Vec::new();
    for candidate in candidates(ctx, inventory) {
        if let Err(error) = safety::validate_location(&candidate.path, &roots, &forbidden) {
            warnings.push(format!("{}: {}", candidate.path.display(), error));
            continue;
        }
        if let Some(finding) = report(ctx, candidate, warnings) {
            findings.push(finding);
        }
    }
    findings.sort_by(|left, right| {
        safety::normalize_path(std::path::Path::new(&left.path))
            .cmp(&safety::normalize_path(std::path::Path::new(&right.path)))
    });
    findings
}

/// Steam install folder from the inventory, when the scanner found it.
fn steam_root(inventory: &Inventory) -> Option<PathBuf> {
    inventory
        .apps
        .iter()
        .find(|app| app.normalized == "steam" || app.normalized == "valve steam")
        .and_then(|app| app.install_location.clone())
        .or_else(crate::ports::registry::steam_install_root)
        .filter(|path| path.is_dir())
}

fn candidates(ctx: &scanner::ScanContext<'_>, inventory: &Inventory) -> Vec<Candidate> {
    let mut candidates = Vec::new();

    if let Some(steam) = steam_root(inventory) {
        candidates.push(Candidate {
            rule_id: "steam-downloading",
            app: "steam",
            path: steam.join(r"steamapps\downloading"),
            value: Value::RegeneratesOnDownload,
            min_age: None,
            detail: "Descargas incompletas de Steam; se vuelven a bajar.",
            what_if:
                "Está fuera del perfil: no se marca solo. Steam vuelve a descargar lo que falte.",
        });
        candidates.push(Candidate {
            rule_id: "steam-depotcache",
            app: "steam",
            path: steam.join(r"steamapps\depotcache"),
            value: Value::RegeneratesOnDownload,
            min_age: None,
            detail: "Caché de depósitos de Steam; se descarga de nuevo.",
            what_if: "Está fuera del perfil: no se marca solo. Steam lo descarga otra vez.",
        });
        candidates.push(Candidate {
            rule_id: "steam-shadercache",
            app: "steam",
            path: steam.join(r"steamapps\shadercache"),
            value: Value::RegeneratesOnRebuild,
            min_age: None,
            detail: "Shader cache de los juegos; se recompila al arrancarlos.",
            what_if: "Está fuera del perfil: no se marca solo. Los juegos la recompilan, con más carga la primera vez.",
        });
        candidates.push(Candidate {
            rule_id: "steam-logs",
            app: "steam",
            path: steam.join("logs"),
            value: Value::Unknown,
            min_age: Some(MIN_LOG_AGE),
            detail: "Logs de Steam con más de 14 días; solo diagnóstico.",
            what_if: "Solo contiene diagnóstico histórico. No afecta a los juegos.",
        });
    }

    if let Some(program_data) = ctx
        .vars
        .get("PROGRAMDATA")
        .filter(|value| !value.is_empty())
    {
        let base = PathBuf::from(program_data);
        candidates.push(Candidate {
            rule_id: "battlenet-cache",
            app: "battlenet",
            path: base.join(r"Battle.net\Cache"),
            value: Value::RegeneratesOnDownload,
            min_age: None,
            detail: "Caché del launcher de Battle.net; se regenera al abrirlo.",
            what_if: "Está fuera del perfil: no se marca solo. Battle.net la regenera.",
        });
        candidates.push(Candidate {
            rule_id: "battlenet-browsercaches",
            app: "battlenet",
            path: base.join(r"Battle.net\BrowserCaches"),
            value: Value::RegeneratesOnDownload,
            min_age: None,
            detail: "Caché web del launcher de Battle.net; se regenera al abrirlo.",
            what_if: "Está fuera del perfil: no se marca solo. Battle.net la regenera.",
        });
        candidates.push(Candidate {
            rule_id: "gog-webcache",
            app: "gog",
            path: base.join(r"GOG.com\Galaxy\webcache"),
            value: Value::RegeneratesOnDownload,
            min_age: None,
            detail: "Caché web de GOG Galaxy; se regenera al abrirlo.",
            what_if: "Está fuera del perfil: no se marca solo. GOG Galaxy la regenera.",
        });
        candidates.push(Candidate {
            rule_id: "gog-logs",
            app: "gog",
            path: base.join(r"GOG.com\Galaxy\logs"),
            value: Value::Unknown,
            min_age: Some(MIN_LOG_AGE),
            detail: "Logs de GOG Galaxy con más de 14 días; solo diagnóstico.",
            what_if: "Solo contiene diagnóstico histórico. No afecta a los juegos.",
        });
    }

    candidates
}

fn report(
    ctx: &scanner::ScanContext<'_>,
    candidate: Candidate,
    warnings: &mut Vec<String>,
) -> Option<Finding> {
    let (kind, size_bytes, modified) = scanner::measure(&candidate.path, warnings)?;

    if let Some(min_age) = candidate.min_age {
        let cutoff = ctx.now.checked_sub(min_age)?;
        if !modified.is_some_and(|modified| modified <= cutoff) {
            return None;
        }
    }

    let mut finding = Finding {
        rule_id: candidate.rule_id.into(),
        app: candidate.app.into(),
        category: Some(Category::AppCache),
        path: candidate.path.display().to_string(),
        kind,
        size_bytes,
        review: scanner::is_review(size_bytes),
        modified,
        assessment: None,
    };
    finding.assessment = Some(assess(
        candidate.value,
        candidate.detail,
        candidate.what_if,
        size_bytes,
    ));
    Some(finding)
}

fn assess(value: Value, detail: &str, what_if: &str, size_bytes: u64) -> Assessment {
    let mut reasons = vec![Reason {
        code: Signal::KnownCache,
        detail: detail.into(),
        weight: 10,
    }];
    if size_bytes > SIZE_HIGH {
        reasons.push(Reason {
            code: Signal::SizeHigh,
            detail: "Ocupa más de 100 MB.".into(),
            weight: 0,
        });
    }

    let regenerate = match value {
        Value::RegeneratesInstantly => Some("Se regenera al usar la app".into()),
        Value::RegeneratesOnDownload => Some("La app lo descarga de nuevo".into()),
        Value::RegeneratesOnRebuild => Some("El juego lo recompila".into()),
        _ => None,
    };

    Assessment {
        recommendation: Recommendation::Review,
        confidence: Confidence::High,
        value,
        score: Some(10),
        reasons,
        what_if: what_if.into(),
        regenerate,
        native_command: None,
        requires_admin: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::app::{AppRecord, AppSource};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::time::SystemTime;
    use tempfile::TempDir;

    struct Fixture {
        _tmp: TempDir,
        vars: BTreeMap<String, String>,
        steam: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let mut vars = BTreeMap::new();
            for (key, dir) in [
                ("APPDATA", "Roaming"),
                ("LOCALAPPDATA", "Local"),
                ("USERPROFILE", "Perfil"),
                ("PROGRAMDATA", "PD"),
            ] {
                let path = tmp.path().join(dir);
                fs::create_dir_all(&path).unwrap();
                vars.insert(key.to_string(), path.display().to_string());
            }
            let steam = tmp.path().join("Steam");
            fs::create_dir_all(&steam).unwrap();
            Self {
                _tmp: tmp,
                vars,
                steam,
            }
        }

        fn file(&self, path: &Path) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, b"12345").unwrap();
        }

        fn scan(&self) -> Vec<Finding> {
            let context = scanner::ScanContext {
                vars: &self.vars,
                // Far future: files look old enough for the log filter.
                now: SystemTime::now() + Duration::from_secs(1000 * 24 * 60 * 60),
            };
            let inventory = Inventory::build(vec![AppRecord {
                name: "Steam".into(),
                version: None,
                install_location: Some(self.steam.clone()),
                executable: None,
                source: AppSource::Registry,
                uninstall: None,
            }]);
            scan(&context, &inventory, &mut Vec::new())
        }
    }

    #[test]
    fn reports_steam_caches_but_not_games_or_userdata() {
        let fx = Fixture::new();
        fx.file(&fx.steam.join(r"steamapps\downloading\partial.bin"));
        fx.file(&fx.steam.join(r"steamapps\depotcache\depot.bin"));
        fx.file(&fx.steam.join(r"steamapps\shadercache\shader.bin"));
        fx.file(&fx.steam.join(r"logs\steam.log"));
        fx.file(&fx.steam.join(r"steamapps\common\Game\game.exe"));
        fx.file(&fx.steam.join(r"userdata\123\config.vdf"));

        let findings = fx.scan();
        let ids: Vec<&str> = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert!(ids.contains(&"steam-downloading"), "{ids:?}");
        assert!(ids.contains(&"steam-depotcache"), "{ids:?}");
        assert!(ids.contains(&"steam-shadercache"), "{ids:?}");
        assert!(ids.contains(&"steam-logs"), "{ids:?}");
        assert!(!ids.iter().any(|id| id.contains("common")), "{ids:?}");
        assert!(!ids.iter().any(|id| id.contains("userdata")), "{ids:?}");
    }

    #[test]
    fn external_findings_are_never_safe() {
        let fx = Fixture::new();
        fx.file(&fx.steam.join(r"steamapps\downloading\partial.bin"));
        fx.file(&fx.steam.join(r"logs\steam.log"));
        let findings = fx.scan();
        assert!(!findings.is_empty());
        for finding in findings {
            let assessment = finding.assessment.as_ref().unwrap();
            assert_eq!(assessment.recommendation, Recommendation::Review);
            assert!(!finding.is_selectable() || !assessment.is_safe());
        }
    }

    #[test]
    fn reports_battlenet_and_gog_caches_from_programdata() {
        let fx = Fixture::new();
        let program_data = PathBuf::from(&fx.vars["PROGRAMDATA"]);
        fx.file(&program_data.join(r"Battle.net\Cache\cache.bin"));
        fx.file(&program_data.join(r"Battle.net\BrowserCaches\web.bin"));
        fx.file(&program_data.join(r"GOG.com\Galaxy\webcache\web.bin"));
        fx.file(&program_data.join(r"GOG.com\Galaxy\logs\galaxy.log"));

        let findings = fx.scan();
        let ids: Vec<&str> = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert!(ids.contains(&"battlenet-cache"), "{ids:?}");
        assert!(ids.contains(&"battlenet-browsercaches"), "{ids:?}");
        assert!(ids.contains(&"gog-webcache"), "{ids:?}");
        assert!(ids.contains(&"gog-logs"), "{ids:?}");
    }

    #[test]
    fn recent_logs_are_not_reported() {
        let fx = Fixture::new();
        fx.file(&fx.steam.join(r"logs\steam.log"));
        let context = scanner::ScanContext {
            vars: &fx.vars,
            now: SystemTime::now(),
        };
        let inventory = Inventory::build(vec![AppRecord {
            name: "Steam".into(),
            version: None,
            install_location: Some(fx.steam.clone()),
            executable: None,
            source: AppSource::Registry,
            uninstall: None,
        }]);
        let findings = scan(&context, &inventory, &mut Vec::new());
        assert!(!findings
            .iter()
            .any(|finding| finding.rule_id == "steam-logs"));
    }
}
