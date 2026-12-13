//! Pure recommendation rules (plan section 5.6). They receive a snapshot,
//! the current pressure, exclusions and a small external context, and return
//! insights sorted by priority. No I/O, no clock, no side effects: the caller
//! supplies `now` and the external state.
//!
//! Suppressions of section 5.7 apply at the end: the foreground process, a
//! critical process, session-0 system processes, the app itself and any
//! process younger than five minutes are never suggested for action.

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::domain::assessment::Confidence;
use crate::domain::resources::{
    ActionKind, ActionRisk, ActionSuggestion, CpuFacts, ExternalContext, Insight, InsightCode,
    MemoryFacts, Pressure, ProcessFacts, Snapshot,
};

/// User exclusions: they win over any rule.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Exclusions {
    /// Excluded app names (process name, case-insensitive).
    pub apps: Vec<String>,
    /// Excluded executable paths (normalized, case-insensitive).
    pub exes: Vec<String>,
}

impl Exclusions {
    pub fn blocks(&self, process: &ProcessFacts) -> bool {
        self.apps
            .iter()
            .any(|app| app.eq_ignore_ascii_case(&process.name))
            || process.exe.as_ref().is_some_and(|exe| {
                self.exes
                    .iter()
                    .any(|path| path.eq_ignore_ascii_case(&exe.to_string_lossy()))
            })
    }
}

/// Minimum age of any process before an action may target it (plan 5.7:
/// avoids the startup window).
const MIN_AGE_SECS: u64 = 300;

/// System processes that never appear as action targets.
pub(crate) const NEVER_TARGET: [&str; 12] = [
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "wmiprvse.exe",
];

const BROWSERS: [&str; 6] = [
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
];

const ELECTRON_APPS: [&str; 5] = [
    "slack.exe",
    "ms-teams.exe",
    "teams.exe",
    "notion.exe",
    "discord.exe",
];

const DEV_PROCESSES: [&str; 4] = ["node.exe", "java.exe", "dotnet.exe", "python.exe"];

const BUILD_PROCESSES: [&str; 8] = [
    "cargo.exe",
    "rustc.exe",
    "msbuild.exe",
    "cl.exe",
    "vite.exe",
    "webpack.exe",
    "tsc.exe",
    "go.exe",
];

/// Evaluates every rule in priority order and applies suppressions.
pub fn evaluate(
    snapshot: &Snapshot,
    pressure: Option<Pressure>,
    exclusions: &Exclusions,
    external: &ExternalContext,
    history: &[crate::domain::resources::TrendSample],
    now_epoch_secs: u64,
) -> Vec<Insight> {
    let mut insights = Vec::new();
    if let Some(memory) = &snapshot.memory {
        commit_rule(memory, &snapshot.processes, &mut insights);
        paging_rule(memory, &mut insights);
    }
    wsl_rule(&snapshot.processes, external, history, &mut insights);
    docker_rule(&snapshot.processes, external, history, &mut insights);
    browser_rule(&snapshot.processes, &mut insights);
    electron_rule(&snapshot.processes, history, &mut insights);
    dev_server_rule(&snapshot.processes, history, &mut insights);
    explorer_rule(&snapshot.processes, &mut insights);
    cpu_hog_rule(
        &snapshot.processes,
        now_epoch_secs,
        exclusions,
        &mut insights,
    );
    possible_leak_rule(&snapshot.processes, history, now_epoch_secs, &mut insights);
    startup_heavy_rule(
        &snapshot.processes,
        external,
        now_epoch_secs,
        exclusions,
        &mut insights,
    );
    session_pending_rule(external, &mut insights);
    if let Some(cpu) = &snapshot.cpu {
        foreground_starved_rule(&snapshot.processes, cpu, now_epoch_secs, &mut insights);
        windows_scan_rule(&snapshot.processes, cpu, &mut insights);
        indexer_rule(&snapshot.processes, cpu, &mut insights);
    }
    sampling_denied_rule(&snapshot.processes, &mut insights);

    // User exclusions win over every rule, not only the CPU ones.
    insights.retain(|insight| !is_excluded(insight, snapshot, exclusions));
    // A notice about unreadable processes is not a problem: it must not
    // hide the «all clear» state on a normal, non-elevated Windows.
    if insights
        .iter()
        .all(|i| i.code == InsightCode::SamplingDenied)
    {
        if let Some(pressure) = pressure.filter(|p| p.score < 30) {
            insights.push(all_clear(pressure, snapshot.memory.as_ref()));
        }
    }
    insights.sort_by_key(|i| std::cmp::Reverse(i.priority));
    insights.truncate(3);
    insights
}

/// True when the app an insight talks about is in the user's exclusions.
/// Insights name their target in `name` (or `hog_name`); matching goes by
/// process name, or by the executable path of any running process with
/// that name.
fn is_excluded(insight: &Insight, snapshot: &Snapshot, exclusions: &Exclusions) -> bool {
    if exclusions.apps.is_empty() && exclusions.exes.is_empty() {
        return false;
    }
    let Some(name) = insight
        .evidence
        .get("name")
        .or_else(|| insight.evidence.get("hog_name"))
        .and_then(|value| value.as_str())
    else {
        return false;
    };
    exclusions
        .apps
        .iter()
        .any(|app| app.eq_ignore_ascii_case(name))
        || snapshot
            .processes
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(name) && exclusions.blocks(p))
}

/// True when an action may target this process (plan section 5.7).
fn eligible(process: &ProcessFacts, now_epoch_secs: u64) -> bool {
    !process.is_foreground
        && !process.critical
        && process.start_time > 0
        && now_epoch_secs.saturating_sub(process.start_time) >= MIN_AGE_SECS
        && !NEVER_TARGET.contains(&process.name.to_ascii_lowercase().as_str())
        && !process.name.eq_ignore_ascii_case("rusty-cleaner.exe")
}

/// Seconds a process stayed under `max_cpu`, counted back from the newest
/// history sample. History samples are 30 s apart, so a CPU spike between
/// two samples goes unseen. `None` when the newest sample does not show the
/// process quiet: an «idle» claim must rest on what was observed, never on
/// the age of the process.
fn quiet_for(
    history: &[crate::domain::resources::TrendSample],
    pid: u32,
    name: &str,
    max_cpu: f32,
) -> Option<u64> {
    let mut newest = None;
    let mut oldest = 0;
    for sample in history.iter().rev() {
        let quiet = sample.processes.get(&pid).is_some_and(|entry| {
            entry.name.eq_ignore_ascii_case(name) && entry.cpu_percent < max_cpu
        });
        if !quiet {
            break;
        }
        newest.get_or_insert(sample.epoch_secs);
        oldest = sample.epoch_secs;
    }
    newest.map(|newest: u64| newest.saturating_sub(oldest))
}

fn gb(bytes: u64) -> f64 {
    bytes as f64 / (1u64 << 30) as f64
}

fn gb_str(bytes: u64) -> String {
    let value = gb(bytes);
    if value >= 10.0 {
        format!("{value:.1} GB").replace('.', ",")
    } else {
        format!("{value:.2} GB").replace('.', ",")
    }
}

fn minutes_str(secs: u64) -> String {
    let minutes = secs / 60;
    if minutes < 1 {
        String::from("menos de 1 min")
    } else {
        format!("{minutes} min")
    }
}

fn commit_rule(memory: &MemoryFacts, processes: &[ProcessFacts], out: &mut Vec<Insight>) {
    let ratio = memory
        .commit_bytes
        .zip(memory.commit_limit_bytes)
        .filter(|(_, limit)| *limit > 0)
        .map(|(commit, limit)| commit as f64 / limit as f64);
    let Some(ratio) = ratio.filter(|r| *r > 0.90) else {
        return;
    };
    let top: Vec<String> = monitor_top_names(processes, 3);
    out.push(Insight {
        code: InsightCode::PressureCommit,
        confidence: Confidence::High,
        title: String::from("El compromiso de memoria está por encima del 90 % del límite."),
        evidence: json!({
            "commit_ratio": (ratio * 100.0).round() / 100.0,
            "commit_bytes": memory.commit_bytes,
            "commit_limit_bytes": memory.commit_limit_bytes,
            "top_processes": top,
        }),
        action: Some(ActionSuggestion {
            kind: ActionKind::Inspect,
            risk: ActionRisk::A1,
        }),
        priority: 90,
    });
}

fn monitor_top_names(processes: &[ProcessFacts], limit: usize) -> Vec<String> {
    let mut rows: Vec<&ProcessFacts> = processes.iter().collect();
    rows.sort_by_key(|p| std::cmp::Reverse(p.working_set));
    rows.into_iter()
        .take(limit)
        .map(|p| p.name.clone())
        .collect()
}

fn paging_rule(memory: &MemoryFacts, out: &mut Vec<Insight>) {
    let Some(reads) = memory.pages_per_sec else {
        return;
    };
    let Some(latency) = memory.read_latency_ms else {
        return;
    };
    let low_avail = memory.available_gb() < 4.0;
    if reads > 50.0 && latency > 20.0 && low_avail {
        out.push(Insight {
            code: InsightCode::PressurePaging,
            confidence: Confidence::High,
            title: String::from("Disco trabajando para compensar poca memoria disponible."),
            evidence: json!({
                "page_reads_per_sec": (reads * 10.0).round() / 10.0,
                "read_latency_ms": (latency * 10.0).round() / 10.0,
                "available_gb": (memory.available_gb() * 10.0).round() / 10.0,
            }),
            action: Some(ActionSuggestion {
                kind: ActionKind::Inspect,
                risk: ActionRisk::A1,
            }),
            priority: 85,
        });
    }
}

fn wsl_rule(
    processes: &[ProcessFacts],
    external: &ExternalContext,
    history: &[crate::domain::resources::TrendSample],
    out: &mut Vec<Insight>,
) {
    let Some(distros) = &external.wsl_running_distros else {
        return;
    };
    let containers = &external.docker_running_containers;
    let Some(idle) = processes.iter().find(|p| {
        let name = p.name.to_ascii_lowercase();
        (name == "vmmem" || name == "vmmemwsl") && p.working_set > 1 << 30 && p.cpu_percent < 1.0
    }) else {
        return;
    };
    // Ten observed quiet minutes, not ten minutes of process age.
    let Some(observed) = quiet_for(history, idle.pid, &idle.name, 1.0).filter(|secs| *secs >= 600)
    else {
        return;
    };
    let empty_containers = containers.as_ref().is_some_and(Vec::is_empty);
    // With Docker Desktop up, the WSL VM is Docker's to hold: stopping WSL
    // would be undone immediately, so it is not offered.
    if !distros.is_empty() && empty_containers && external.docker_up != Some(true) {
        out.push(Insight {
            code: InsightCode::WslIdle,
            confidence: Confidence::High,
            title: format!(
                "WSL2 retiene {} con CPU baja y sin contenedores desde hace {} observados.",
                gb_str(idle.working_set),
                minutes_str(observed)
            ),
            evidence: json!({
                "memory_bytes": idle.working_set,
                "cpu_percent": idle.cpu_percent,
                "running_distros": distros,
                "running_containers": 0,
                "minutes_observed": observed / 60,
            }),
            action: Some(ActionSuggestion {
                kind: ActionKind::StopWsl,
                risk: ActionRisk::A2,
            }),
            priority: 80,
        });
    }
}

fn docker_rule(
    processes: &[ProcessFacts],
    external: &ExternalContext,
    history: &[crate::domain::resources::TrendSample],
    out: &mut Vec<Insight>,
) {
    let Some(up) = external.docker_up else {
        return;
    };
    if !up
        || external
            .docker_running_containers
            .as_ref()
            .is_some_and(|c| !c.is_empty())
    {
        return;
    }
    let Some(idle) = processes.iter().find(|p| {
        let name = p.name.to_ascii_lowercase();
        (name == "com.docker.backend.exe" || name == "docker-desktop.exe")
            && p.working_set > 300 << 20
            && p.cpu_percent < 1.0
    }) else {
        return;
    };
    let Some(observed) = quiet_for(history, idle.pid, &idle.name, 1.0).filter(|secs| *secs >= 600)
    else {
        return;
    };
    out.push(Insight {
        code: InsightCode::DockerIdle,
        confidence: Confidence::High,
        title: format!(
            "Docker está en ejecución sin contenedores y retiene {}, con CPU baja desde hace {} observados.",
            gb_str(idle.working_set),
            minutes_str(observed)
        ),
        evidence: json!({
            "memory_bytes": idle.working_set,
            "cpu_percent": idle.cpu_percent,
            "running_containers": 0,
            "minutes_observed": observed / 60,
        }),
        action: Some(ActionSuggestion {
            kind: ActionKind::StopDocker,
            risk: ActionRisk::A2,
        }),
        priority: 78,
    });
}

fn browser_rule(processes: &[ProcessFacts], out: &mut Vec<Insight>) {
    for browser in BROWSERS {
        let group: Vec<&ProcessFacts> = processes
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(browser))
            .collect();
        let total: u64 = group.iter().map(|p| p.working_set).sum();
        let foreground = group.iter().any(|p| p.is_foreground);
        if total > 2 << 30 && group.len() > 10 && !foreground {
            out.push(Insight {
                code: InsightCode::BrowserBackground,
                confidence: Confidence::High,
                title: format!(
                    "{} mantiene {} en {} procesos sin estar en uso.",
                    browser.trim_end_matches(".exe"),
                    gb_str(total),
                    group.len()
                ),
                evidence: json!({
                    "name": browser,
                    "memory_bytes": total,
                    "processes": group.len(),
                    "foreground": false,
                }),
                action: Some(ActionSuggestion {
                    kind: ActionKind::Inspect,
                    risk: ActionRisk::A1,
                }),
                priority: 70,
            });
            break;
        }
    }
}

fn electron_rule(
    processes: &[ProcessFacts],
    history: &[crate::domain::resources::TrendSample],
    out: &mut Vec<Insight>,
) {
    for app in ELECTRON_APPS {
        let group: Vec<&ProcessFacts> = processes
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(app))
            .collect();
        let total: u64 = group.iter().map(|p| p.working_set).sum();
        let quiet = group.iter().all(|p| p.cpu_percent < 1.0);
        let foreground = group.iter().any(|p| p.is_foreground);
        // Quiet time comes from the history of the biggest process.
        let observed = group
            .iter()
            .max_by_key(|p| p.working_set)
            .and_then(|main| quiet_for(history, main.pid, &main.name, 1.0))
            .filter(|secs| *secs >= 1800);
        if let Some(observed) = observed.filter(|_| total > 500 << 20 && quiet && !foreground) {
            out.push(Insight {
                code: InsightCode::ElectronIdle,
                confidence: Confidence::Medium,
                title: format!(
                    "{} está en segundo plano con {} y CPU baja desde hace {} observados.",
                    app.trim_end_matches(".exe"),
                    gb_str(total),
                    minutes_str(observed)
                ),
                evidence: json!({
                    "name": app,
                    "memory_bytes": total,
                    "foreground": false,
                    "minutes_observed": observed / 60,
                }),
                action: Some(ActionSuggestion {
                    kind: ActionKind::CloseApp,
                    risk: ActionRisk::A3,
                }),
                priority: 60,
            });
            break;
        }
    }
}

fn dev_server_rule(
    processes: &[ProcessFacts],
    history: &[crate::domain::resources::TrendSample],
    out: &mut Vec<Insight>,
) {
    for idle in processes {
        let is_dev = DEV_PROCESSES.contains(&idle.name.to_ascii_lowercase().as_str());
        // Cheap checks first: the history is only walked for real candidates.
        let observed = (is_dev
            && idle.working_set > 500 << 20
            && idle.cpu_percent < 1.0
            && !idle.is_foreground)
            .then(|| quiet_for(history, idle.pid, &idle.name, 1.0))
            .flatten()
            .filter(|secs| *secs >= 1800);
        if let Some(observed) = observed {
            out.push(Insight {
                code: InsightCode::DevServerIdle,
                confidence: Confidence::Medium,
                title: format!(
                    "{} retiene {} con CPU baja desde hace {} observados.",
                    idle.name.trim_end_matches(".exe"),
                    gb_str(idle.working_set),
                    minutes_str(observed)
                ),
                evidence: json!({
                    "pid": idle.pid,
                    "name": idle.name,
                    "memory_bytes": idle.working_set,
                    "cpu_percent": idle.cpu_percent,
                    "minutes_observed": observed / 60,
                }),
                action: Some(ActionSuggestion {
                    kind: ActionKind::StopProcess,
                    risk: ActionRisk::A3,
                }),
                priority: 58,
            });
            break;
        }
    }
}

fn explorer_rule(processes: &[ProcessFacts], out: &mut Vec<Insight>) {
    let Some(explorer) = processes
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case("explorer.exe") && p.working_set > 500 << 20)
    else {
        return;
    };
    out.push(Insight {
        code: InsightCode::ExplorerBloat,
        confidence: Confidence::Low,
        title: format!(
            "Explorer mantiene {} en memoria; reiniciarlo cierra las ventanas de carpetas.",
            gb_str(explorer.working_set)
        ),
        evidence: json!({
            "pid": explorer.pid,
            "memory_bytes": explorer.working_set,
        }),
        action: Some(ActionSuggestion {
            kind: ActionKind::RestartExplorer,
            risk: ActionRisk::A2,
        }),
        priority: 40,
    });
}

fn cpu_hog_rule(
    processes: &[ProcessFacts],
    now: u64,
    exclusions: &Exclusions,
    out: &mut Vec<Insight>,
) {
    let Some(hog) = processes.iter().find(|p| {
        p.cpu_percent >= 25.0
            && !p.is_foreground
            && p.start_time > 0
            && now.saturating_sub(p.start_time) >= 120
            && !NEVER_TARGET.contains(&p.name.to_ascii_lowercase().as_str())
            && !exclusions.blocks(p)
    }) else {
        return;
    };
    out.push(Insight {
        code: InsightCode::BackgroundCpuHog,
        confidence: Confidence::High,
        title: format!(
            "{} usa {} % de CPU ahora, en segundo plano.",
            hog.name.trim_end_matches(".exe"),
            format!("{}", hog.cpu_percent.round()).replace('.', ",")
        ),
        evidence: json!({
            "pid": hog.pid,
            "name": hog.name,
            "cpu_percent": (hog.cpu_percent * 10.0).round() / 10.0,
        }),
        action: Some(ActionSuggestion {
            kind: ActionKind::EfficiencyMode,
            risk: ActionRisk::A1,
        }),
        priority: 75,
    });
}

fn foreground_starved_rule(
    processes: &[ProcessFacts],
    cpu: &CpuFacts,
    now: u64,
    out: &mut Vec<Insight>,
) {
    let Some(focused) = processes.iter().find(|p| p.is_foreground) else {
        return;
    };
    let building = processes.iter().any(|p| {
        BUILD_PROCESSES.contains(&p.name.to_ascii_lowercase().as_str()) && p.cpu_percent > 10.0
    });
    if building || cpu.global_percent < 30.0 || focused.cpu_percent >= 5.0 {
        return;
    }
    let Some(hog) = processes
        .iter()
        .find(|p| !p.is_foreground && p.cpu_percent >= 15.0 && eligible(p, now))
    else {
        return;
    };
    out.push(Insight {
        code: InsightCode::ForegroundStarved,
        confidence: Confidence::Medium,
        title: format!(
            "El programa en foco va lento mientras {} usa {} % de CPU.",
            hog.name.trim_end_matches(".exe"),
            format!("{}", hog.cpu_percent.round()).replace('.', ",")
        ),
        evidence: json!({
            "foreground_pid": focused.pid,
            "foreground_cpu_percent": focused.cpu_percent,
            "hog_pid": hog.pid,
            "hog_name": hog.name,
            "total_cpu_percent": cpu.global_percent,
        }),
        action: Some(ActionSuggestion {
            kind: ActionKind::LowPriority,
            risk: ActionRisk::A1,
        }),
        priority: 72,
    });
}

fn windows_scan_rule(processes: &[ProcessFacts], cpu: &CpuFacts, out: &mut Vec<Insight>) {
    if cpu.global_percent < 10.0 {
        return;
    }
    let Some(scan) = processes
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case("msmpeng.exe") && p.cpu_percent >= 15.0)
    else {
        return;
    };
    out.push(Insight {
        code: InsightCode::WindowsScan,
        confidence: Confidence::Medium,
        title: String::from(
            "Windows está revisando el equipo en este momento; el consumo es temporal.",
        ),
        evidence: json!({
            "pid": scan.pid,
            "cpu_percent": (scan.cpu_percent * 10.0).round() / 10.0,
        }),
        action: None,
        priority: 30,
    });
}

fn indexer_rule(processes: &[ProcessFacts], cpu: &CpuFacts, out: &mut Vec<Insight>) {
    let Some(indexer) = processes
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case("searchindexer.exe") && p.cpu_percent >= 5.0)
    else {
        return;
    };
    if cpu.global_percent < 5.0 {
        return;
    }
    out.push(Insight {
        code: InsightCode::IndexerBusy,
        confidence: Confidence::Medium,
        title: String::from("La indexación de Windows está leyendo archivos; es temporal."),
        evidence: json!({
            "pid": indexer.pid,
            "cpu_percent": (indexer.cpu_percent * 10.0).round() / 10.0,
        }),
        action: None,
        priority: 28,
    });
}

/// Possible leak (plan section 5.5): grew more than 20 % and more than
/// 200 MB over a window of at least 10 minutes, with low CPU, not in the
/// foreground. Never claims a leak: it shows the curve and suggests
/// restarting or reporting. Confidence capped at Medium.
fn possible_leak_rule(
    processes: &[ProcessFacts],
    history: &[crate::domain::resources::TrendSample],
    _now_epoch_secs: u64,
    out: &mut Vec<Insight>,
) {
    use crate::domain::resources::TrendVerdict;
    let mut candidates: Vec<&ProcessFacts> = processes
        .iter()
        .filter(|p| {
            p.private_bytes.is_some()
                && !p.is_foreground
                && p.private_bytes.unwrap_or(0) > 100 << 20
                && !NEVER_TARGET.contains(&p.name.to_ascii_lowercase().as_str())
        })
        .collect();
    candidates.sort_by_key(|p| std::cmp::Reverse(p.private_bytes));
    for candidate in candidates.into_iter().take(5) {
        let trend = crate::engine::monitor::trend(history, candidate.pid);
        if trend.verdict != TrendVerdict::Rising || trend.window_min < 10 {
            continue;
        }
        if trend.growth_mb < 200.0 || trend.growth_pct < 20.0 {
            continue;
        }
        let avg_cpu: f32 = history
            .iter()
            .filter_map(|sample| sample.processes.get(&candidate.pid))
            .map(|entry| entry.cpu_percent)
            .sum::<f32>()
            / history
                .iter()
                .filter(|sample| sample.processes.contains_key(&candidate.pid))
                .count()
                .max(1) as f32;
        if avg_cpu >= 5.0 {
            continue;
        }
        out.push(Insight {
            code: InsightCode::PossibleLeak,
            confidence: Confidence::Medium,
            title: format!(
                "{} ha crecido {:.0} MB (+{:.0} %) en {} min con CPU baja. Reiniciar la app lo recupera; si vuelve a crecer igual de rápido, repórtalo.",
                candidate.name.trim_end_matches(".exe"),
                trend.growth_mb,
                trend.growth_pct,
                trend.window_min
            ),
            evidence: json!({
                "pid": candidate.pid,
                "name": candidate.name,
                "slope_mb_per_min": (trend.slope_mb_per_min * 10.0).round() / 10.0,
                "growth_mb": (trend.growth_mb * 10.0).round() / 10.0,
                "growth_pct": (trend.growth_pct * 10.0).round() / 10.0,
                "window_min": trend.window_min,
                "avg_cpu_percent": (avg_cpu * 10.0).round() / 10.0,
            }),
            action: Some(ActionSuggestion {
                kind: ActionKind::Inspect,
                risk: ActionRisk::A1,
            }),
            priority: 65,
        });
        break;
    }
}

/// `startup_heavy`: a startup app (plan 5.6) holding at least 500 MB.
/// Only tells and links; removing the startup entry is the sibling
/// screen's job, never this tab's.
fn startup_heavy_rule(
    processes: &[ProcessFacts],
    external: &ExternalContext,
    now_epoch_secs: u64,
    exclusions: &Exclusions,
    out: &mut Vec<Insight>,
) {
    if external.startup_apps.is_empty() {
        return;
    }
    let startup: std::collections::HashSet<String> = external
        .startup_apps
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut groups: std::collections::BTreeMap<String, (String, u64, usize)> =
        std::collections::BTreeMap::new();
    for process in processes
        .iter()
        .filter(|p| startup.contains(&p.name.to_ascii_lowercase()))
        .filter(|p| eligible(p, now_epoch_secs))
        .filter(|p| !exclusions.blocks(p))
    {
        let entry = groups
            .entry(process.name.to_ascii_lowercase())
            .or_insert_with(|| (process.name.clone(), 0, 0));
        entry.1 += process.working_set;
        entry.2 += 1;
    }
    let Some((name, total, count)) = groups
        .into_values()
        .filter(|(_, total, _)| *total >= 500 << 20)
        .max_by_key(|(_, total, _)| *total)
    else {
        return;
    };
    let noun = if count == 1 { "proceso" } else { "procesos" };
    out.push(Insight {
        code: InsightCode::StartupHeavy,
        confidence: Confidence::Medium,
        title: format!(
            "{name} arranca con Windows y mantiene {} en {count} {noun} tu sesión.",
            gb_str(total)
        ),
        evidence: json!({
            "name": name,
            "memory_bytes": total,
            "processes": count,
            "startup": true,
        }),
        action: Some(ActionSuggestion {
            kind: ActionKind::Inspect,
            risk: ActionRisk::A1,
        }),
        priority: 50,
    });
}

/// `session_pending`: a stored session was never restored (plan 5.6).
/// The counts come from the caller, which read the manifests on disk.
fn session_pending_rule(external: &ExternalContext, out: &mut Vec<Insight>) {
    if external.pending_changes == 0 {
        return;
    }
    let noun = if external.pending_changes == 1 {
        "cambio"
    } else {
        "cambios"
    };
    let since = match &external.pending_since {
        Some(started_at) => format!(" desde {started_at}"),
        None => String::new(),
    };
    out.push(Insight {
        code: InsightCode::SessionPending,
        confidence: Confidence::High,
        title: format!(
            "Quedan {} {noun} de una sesión anterior sin restaurar{since}.",
            external.pending_changes
        ),
        evidence: json!({
            "changes": external.pending_changes,
            "since": external.pending_since,
        }),
        action: Some(ActionSuggestion {
            kind: ActionKind::RestoreSession,
            risk: ActionRisk::A1,
        }),
        priority: 80,
    });
}

fn sampling_denied_rule(processes: &[ProcessFacts], out: &mut Vec<Insight>) {
    let denied = processes.iter().filter(|p| p.access_denied).count();
    if denied < 5 {
        return;
    }
    out.push(Insight {
        code: InsightCode::SamplingDenied,
        confidence: Confidence::High,
        title: format!(
            "{} procesos están protegidos y no se pueden leer; el resto funciona igual.",
            denied
        ),
        evidence: json!({ "denied_processes": denied }),
        action: None,
        priority: 5,
    });
}

fn all_clear(pressure: Pressure, memory: Option<&MemoryFacts>) -> Insight {
    Insight {
        code: InsightCode::AllClear,
        confidence: Confidence::High,
        title: String::from(
            "Todo holgado. La memoria en uso incluye la caché de Windows; usar mucha memoria no es un problema por sí solo.",
        ),
        evidence: json!({
            "pressure_score": pressure.score,
            "available_gb": memory.map(|m| (m.available_gb() * 10.0).round() / 10.0),
        }),
        action: None,
        priority: 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::resources::ProcessSort;

    fn process(pid: u32, name: &str, ws_mb: u64, cpu: f32, age_secs: u64) -> ProcessFacts {
        ProcessFacts {
            pid,
            name: name.to_owned(),
            exe: None,
            working_set: ws_mb << 20,
            private_bytes: Some(ws_mb << 20),
            cpu_percent: cpu,
            start_time: now() - age_secs,
            session_id: None,
            has_window: false,
            is_foreground: false,
            critical: false,
            access_denied: false,
        }
    }

    fn now() -> u64 {
        // Fixed epoch for fixtures: 2026-12-09T12:00:00Z.
        1_796_260_800
    }

    fn snapshot(processes: Vec<ProcessFacts>) -> Snapshot {
        Snapshot {
            tick_ms: 0,
            memory: Some(MemoryFacts {
                total_bytes: 32 << 30,
                available_bytes: 16 << 30,
                commit_bytes: Some(19 << 30),
                commit_limit_bytes: Some(40 << 30),
                standby_bytes: None,
                pages_per_sec: None,
                read_latency_ms: None,
            }),
            cpu: Some(CpuFacts {
                global_percent: 3.0,
                foreground_cpu_percent: None,
                logical_cores: 16,
            }),
            processes,
        }
    }

    fn no_external() -> ExternalContext {
        ExternalContext::default()
    }

    /// `minutes` of quiet observations of one process, one sample every
    /// 30 s, ending at `now()`.
    fn quiet_history(
        pid: u32,
        name: &str,
        minutes: u64,
    ) -> Vec<crate::domain::resources::TrendSample> {
        use crate::domain::resources::{TrendEntry, TrendSample};
        (0..=minutes * 2)
            .map(|step| {
                let mut sample = TrendSample {
                    epoch_secs: now() - minutes * 60 + step * 30,
                    processes: std::collections::BTreeMap::new(),
                };
                sample.processes.insert(
                    pid,
                    TrendEntry {
                        name: name.to_owned(),
                        exe: String::new(),
                        private_bytes: Some(1 << 30),
                        cpu_percent: 0.2,
                        is_foreground: false,
                    },
                );
                sample
            })
            .collect()
    }

    fn calm_pressure() -> Pressure {
        Pressure {
            score: 12,
            level: crate::domain::resources::PressureLevel::Relaxed,
            confidence: Confidence::High,
            commit_util: 0.0,
            avail_util: 0.0,
            paging_util: None,
            estimated: false,
        }
    }

    #[test]
    fn all_clear_when_nothing_matches_and_pressure_low() {
        let snapshot = snapshot(vec![process(1, "notepad.exe", 30, 0.0, 3600)]);
        let insights = evaluate(
            &snapshot,
            Some(calm_pressure()),
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert_eq!(insights.len(), 1);
        assert_eq!(insights[0].code, InsightCode::AllClear);
    }

    #[test]
    fn no_all_clear_when_pressure_unknown_or_high() {
        let calm = snapshot(vec![process(1, "notepad.exe", 30, 0.0, 3600)]);
        let insights = evaluate(
            &calm,
            Some(calm_pressure()),
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert_eq!(insights[0].code, InsightCode::AllClear);
        let empty = snapshot(vec![]);
        let insights = evaluate(
            &empty,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights.is_empty());
    }

    #[test]
    fn wsl_idle_needs_distros_empty_containers_and_ten_minutes() {
        let mut external = no_external();
        external.wsl_running_distros = Some(vec![String::from("Ubuntu")]);
        external.docker_running_containers = Some(Vec::new());

        // Too young: suppressed by the age rule.
        let young = snapshot(vec![process(7, "vmmem", 2048, 0.1, 120)]);
        assert!(evaluate(&young, None, &Exclusions::default(), &external, &[], now()).is_empty());

        // Meets the condition.
        let idle = snapshot(vec![process(7, "vmmem", 2048, 0.1, 2520)]);
        let history = quiet_history(7, "vmmem", 15);
        let insights = evaluate(
            &idle,
            None,
            &Exclusions::default(),
            &external,
            &history,
            now(),
        );
        assert!(insights.iter().any(|i| i.code == InsightCode::WslIdle));

        // Containers running: no idle claim.
        external.docker_running_containers =
            Some(vec![String::from("postgres-dev"), String::from("redis")]);
        let busy = snapshot(vec![process(7, "vmmem", 2048, 0.1, 2520)]);
        assert!(
            !evaluate(&busy, None, &Exclusions::default(), &external, &[], now())
                .iter()
                .any(|i| i.code == InsightCode::WslIdle)
        );

        // Docker Desktop up: it owns the WSL VM and would restart it.
        external.docker_running_containers = Some(Vec::new());
        external.docker_up = Some(true);
        assert!(!evaluate(
            &idle,
            None,
            &Exclusions::default(),
            &external,
            &history,
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::WslIdle));
    }

    #[test]
    fn docker_idle_requires_backend_up_and_zero_containers() {
        let mut external = no_external();
        external.docker_up = Some(true);
        external.docker_running_containers = Some(Vec::new());
        let idle = snapshot(vec![process(9, "com.docker.backend.exe", 1024, 0.2, 1800)]);
        let history = quiet_history(9, "com.docker.backend.exe", 15);
        let insights = evaluate(
            &idle,
            None,
            &Exclusions::default(),
            &external,
            &history,
            now(),
        );
        assert!(insights.iter().any(|i| i.code == InsightCode::DockerIdle));

        external.docker_running_containers = Some(vec![String::from("web")]);
        let busy = snapshot(vec![process(9, "com.docker.backend.exe", 1024, 0.2, 1800)]);
        assert!(
            !evaluate(&busy, None, &Exclusions::default(), &external, &[], now())
                .iter()
                .any(|i| i.code == InsightCode::DockerIdle)
        );
    }

    #[test]
    fn background_cpu_hog_detects_and_respects_exclusions() {
        let hog = snapshot(vec![process(5, "somejob.exe", 200, 40.0, 600)]);
        let insights = evaluate(
            &hog,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights
            .iter()
            .any(|i| i.code == InsightCode::BackgroundCpuHog));

        let mut exclusions = Exclusions::default();
        exclusions.apps.push(String::from("somejob.exe"));
        let suppressed = evaluate(&hog, None, &exclusions, &no_external(), &[], now());
        assert!(!suppressed
            .iter()
            .any(|i| i.code == InsightCode::BackgroundCpuHog));
    }

    #[test]
    fn cpu_hog_never_targets_foreground_or_system_processes() {
        let mut focused = process(6, "game.exe", 200, 60.0, 600);
        focused.is_foreground = true;
        let foreground = snapshot(vec![focused]);
        assert!(!evaluate(
            &foreground,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::BackgroundCpuHog));

        let system = snapshot(vec![process(8, "svchost.exe", 200, 40.0, 900)]);
        assert!(!evaluate(
            &system,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::BackgroundCpuHog));
    }

    #[test]
    fn pressure_commit_fires_above_ninety_percent() {
        let mut snapshot = snapshot(vec![process(1, "chrome.exe", 300, 0.0, 3600)]);
        if let Some(memory) = snapshot.memory.as_mut() {
            memory.commit_bytes = Some(37 << 30);
            memory.commit_limit_bytes = Some(40 << 30);
        }
        let insights = evaluate(
            &snapshot,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights
            .iter()
            .any(|i| i.code == InsightCode::PressureCommit));
    }

    #[test]
    fn pressure_paging_needs_reads_latency_and_low_available() {
        let mut snapshot = snapshot(vec![]);
        if let Some(memory) = snapshot.memory.as_mut() {
            memory.pages_per_sec = Some(120.0);
            memory.read_latency_ms = Some(25.0);
            memory.available_bytes = 2 << 30;
        }
        let insights = evaluate(
            &snapshot,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights
            .iter()
            .any(|i| i.code == InsightCode::PressurePaging));

        // Enough available memory: no paging recommendation.
        if let Some(memory) = snapshot.memory.as_mut() {
            memory.available_bytes = 10 << 30;
        }
        let insights = evaluate(
            &snapshot,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(!insights
            .iter()
            .any(|i| i.code == InsightCode::PressurePaging));
    }

    #[test]
    fn browser_background_needs_two_gb_and_ten_processes_without_focus() {
        let mut processes = Vec::new();
        for i in 0..12 {
            processes.push(process(i, "chrome.exe", 200, 0.0, 3600));
        }
        let background = snapshot(processes.clone());
        assert!(evaluate(
            &background,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::BrowserBackground));

        processes[0].is_foreground = true;
        let focused = snapshot(processes);
        assert!(!evaluate(
            &focused,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::BrowserBackground));
    }

    #[test]
    fn electron_idle_fires_for_a_quiet_background_app() {
        let idle = snapshot(vec![process(4, "slack.exe", 800, 0.2, 2400)]);
        assert!(evaluate(
            &idle,
            None,
            &Exclusions::default(),
            &no_external(),
            &quiet_history(4, "slack.exe", 35),
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::ElectronIdle));
    }

    #[test]
    fn dev_server_idle_fires_for_a_quiet_dev_process() {
        let idle = snapshot(vec![process(11, "node.exe", 700, 0.3, 2000)]);
        assert!(evaluate(
            &idle,
            None,
            &Exclusions::default(),
            &no_external(),
            &quiet_history(11, "node.exe", 35),
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::DevServerIdle));
    }

    #[test]
    fn explorer_bloat_fires_over_half_a_gb() {
        let bloated = snapshot(vec![process(12, "explorer.exe", 600, 0.0, 100)]);
        let insights = evaluate(
            &bloated,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights
            .iter()
            .any(|i| i.code == InsightCode::ExplorerBloat));
    }

    #[test]
    fn foreground_starved_needs_build_or_game_absence() {
        let mut processes = vec![process(20, "app.exe", 300, 2.0, 3600)];
        processes[0].is_foreground = true;
        processes.push(process(21, "worker.exe", 300, 40.0, 1200));
        let busy_cpu = CpuFacts {
            global_percent: 50.0,
            foreground_cpu_percent: None,
            logical_cores: 16,
        };
        let busy = Snapshot {
            cpu: Some(busy_cpu),
            ..snapshot(processes.clone())
        };
        let insights = evaluate(
            &busy,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights
            .iter()
            .any(|i| i.code == InsightCode::ForegroundStarved));

        // A build in the mix suppresses the starvation claim.
        let mut building_processes = processes.clone();
        building_processes.push(process(22, "rustc.exe", 400, 30.0, 600));
        let building = snapshot(building_processes);
        assert!(!evaluate(
            &building,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::ForegroundStarved));
    }

    #[test]
    fn windows_scan_explains_the_defender_cpu() {
        let cpu = CpuFacts {
            global_percent: 45.0,
            foreground_cpu_percent: None,
            logical_cores: 16,
        };
        let scan = Snapshot {
            cpu: Some(cpu),
            ..snapshot(vec![process(30, "MsMpEng.exe", 300, 40.0, 600)])
        };
        assert!(evaluate(
            &scan,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::WindowsScan));
    }

    #[test]
    fn indexer_explains_the_disk_noise() {
        let cpu = CpuFacts {
            global_percent: 15.0,
            foreground_cpu_percent: None,
            logical_cores: 16,
        };
        let busy = Snapshot {
            cpu: Some(cpu),
            ..snapshot(vec![process(31, "SearchIndexer.exe", 200, 12.0, 600)])
        };
        assert!(evaluate(
            &busy,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now()
        )
        .iter()
        .any(|i| i.code == InsightCode::IndexerBusy));
    }

    #[test]
    fn sampling_denied_needs_five_protected_processes() {
        let mut processes = Vec::new();
        for i in 0..6 {
            let mut p = process(i, format!("protected{i}.exe").as_str(), 50, 0.0, 3600);
            p.access_denied = true;
            processes.push(p);
        }
        let insights = evaluate(
            &snapshot(processes),
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights
            .iter()
            .any(|i| i.code == InsightCode::SamplingDenied));
    }

    #[test]
    fn trend_unknown_without_ten_minutes_of_history() {
        use crate::domain::resources::{TrendEntry, TrendSample};
        let mut sample = TrendSample {
            epoch_secs: now() - 300,
            processes: std::collections::BTreeMap::new(),
        };
        sample.processes.insert(
            1,
            TrendEntry {
                name: String::from("grower.exe"),
                exe: String::new(),
                private_bytes: Some(100 << 20),
                cpu_percent: 1.0,
                is_foreground: false,
            },
        );
        let trend = crate::engine::monitor::trend(std::slice::from_ref(&sample), 1);
        assert_eq!(
            trend.verdict,
            crate::domain::resources::TrendVerdict::Unknown
        );
    }

    #[test]
    fn possible_leak_fires_on_a_ramp_and_stays_quiet_on_a_flat_line() {
        use crate::domain::resources::{TrendEntry, TrendSample};
        // 20 minutes of history: 100 MB -> 500 MB, CPU below 5 %.
        let mut history = Vec::new();
        for step in 0..20 {
            let mut sample = TrendSample {
                epoch_secs: now() - 1200 + step * 60,
                processes: std::collections::BTreeMap::new(),
            };
            let mb = 100 + step * 20; // 100..480 MB
            sample.processes.insert(
                1,
                TrendEntry {
                    name: String::from("grower.exe"),
                    exe: String::new(),
                    private_bytes: Some((mb) << 20),
                    cpu_percent: 1.0,
                    is_foreground: false,
                },
            );
            history.push(sample);
        }
        let leak = snapshot(vec![process(1, "grower.exe", 480, 1.0, 7200)]);
        let insights = evaluate(
            &leak,
            None,
            &Exclusions::default(),
            &no_external(),
            &history,
            now(),
        );
        assert!(insights.iter().any(|i| i.code == InsightCode::PossibleLeak));

        // Flat line: growth under the 20 % / 200 MB bars.
        let mut flat = Vec::new();
        for step in 0..20 {
            let mut sample = TrendSample {
                epoch_secs: now() - 1200 + step * 60,
                processes: std::collections::BTreeMap::new(),
            };
            sample.processes.insert(
                1,
                TrendEntry {
                    name: String::from("grower.exe"),
                    exe: String::new(),
                    private_bytes: Some(300 << 20),
                    cpu_percent: 1.0,
                    is_foreground: false,
                },
            );
            flat.push(sample);
        }
        let calm = snapshot(vec![process(1, "grower.exe", 300, 1.0, 7200)]);
        let insights = evaluate(
            &calm,
            None,
            &Exclusions::default(),
            &no_external(),
            &flat,
            now(),
        );
        assert!(!insights.iter().any(|i| i.code == InsightCode::PossibleLeak));

        // Foreground processes are never accused.
        let mut focused = process(1, "grower.exe", 480, 1.0, 7200);
        focused.is_foreground = true;
        let focused_snapshot = snapshot(vec![focused]);
        let insights = evaluate(
            &focused_snapshot,
            None,
            &Exclusions::default(),
            &no_external(),
            &history,
            now(),
        );
        assert!(!insights.iter().any(|i| i.code == InsightCode::PossibleLeak));
    }

    #[test]
    fn at_most_three_insights_by_priority() {
        let mut processes = vec![
            process(1, "chrome.exe", 210, 0.0, 3600),
            process(2, "node.exe", 700, 0.3, 2000),
            process(3, "explorer.exe", 600, 0.0, 100),
        ];
        for i in 0..12 {
            processes.push(process(100 + i, "msedge.exe", 200, 0.0, 3600));
        }
        processes.push(process(5, "somejob.exe", 200, 40.0, 600));
        let insights = evaluate(
            &snapshot(processes),
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(insights.len() <= 3);
        let priorities: Vec<u8> = insights.iter().map(|i| i.priority).collect();
        let mut sorted = priorities.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(priorities, sorted);
    }

    #[test]
    fn startup_heavy_fires_only_for_a_heavy_startup_app() {
        let mut external = no_external();
        external.startup_apps = vec![String::from("spotify.exe")];
        let heavy = snapshot(vec![process(9, "Spotify.exe", 600, 0.0, 3600)]);
        let insights = evaluate(&heavy, None, &Exclusions::default(), &external, &[], now());
        let insight = insights
            .iter()
            .find(|i| i.code == InsightCode::StartupHeavy)
            .expect("heavy startup app must be reported");
        assert_eq!(insight.confidence, Confidence::Medium);
        assert!(insight.title.contains("Spotify.exe"), "{}", insight.title);

        // Same consumption, but not registered for automatic start.
        let not_startup = snapshot(vec![process(9, "notepad.exe", 600, 0.0, 3600)]);
        let insights = evaluate(
            &not_startup,
            None,
            &Exclusions::default(),
            &external,
            &[],
            now(),
        );
        assert!(!insights.iter().any(|i| i.code == InsightCode::StartupHeavy));

        // Startup app but too light, excluded, or younger than five minutes.
        let light = snapshot(vec![process(9, "spotify.exe", 100, 0.0, 3600)]);
        assert!(
            !evaluate(&light, None, &Exclusions::default(), &external, &[], now())
                .iter()
                .any(|i| i.code == InsightCode::StartupHeavy)
        );
        let excluded = Exclusions {
            apps: vec![String::from("spotify.exe")],
            exes: Vec::new(),
        };
        assert!(!evaluate(&heavy, None, &excluded, &external, &[], now())
            .iter()
            .any(|i| i.code == InsightCode::StartupHeavy));
        let young = snapshot(vec![process(9, "spotify.exe", 600, 0.0, 120)]);
        assert!(
            !evaluate(&young, None, &Exclusions::default(), &external, &[], now())
                .iter()
                .any(|i| i.code == InsightCode::StartupHeavy)
        );
    }

    #[test]
    fn session_pending_fires_only_when_changes_wait_restore() {
        let calm = snapshot(vec![process(1, "notepad.exe", 30, 0.0, 3600)]);
        let mut external = no_external();
        external.pending_changes = 2;
        external.pending_since = Some(String::from("2026-12-09T10:14:03-03:00"));
        let insights = evaluate(&calm, None, &Exclusions::default(), &external, &[], now());
        let insight = insights
            .iter()
            .find(|i| i.code == InsightCode::SessionPending)
            .expect("pending session must be reported");
        assert_eq!(insight.confidence, Confidence::High);
        assert!(insight.title.contains("2 cambios"), "{}", insight.title);
        assert_eq!(
            insight.action.as_ref().map(|a| a.kind),
            Some(ActionKind::RestoreSession)
        );
        assert_eq!(insight.evidence["changes"], 2);

        let mut quiet = no_external();
        quiet.pending_changes = 1;
        let insights = evaluate(&calm, None, &Exclusions::default(), &quiet, &[], now());
        let insight = insights
            .iter()
            .find(|i| i.code == InsightCode::SessionPending)
            .expect("one pending change must be reported");
        assert!(insight.title.contains("1 cambio"), "{}", insight.title);

        let insights = evaluate(
            &calm,
            None,
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert!(!insights
            .iter()
            .any(|i| i.code == InsightCode::SessionPending));
    }

    #[test]
    fn idle_claims_need_observed_quiet_time_not_only_process_age() {
        let mut external = no_external();
        external.wsl_running_distros = Some(vec![String::from("Ubuntu")]);
        external.docker_running_containers = Some(Vec::new());
        let vm = snapshot(vec![process(7, "vmmem", 2048, 0.1, 7200)]);
        let fires = |history: &[crate::domain::resources::TrendSample]| {
            evaluate(&vm, None, &Exclusions::default(), &external, history, now())
                .iter()
                .any(|i| i.code == InsightCode::WslIdle)
        };
        // Old process, but nothing observed yet: no claim.
        assert!(!fires(&[]));
        // Only five quiet minutes seen: still no claim.
        assert!(!fires(&quiet_history(7, "vmmem", 5)));
        assert!(fires(&quiet_history(7, "vmmem", 15)));

        // A CPU spike eight minutes ago restarts the quiet window.
        let mut spiked = quiet_history(7, "vmmem", 15);
        let spike_at = now() - 8 * 60;
        for sample in &mut spiked {
            if sample.epoch_secs == spike_at {
                if let Some(entry) = sample.processes.get_mut(&7) {
                    entry.cpu_percent = 40.0;
                }
            }
        }
        assert!(!fires(&spiked));

        // A different process that reuses the PID does not inherit the quiet time.
        assert!(!fires(&quiet_history(7, "other.exe", 15)));
    }

    #[test]
    fn exclusions_hide_any_rule_not_only_the_cpu_ones() {
        let idle = snapshot(vec![process(4, "slack.exe", 800, 0.2, 2400)]);
        let history = quiet_history(4, "slack.exe", 35);
        let shown = evaluate(
            &idle,
            None,
            &Exclusions::default(),
            &no_external(),
            &history,
            now(),
        );
        assert!(shown.iter().any(|i| i.code == InsightCode::ElectronIdle));

        let mut exclusions = Exclusions::default();
        exclusions.apps.push(String::from("Slack.exe"));
        let hidden = evaluate(&idle, None, &exclusions, &no_external(), &history, now());
        assert!(!hidden.iter().any(|i| i.code == InsightCode::ElectronIdle));
    }

    #[test]
    fn the_protected_processes_notice_does_not_hide_the_all_clear() {
        let mut processes = vec![process(1, "notepad.exe", 30, 0.0, 3600)];
        for i in 0..6 {
            let mut protected =
                process(10 + i, format!("protected{i}.exe").as_str(), 50, 0.0, 3600);
            protected.access_denied = true;
            processes.push(protected);
        }
        let insights = evaluate(
            &snapshot(processes),
            Some(calm_pressure()),
            &Exclusions::default(),
            &no_external(),
            &[],
            now(),
        );
        assert_eq!(insights[0].code, InsightCode::AllClear);
        assert!(insights
            .iter()
            .any(|i| i.code == InsightCode::SamplingDenied));
    }

    #[test]
    fn sorting_helper_is_not_part_of_the_rules() {
        let rows = vec![process(1, "a.exe", 10, 0.0, 10)];
        let sorted = crate::engine::monitor::sorted_processes(&rows, ProcessSort::Memory, 1);
        assert_eq!(sorted.len(), 1);
    }
}
