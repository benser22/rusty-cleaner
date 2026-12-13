//! Relief-session presets (plan 6.6): they only propose reversible,
//! low-risk changes. A preset decides nothing about the machine; the
//! session starts only after an explicit confirmation.

use crate::domain::resources::{ExternalContext, ProcessFacts, Snapshot};
use crate::domain::session::Preset;
use crate::engine::advice::Exclusions;
use serde::{Deserialize, Serialize};

/// Balanced power plan GUID (Windows built-in).
pub const BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";

/// High performance power plan GUID (Windows built-in).
pub const HIGH_PERFORMANCE_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

/// Same minimum age as the advice rules: avoids the startup window.
const MIN_AGE_SECS: u64 = 300;

/// One process picked for an efficiency-mode change.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PlanTarget {
    pub pid: u32,
    pub name: String,
    /// FILETIME identity guard against PID reuse (S4).
    pub start_time: u64,
}

/// What a preset proposes, before any change is applied.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SessionPlan {
    pub preset: Preset,
    pub minutes: u64,
    /// Processes proposed for efficiency mode.
    pub efficiency: Vec<PlanTarget>,
    /// GUID of the power plan to switch to, when the preset touches power.
    pub power_plan: Option<String>,
    /// Stop Docker / WSL when they answer as running (Game only).
    pub stop_docker: bool,
    pub stop_wsl: bool,
}

/// Sync, chat, media and overlay apps the Work and Game presets throttle.
const CHAT_SYNC_MEDIA: [&str; 8] = [
    "slack.exe",
    "discord.exe",
    "teams.exe",
    "ms-teams.exe",
    "telegram.exe",
    "spotify.exe",
    "whatsapp.exe",
    "steam.exe",
];

/// Builds the proposal of one preset for the current snapshot. Pure:
/// reading the machine and applying changes stay outside this function.
pub fn plan(
    preset: Preset,
    minutes: u64,
    snapshot: &Snapshot,
    exclusions: &Exclusions,
    external: &ExternalContext,
    now: u64,
) -> SessionPlan {
    let mut proposal = SessionPlan {
        preset,
        minutes,
        efficiency: Vec::new(),
        power_plan: None,
        stop_docker: false,
        stop_wsl: false,
    };
    match preset {
        Preset::Light => {
            proposal.efficiency = top_background_cpu(snapshot, exclusions, now, 3);
        }
        Preset::Work => {
            proposal.efficiency = by_name_list(snapshot, exclusions, now, &CHAT_SYNC_MEDIA);
            proposal.power_plan = Some(String::from(BALANCED_GUID));
        }
        Preset::Game => {
            proposal.efficiency = by_name_list(snapshot, exclusions, now, &CHAT_SYNC_MEDIA);
            proposal.power_plan = Some(String::from(HIGH_PERFORMANCE_GUID));
            proposal.stop_docker = external.docker_up == Some(true);
            proposal.stop_wsl = external
                .wsl_running_distros
                .as_ref()
                .is_some_and(|distros| !distros.is_empty());
        }
    }
    proposal
}

/// Processes a preset may target: background, not critical, mature, not a
/// system process, not excluded by the user.
fn candidate(process: &ProcessFacts, exclusions: &Exclusions, now: u64) -> bool {
    !process.is_foreground
        && !process.critical
        && process.start_time > 0
        && now.saturating_sub(process.start_time) >= MIN_AGE_SECS
        && !crate::engine::advice::NEVER_TARGET
            .contains(&process.name.to_ascii_lowercase().as_str())
        && !exclusions.blocks(process)
}

/// The `limit` headless background processes with the highest CPU share.
/// Apps with a visible window stay out: the user may be using them, and
/// the preset promises not to interfere with the desktop.
fn top_background_cpu(
    snapshot: &Snapshot,
    exclusions: &Exclusions,
    now: u64,
    limit: usize,
) -> Vec<PlanTarget> {
    let mut picked: Vec<&ProcessFacts> = snapshot
        .processes
        .iter()
        .filter(|process| process.cpu_percent > 0.0 && !process.has_window)
        .filter(|process| candidate(process, exclusions, now))
        .collect();
    picked.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    picked
        .into_iter()
        .take(limit)
        .map(|process| PlanTarget {
            pid: process.pid,
            name: process.name.clone(),
            start_time: process.start_time,
        })
        .collect()
}

/// Running processes of a known name list, in snapshot order.
fn by_name_list(
    snapshot: &Snapshot,
    exclusions: &Exclusions,
    now: u64,
    names: &[&str],
) -> Vec<PlanTarget> {
    snapshot
        .processes
        .iter()
        .filter(|process| names.contains(&process.name.to_ascii_lowercase().as_str()))
        .filter(|process| candidate(process, exclusions, now))
        .map(|process| PlanTarget {
            pid: process.pid,
            name: process.name.clone(),
            start_time: process.start_time,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::resources::MemoryFacts;

    fn process(pid: u32, name: &str, cpu: f32, window: bool, age_secs: u64) -> ProcessFacts {
        ProcessFacts {
            pid,
            name: String::from(name),
            exe: None,
            working_set: 100 << 20,
            private_bytes: Some(100 << 20),
            cpu_percent: cpu,
            start_time: age_secs,
            session_id: Some(1),
            has_window: window,
            is_foreground: false,
            critical: false,
            access_denied: false,
        }
    }

    fn snapshot(processes: Vec<ProcessFacts>) -> Snapshot {
        Snapshot {
            tick_ms: 0,
            memory: Some(MemoryFacts {
                total_bytes: 32 << 30,
                available_bytes: 20 << 30,
                commit_bytes: None,
                commit_limit_bytes: None,
                standby_bytes: None,
                pages_per_sec: None,
                read_latency_ms: None,
            }),
            cpu: None,
            processes,
        }
    }

    #[test]
    fn light_picks_the_top_background_cpu_consumers() {
        let snapshot = snapshot(vec![
            process(1, "chrome.exe", 30.0, true, 100),
            process(2, "build.exe", 80.0, false, 100),
            process(3, "miner.exe", 40.0, false, 100),
            process(4, "idle.exe", 0.0, false, 100),
            process(5, "young.exe", 90.0, false, 900),
        ]);
        let plan = plan(
            Preset::Light,
            30,
            &snapshot,
            &Exclusions::default(),
            &ExternalContext::default(),
            1_000,
        );
        assert_eq!(plan.minutes, 30);
        assert_eq!(
            plan.efficiency
                .iter()
                .map(|target| target.pid)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(plan.power_plan, None);
        assert!(!plan.stop_docker && !plan.stop_wsl);
    }

    #[test]
    fn work_throttles_known_chat_and_sets_balanced() {
        let snapshot = snapshot(vec![
            process(1, "SLACK.EXE", 5.0, false, 100),
            process(2, "spotify.exe", 3.0, false, 100),
            process(3, "notepad.exe", 9.0, false, 100),
        ]);
        let plan = plan(
            Preset::Work,
            60,
            &snapshot,
            &Exclusions::default(),
            &ExternalContext::default(),
            1_000,
        );
        assert_eq!(
            plan.efficiency
                .iter()
                .map(|target| target.pid)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(plan.power_plan.as_deref(), Some(BALANCED_GUID));
    }

    #[test]
    fn game_stops_running_dev_services_and_sets_high_performance() {
        let snapshot = snapshot(vec![process(1, "discord.exe", 2.0, false, 100)]);
        let external = ExternalContext {
            docker_up: Some(true),
            wsl_running_distros: Some(vec![String::from("Ubuntu")]),
            ..ExternalContext::default()
        };
        let plan = plan(
            Preset::Game,
            120,
            &snapshot,
            &Exclusions::default(),
            &external,
            20_000,
        );
        assert_eq!(plan.power_plan.as_deref(), Some(HIGH_PERFORMANCE_GUID));
        assert!(plan.stop_docker && plan.stop_wsl);
        assert_eq!(plan.efficiency.len(), 1);
    }

    #[test]
    fn game_leaves_stopped_services_alone() {
        let external = ExternalContext {
            docker_up: Some(false),
            wsl_running_distros: Some(Vec::new()),
            ..ExternalContext::default()
        };
        let plan = plan(
            Preset::Game,
            120,
            &snapshot(Vec::new()),
            &Exclusions::default(),
            &external,
            20_000,
        );
        assert!(!plan.stop_docker && !plan.stop_wsl);
    }

    #[test]
    fn exclusions_and_system_processes_are_never_targets() {
        let snapshot = snapshot(vec![
            process(1, "svchost.exe", 50.0, false, 10_000),
            process(2, "chat.exe", 20.0, false, 10_000),
        ]);
        let mut exclusions = Exclusions::default();
        exclusions.apps.push(String::from("chat.exe"));
        let plan = plan(
            Preset::Light,
            30,
            &snapshot,
            &exclusions,
            &ExternalContext::default(),
            1_000,
        );
        assert!(plan.efficiency.is_empty());
    }

    #[test]
    fn preset_parses_tokens_and_defaults() {
        assert_eq!(Preset::parse("work"), Some(Preset::Work));
        assert_eq!(Preset::parse("JUEGO"), Some(Preset::Game));
        assert_eq!(Preset::parse("nope"), None);
        assert_eq!(Preset::Light.default_minutes(), 30);
        assert_eq!(Preset::Game.default_minutes(), 120);
    }
}
