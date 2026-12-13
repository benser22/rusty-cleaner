//! Live state of the Rendimiento tab: a sampler thread that keeps the
//! latest reading in shared memory; the paint thread only reads it.
//! No business logic on the paint thread, no locks held across frames.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::domain::audit::AuditEntry;
use crate::domain::resources::{Insight, Pressure, PressureTracker, Snapshot};
use crate::domain::session::SessionManifest;
use crate::engine::{advice, monitor};
use crate::ports::system::{SystemProbe, WindowsProbe};

/// Sampling interval with the tab on screen (plan section 5.3: 2 s).
const ACTIVE_INTERVAL: Duration = Duration::from_secs(2);
/// Sampling interval with another tab on screen (5 s).
const IDLE_INTERVAL: Duration = Duration::from_secs(5);
/// External context (`wsl -l --running`, `docker ps`) refresh cadence.
const EXTERNAL_EVERY: u32 = 8;

/// One history sample every 30 s, kept for an hour (120 samples). The
/// trend rules need a window of at least 10 minutes (plan section 5.5);
/// at one sample per tick the old cap of 150 covered only ~5 minutes, so
/// those rules could never fire.
const HISTORY_EVERY: Duration = Duration::from_secs(30);
const HISTORY_CAP: usize = 120;

/// How many audit entries the read-only history panel shows.
const HISTORY_LIMIT: usize = 10;

/// The history panel hides entries older than this many days. They stay on
/// disk until the retention window of the file ends or the user clears it.
const PANEL_DAYS: i64 = 7;

/// One reversible change inside a session summary (read-only panel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionChangeSummary {
    /// `None` for the power plan, which belongs to no process.
    pub pid: Option<u32>,
    pub name: String,
    /// `efficiency_mode`, `low_priority` or `power_plan`.
    pub kind: &'static str,
    /// Extra identity for non-process changes (previous → applied GUIDs).
    pub detail: String,
}

/// Read-only view of one stored session manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: String,
    pub started_at: String,
    pub preset: String,
    pub changes: Vec<SessionChangeSummary>,
}

impl SessionSummary {
    pub fn from_manifest(manifest: &SessionManifest) -> Self {
        SessionSummary {
            session_id: manifest.session_id.clone(),
            started_at: manifest.started_at.clone(),
            preset: manifest.preset.clone(),
            changes: manifest
                .changes
                .iter()
                .map(|change| match change.process() {
                    Some(adjust) => SessionChangeSummary {
                        pid: Some(adjust.pid),
                        name: adjust.name.clone(),
                        kind: change.kind(),
                        detail: String::new(),
                    },
                    None => match change {
                        crate::domain::session::SessionChange::PowerPlan(adjust) => {
                            SessionChangeSummary {
                                pid: None,
                                name: String::from("Plan de energía"),
                                kind: change.kind(),
                                detail: format!("{} → {}", adjust.previous, adjust.applied),
                            }
                        }
                        _ => SessionChangeSummary {
                            pid: None,
                            name: String::new(),
                            kind: change.kind(),
                            detail: String::new(),
                        },
                    },
                })
                .collect(),
        }
    }
}

/// Interrupted-session banner for a set of stored manifests (plan 6.6).
/// Detection only: nothing is restored without the user seeing the panel.
fn pending_banner(manifests: &[SessionManifest]) -> Option<String> {
    crate::engine::session::orphan_message(&crate::engine::session::pending_summary(manifests))
}

/// Stored sessions, newest first, plus the interrupted-session banner.
/// Unreadable manifests are skipped and left untouched by
/// `storage::sessions::load_all`.
fn load_sessions() -> (Vec<SessionSummary>, Option<String>) {
    crate::storage::sessions::default_dir()
        .map(|dir| {
            let manifests: Vec<SessionManifest> = crate::storage::sessions::load_all(&dir)
                .into_iter()
                .map(|(_path, manifest)| manifest)
                .collect();
            let banner = pending_banner(&manifests);
            let mut summaries: Vec<SessionSummary> = manifests
                .iter()
                .map(SessionSummary::from_manifest)
                .collect();
            summaries.reverse();
            (summaries, banner)
        })
        .unwrap_or_default()
}

/// Newest audit entries for the history panel, without the ones older than
/// `PANEL_DAYS`; a missing file is empty.
fn load_audit() -> Vec<AuditEntry> {
    let now = chrono::Utc::now();
    crate::storage::audit::default_path()
        .map(|path| crate::storage::audit::load_recent(&path, HISTORY_LIMIT * 5))
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| !crate::storage::audit::is_older_than(entry, PANEL_DAYS, now))
        .take(HISTORY_LIMIT)
        .collect()
}

/// Everything the view needs for one frame.
#[derive(Default, Clone)]
pub struct ResourcesLive {
    pub snapshot: Option<Snapshot>,
    /// Smoothed level of the tracker, after the warm-up samples.
    pub pressure: Option<Pressure>,
    /// Samples taken so far (warm-up progress).
    pub samples: u32,
    pub insights: Vec<Insight>,
    pub error: Option<String>,
    /// Last update, as a monotonically increasing tick counter.
    pub tick: u64,
    /// Last hour of top-30 observations, one every 30 s (plan section 5.5).
    pub history: std::sync::Arc<Vec<crate::domain::resources::TrendSample>>,
    /// Stored reversible sessions, newest first (read-only panel).
    pub sessions: Vec<SessionSummary>,
    /// Latest close operations, newest first (read-only panel).
    pub audit: Vec<AuditEntry>,
    /// Left-over notice when stored sessions survived the previous run.
    pub interrupted: Option<String>,
}

/// Shared between the sampler thread and the paint thread.
pub struct ResourcesShared {
    live: Mutex<Arc<ResourcesLive>>,
    /// True while the Rendimiento tab is on screen.
    pub active: AtomicBool,
    /// True while the window is minimized: the sampler rests. With any
    /// other tab on screen it keeps sampling every 5 s, so the observation
    /// windows of the rules (idle, trend) keep filling.
    pub paused: AtomicBool,
    /// The sampler stops when the window closes.
    pub stop: AtomicBool,
    /// Asks the sampler to reload sessions and history on its next tick.
    pub reload: AtomicBool,
}

impl Default for ResourcesShared {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourcesShared {
    pub fn new() -> Self {
        ResourcesShared {
            live: Mutex::new(Arc::new(ResourcesLive::default())),
            active: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            reload: AtomicBool::new(false),
        }
    }

    /// Reloads sessions and history on the next sample (after a restore).
    pub fn request_reload(&self) {
        self.reload.store(true, Ordering::Relaxed);
    }

    /// Shares the last published state. Cloning the `Arc` costs one atomic
    /// increment; the view reads it several times per frame (dialogs
    /// included), so it must never copy the snapshot.
    pub fn read(&self) -> Arc<ResourcesLive> {
        self.live
            .lock()
            .map(|live| Arc::clone(&live))
            .unwrap_or_default()
    }

    fn write(&self, live: ResourcesLive) {
        if let Ok(mut slot) = self.live.lock() {
            *slot = Arc::new(live);
        }
    }
}

/// Starts the sampler thread once; later calls do nothing.
pub fn start_sampler(shared: &Arc<ResourcesShared>) {
    let shared = Arc::clone(shared);
    std::thread::Builder::new()
        .name("resources-sampler".into())
        .spawn(move || sampler_loop(&shared))
        .ok();
}

fn sampler_loop(shared: &Arc<ResourcesShared>) {
    let mut tracker = PressureTracker::default();
    let mut samples = 0u32;
    let mut tick: u64 = 0;
    // Last hour of top-30 process observations, one every 30 s.
    let mut history: std::collections::VecDeque<crate::domain::resources::TrendSample> =
        std::collections::VecDeque::new();
    let mut last_history: Option<std::time::Instant> = None;
    let mut history_view: Arc<Vec<crate::domain::resources::TrendSample>> = Arc::new(Vec::new());
    let mut external = crate::domain::resources::ExternalContext::default();
    let mut ticks_since_external = EXTERNAL_EVERY;
    let mut sessions: Vec<SessionSummary> = Vec::new();
    let mut audit: Vec<AuditEntry> = Vec::new();
    let mut interrupted: Option<String> = None;
    // Old entries leave the audit file at every start (best effort).
    if let Ok(path) = crate::storage::audit::default_path() {
        let _ = crate::storage::audit::prune(&path, chrono::Utc::now());
    }
    let mut probe = match WindowsProbe::new() {
        Ok(probe) => probe,
        Err(_) => {
            shared.write(ResourcesLive {
                error: Some(String::from(
                    "no se pudo leer el estado del sistema; la pestaña queda sin datos",
                )),
                tick: 1,
                ..ResourcesLive::default()
            });
            return;
        }
    };
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            return;
        }
        let active = shared.active.load(Ordering::Relaxed);
        let paused = shared.paused.load(Ordering::Relaxed);
        // A restore just finished: read the session list again now.
        let reload = shared.reload.swap(false, Ordering::Relaxed);
        // Observation windows (10 min of trend, quiet processes) need
        // samples even with another tab on screen: the sampler only rests
        // while the window is minimized.
        if samples == 0 || reload || !paused {
            if reload {
                ticks_since_external = EXTERNAL_EVERY;
            }
            samples += 1;
            tick += 1;
            let memory = probe.memory().ok();
            // sysinfo computes CPU between refreshes: warm the first tick
            // so the first reading is a real delta (plan section 8.6).
            let cpu = if tick > 1 {
                probe.cpu().ok()
            } else {
                probe.cpu().ok();
                None
            };
            let processes = probe.processes().unwrap_or_default();
            let snapshot = monitor::snapshot(tick * 2000, memory, cpu, processes);
            let pressure = snapshot
                .memory
                .as_ref()
                .and_then(monitor::pressure)
                .and_then(|p| tracker.push(Some(p)));
            ticks_since_external += 1;
            if ticks_since_external >= EXTERNAL_EVERY {
                ticks_since_external = 0;
                external = crate::ports::system::read_external_context();
                // Same cadence for the read-only session/history panel.
                (sessions, interrupted) = load_sessions();
                external.pending_changes = sessions.iter().map(|s| s.changes.len()).sum();
                external.pending_since = sessions.first().map(|s| s.started_at.clone());
                audit = load_audit();
            }
            let exclusions = crate::storage::exclusions::default_path()
                .map(|path| crate::storage::exclusions::load_from(&path))
                .unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut trend_sample = crate::domain::resources::TrendSample {
                epoch_secs: now,
                processes: std::collections::BTreeMap::new(),
            };
            let mut top: Vec<&crate::domain::resources::ProcessFacts> =
                snapshot.processes.iter().collect();
            // Processes whose private bytes cannot be read (vmmem, protected
            // services) still enter the history by working set; otherwise
            // the idle rules would never see them.
            top.sort_by_key(|p| std::cmp::Reverse(p.private_bytes.unwrap_or(p.working_set)));
            for process in top.into_iter().take(30) {
                trend_sample.processes.insert(
                    process.pid,
                    crate::domain::resources::TrendEntry {
                        name: process.name.clone(),
                        exe: process
                            .exe
                            .as_ref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_default(),
                        private_bytes: process.private_bytes,
                        cpu_percent: process.cpu_percent,
                        is_foreground: process.is_foreground,
                    },
                );
            }
            if last_history.is_none_or(|at| at.elapsed() >= HISTORY_EVERY) {
                last_history = Some(std::time::Instant::now());
                history.push_back(trend_sample);
                while history.len() > HISTORY_CAP {
                    history.pop_front();
                }
                history_view = Arc::new(history.iter().cloned().collect());
            }
            let insights = advice::evaluate(
                &snapshot,
                pressure,
                &exclusions,
                &external,
                &history_view,
                now,
            );
            shared.write(ResourcesLive {
                snapshot: Some(snapshot),
                pressure,
                samples,
                insights,
                error: None,
                tick,
                history: Arc::clone(&history_view),
                sessions: sessions.clone(),
                audit: audit.clone(),
                interrupted: interrupted.clone(),
            });
        }
        std::thread::sleep(if active {
            ACTIVE_INTERVAL
        } else {
            IDLE_INTERVAL
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_state_starts_empty_and_stops_cleanly() {
        let shared = Arc::new(ResourcesShared::new());
        let live = shared.read();
        assert!(live.snapshot.is_none());
        assert!(!shared.active.load(Ordering::Relaxed));
        shared.stop.store(true, Ordering::Relaxed);
        start_sampler(&shared);
        // The sampler exits at once; the state stays untouched.
        assert!(shared.read().snapshot.is_none());
    }

    #[test]
    fn live_state_starts_without_sessions_or_history() {
        let live = ResourcesLive::default();
        assert!(live.sessions.is_empty());
        assert!(live.audit.is_empty());
        assert!(live.interrupted.is_none());
    }

    #[test]
    fn a_reload_request_is_consumed_once() {
        let shared = ResourcesShared::new();
        assert!(!shared.reload.swap(false, Ordering::Relaxed));
        shared.request_reload();
        assert!(shared.reload.swap(false, Ordering::Relaxed));
        assert!(!shared.reload.swap(false, Ordering::Relaxed));
    }

    #[test]
    fn pending_banner_reports_stored_sessions_and_stays_quiet_when_none() {
        use crate::domain::session::{BALANCED_GUID, SCHEMA_VERSION};
        assert_eq!(pending_banner(&[]), None);
        let manifest = SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: String::from("20261210-101403-bbbb"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-10T10:14:03-03:00"),
            expires_at: None,
            changes: vec![crate::engine::session::power_change(
                BALANCED_GUID,
                "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
            )],
        };
        let banner = pending_banner(&[manifest]).unwrap();
        assert!(
            banner.starts_with("Sesión interrumpida: queda 1 cambio"),
            "{banner}"
        );
        assert!(banner.contains("Nada se restauró solo"), "{banner}");
    }

    #[test]
    fn a_summary_keeps_the_session_identity_and_its_changes() {
        use crate::domain::session::{
            OnAppExit, ProcessAdjust, SessionChange, ThrottlingState, SCHEMA_VERSION,
        };
        let adjust = ProcessAdjust {
            pid: 4120,
            name: String::from("slack.exe"),
            exe: String::from(r"C:\Program Files\slack.exe"),
            start_time: 134_409_475_230_000_000,
            previous_priority: 32,
            applied_priority: 32,
            previous_throttling: ThrottlingState {
                control: 0,
                state: 0,
            },
            applied_throttling: ThrottlingState {
                control: 1,
                state: 1,
            },
            on_app_exit: OnAppExit::ExpiresWithProcess,
        };
        let manifest = SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: String::from("20261210-101403-aaaa"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-10T10:14:03-03:00"),
            expires_at: None,
            changes: vec![SessionChange::EfficiencyMode(adjust)],
        };
        let summary = SessionSummary::from_manifest(&manifest);
        assert_eq!(summary.session_id, "20261210-101403-aaaa");
        assert_eq!(summary.started_at, "2026-12-10T10:14:03-03:00");
        assert_eq!(summary.changes.len(), 1);
        assert_eq!(summary.changes[0].pid, Some(4120));
        assert_eq!(summary.changes[0].name, "slack.exe");
        assert_eq!(summary.changes[0].kind, "efficiency_mode");
    }
}
