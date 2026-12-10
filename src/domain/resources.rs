//! Resource snapshots, memory pressure index and process groups.
//!
//! Pure data and math taken from the plan sections 5.1–5.3 and 8.3: no I/O,
//! no clock, no FFI. The index (IPM) replaces the "free RAM percent" idea by
//! combining commit, availability and measured paging, with an explicit
//! degradation path when paging counters are missing.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::domain::assessment::Confidence;

/// Memory numbers of one sample. `None` fields mean "the counter is not
/// available": the consumer decides how to degrade, never guesses.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MemoryFacts {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub commit_bytes: Option<u64>,
    pub commit_limit_bytes: Option<u64>,
    pub standby_bytes: Option<u64>,
    /// Hard page faults served by disk reads (Page Reads/sec).
    pub pages_per_sec: Option<f64>,
    /// Average disk read latency in milliseconds (Avg. Disk sec/Read).
    pub read_latency_ms: Option<f64>,
}

impl MemoryFacts {
    /// Memory shown as in use, consistent with the void-state texts.
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    pub fn available_gb(&self) -> f64 {
        self.available_bytes as f64 / (1u64 << 30) as f64
    }
}

/// CPU numbers of one sample, normalized to the whole system.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CpuFacts {
    /// Global usage where every logical core is 1/100th of the total.
    pub global_percent: f32,
    /// Threads of the process running in the foreground, when known.
    pub foreground_cpu_percent: Option<f32>,
    pub logical_cores: u32,
}

/// Sort key of the `resources processes` view (plan section 7.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSort {
    /// Working set, descending (default).
    Memory,
    /// CPU share, descending.
    Cpu,
}

/// One process observation. Identity rules come later (`start_time` is
/// already here so actions can never work with names alone).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProcessFacts {
    pub pid: u32,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub working_set: u64,
    pub private_bytes: Option<u64>,
    /// Share of the whole system (all cores = 100 %).
    pub cpu_percent: f32,
    /// Unix epoch seconds, 0 when unknown.
    pub start_time: u64,
    pub session_id: Option<u32>,
    pub has_window: bool,
    pub is_foreground: bool,
    pub critical: bool,
    pub access_denied: bool,
}

/// The three memory-pressure components before the index formula.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PressureInput {
    /// `commit_bytes / commit_limit_bytes`, when the limit is known.
    pub commit_ratio: Option<f64>,
    /// `available_bytes / total_bytes`.
    pub avail_ratio: f64,
    pub avail_gb: f64,
    /// 30 s average of Page Reads/sec.
    pub reads_per_sec: Option<f64>,
    /// 30 s average of read latency in ms.
    pub read_latency_ms: Option<f64>,
}

/// How much each component pushes the index, for tests and tooltips.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct PressureParts {
    pub commit_util: f32,
    pub avail_util: f32,
    pub paging_util: Option<f32>,
}

/// The displayed pressure: score, level and how much to trust it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Pressure {
    pub score: u8,
    pub level: PressureLevel,
    pub confidence: Confidence,
    pub commit_util: f32,
    pub avail_util: f32,
    pub paging_util: Option<f32>,
    /// True when paging counters are missing: commit and availability only,
    /// capped at `Alta`.
    pub estimated: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PressureLevel {
    /// Spanish label lives in `presentation`; the code stays English.
    Relaxed,
    Watch,
    High,
    Critical,
}

impl PressureLevel {
    pub fn from_score(score: u8) -> PressureLevel {
        match score {
            0..=30 => PressureLevel::Relaxed,
            31..=55 => PressureLevel::Watch,
            56..=80 => PressureLevel::High,
            _ => PressureLevel::Critical,
        }
    }

    /// Max level shown when paging evidence is missing: `Critical`
    /// requires measured paging.
    pub fn without_paging_cap() -> PressureLevel {
        PressureLevel::High
    }
}

fn clamp01(value: f64) -> f64 {
    value.clamp(0.0, 1.0)
}

/// Component urgencies of the plan formula (section 5.2).
pub fn pressure_parts(input: &PressureInput) -> PressureParts {
    let commit_util = match input.commit_ratio {
        Some(ratio) => clamp01((ratio - 0.60) / 0.35),
        None => 0.0,
    };
    let u_pct = clamp01((0.25 - input.avail_ratio) / 0.20);
    // Absolute floor: 5 % of 64 GB is not the same situation as 5 % of 8 GB.
    let u_abs = clamp01((2.0 - input.avail_gb) / 1.5);
    let avail_util = clamp01(u_pct.min(u_abs)) as f32;
    let paging_util = input
        .reads_per_sec
        .zip(input.read_latency_ms)
        .map(|(reads, latency)| {
            // No slow reads, no paging term: it must be a product.
            let u_read = clamp01((reads - 5.0) / 45.0);
            let u_lat = clamp01((latency_ms_to_f64(latency) - 5.0) / 15.0);
            (u_read * u_lat) as f32
        });
    PressureParts {
        commit_util: commit_util as f32,
        avail_util,
        paging_util,
    }
}

fn latency_ms_to_f64(value: f64) -> f64 {
    value.max(0.0)
}

/// Instantaneous IPM from one sample. `None` when the commit limit is
/// unknown and no backup can rebuild it.
pub fn pressure_from_input(input: &PressureInput) -> Option<Pressure> {
    let parts = pressure_parts(input);
    let (score, estimated) = match parts.paging_util {
        Some(paging) => {
            let score = 100.0
                * (0.40 * parts.commit_util as f64
                    + 0.30 * parts.avail_util as f64
                    + 0.30 * paging as f64);
            (score, false)
        }
        None => {
            // Plan fallback: 0.40+0.30 redistributed over commit and avail.
            let score = 100.0 * (0.57 * parts.commit_util as f64 + 0.43 * parts.avail_util as f64);
            (score, true)
        }
    };
    let score = score.round().clamp(0.0, 255.0) as u8;
    let mut level = PressureLevel::from_score(score);
    let mut confidence = if estimated {
        Confidence::Medium
    } else {
        Confidence::High
    };
    if estimated && level > PressureLevel::without_paging_cap() {
        level = PressureLevel::without_paging_cap();
        confidence = Confidence::Low;
    }
    Some(Pressure {
        score,
        level,
        confidence,
        commit_util: parts.commit_util,
        avail_util: parts.avail_util,
        paging_util: parts.paging_util,
        estimated,
    })
}

/// Snapshot of one sampling tick: memory, CPU and the process table that the
/// top of the UI needs. Processes outside the top are filtered upstream.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    /// Sampling tick in milliseconds since the monitoring start.
    pub tick_ms: u64,
    pub memory: Option<MemoryFacts>,
    pub cpu: Option<CpuFacts>,
    pub processes: Vec<ProcessFacts>,
}

/// Level smoothing rules of section 5.2: five samples before showing
/// anything, and a level change needs five points of difference sustained
/// for three consecutive samples.
#[derive(Debug, Default)]
pub struct PressureTracker {
    samples: u32,
    shown: Option<Pressure>,
    candidate: Option<Pressure>,
    candidate_run: u32,
}

impl PressureTracker {
    /// Feeds one instantaneous pressure and returns the level to display.
    ///
    /// The paging input is the 30 s average; the tracker only owns the
    /// hysteresis of the level, not of the counters.
    pub fn push(&mut self, pressure: Option<Pressure>) -> Option<Pressure> {
        let Some(pressure) = pressure else {
            return self.shown;
        };
        self.samples += 1;
        if self.samples < 5 {
            return None; // "Midiendo…"
        }
        let Some(shown) = self.shown else {
            self.shown = Some(pressure);
            return self.shown;
        };
        if pressure.score.abs_diff(shown.score) > 5 {
            if self.candidate.map(|c| c.score) == Some(pressure.score) {
                self.candidate_run += 1;
            } else {
                self.candidate = Some(pressure);
                self.candidate_run = 1;
            }
            if self.candidate_run >= 3 {
                self.shown = Some(pressure);
                self.candidate = None;
                self.candidate_run = 0;
            }
        } else {
            self.candidate = None;
            self.candidate_run = 0;
        }
        self.shown
    }

    /// True while the UI must show "Midiendo…".
    pub fn warming_up(&self) -> bool {
        self.samples < 5
    }
}

/// A process group: same normalized executable, summed memory and CPU.
/// The status of the group (used / visible / background) is decided later by
/// the advice engine; here it is only aggregation.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProcessGroup {
    pub name: String,
    pub exe: Option<PathBuf>,
    pub processes: u32,
    pub working_set: u64,
    pub private_bytes: Option<u64>,
    pub cpu_percent: f32,
    /// True when at least one process owns a window.
    pub has_window: bool,
    /// True when every member is marked critical (read-only forever).
    pub all_critical: bool,
}

/// The grouping key of one process: exe file stem, or the bare name when
/// the path is unknown. Shared by grouping, selection and trends.
pub fn group_key(process: &ProcessFacts) -> String {
    process
        .exe
        .as_ref()
        .and_then(|p| {
            p.file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| process.name.clone())
}

/// Aggregates processes per executable path (or name when there is no path).
pub fn group_processes(processes: &[ProcessFacts]) -> Vec<ProcessGroup> {
    use std::collections::BTreeMap;

    let mut by_key: BTreeMap<(String, Option<PathBuf>), ProcessGroup> = BTreeMap::new();
    for process in processes {
        let exe = process.exe.clone();
        let name = exe
            .as_ref()
            .and_then(|p| {
                p.file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| process.name.clone());
        let key = (name.clone(), exe.clone());
        let group = by_key.entry(key).or_insert_with(|| ProcessGroup {
            name,
            exe,
            processes: 0,
            working_set: 0,
            private_bytes: Some(0),
            cpu_percent: 0.0,
            has_window: false,
            all_critical: true,
        });
        group.processes += 1;
        group.working_set += process.working_set;
        group.private_bytes = match (group.private_bytes, process.private_bytes) {
            (Some(a), Some(b)) => Some(a + b),
            _ => None,
        };
        group.cpu_percent += process.cpu_percent;
        group.has_window = group.has_window || process.has_window;
        group.all_critical = group.all_critical && process.critical;
    }
    by_key.into_values().collect()
}

/// Closed catalog of recommendation codes (plan section 5.6). Unknown codes
/// from future versions deserialize as `Unknown` instead of failing.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum InsightCode {
    PressureCommit,
    PressurePaging,
    WslIdle,
    DockerIdle,
    BrowserBackground,
    ElectronIdle,
    DevServerIdle,
    PossibleLeak,
    ExplorerBloat,
    BackgroundCpuHog,
    ForegroundStarved,
    WindowsScan,
    IndexerBusy,
    StartupHeavy,
    SessionPending,
    SamplingDenied,
    AllClear,
    #[serde(other)]
    Unknown,
}

/// What the UI may offer against an insight (plan section 5.6).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Inspect,
    StopWsl,
    StopDocker,
    CloseApp,
    StopProcess,
    EfficiencyMode,
    LowPriority,
    RestartExplorer,
    RestoreSession,
}

/// Risk classes of section 6.1: `a1` reversible in session, `a2` restart of
/// a service, `a3` window with unsaved work.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ActionRisk {
    #[serde(rename = "a1")]
    A1,
    #[serde(rename = "a2")]
    A2,
    #[serde(rename = "a3")]
    A3,
}

/// The one action a recommendation offers, with its risk class.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ActionSuggestion {
    pub kind: ActionKind,
    pub risk: ActionRisk,
}

/// One recommendation: code, confidence, Spanish title, evidence and the
/// offered action. `priority` drives the sort (benefit x confidence) and is
/// not shown to the user.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Insight {
    pub code: InsightCode,
    pub confidence: crate::domain::assessment::Confidence,
    pub title: String,
    pub evidence: serde_json::Value,
    pub action: Option<ActionSuggestion>,
    #[serde(skip)]
    pub priority: u8,
}

/// One historical entry of a process, for the trend of section 5.5.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TrendEntry {
    pub name: String,
    /// Executable path as observed (empty when unknown).
    pub exe: String,
    pub private_bytes: Option<u64>,
    pub cpu_percent: f32,
    pub is_foreground: bool,
}

/// One historical sample: the processes observed at that moment.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct TrendSample {
    /// Unix epoch seconds of the sample.
    pub epoch_secs: u64,
    pub processes: std::collections::BTreeMap<u32, TrendEntry>,
}

/// Least-squares trend of one process (plan section 5.5).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub enum TrendVerdict {
    Unknown,
    Stable,
    Rising,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Trend {
    pub verdict: TrendVerdict,
    /// Least-squares slope, MB per minute.
    pub slope_mb_per_min: f32,
    /// Total growth over the window, MB.
    pub growth_mb: f32,
    pub growth_pct: f32,
    /// Window length in minutes.
    pub window_min: u32,
}

/// External read-only context the rules may need. `None` means "unknown":
/// rules that require it stay silent instead of inventing state.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct ExternalContext {
    /// Running distros of `wsl -l --running` (None = could not check).
    pub wsl_running_distros: Option<Vec<String>>,
    /// Running containers of `docker ps` (None = Docker down or no answer).
    pub docker_running_containers: Option<Vec<String>>,
    /// True when Docker's backend answered as up.
    pub docker_up: Option<bool>,
    /// Lowercase exe names registered for automatic start (Run keys).
    #[serde(default)]
    pub startup_apps: Vec<String>,
    /// Changes of stored sessions not yet restored (0 = none).
    #[serde(default)]
    pub pending_changes: usize,
    /// `started_at` of the newest pending session, when known.
    #[serde(default)]
    pub pending_since: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(
        avail_gb: f64,
        commit_ratio: Option<f64>,
        reads: Option<f64>,
        latency: Option<f64>,
    ) -> PressureInput {
        PressureInput {
            commit_ratio,
            avail_ratio: avail_gb / 32.0,
            avail_gb,
            reads_per_sec: reads,
            read_latency_ms: latency,
        }
    }

    fn facts(avail_gb: f64, commit_gb: Option<f64>, limit_gb: Option<f64>) -> MemoryFacts {
        MemoryFacts {
            total_bytes: 32 * (1u64 << 30),
            available_bytes: (avail_gb * 1024.0 * 1024.0 * 1024.0) as u64,
            commit_bytes: commit_gb.map(|gb| (gb * 1024.0 * 1024.0 * 1024.0) as u64),
            commit_limit_bytes: limit_gb.map(|gb| (gb * 1024.0 * 1024.0 * 1024.0) as u64),
            standby_bytes: None,
            pages_per_sec: None,
            read_latency_ms: None,
        }
    }

    #[test]
    fn healthy_machine_scores_zero_and_relaxed() {
        // Commit at the 60 % knee and plenty of available memory: index 0.
        let pressure = pressure_from_input(&input(16.0, Some(0.60), Some(0.0), Some(1.0))).unwrap();
        assert_eq!(pressure.score, 0);
        assert_eq!(pressure.level, PressureLevel::Relaxed);
        assert!(!pressure.estimated);
    }

    #[test]
    fn commit_component_reaches_one_at_ninety_five_percent() {
        let parts = pressure_parts(&input(24.0, Some(0.95), None, None));
        assert!((parts.commit_util - 1.0).abs() < 1e-6);
        let parts = pressure_parts(&input(24.0, Some(0.60), None, None));
        assert!((parts.commit_util - 0.0).abs() < 1e-6);
        let parts = pressure_parts(&input(24.0, Some(0.775), None, None));
        assert!((parts.commit_util - 0.5).abs() < 1e-3);
    }

    #[test]
    fn availability_component_needs_low_percent_and_low_gb() {
        // 25 % free of 64 GB would be 16 GB: the absolute floor keeps it 0.
        let parts = pressure_parts(&input(16.0, None, None, None));
        assert_eq!(parts.avail_util, 0.0);
        // 12.5 % free of 1 GB: percent term 0.625, floor term 0.667.
        let mut small = input(1.0, None, None, None);
        small.avail_ratio = 0.125;
        let parts = pressure_parts(&small);
        assert!(parts.avail_util > 0.6 && parts.avail_util < 0.65);
    }

    #[test]
    fn paging_is_the_product_of_reads_and_latency() {
        // Slow but rare reads do not page; fast heavy reads neither.
        let parts = pressure_parts(&input(1.0, None, Some(60.0), Some(1.0)));
        assert_eq!(parts.paging_util, Some(0.0));
        let parts = pressure_parts(&input(1.0, None, Some(1.0), Some(30.0)));
        assert_eq!(parts.paging_util, Some(0.0));
        // 30 reads/s at 12 ms: mid range in both terms.
        let parts = pressure_parts(&input(1.0, None, Some(30.0), Some(12.0)));
        let paging = parts.paging_util.unwrap();
        assert!(paging > 0.15 && paging < 0.3, "paging={paging}");
    }

    #[test]
    fn missing_paging_falls_back_and_caps_at_high() {
        let pressure = pressure_from_input(&input(0.4, Some(0.98), None, None)).unwrap();
        assert!(pressure.estimated);
        assert_eq!(pressure.confidence, Confidence::Low);
        assert_eq!(pressure.level, PressureLevel::High);
        assert!(pressure.score >= 81, "score={}", pressure.score);
    }

    #[test]
    fn high_pressure_with_paging_evidence_can_be_critical() {
        let pressure =
            pressure_from_input(&input(0.3, Some(0.98), Some(50.0), Some(20.0))).unwrap();
        assert!(!pressure.estimated);
        assert_eq!(pressure.level, PressureLevel::Critical);
        assert_eq!(pressure.confidence, Confidence::High);
    }

    #[test]
    fn tracker_hides_the_level_for_five_samples() {
        let mut tracker = PressureTracker::default();
        let pressure = pressure_from_input(&input(16.0, Some(0.60), Some(0.0), Some(1.0))).unwrap();
        for _ in 0..4 {
            assert!(tracker.push(Some(pressure)).is_none());
        }
        assert!(tracker.warming_up());
        assert!(tracker.push(Some(pressure)).is_some());
        assert!(!tracker.warming_up());
    }

    #[test]
    fn tracker_changes_only_after_three_sustained_samples() {
        let mut tracker = PressureTracker::default();
        let calm = pressure_from_input(&input(16.0, Some(0.61), Some(0.0), Some(1.0))).unwrap();
        let stormy = pressure_from_input(&input(0.5, Some(0.97), Some(50.0), Some(20.0))).unwrap();
        for _ in 0..5 {
            tracker.push(Some(calm));
        }
        // Two spikes: not enough to move the level.
        assert_eq!(
            tracker.push(Some(stormy)).unwrap().level,
            PressureLevel::Relaxed
        );
        assert_eq!(
            tracker.push(Some(stormy)).unwrap().level,
            PressureLevel::Relaxed
        );
        // Third consecutive spike: the level moves now.
        assert_eq!(
            tracker.push(Some(stormy)).unwrap().level,
            PressureLevel::Critical
        );
        // Noise in between resets the candidate run.
        let mut tracker = PressureTracker::default();
        for _ in 0..5 {
            tracker.push(Some(calm));
        }
        tracker.push(Some(stormy));
        tracker.push(Some(stormy));
        tracker.push(Some(calm));
        assert_eq!(
            tracker.push(Some(stormy)).unwrap().level,
            PressureLevel::Relaxed
        );
        tracker.push(Some(stormy));
        tracker.push(Some(stormy));
        assert_eq!(
            tracker.push(Some(stormy)).unwrap().level,
            PressureLevel::Critical
        );
    }

    #[test]
    fn memory_helpers_match_the_void_state_texts() {
        let facts = facts(3.5, Some(12.0), Some(34.0));
        assert_eq!(
            facts.used_bytes(),
            32 * (1u64 << 30) - (3.5 * 1024.0 * 1024.0 * 1024.0) as u64
        );
        assert!((facts.available_gb() - 3.5).abs() < 1e-9);
    }

    fn process(pid: u32, name: &str, exe: Option<&str>, ws: u64, window: bool) -> ProcessFacts {
        ProcessFacts {
            pid,
            name: name.to_owned(),
            exe: exe.map(PathBuf::from),
            working_set: ws,
            private_bytes: Some(ws),
            cpu_percent: 0.0,
            start_time: 1_000,
            session_id: Some(1),
            has_window: window,
            is_foreground: false,
            critical: false,
            access_denied: false,
        }
    }

    #[test]
    fn groups_sum_processes_by_executable_path() {
        let groups = group_processes(&[
            process(1, "chrome", Some(r"C:\apps\chrome.exe"), 100, true),
            process(2, "chrome", Some(r"C:\apps\chrome.exe"), 200, false),
            process(3, "chrome", None, 50, false),
            process(4, "svc", Some(r"C:\Windows\System32\svc.exe"), 10, false),
        ]);
        assert_eq!(groups.len(), 3);
        let chrome = groups.iter().find(|g| g.working_set == 300).unwrap();
        assert_eq!(chrome.processes, 2);
        assert!(chrome.has_window);
        assert_eq!(chrome.private_bytes, Some(300));
        // Without a path the name separates the group.
        assert!(groups
            .iter()
            .any(|g| g.exe.is_none() && g.working_set == 50));
    }

    #[test]
    fn json_roundtrip_keeps_unknown_codes_as_unknown_later() {
        let pressure =
            pressure_from_input(&input(0.3, Some(0.98), Some(50.0), Some(20.0))).unwrap();
        let json = serde_json::to_string(&pressure).unwrap();
        assert!(json.contains("\"level\":\"critical\""));
        let back: Pressure = serde_json::from_str(&json).unwrap();
        assert_eq!(back, pressure);
    }
}

#[cfg(test)]
mod insight_tests {
    use super::*;

    #[test]
    fn insight_code_roundtrip_keeps_snake_case() {
        let json = serde_json::to_string(&InsightCode::PressureCommit).unwrap();
        assert_eq!(json, "\"pressure_commit\"");
        let back: InsightCode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, InsightCode::PressureCommit);
    }

    #[test]
    fn unknown_codes_from_future_versions_do_not_fail() {
        let value: InsightCode = serde_json::from_str("\"something_new\"").unwrap();
        assert_eq!(value, InsightCode::Unknown);
    }

    #[test]
    fn action_risk_keeps_the_a1_a2_a3_names() {
        let json = serde_json::to_string(&ActionRisk::A2).unwrap();
        assert_eq!(json, "\"a2\"");
    }
}
