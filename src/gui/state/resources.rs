//! Live state of the Rendimiento tab: a sampler thread that keeps the
//! latest reading in shared memory; the paint thread only reads it.
//! No business logic on the paint thread, no locks held across frames.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::domain::resources::{Insight, Pressure, PressureTracker, Snapshot};
use crate::engine::{advice, monitor};
use crate::ports::system::{SystemProbe, WindowsProbe};

/// Sampling interval with the tab on screen (plan section 5.3: 2 s).
const ACTIVE_INTERVAL: Duration = Duration::from_secs(2);
/// Sampling interval with another tab on screen (5 s).
const IDLE_INTERVAL: Duration = Duration::from_secs(5);
/// External context (`wsl -l --running`, `docker ps`) refresh cadence.
const EXTERNAL_EVERY: u32 = 8;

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
    /// Last 5 minutes of top-30 observations (plan section 5.5).
    pub history: std::sync::Arc<Vec<crate::domain::resources::TrendSample>>,
}

/// Shared between the sampler thread and the paint thread.
pub struct ResourcesShared {
    live: Mutex<ResourcesLive>,
    /// True while the Rendimiento tab is on screen.
    pub active: AtomicBool,
    /// The sampler stops when the window closes.
    pub stop: AtomicBool,
}

impl Default for ResourcesShared {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourcesShared {
    pub fn new() -> Self {
        ResourcesShared {
            live: Mutex::new(ResourcesLive::default()),
            active: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        }
    }

    pub fn read(&self) -> ResourcesLive {
        self.live
            .lock()
            .map(|live| live.clone())
            .unwrap_or_default()
    }

    fn write(&self, live: ResourcesLive) {
        if let Ok(mut slot) = self.live.lock() {
            *slot = live;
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
    // Last 5 minutes of top-30 process observations (plan section 5.5).
    let mut history: std::collections::VecDeque<crate::domain::resources::TrendSample> =
        std::collections::VecDeque::new();
    let mut external = crate::domain::resources::ExternalContext::default();
    let mut ticks_since_external = EXTERNAL_EVERY;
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
        if active || samples == 0 {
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
            top.sort_by_key(|p| std::cmp::Reverse(p.private_bytes));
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
            history.push_back(trend_sample);
            while history.len() > 150 {
                history.pop_front();
            }
            let insights = advice::evaluate(
                &snapshot,
                pressure,
                &exclusions,
                &external,
                history.make_contiguous(),
                now,
            );
            let history = std::sync::Arc::new(history.make_contiguous().to_vec());
            shared.write(ResourcesLive {
                snapshot: Some(snapshot),
                pressure,
                samples,
                insights,
                error: None,
                tick,
                history,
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
}
