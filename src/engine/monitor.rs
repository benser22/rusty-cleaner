//! Snapshot math for the resources module: pressure index and top selection.
//!
//! Pure: it receives facts and returns data. No I/O, no clock, no process
//! handles (plan section 8.5).

use crate::domain::resources::{
    group_processes, pressure_from_input, Pressure, PressureInput, ProcessFacts, ProcessSort,
    Snapshot,
};

/// Instantaneous pressure of one sample. `None` when the commit limit is
/// missing, so the caller degrades instead of inventing a number.
pub fn pressure(memory: &crate::domain::resources::MemoryFacts) -> Option<Pressure> {
    let input = PressureInput {
        commit_ratio: memory
            .commit_bytes
            .zip(memory.commit_limit_bytes)
            .filter(|(_, limit)| *limit > 0)
            .map(|(commit, limit)| commit as f64 / limit as f64),
        avail_ratio: if memory.total_bytes > 0 {
            memory.available_bytes as f64 / memory.total_bytes as f64
        } else {
            0.0
        },
        avail_gb: memory.available_gb(),
        reads_per_sec: memory.pages_per_sec,
        read_latency_ms: memory.read_latency_ms,
    };
    pressure_from_input(&input)
}

/// Top `limit` process groups by working set, descending.
pub fn top_groups(
    processes: &[ProcessFacts],
    limit: usize,
) -> Vec<crate::domain::resources::ProcessGroup> {
    let mut groups = group_processes(processes);
    groups.sort_by(|a, b| {
        b.working_set
            .cmp(&a.working_set)
            .then_with(|| a.name.cmp(&b.name))
    });
    groups.truncate(limit);
    groups
}

/// The `resources processes` list: sorted, limited and read-only. Ties fall
/// back to the process id so the order is stable across refreshes.
pub fn sorted_processes(
    processes: &[ProcessFacts],
    sort: crate::domain::resources::ProcessSort,
    limit: usize,
) -> Vec<ProcessFacts> {
    let mut rows: Vec<ProcessFacts> = processes.to_vec();
    match sort {
        ProcessSort::Memory => rows.sort_by(|a, b| {
            b.working_set
                .cmp(&a.working_set)
                .then_with(|| a.pid.cmp(&b.pid))
        }),
        ProcessSort::Cpu => rows.sort_by(|a, b| {
            b.cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.pid.cmp(&b.pid))
        }),
    }
    rows.truncate(limit);
    rows
}

/// Least-squares trend of one process over the history (plan section 5.5).
/// With fewer than two points or a window under 10 minutes the verdict is
/// `Unknown`: no leak claim without enough observation.
pub fn trend(
    history: &[crate::domain::resources::TrendSample],
    pid: u32,
) -> crate::domain::resources::Trend {
    use crate::domain::resources::{Trend, TrendVerdict};
    let unknown = Trend {
        verdict: TrendVerdict::Unknown,
        slope_mb_per_min: 0.0,
        growth_mb: 0.0,
        growth_pct: 0.0,
        window_min: 0,
    };
    let mut points: Vec<(f64, f64)> = history
        .iter()
        .filter_map(|sample| {
            sample
                .processes
                .get(&pid)
                .and_then(|entry| entry.private_bytes)
                .map(|private| (sample.epoch_secs as f64, private as f64))
        })
        .collect();
    if points.len() < 2 {
        return unknown;
    }
    points.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let window = points.last().unwrap().0 - points.first().unwrap().0;
    if window < 600.0 {
        return unknown;
    }
    let n = points.len() as f64;
    let mean_t = points.iter().map(|(t, _)| t).sum::<f64>() / n;
    let mean_b = points.iter().map(|(_, b)| b).sum::<f64>() / n;
    let mut cov = 0.0;
    let mut var_t = 0.0;
    for (t, b) in &points {
        cov += (t - mean_t) * (b - mean_b);
        var_t += (t - mean_t) * (t - mean_t);
    }
    if var_t <= 0.0 {
        return unknown;
    }
    let slope_bytes_per_sec = cov / var_t;
    let growth_bytes = points.last().unwrap().1 - points.first().unwrap().1;
    let first = points.first().unwrap().1.max(1.0);
    let (slope_mb_per_min, growth_mb, growth_pct) = (
        (slope_bytes_per_sec * 60.0 / (1u64 << 20) as f64) as f32,
        (growth_bytes / (1u64 << 20) as f64) as f32,
        (growth_bytes / first * 100.0) as f32,
    );
    Trend {
        verdict: if slope_mb_per_min > 0.5 && growth_mb > 0.0 {
            TrendVerdict::Rising
        } else {
            TrendVerdict::Stable
        },
        slope_mb_per_min,
        growth_mb,
        growth_pct,
        window_min: (window / 60.0) as u32,
    }
}

/// Trend of a whole group: the private bytes of every member are summed
/// per sample, then the same least squares applies (plan section 5.5).
pub fn group_trend(
    history: &[crate::domain::resources::TrendSample],
    group_key: &str,
) -> crate::domain::resources::Trend {
    use crate::domain::resources::TrendVerdict;
    let unknown = crate::domain::resources::Trend {
        verdict: TrendVerdict::Unknown,
        slope_mb_per_min: 0.0,
        growth_mb: 0.0,
        growth_pct: 0.0,
        window_min: 0,
    };
    let mut points: Vec<(f64, f64)> = history
        .iter()
        .map(|sample| {
            let total: f64 = sample
                .processes
                .values()
                .filter(|entry| {
                    let key = std::path::Path::new(&entry.exe)
                        .file_stem()
                        .map(|stem| stem.to_string_lossy().into_owned())
                        .unwrap_or_else(|| entry.name.clone());
                    key.eq_ignore_ascii_case(group_key)
                })
                .filter_map(|entry| entry.private_bytes)
                .map(|bytes| bytes as f64)
                .sum();
            (sample.epoch_secs as f64, total)
        })
        .collect();
    if points.len() < 2 {
        return unknown;
    }
    points.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let window = points.last().unwrap().0 - points.first().unwrap().0;
    if window < 600.0 {
        return unknown;
    }
    let n = points.len() as f64;
    let mean_t = points.iter().map(|(t, _)| t).sum::<f64>() / n;
    let mean_b = points.iter().map(|(_, b)| b).sum::<f64>() / n;
    let mut cov = 0.0;
    let mut var_t = 0.0;
    for (t, b) in &points {
        cov += (t - mean_t) * (b - mean_b);
        var_t += (t - mean_t) * (t - mean_t);
    }
    if var_t <= 0.0 {
        return unknown;
    }
    let slope_bytes_per_sec = cov / var_t;
    let growth_bytes = points.last().unwrap().1 - points.first().unwrap().1;
    let first = points.first().unwrap().1.max(1.0);
    crate::domain::resources::Trend {
        verdict: if slope_bytes_per_sec * 60.0 / (1u64 << 20) as f64 > 0.5 && growth_bytes > 0.0 {
            TrendVerdict::Rising
        } else {
            TrendVerdict::Stable
        },
        slope_mb_per_min: (slope_bytes_per_sec * 60.0 / (1u64 << 20) as f64) as f32,
        growth_mb: (growth_bytes / (1u64 << 20) as f64) as f32,
        growth_pct: (growth_bytes / first * 100.0) as f32,
        window_min: (window / 60.0) as u32,
    }
}

/// Builds a snapshot from already sampled facts (tick set by the caller).
pub fn snapshot(
    tick_ms: u64,
    memory: Option<crate::domain::resources::MemoryFacts>,
    cpu: Option<crate::domain::resources::CpuFacts>,
    processes: Vec<ProcessFacts>,
) -> Snapshot {
    Snapshot {
        tick_ms,
        memory,
        cpu,
        processes,
    }
}

#[cfg(test)]
mod tests {
    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    use super::*;
    use crate::domain::resources::{MemoryFacts, PressureLevel};

    fn facts(total_gb: f64, avail_gb: f64, commit_gb: f64, limit_gb: f64) -> MemoryFacts {
        MemoryFacts {
            total_bytes: (total_gb * (1u64 << 30) as f64) as u64,
            available_bytes: (avail_gb * (1u64 << 30) as f64) as u64,
            commit_bytes: Some((commit_gb * (1u64 << 30) as f64) as u64),
            commit_limit_bytes: Some((limit_gb * (1u64 << 30) as f64) as u64),
            standby_bytes: None,
            pages_per_sec: None,
            read_latency_ms: None,
        }
    }

    #[test]
    fn pressure_of_a_healthy_sample_is_zero() {
        let mut sample = facts(32.0, 16.0, 19.5, 40.0);
        sample.pages_per_sec = Some(0.0);
        sample.read_latency_ms = Some(1.0);
        let pressure = pressure(&sample).unwrap();
        assert_eq!(pressure.score, 0);
        assert!(!pressure.estimated);
    }

    #[test]
    fn pressure_without_paging_counters_is_estimated() {
        let pressure = pressure(&facts(32.0, 16.0, 19.5, 40.0)).unwrap();
        assert!(pressure.estimated);
        assert_eq!(pressure.level, PressureLevel::Relaxed);
    }

    #[test]
    fn zero_total_memory_degrades_to_zero_ratio_not_panic() {
        let mut broken = facts(0.0, 0.0, 1.0, 2.0);
        broken.total_bytes = 0;
        let pressure = pressure(&broken).unwrap();
        // The absolute floor still applies through avail_gb = 0.
        assert!(pressure.score >= 43, "score={}", pressure.score);
        assert!(pressure.estimated);
    }

    #[test]
    fn sorted_processes_by_memory_desc_and_stable_ties() {
        let process = |pid: u32, name: &str, ws: u64, cpu: f32| ProcessFacts {
            pid,
            name: name.into(),
            exe: None,
            working_set: ws,
            private_bytes: Some(ws),
            cpu_percent: cpu,
            start_time: 0,
            session_id: None,
            has_window: false,
            is_foreground: false,
            critical: false,
            access_denied: false,
        };
        let processes = vec![
            process(1, "a", 100, 1.0),
            process(2, "b", 900, 0.5),
            process(3, "c", 500, 3.0),
            process(4, "d", 900, 0.0),
        ];
        let by_memory = sorted_processes(&processes, ProcessSort::Memory, 10);
        let pids: Vec<u32> = by_memory.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![2, 4, 3, 1]);
        let by_cpu = sorted_processes(&processes, ProcessSort::Cpu, 10);
        let pids: Vec<u32> = by_cpu.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![3, 1, 2, 4]);
        let limited = sorted_processes(&processes, ProcessSort::Memory, 2);
        assert_eq!(limited.len(), 2);
    }

    #[test]
    fn group_trend_sums_the_members_per_sample() {
        use crate::domain::resources::{TrendEntry, TrendSample};
        let mut history = Vec::new();
        for step in 0..20 {
            let mut sample = TrendSample {
                epoch_secs: now() - 1200 + step * 60,
                processes: std::collections::BTreeMap::new(),
            };
            sample.processes.insert(
                1,
                TrendEntry {
                    name: String::from("grower.exe"),
                    exe: String::from(r"C:\apps\grower.exe"),
                    private_bytes: Some(50 << 20),
                    cpu_percent: 1.0,
                    is_foreground: false,
                },
            );
            sample.processes.insert(
                2,
                TrendEntry {
                    name: String::from("grower.exe"),
                    exe: String::from(r"C:\apps\grower.exe"),
                    private_bytes: Some((50 + step * 10) << 20),
                    cpu_percent: 1.0,
                    is_foreground: false,
                },
            );
            history.push(sample);
        }
        let trend = group_trend(&history, "grower");
        assert_eq!(
            trend.verdict,
            crate::domain::resources::TrendVerdict::Rising
        );
        assert!(trend.growth_mb >= 170.0);
        assert_eq!(trend.window_min, 19);
    }

    #[test]
    fn top_groups_orders_by_working_set_and_limits() {
        let process = |pid: u32, name: &str, ws: u64| ProcessFacts {
            pid,
            name: name.into(),
            exe: None,
            working_set: ws,
            private_bytes: Some(ws),
            cpu_percent: 0.0,
            start_time: 0,
            session_id: None,
            has_window: false,
            is_foreground: false,
            critical: false,
            access_denied: false,
        };
        let processes = vec![
            process(1, "a", 100),
            process(2, "b", 900),
            process(3, "c", 500),
        ];
        let top = top_groups(&processes, 2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].name, "b");
        assert_eq!(top[1].name, "c");
    }
}
