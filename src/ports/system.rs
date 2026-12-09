//! System reading port: memory, CPU and processes.
//!
//! The engine consumes the `SystemProbe` trait; the Windows adapter is the
//! only place that touches `sysinfo`, PSAPI or external commands. Read-only:
//! every function here only observes, it never changes state.
//!
//! The crate denies `unsafe` code as a rule. The scoped exception covers the
//! `GetPerformanceInfo` call for the commit counters, which `sysinfo` does
//! not expose (plan section 5.1, ADR-003).
#![allow(unsafe_code)]

use std::os::windows::process::CommandExt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sysinfo::System;

use crate::domain::resources::{CpuFacts, MemoryFacts, ProcessFacts};

/// Reading failures the UI can explain in one sentence.
#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    /// The source of the data is not available right now (PDH down, WMI off).
    #[error("la fuente de datos no está disponible")]
    Unavailable,
    /// Access denied: the UI degrades, it never panics.
    #[error("acceso denegado al leer el sistema")]
    Denied,
    /// Unexpected API failure with its Windows code for the local log.
    #[error("fallo de la API de Windows en {context}: código {code}")]
    Api { code: i32, context: &'static str },
}

/// The active Windows power plan (read via `powercfg`, under demand).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PowerPlan {
    pub guid: String,
    pub name: String,
}

/// Reading port of the plan section 8.4.
pub trait SystemProbe {
    fn memory(&mut self) -> Result<MemoryFacts, SystemError>;
    fn cpu(&mut self) -> Result<CpuFacts, SystemError>;
    fn processes(&mut self) -> Result<Vec<ProcessFacts>, SystemError>;
    fn active_power_plan(&self) -> Result<PowerPlan, SystemError>;
}

/// Windows adapter. One instance per sampler thread; it keeps the `sysinfo`
/// state so CPU deltas and process start times stay consistent.
pub struct WindowsProbe {
    system: System,
}

impl WindowsProbe {
    pub fn new() -> Result<Self, SystemError> {
        let system = System::new().map_err(|_| SystemError::Unavailable)?;
        Ok(WindowsProbe { system })
    }
}

impl SystemProbe for WindowsProbe {
    fn memory(&mut self) -> Result<MemoryFacts, SystemError> {
        self.system.refresh_memory();
        let (commit, limit) = commit_counters();
        let total = self.system.total_memory();
        let available = self.system.available_memory();
        if total == 0 {
            return Err(SystemError::Unavailable);
        }
        Ok(MemoryFacts {
            total_bytes: total,
            available_bytes: available,
            commit_bytes: commit,
            commit_limit_bytes: limit,
            standby_bytes: None,
            pages_per_sec: None,
            read_latency_ms: None,
        })
    }

    fn cpu(&mut self) -> Result<CpuFacts, SystemError> {
        // sysinfo computes usage between refreshes: a first refresh starts
        // the measurement window, so a single call returns a real delta even
        // on a brand new instance.
        self.system.refresh_cpu_usage();
        Ok(CpuFacts {
            global_percent: self.system.global_cpu_usage(),
            foreground_cpu_percent: None,
            logical_cores: self.system.cpus().len().max(1) as u32,
        })
    }

    fn processes(&mut self) -> Result<Vec<ProcessFacts>, SystemError> {
        self.system
            .refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut facts = Vec::new();
        for (pid, process) in self.system.processes() {
            let name = process.name().to_string_lossy().into_owned();
            if name.is_empty() {
                continue;
            }
            facts.push(ProcessFacts {
                pid: pid.as_u32(),
                name,
                exe: process.exe().map(PathBuf::from),
                working_set: process.memory(),
                // `virtual_memory` is the commit charge, close enough for the
                // tree view until the dedicated `PrivateUsage` read lands.
                private_bytes: Some(process.virtual_memory()),
                cpu_percent: process.cpu_usage(),
                start_time: process.start_time(),
                session_id: None,
                has_window: false,
                is_foreground: false,
                critical: false,
                access_denied: false,
            });
        }
        Ok(facts)
    }

    fn active_power_plan(&self) -> Result<PowerPlan, SystemError> {
        let output = std::process::Command::new("powercfg")
            .arg("/getactivescheme")
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .output()
            .map_err(|_| SystemError::Unavailable)?;
        if !output.status.success() {
            return Err(SystemError::Unavailable);
        }
        let text = String::from_utf8_lossy(&output.stdout);
        parse_power_plan(&text).ok_or(SystemError::Unavailable)
    }
}

fn parse_power_plan(text: &str) -> Option<PowerPlan> {
    // Expected shape (localized label before the colon):
    // "GUID de esquema de energía: 381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado)"
    let guid_start = text.find(':')? + 1;
    let rest = &text[guid_start..];
    let guid: String = rest
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| !c.is_whitespace())
        .collect();
    if guid.len() != 36 {
        return None;
    }
    let name_start = rest.find('(')?;
    let name = rest[name_start + 1..]
        .trim_end_matches([')', '\r', '\n', ' '])
        .to_owned();
    Some(PowerPlan { guid, name })
}

#[cfg(windows)]
fn commit_counters() -> (Option<u64>, Option<u64>) {
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};

    unsafe {
        let mut info = PERFORMANCE_INFORMATION {
            cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
            ..Default::default()
        };
        if GetPerformanceInfo(&mut info, info.cb).is_err() {
            return (None, None);
        }
        let page = info.PageSize as u64;
        (
            Some(info.CommitTotal as u64 * page),
            Some(info.CommitLimit as u64 * page),
        )
    }
}

#[cfg(not(windows))]
fn commit_counters() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_localized_power_plan_line() {
        let plan = parse_power_plan(
            "GUID de esquema de energía: 381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado)",
        )
        .unwrap();
        assert_eq!(plan.guid, "381b4222-f694-41f0-9685-ff5bb260df2e");
        assert_eq!(plan.name, "Equilibrado");
    }

    #[test]
    fn rejects_lines_without_a_guid() {
        assert!(parse_power_plan("no guid here").is_none());
        assert!(parse_power_plan("").is_none());
    }

    /// Integration: the real Windows adapter reads sane numbers.
    #[cfg(windows)]
    #[test]
    fn windows_probe_reads_sane_memory_and_processes() {
        let mut probe = WindowsProbe::new().unwrap();
        let memory = probe.memory().unwrap();
        assert!(memory.total_bytes > 0);
        assert!(memory.available_bytes <= memory.total_bytes);
        let (commit, limit) = (
            memory.commit_bytes.unwrap(),
            memory.commit_limit_bytes.unwrap(),
        );
        assert!(commit > 0 && limit >= commit);

        let processes = probe.processes().unwrap();
        assert!(!processes.is_empty());
        assert!(processes.iter().any(|p| p.working_set > 0));

        let cpu = probe.cpu().unwrap();
        assert!(cpu.global_percent >= 0.0 && cpu.global_percent <= 100.0);
        assert!(cpu.logical_cores >= 1);
    }
}
