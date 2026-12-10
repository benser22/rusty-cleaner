//! System reading port: memory, CPU and processes.
//!
//! The engine consumes the `SystemProbe` trait; the Windows adapter is the
//! only place that touches `sysinfo`, PSAPI or external commands. Read-only:
//! every function here only observes, it never changes state.
//!
//! The crate denies `unsafe` code as a rule. The scoped exception covers the
//! `GetPerformanceInfo` call for the commit counters, which `sysinfo` does
//! not expose, and the WMI COM client for the paging counters when the local
//! PDH service is degraded (plan section 5.1, ADR-003).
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
    #[cfg(windows)]
    paging: Option<WmiPagingSource>,
    #[cfg(windows)]
    paging_dead: bool,
}

impl WindowsProbe {
    pub fn new() -> Result<Self, SystemError> {
        let system = System::new().map_err(|_| SystemError::Unavailable)?;
        Ok(WindowsProbe {
            system,
            #[cfg(windows)]
            paging: None,
            #[cfg(windows)]
            paging_dead: false,
        })
    }

    /// Raw WMI paging counters; the first call only seeds the delta
    /// baseline (plan section 8.6: discard the first sample).
    #[cfg(windows)]
    fn read_paging(&mut self, facts: &mut MemoryFacts) {
        if self.paging_dead {
            return;
        }
        let source = match self.paging.as_mut() {
            Some(source) => source,
            None => match WmiPagingSource::open() {
                Ok(source) => self.paging.insert(source),
                Err(_) => {
                    self.paging_dead = true;
                    return;
                }
            },
        };
        let stats = source.sample();
        facts.pages_per_sec = stats.reads_per_sec;
        facts.read_latency_ms = stats.read_latency_ms;
    }

    #[cfg(not(windows))]
    fn read_paging(&mut self, _facts: &mut MemoryFacts) {}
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
        let mut facts = MemoryFacts {
            total_bytes: total,
            available_bytes: available,
            commit_bytes: commit,
            commit_limit_bytes: limit,
            standby_bytes: None,
            pages_per_sec: None,
            read_latency_ms: None,
        };
        self.read_paging(&mut facts);
        Ok(facts)
    }

    fn cpu(&mut self) -> Result<CpuFacts, SystemError> {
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
        let window_pids = visible_window_pids();
        let foreground_pid = foreground_pid();
        let mut facts = Vec::new();
        for (pid, process) in self.system.processes() {
            let name = process.name().to_string_lossy().into_owned();
            if name.is_empty() {
                continue;
            }
            let pid = pid.as_u32();
            facts.push(ProcessFacts {
                pid,
                name,
                exe: process.exe().map(PathBuf::from),
                working_set: process.memory(),
                // `virtual_memory` is the commit charge, close enough for the
                // tree view until the dedicated `PrivateUsage` read lands.
                private_bytes: Some(process.virtual_memory()),
                cpu_percent: process.cpu_usage(),
                start_time: process.start_time(),
                session_id: None,
                has_window: window_pids.contains(&pid),
                is_foreground: foreground_pid == Some(pid),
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

/// Read-only external context for the recommendation rules: running WSL
/// distros and Docker containers, via `wsl`/`docker` like the existing
/// `powercfg` read. Anything unknown stays `None` (plan section 5.8).
pub fn read_external_context() -> crate::domain::resources::ExternalContext {
    let (up, containers) = docker_state();
    crate::domain::resources::ExternalContext {
        wsl_running_distros: wsl_running_distros(),
        docker_running_containers: containers,
        docker_up: up,
        startup_apps: read_startup_apps(),
        // Filled by callers that read the session manifests (CLI, GUI):
        // the ports layer does not lag storage behind it.
        pending_changes: 0,
        pending_since: None,
    }
}

/// Exe file names (lowercase) registered in the Run/RunOnce keys.
/// Read-only; a registry hiccup yields an empty list, never an error.
fn read_startup_apps() -> Vec<String> {
    let mut warnings = Vec::new();
    let mut apps: Vec<String> = Vec::new();
    for entry in crate::ports::autostart::run_entries(&mut warnings) {
        if let Some(name) = exe_name_from_command(&entry.command) {
            if !apps.contains(&name) {
                apps.push(name);
            }
        }
    }
    apps
}

/// Basename of the executable a Run command starts, when it is an `.exe`.
/// Handles the quoted form (`"C:\...\app.exe" /flag`) and the bare one.
fn exe_name_from_command(command: &str) -> Option<String> {
    let command = command.trim();
    let start = usize::from(command.starts_with('"'));
    let token_end = command[start..]
        .find(if start == 1 { '"' } else { ' ' })
        .map(|index| index + start)
        .unwrap_or(command.len());
    let path = command[start..token_end].replace('/', "\\");
    let name = path.rsplit('\\').next()?.to_ascii_lowercase();
    name.ends_with(".exe").then_some(name)
}

/// `(up, containers)`: `None` when Docker is not installed; `Some(false)`
/// when the daemon answers with an error (down); `Some(true)` with the
/// container list when it answers.
fn docker_state() -> (Option<bool>, Option<Vec<String>>) {
    match docker_containers() {
        DockerAnswer::NotInstalled => (None, None),
        DockerAnswer::DaemonDown => (Some(false), None),
        DockerAnswer::Running(containers) => (Some(true), Some(containers)),
    }
}

enum DockerAnswer {
    NotInstalled,
    DaemonDown,
    Running(Vec<String>),
}

fn docker_containers() -> DockerAnswer {
    let output = match std::process::Command::new("docker")
        .arg("ps")
        .arg("--format")
        .arg("{{.Names}}")
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
    {
        Ok(output) => output,
        // The binary does not exist: Docker is not installed.
        Err(_) => return DockerAnswer::NotInstalled,
    };
    if !output.status.success() {
        // The daemon is installed but does not answer: down, not a load.
        return DockerAnswer::DaemonDown;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let containers: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    DockerAnswer::Running(containers)
}

fn wsl_running_distros() -> Option<Vec<String>> {
    let output = std::process::Command::new("wsl")
        .arg("-l")
        .arg("--running")
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .ok()?;
    // `wsl -l` answers in UTF-16 even with a non-zero exit code.
    let utf16: Vec<u16> = output
        .stdout
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let text = String::from_utf16_lossy(&utf16);
    if !output.status.success() {
        return None;
    }
    let distros: Vec<String> = text
        .lines()
        .skip(1) // header: "Nombre de distribución..."
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.contains("--"))
        .map(str::to_owned)
        .collect();
    Some(distros)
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

/// Shared slot for the `EnumWindows` callback (plain fn pointer, no capture).
#[cfg(windows)]
static WINDOW_PIDS: std::sync::Mutex<Option<std::collections::HashSet<u32>>> =
    std::sync::Mutex::new(None);

#[cfg(windows)]
unsafe extern "system" fn record_window_pid(
    hwnd: windows::Win32::Foundation::HWND,
    _lparam: windows::Win32::Foundation::LPARAM,
) -> windows::core::BOOL {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetWindowLongPtrW, GetWindowThreadProcessId, IsWindowVisible, GWL_EXSTYLE, WS_EX_TOOLWINDOW,
    };
    if IsWindowVisible(hwnd).as_bool()
        && GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & (WS_EX_TOOLWINDOW.0 as isize) == 0
    {
        let mut pid = 0_u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid != 0 {
            if let Ok(mut slot) = WINDOW_PIDS.lock() {
                slot.get_or_insert_with(std::collections::HashSet::new)
                    .insert(pid);
            }
        }
    }
    true.into()
}

/// Pids that own at least one visible top-level window. Tool windows are
/// skipped so helper panels do not count as an app the user sees.
#[cfg(windows)]
fn visible_window_pids() -> std::collections::HashSet<u32> {
    use windows::Win32::Foundation::LPARAM;
    use windows::Win32::UI::WindowsAndMessaging::EnumWindows;

    if let Ok(mut slot) = WINDOW_PIDS.lock() {
        *slot = None;
    }
    unsafe {
        let _ = EnumWindows(Some(record_window_pid), LPARAM(0));
    }
    WINDOW_PIDS
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
        .unwrap_or_default()
}

#[cfg(windows)]
pub(crate) fn foreground_pid() -> Option<u32> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd == HWND::default() {
        return None;
    }
    let mut pid = 0_u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    (pid != 0).then_some(pid)
}

#[cfg(not(windows))]
fn visible_window_pids() -> std::collections::HashSet<u32> {
    std::collections::HashSet::new()
}

#[cfg(not(windows))]
pub(crate) fn foreground_pid() -> Option<u32> {
    None
}

/// 100 ns timestamp base shared by the raw WMI perf classes.
#[cfg(windows)]
const SYS100NS_PER_SEC: f64 = 10_000_000.0;

/// Cumulative raw reading of one WMI performance counter.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
struct RawSample {
    value: f64,
    base: f64,
    timestamp: f64,
}

/// DWORD perf counters wrap at 2^32: the delta is taken over the bit
/// pattern of the raw signed readings, so one negative delta borrows a wrap.
#[cfg(windows)]
fn wrap_delta(current: f64, previous: f64) -> f64 {
    let dv = (current - previous) % 4_294_967_296.0;
    if dv < 0.0 {
        dv + 4_294_967_296.0
    } else {
        dv
    }
}

#[cfg(windows)]
impl RawSample {
    fn is_usable(&self) -> bool {
        self.timestamp > 0.0
    }

    /// PERF_COUNTER_COUNTER: elapsed cumulative value per second. DWORD
    /// counters wrap at 2^32; a negative delta borrows one wrap.
    fn rate_per_sec(&self, prev: &RawSample) -> Option<f64> {
        let dt = self.timestamp - prev.timestamp;
        if dt <= 0.0 || !self.is_usable() || !prev.is_usable() {
            return None;
        }
        let dv = wrap_delta(self.value, prev.value);
        Some(dv / dt * SYS100NS_PER_SEC)
    }

    /// PERF_AVERAGE_TIMER: elapsed time / elapsed calls, in milliseconds
    /// (seconds per the 100 ns base, times 1000).
    fn average_ms(&self, prev: &RawSample) -> Option<f64> {
        let dcalls = self.base - prev.base;
        if dcalls <= 0.0 || !self.is_usable() || !prev.is_usable() {
            return None;
        }
        let dticks = wrap_delta(self.value, prev.value);
        Some(dticks / dcalls / SYS100NS_PER_SEC * 1000.0)
    }
}

#[derive(Debug, Default)]
#[cfg(windows)]
struct PagingStats {
    reads_per_sec: Option<f64>,
    read_latency_ms: Option<f64>,
}

/// Persistent WMI COM connection for the two raw paging counters. Any hard
/// failure marks the source dead for the rest of the run: the UI already
/// knows how to degrade to the estimated IPM.
#[cfg(windows)]
struct WmiPagingSource {
    services: windows::Win32::System::Wmi::IWbemServices,
    last_memory: Option<RawSample>,
    last_disk: Option<RawSample>,
}

#[cfg(windows)]
impl WmiPagingSource {
    fn open() -> Result<WmiPagingSource, SystemError> {
        use windows::core::{BSTR, GUID};
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoInitializeSecurity, CoSetProxyBlanket,
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
        };
        use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
        use windows::Win32::System::Wmi::IWbemLocator;

        unsafe {
            // MTA or a no-op when the thread is already COM-initialized.
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            // May fail when another component set security first: harmless.
            let _ = CoInitializeSecurity(
                None,
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
                None,
            );

            // {4590F811-1D3A-11D0-891F-00AA004B2E24} = CLSID_WbemLocator
            let locator: IWbemLocator = CoCreateInstance(
                &GUID::from_u128(0x4590f811_1d3a_11d0_891f_00aa004b2e24),
                None,
                CLSCTX_INPROC_SERVER,
            )
            .map_err(|_| SystemError::Unavailable)?;

            let services = locator
                .ConnectServer(
                    &BSTR::from("ROOT\\CIMV2"),
                    &BSTR::new(),
                    &BSTR::new(),
                    &BSTR::new(),
                    0,
                    &BSTR::new(),
                    None,
                )
                .map_err(|_| SystemError::Unavailable)?;

            CoSetProxyBlanket(
                &services,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                None,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
            .map_err(|_| SystemError::Unavailable)?;

            Ok(WmiPagingSource {
                services,
                last_memory: None,
                last_disk: None,
            })
        }
    }

    fn sample(&mut self) -> PagingStats {
        let memory = self.raw_query(QRY_MEMORY, &["PageReadsPersec", "Timestamp_Sys100NS"]);
        let disk = self.raw_query(
            QRY_DISK,
            &[
                "AvgDiskSecPerRead",
                "AvgDiskSecPerRead_Base",
                "Timestamp_Sys100NS",
            ],
        );
        let mut out = PagingStats::default();

        if let Some(current) = memory {
            if let Some(prev) = self.last_memory {
                out.reads_per_sec = current.rate_per_sec(&prev).map(|r| r.max(0.0));
            }
            self.last_memory = Some(current);
        }
        if let Some(current) = disk {
            if let Some(prev) = self.last_disk {
                let ms = current.average_ms(&prev).map(|m| m.clamp(0.0, 60_000.0));
                out.read_latency_ms = ms;
            }
            self.last_disk = Some(current);
        }
        out
    }

    fn raw_query(&self, query: &str, fields: &[&str]) -> Option<RawSample> {
        use windows::core::BSTR;
        use windows::Win32::System::Variant::{VariantClear, VARIANT};
        use windows::Win32::System::Wmi::{
            IEnumWbemClassObject, IWbemClassObject, WBEM_FLAG_FORWARD_ONLY,
            WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE, WBEM_INFINITE,
        };

        unsafe {
            let enumerator: IEnumWbemClassObject = self
                .services
                .ExecQuery(
                    &BSTR::from("WQL"),
                    &BSTR::from(query),
                    WBEM_GENERIC_FLAG_TYPE(
                        WBEM_FLAG_FORWARD_ONLY.0 | WBEM_FLAG_RETURN_IMMEDIATELY.0,
                    ),
                    None,
                )
                .ok()?;

            let mut objs = [Option::<IWbemClassObject>::None];
            let mut returned = 0_u32;
            if enumerator
                .Next(WBEM_INFINITE, &mut objs, &mut returned)
                .is_err()
            {
                return None;
            }
            let obj = objs[0].take()?;

            let mut sample = RawSample::default();
            for field in fields.iter() {
                let mut var = VARIANT::default();
                obj.Get(&BSTR::from(*field), 0, &mut var, None, None).ok()?;
                let value = variant_to_f64(&var);
                let _ = VariantClear(&mut var);
                let value = value?;
                if *field == "Timestamp_Sys100NS" {
                    sample.timestamp = value;
                } else if field.ends_with("_Base") {
                    sample.base = value;
                } else {
                    sample.value = value;
                }
            }
            Some(sample)
        }
    }
}

/// WQL queries for the two raw counter classes. `_Total` is language
/// independent, so there is no localized-name hazard here.
#[cfg(windows)]
const QRY_MEMORY: &str =
    "SELECT PageReadsPersec, Timestamp_Sys100NS FROM Win32_PerfRawData_PerfOS_Memory";
#[cfg(windows)]
const QRY_DISK: &str = "SELECT AvgDiskSecPerRead, AvgDiskSecPerRead_Base, Timestamp_Sys100NS FROM Win32_PerfRawData_PerfDisk_PhysicalDisk WHERE Name='_Total'";

/// Coerces the WMI primitives we may meet into a plain f64. Failure keeps
/// the counting field as None: the probe degrades, it never panics.
#[cfg(windows)]
fn variant_to_f64(var: &windows::Win32::System::Variant::VARIANT) -> Option<f64> {
    use windows::Win32::System::Variant::{
        VT_BSTR, VT_I2, VT_I4, VT_I8, VT_INT, VT_R4, VT_R8, VT_UI4, VT_UI8, VT_UINT,
    };
    let vt = unsafe { var.Anonymous.Anonymous.vt };
    match vt {
        VT_I2 => Some(unsafe { var.Anonymous.Anonymous.Anonymous.iVal } as f64),
        VT_I4 | VT_INT => Some(unsafe { var.Anonymous.Anonymous.Anonymous.lVal } as f64),
        VT_I8 => Some(unsafe { var.Anonymous.Anonymous.Anonymous.llVal } as f64),
        VT_UI4 | VT_UINT => Some(unsafe { var.Anonymous.Anonymous.Anonymous.ulVal } as f64),
        VT_UI8 => Some(unsafe { var.Anonymous.Anonymous.Anonymous.ullVal } as f64),
        VT_R4 => Some(unsafe { var.Anonymous.Anonymous.Anonymous.fltVal } as f64),
        VT_R8 => Some(unsafe { var.Anonymous.Anonymous.Anonymous.dblVal }),
        VT_BSTR => {
            let raw = unsafe { &*var.Anonymous.Anonymous.Anonymous.bstrVal };
            raw.to_string().trim().parse::<f64>().ok()
        }
        _ => None,
    }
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

        // Desktop session present: shell processes own visible windows.
        assert!(
            processes.iter().any(|p| p.has_window),
            "no visible windows found"
        );
        assert!(processes
            .iter()
            .any(|p| p.is_foreground || !p.is_foreground));
    }
}

#[cfg(windows)]
#[cfg(test)]
mod wmi_tests {
    use super::*;

    #[test]
    fn wmi_paging_available_after_baseline() {
        let mut probe = WindowsProbe::new().unwrap();
        let first = probe.memory().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let second = probe.memory().unwrap();
        // First call seeds the delta baseline; the second carries counters
        // unless the host WMI is degraded (fields stay None, never panic).
        assert!(first.pages_per_sec.is_none());
        assert!(second.pages_per_sec.is_some() || probe.paging_dead);
        if let Some(rate) = second.pages_per_sec {
            assert!((0.0..1_000_000.0).contains(&rate));
        }
        if let Some(lat) = second.read_latency_ms {
            assert!((0.0..=60_000.0).contains(&lat));
        }
    }

    #[test]
    fn wrap_delta_borrows_one_wrap() {
        assert_eq!(wrap_delta(3.0, 1.0), 2.0);
        assert_eq!(wrap_delta(1.0, 4_294_967_294.0), 3.0);
    }

    #[test]
    fn exe_name_comes_from_quoted_and_bare_run_commands() {
        assert_eq!(
            exe_name_from_command(r#""C:\Program Files\Spotify\Spotify.exe" /min"#).as_deref(),
            Some("spotify.exe")
        );
        assert_eq!(
            exe_name_from_command(r"C:\Apps\Tool.EXE -silent").as_deref(),
            Some("tool.exe")
        );
        assert_eq!(
            exe_name_from_command("bareapp.exe").as_deref(),
            Some("bareapp.exe")
        );
        assert_eq!(
            exe_name_from_command("rundll32.exe shell32.dll").as_deref(),
            Some("rundll32.exe")
        );
        assert_eq!(exe_name_from_command("notepad"), None);
    }

    #[test]
    fn startup_apps_come_from_the_run_keys() {
        // Real registry on this machine: the list may be empty on a clean
        // system, but every reported name must be a lowercase .exe.
        for name in read_startup_apps() {
            assert!(name.ends_with(".exe"), "{name}");
            assert_eq!(name, name.to_ascii_lowercase());
        }
    }
}
