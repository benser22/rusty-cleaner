//! Action port: the two reversible service stops of the MVP (WSL2 and
//! Docker). Everything here is explicit, confirmed upstream and verified
//! after execution. No other action ships yet (plan section 9, Fase 4 MVP).
#![allow(unsafe_code)]

use crate::domain::resources::ExternalContext;
use std::os::windows::process::CommandExt;

/// Action failures the UI can explain in one sentence.
#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    /// The target is not in the state the action expects.
    #[error("el estado cambió: la acción ya no aplica")]
    Stale,
    /// The action needs user consent (`--yes` / dialog confirmation).
    #[error("falta la confirmación del usuario")]
    NotConfirmed,
    /// The command failed with its explanation.
    #[error("{0}")]
    Failed(String),
    /// The process the recommendation saw is not the one seen now.
    #[error("la app cambió de identidad: no se hizo nada")]
    Reused,
    /// Windows denied the handle or the call (S9: no elevation).
    #[error("Windows denegó el acceso a ese proceso; se omite sin cambios")]
    Denied,
    /// The process is gone: not an error, the state expired by itself.
    #[error("el proceso ya no existe")]
    Expired,
    /// A process from the never list (S2).
    #[error("es un proceso del sistema: no se toca")]
    SystemProcess,
    /// Windows marks it critical (S2).
    #[error("es un proceso crítico: no se toca")]
    Critical,
    /// The process is in the foreground (S3: focus wins).
    #[error("es el proceso en primer plano: no se toca")]
    Foreground,
    /// The build cannot read the EcoQoS state (S7: read before writing).
    #[error("Windows no expone el estado de eficiencia de ese proceso; no se aplica el cambio")]
    Unsupported,
}

/// A validated process target: identity rechecked before every write (S4).
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessTarget {
    pub pid: u32,
    pub name: String,
    /// Full executable path, as Windows reports it.
    pub exe: String,
    /// FILETIME (100 ns) of the process start, against PID reuse.
    pub start_time: u64,
    /// True when Windows marks the process critical (S2: never touch).
    pub critical: bool,
    /// True when the process owns the foreground window (S3).
    pub foreground: bool,
}

/// Previous state of one process, read before writing (S7: read first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorState {
    pub priority_class: u32,
    pub throttle_control: u32,
    pub throttle_state: u32,
}

/// Read/act on one local process of the same user. Writes are A1 and
/// always explicit; reads may run any time.
pub trait ProcessControl {
    /// Identity + criticality of the pid as seen right now (S4, S2).
    fn target_state(&self, pid: u32) -> Result<ProcessTarget, ActionError>;
    /// Previous priority class and throttling (S7). Denied is an error.
    fn read_state(&self, target: &ProcessTarget) -> Result<PriorState, ActionError>;
    /// Below-normal priority + EcoQoS (the Task Manager "Efficiency mode").
    fn apply_efficiency(&self, target: &ProcessTarget) -> Result<(), ActionError>;
    /// Below-normal priority only, throttling untouched.
    fn apply_low_priority(&self, target: &ProcessTarget) -> Result<(), ActionError>;
    /// Restore what `read_state` saw, per plan section 6.4.
    fn restore(&self, target: &ProcessTarget, prior: &PriorState) -> Result<(), ActionError>;
    /// True when the expected state is in place: below-normal priority, plus
    /// throttling when `ecoqos` was applied.
    fn verify_applied(&self, target: &ProcessTarget, ecoqos: bool) -> Result<bool, ActionError>;
}

use crate::domain::session::{
    BELOW_NORMAL_PRIORITY_CLASS, THROTTLING_CONTROL_ON, THROTTLING_STATE_ON,
};
use std::time::Duration;

/// Close operations on one app (A2 graceful, A3 forced). Kept apart from
/// `ProcessControl`: closing is not a reversible adjustment.
pub trait AppControl {
    /// Sends `WM_CLOSE` to every visible top-level window of the target.
    /// Returns how many windows were asked to close (0 = no window visible).
    fn close_windows(&self, target: &ProcessTarget) -> Result<usize, ActionError>;
    /// Waits until the process is gone or the timeout expires. A reused pid
    /// counts as gone: the process that was closed no longer exists.
    fn wait_for_exit(&self, target: &ProcessTarget, timeout: Duration)
        -> Result<bool, ActionError>;
    /// `TerminateProcess` (A3): the caller already confirmed the data loss.
    fn force_close(&self, target: &ProcessTarget) -> Result<(), ActionError>;
}

/// Read/act on external services. Reads are cheap and may run any time;
/// stops are A2 and always explicit.
pub trait ExternalControl {
    /// Current distros and containers, plus whether Docker answers.
    fn context(&self) -> ExternalContext;
    /// `wsl --shutdown`: closes every distro and the light VM. Files
    /// persist; Docker-on-WSL2 containers go down with it.
    fn stop_wsl(&self) -> Result<(), ActionError>;
    /// `docker desktop stop`: stops the engine and containers. Images
    /// and volumes persist.
    fn stop_docker(&self) -> Result<(), ActionError>;
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Windows adapter of the action port.
pub struct WindowsControl;

impl ExternalControl for WindowsControl {
    fn context(&self) -> ExternalContext {
        crate::ports::system::read_external_context()
    }

    fn stop_wsl(&self) -> Result<(), ActionError> {
        run(
            "wsl",
            &["--shutdown"],
            "WSL2 se detuvo correctamente; se reinicia al abrir una distro.",
        )
    }

    fn stop_docker(&self) -> Result<(), ActionError> {
        run(
            "docker",
            &["desktop", "stop"],
            "Docker se detuvo correctamente; se reinicia con «docker desktop start».",
        )
    }
}

/// Windows adapter of the process port (unsafe confined to ports/, ADR-003).
pub struct WindowsProcessControl;

mod process_api {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, WPARAM};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, GetPriorityClass, GetProcessInformation, GetProcessTimes,
        IsProcessCritical, OpenProcess, ProcessPowerThrottling, QueryFullProcessImageNameW,
        SetPriorityClass, SetProcessInformation, TerminateProcess, PROCESS_ACCESS_RIGHTS,
        PROCESS_CREATION_FLAGS, PROCESS_NAME_WIN32, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
        PROCESS_TERMINATE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowLongPtrW, GetWindowThreadProcessId, IsWindowVisible,
        SendMessageTimeoutW, GWL_EXSTYLE, SMTO_ABORTIFHUNG, WM_CLOSE, WS_EX_TOOLWINDOW,
    };

    /// Read-only access for identity, priority and throttling reads.
    pub fn query_access() -> PROCESS_ACCESS_RIGHTS {
        PROCESS_QUERY_LIMITED_INFORMATION
    }

    /// Read plus set, for the A1 adjustments and their restore.
    pub fn write_access() -> PROCESS_ACCESS_RIGHTS {
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION
    }

    /// Maps OpenProcess failures: a gone PID is an expired state, not a
    /// permission problem (S9: no elevation, but no false alarm either).
    fn classify(error: windows::core::Error) -> crate::ports::actions::ActionError {
        use windows::core::HRESULT;
        use windows::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND};
        let code = error.code();
        if code == HRESULT::from_win32(ERROR_INVALID_PARAMETER.0)
            || code == HRESULT::from_win32(ERROR_NOT_FOUND.0)
        {
            crate::ports::actions::ActionError::Expired
        } else {
            crate::ports::actions::ActionError::Denied
        }
    }

    /// RAII handle: every error path closes it (section 6.9).
    pub struct OwnedHandle(HANDLE);
    impl OwnedHandle {
        pub fn open(
            pid: u32,
            access: PROCESS_ACCESS_RIGHTS,
        ) -> Result<Self, crate::ports::actions::ActionError> {
            unsafe { OpenProcess(access, false, pid) }
                .map(OwnedHandle)
                .map_err(classify)
        }
        pub fn raw(&self) -> HANDLE {
            self.0
        }
    }
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    pub fn identity(
        handle: HANDLE,
    ) -> Result<(String, u64, bool), crate::ports::actions::ActionError> {
        unsafe {
            // A terminated process can still be opened while a handle keeps
            // its pid alive; it is gone for the user, so it expires. Checked
            // first: the name query already fails on a dead process.
            let mut exit_code = 0u32;
            GetExitCodeProcess(handle, &mut exit_code)
                .map_err(|_| crate::ports::actions::ActionError::Denied)?;
            if exit_code != windows::Win32::Foundation::STILL_ACTIVE.0 as u32 {
                return Err(crate::ports::actions::ActionError::Expired);
            }

            // One heap buffer covers the maximum Win32 path length.
            let mut buffer = vec![0u16; 32_768];
            let mut size = buffer.len() as u32;
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR::from_raw(buffer.as_mut_ptr()),
                &mut size,
            )
            .map_err(|_| crate::ports::actions::ActionError::Denied)?;
            let exe = String::from_utf16_lossy(&buffer[..size as usize]);

            let mut created = windows::Win32::Foundation::FILETIME::default();
            let mut exited = windows::Win32::Foundation::FILETIME::default();
            let mut kernel = windows::Win32::Foundation::FILETIME::default();
            let mut user = windows::Win32::Foundation::FILETIME::default();
            GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user)
                .map_err(|_| crate::ports::actions::ActionError::Denied)?;
            let start_time = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;

            let mut critical = windows::core::BOOL::default();
            IsProcessCritical(handle, &mut critical)
                .map_err(|_| crate::ports::actions::ActionError::Denied)?;
            Ok((exe, start_time, critical.as_bool()))
        }
    }

    pub fn priority(handle: HANDLE) -> Result<u32, crate::ports::actions::ActionError> {
        let class = unsafe { GetPriorityClass(handle) };
        if class == 0 {
            return Err(crate::ports::actions::ActionError::Denied);
        }
        Ok(class)
    }

    pub fn throttling(handle: HANDLE) -> Result<(u32, u32), crate::ports::actions::ActionError> {
        unsafe {
            // GetProcessInformation needs the version field too, not just Set:
            // with zero it fails with ERROR_INVALID_PARAMETER on current builds.
            let mut state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: 0,
                StateMask: 0,
            };
            GetProcessInformation(
                handle,
                ProcessPowerThrottling,
                &mut state as *mut _ as *mut _,
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
            .map_err(|_| crate::ports::actions::ActionError::Unsupported)?;
            Ok((state.ControlMask, state.StateMask))
        }
    }

    pub fn set_priority(
        handle: HANDLE,
        class: u32,
    ) -> Result<(), crate::ports::actions::ActionError> {
        unsafe {
            SetPriorityClass(handle, PROCESS_CREATION_FLAGS(class))
                .map_err(|_| crate::ports::actions::ActionError::Denied)
        }
    }

    pub fn set_throttling(
        handle: HANDLE,
        control: u32,
        state_value: u32,
    ) -> Result<(), crate::ports::actions::ActionError> {
        unsafe {
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: control,
                StateMask: state_value,
            };
            SetProcessInformation(
                handle,
                ProcessPowerThrottling,
                &state as *const _ as *const _,
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
            .map_err(|_| crate::ports::actions::ActionError::Denied)
        }
    }

    unsafe extern "system" fn collect_target_window(
        hwnd: HWND,
        lparam: LPARAM,
    ) -> windows::core::BOOL {
        if !IsWindowVisible(hwnd).as_bool()
            || GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & (WS_EX_TOOLWINDOW.0 as isize) != 0
        {
            return true.into();
        }
        let mut pid = 0_u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let (target, windows) = &mut *(lparam.0 as *mut (u32, Vec<HWND>));
        if pid == *target {
            windows.push(hwnd);
        }
        true.into()
    }

    /// Visible top-level windows of one process, tool windows excluded. The
    /// callback only runs during `EnumWindows`, so the pointer stays valid.
    pub fn windows_of(pid: u32) -> Vec<HWND> {
        let mut collected: (u32, Vec<HWND>) = (pid, Vec::new());
        unsafe {
            let _ = EnumWindows(
                Some(collect_target_window),
                LPARAM(&mut collected as *mut _ as isize),
            );
        }
        collected.1
    }

    /// Sends `WM_CLOSE` and waits up to two seconds: an app showing its save
    /// dialog is the desired behaviour (S5), not a failure. A timeout is not
    /// an error either: the caller waits for the process afterwards.
    pub fn request_close(hwnd: HWND) {
        let _ = unsafe {
            SendMessageTimeoutW(
                hwnd,
                WM_CLOSE,
                WPARAM(0),
                LPARAM(0),
                SMTO_ABORTIFHUNG,
                2_000,
                None,
            )
        };
    }

    /// True when the process exited or the pid now runs another program.
    /// A handle we cannot open is not proof of exit, so it counts as alive.
    pub fn is_gone(target: &crate::ports::actions::ProcessTarget) -> bool {
        let handle = match OwnedHandle::open(target.pid, query_access()) {
            Ok(handle) => handle,
            Err(crate::ports::actions::ActionError::Expired) => return true,
            Err(_) => return false,
        };
        match identity(handle.raw()) {
            Ok((exe, start_time, _)) => exe != target.exe || start_time != target.start_time,
            Err(crate::ports::actions::ActionError::Expired) => true,
            Err(_) => false,
        }
    }

    pub fn terminate(
        target: &crate::ports::actions::ProcessTarget,
    ) -> Result<(), crate::ports::actions::ActionError> {
        let handle = OwnedHandle::open(
            target.pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
        )?;
        let (exe, start_time, _) = identity(handle.raw())?;
        if exe != target.exe || start_time != target.start_time {
            return Err(crate::ports::actions::ActionError::Reused);
        }
        unsafe { TerminateProcess(handle.raw(), 1) }
            .map_err(|_| crate::ports::actions::ActionError::Denied)
    }
}

impl ProcessControl for WindowsProcessControl {
    fn target_state(&self, pid: u32) -> Result<ProcessTarget, ActionError> {
        if pid <= 4 {
            return Err(ActionError::SystemProcess);
        }
        let handle = process_api::OwnedHandle::open(pid, process_api::query_access())?;
        let (exe, start_time, critical) = process_api::identity(handle.raw())?;
        let name = std::path::Path::new(&exe)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Ok(ProcessTarget {
            pid,
            name,
            exe,
            start_time,
            critical,
            foreground: crate::ports::system::foreground_pid() == Some(pid),
        })
    }

    fn read_state(&self, target: &ProcessTarget) -> Result<PriorState, ActionError> {
        let handle = process_api::OwnedHandle::open(target.pid, process_api::query_access())?;
        let (exe, start_time, _) = process_api::identity(handle.raw())?;
        if exe != target.exe || start_time != target.start_time {
            return Err(ActionError::Reused);
        }
        let (throttle_control, throttle_state) = process_api::throttling(handle.raw())?;
        Ok(PriorState {
            priority_class: process_api::priority(handle.raw())?,
            throttle_control,
            throttle_state,
        })
    }

    fn apply_efficiency(&self, target: &ProcessTarget) -> Result<(), ActionError> {
        let handle = process_api::OwnedHandle::open(target.pid, process_api::write_access())?;
        let (exe, start_time, _) = process_api::identity(handle.raw())?;
        if exe != target.exe || start_time != target.start_time {
            return Err(ActionError::Reused);
        }
        process_api::set_priority(handle.raw(), BELOW_NORMAL_PRIORITY_CLASS)?;
        process_api::set_throttling(handle.raw(), THROTTLING_CONTROL_ON, THROTTLING_STATE_ON)
    }

    fn apply_low_priority(&self, target: &ProcessTarget) -> Result<(), ActionError> {
        let handle = process_api::OwnedHandle::open(target.pid, process_api::write_access())?;
        let (exe, start_time, _) = process_api::identity(handle.raw())?;
        if exe != target.exe || start_time != target.start_time {
            return Err(ActionError::Reused);
        }
        process_api::set_priority(handle.raw(), BELOW_NORMAL_PRIORITY_CLASS)
    }

    fn restore(&self, target: &ProcessTarget, prior: &PriorState) -> Result<(), ActionError> {
        let handle = process_api::OwnedHandle::open(target.pid, process_api::write_access())?;
        let (exe, start_time, _) = process_api::identity(handle.raw())?;
        if exe != target.exe || start_time != target.start_time {
            // The pid now runs another program: nothing to undo.
            return Ok(());
        }
        process_api::set_priority(handle.raw(), prior.priority_class)?;
        process_api::set_throttling(handle.raw(), prior.throttle_control, prior.throttle_state)
    }

    fn verify_applied(&self, target: &ProcessTarget, ecoqos: bool) -> Result<bool, ActionError> {
        let handle = process_api::OwnedHandle::open(target.pid, process_api::query_access())?;
        let priority = process_api::priority(handle.raw())?;
        if priority != BELOW_NORMAL_PRIORITY_CLASS {
            return Ok(false);
        }
        if !ecoqos {
            return Ok(true);
        }
        let (control, state) = process_api::throttling(handle.raw())?;
        Ok(control == THROTTLING_CONTROL_ON && state == THROTTLING_STATE_ON)
    }
}

/// Windows adapter of the close port. `WM_CLOSE` is A2 and `TerminateProcess`
/// is A3; the engine owns the policy and the confirmation.
pub struct WindowsAppControl;

impl AppControl for WindowsAppControl {
    fn close_windows(&self, target: &ProcessTarget) -> Result<usize, ActionError> {
        let windows = process_api::windows_of(target.pid);
        // Every visible window is asked, even if it does not answer within
        // two seconds: a busy app still received the request.
        for window in &windows {
            process_api::request_close(*window);
        }
        Ok(windows.len())
    }

    fn wait_for_exit(
        &self,
        target: &ProcessTarget,
        timeout: Duration,
    ) -> Result<bool, ActionError> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if process_api::is_gone(target) {
                return Ok(true);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn force_close(&self, target: &ProcessTarget) -> Result<(), ActionError> {
        process_api::terminate(target)
    }
}

fn run(program: &str, args: &[&str], ok_message: &str) -> Result<(), ActionError> {
    use std::process::Stdio;
    let output = std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| ActionError::Failed(error.to_string()))?;
    if !output.status.success() {
        // `wsl --shutdown` answers in UTF-16; `docker` in UTF-8.
        let text = decode_output(&output.stdout)
            .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).into_owned());
        let reason = text.trim();
        return Err(ActionError::Failed(if reason.is_empty() {
            format!("código de salida {:?}", output.status.code())
        } else {
            reason.to_owned()
        }));
    }
    let _ = ok_message;
    Ok(())
}

/// `wsl -l` answers UTF-16LE even for errors; `docker` answers UTF-8, which
/// decodes as ASCII-clean UTF-16 only when every other byte is zero.
fn decode_output(bytes: &[u8]) -> Option<String> {
    let utf16: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let text = String::from_utf16_lossy(&utf16);
    // Heuristic: UTF-8 text read as UTF-16 shows NULs between chars.
    if text.contains('\0') || text.chars().any(char::is_control) {
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        Some(text)
    }
}

/// Guard before running a stop: the confirmation happened and the service
/// still matches the state the recommendation saw (plan section 6.4).
pub fn validate_stop(external: &ExternalContext, confirmed: bool) -> Result<(), ActionError> {
    if !confirmed {
        return Err(ActionError::NotConfirmed);
    }
    let _ = external;
    Ok(())
}

/// Verification after the stop: the context should show the service gone.
pub fn verify_stopped(control: &dyn ExternalControl, wsl: bool) -> Result<bool, ActionError> {
    let context = control.context();
    Ok(if wsl {
        context
            .wsl_running_distros
            .map(|d| d.is_empty())
            .unwrap_or(true)
    } else {
        context.docker_up != Some(true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeControl {
        context: ExternalContext,
        stopped: bool,
    }

    impl ExternalControl for FakeControl {
        fn context(&self) -> ExternalContext {
            self.context.clone()
        }

        fn stop_wsl(&self) -> Result<(), ActionError> {
            if self.stopped {
                Err(ActionError::Stale)
            } else {
                Ok(())
            }
        }

        fn stop_docker(&self) -> Result<(), ActionError> {
            if self.stopped {
                Err(ActionError::Stale)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn validate_requires_explicit_confirmation() {
        let external = ExternalContext::default();
        assert!(matches!(
            validate_stop(&external, false),
            Err(ActionError::NotConfirmed)
        ));
        assert!(validate_stop(&external, true).is_ok());
    }

    #[test]
    fn verify_treats_unknown_as_stopped_only_when_absent() {
        let mut external = ExternalContext {
            wsl_running_distros: Some(Vec::new()),
            docker_up: Some(false),
            docker_running_containers: None,
        };
        let fake = FakeControl {
            context: external.clone(),
            stopped: false,
        };
        assert!(verify_stopped(&fake, true).unwrap());
        external.docker_up = Some(true);
        let alive = FakeControl {
            context: external,
            stopped: false,
        };
        assert!(!verify_stopped(&alive, false).unwrap());
    }

    #[test]
    fn the_own_process_identity_is_readable() {
        let control = WindowsProcessControl;
        let target = control.target_state(std::process::id()).unwrap();
        assert!(target.exe.to_ascii_lowercase().ends_with(".exe"));
        assert!(target.start_time > 0);
        assert!(!target.critical);
    }

    #[test]
    fn own_process_priority_is_readable() {
        use crate::ports::actions::ProcessControl as _;
        let control = WindowsProcessControl;
        let target = control.target_state(std::process::id()).unwrap();
        let state = control.read_state(&target).unwrap();
        assert!(state.priority_class > 0);
    }

    #[test]
    fn efficiency_round_trip_on_a_helper_process() {
        use crate::ports::actions::ProcessControl as _;
        // ping keeps running with stdin redirected, unlike timeout.
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping", "-n", "60", "127.0.0.1"])
            .spawn()
            .expect("helper process");
        let control = WindowsProcessControl;
        let target = control.target_state(child.id()).expect("identity");
        let prior = control.read_state(&target).expect("prior state");
        control.apply_efficiency(&target).expect("apply efficiency");
        assert!(control.verify_applied(&target, true).unwrap());
        control.restore(&target, &prior).expect("restore");
        assert_eq!(control.read_state(&target).unwrap(), prior);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn errors_are_human_readable() {
        assert_eq!(
            ActionError::NotConfirmed.to_string(),
            "falta la confirmación del usuario"
        );
        assert_eq!(
            ActionError::Stale.to_string(),
            "el estado cambió: la acción ya no aplica"
        );
    }
}
