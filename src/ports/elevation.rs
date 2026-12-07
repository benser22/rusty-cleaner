//! Elevation checks and the opt-in admin mode, all through
//! PowerShell: no new `unsafe` and no window flashes thanks to
//! `sysproc::hidden`.
//!
//! The admin mode is explicit: the app only relaunches itself with
//! UAC when the user asks for it, and a cancelled UAC prompt changes
//! nothing.

use std::ffi::OsStr;
use std::process::Command;

/// Runs a hidden PowerShell one-liner and returns its trimmed stdout.
fn run_ps(script: &str) -> Option<String> {
    let mut command = Command::new("powershell");
    command.args(["-NoProfile", "-Command", script]);
    crate::ports::sysproc::hidden(&mut command);
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// True when the current process runs with administrator rights.
pub fn is_elevated() -> bool {
    run_ps(
        "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]\
::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    )
    .is_some_and(|answer| answer.eq_ignore_ascii_case("True"))
}

/// True when the Windows Update service is running; its download
/// cache must not be cleaned while it is.
pub fn wuauserv_running() -> bool {
    run_ps("(Get-Service -Name wuauserv -ErrorAction SilentlyContinue).Status -eq 'Running'")
        .is_some_and(|answer| answer.eq_ignore_ascii_case("True"))
}

/// Relaunches `exe` with `args` through the UAC prompt. An error
/// means the launch failed or the user cancelled: the caller just
/// reports it and keeps running unelevated.
pub fn relaunch_elevated(exe: &OsStr, args: &[&str]) -> Result<(), String> {
    let exe = exe.to_string_lossy().replace('\'', "''");
    let mut script = format!("Start-Process -FilePath '{exe}' -Verb RunAs");
    if !args.is_empty() {
        let list: Vec<String> = args
            .iter()
            .map(|arg| format!("'{}'", arg.replace('\'', "''")))
            .collect();
        script.push_str(&format!(" -ArgumentList {}", list.join(",")));
    }
    let mut command = Command::new("powershell");
    command.args(["-NoProfile", "-Command", &script]);
    crate::ports::sysproc::hidden(&mut command);
    let output = command
        .output()
        .map_err(|error| format!("no se pudo lanzar PowerShell: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let cancelled = stderr.contains("cancelada por el usuario")
            || stderr.contains("canceled by the user")
            || stderr.contains("canceled by the user");
        if cancelled {
            Err("UAC cancelado: sigues en modo normal.".into())
        } else {
            Err(format!(
                "no se pudo reiniciar como administrador: {}",
                stderr.trim()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_powershell_runs_and_answers() {
        // The helpers share one execution path; one call proves the
        // pipe works on this machine.
        let answer = run_ps("Write-Output 'True'").expect("powershell debe estar disponible");
        assert_eq!(answer, "True");
    }
}
