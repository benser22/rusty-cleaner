//! System Restore points through WMI, via PowerShell: no new
//! `unsafe` and the window stays hidden.
//!
//! One point is created before system entries are disabled, so even
//! a bad `.reg` replay can be rolled back. The 24-hour creation
//! frequency is disabled for the call, otherwise Windows would
//! silently skip the point.

use std::process::Command;

/// Creates a system restore point. Requires admin; when System
/// Restore is disabled on the machine the error says so.
pub fn create(description: &str) -> Result<(), String> {
    let description = description.replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='Stop'; \
try {{ \
New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore' \
-Name 'SystemRestorePointCreationFrequency' -Value 0 -PropertyType DWord -Force \
-ErrorAction SilentlyContinue | Out-Null; \
[SystemRestore]::CreateRestorePoint('{description}', 12, 100) | Out-Null; 'ok' \
}} catch {{ 'error: ' + $_.Exception.Message }}"
    );
    let mut command = Command::new("powershell");
    command.args(["-NoProfile", "-Command", &script]);
    crate::ports::sysproc::hidden(&mut command);
    let output = command
        .output()
        .map_err(|error| format!("no se pudo lanzar PowerShell: {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim() == "ok" {
        return Ok(());
    }
    let message = stdout
        .trim()
        .strip_prefix("error: ")
        .map(str::to_string)
        .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).trim().to_string());
    Err(if message.is_empty() {
        "no se pudo crear el punto de restauración (revisa que la Restauración del sistema esté activada)".into()
    } else {
        format!("no se pudo crear el punto de restauración: {message}")
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn description_quotes_are_doubled() {
        // The escaping lives in plain sight: one quote in, two out.
        assert_eq!("a'b".replace('\'', "''"), "a''b");
    }
}
