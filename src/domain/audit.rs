//! Audit trail for punctual actions that leave no reversible adjustment
//! (plan section 6.4 step 7). Closing an app is A2 and forcing it is A3;
//! stopping WSL2 or Docker is A2 too. All are recorded so the user can see
//! what changed and when.

use serde::{Deserialize, Serialize};

/// Schema of the audit file.
pub const SCHEMA_VERSION: u32 = 1;

/// Punctual operations recorded in the audit trail.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CloseKind {
    /// Graceful `WM_CLOSE` on every visible top-level window (A2).
    CloseApp,
    /// `TerminateProcess` after the graceful close failed (A3).
    ForceClose,
    /// `wsl --shutdown` (A2). A service has no process identity: the entry
    /// keeps `pid` 0, an empty `exe` and `start_time` 0.
    StopWsl,
    /// `docker desktop stop` (A2). Same identity rule as `StopWsl`.
    StopDocker,
}

impl CloseKind {
    /// True for the service stops, which have no process identity.
    pub fn is_service(self) -> bool {
        matches!(self, CloseKind::StopWsl | CloseKind::StopDocker)
    }
}

/// Outcome of a close operation, in terms the history can explain.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CloseResult {
    /// The process exited after the operation.
    Closed,
    /// `WM_CLOSE` only hid it in the tray; the process still runs.
    MinimizedToTray,
    /// The process has no visible top-level window to close.
    NoWindow,
    /// The policy refused it (foreground, critical, never-list).
    Refused,
    /// The identity or the state changed: nothing was done.
    Stale,
    /// Windows denied the handle.
    Denied,
    /// The process was already gone.
    Expired,
    /// The operation ran but the process is still there.
    Failed,
}

/// One line of the audit trail.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub schema_version: u32,
    pub timestamp: String,
    pub kind: CloseKind,
    pub pid: u32,
    pub name: String,
    pub exe: String,
    pub start_time: u64,
    pub result: CloseResult,
    pub message: String,
}

impl AuditEntry {
    /// Entry for a WSL2 or Docker stop. `ok` maps to `Closed` (the service
    /// stopped) or `Failed` (it was refused or did not stop).
    pub fn service_stop(kind: CloseKind, ok: bool, message: &str, timestamp: String) -> Self {
        let name = match kind {
            CloseKind::StopDocker => "Docker",
            _ => "WSL2",
        };
        Self {
            schema_version: SCHEMA_VERSION,
            timestamp,
            kind,
            pid: 0,
            name: String::from(name),
            exe: String::new(),
            start_time: 0,
            result: if ok {
                CloseResult::Closed
            } else {
                CloseResult::Failed
            },
            message: message.to_owned(),
        }
    }

    /// True when the action did what the user asked for.
    pub fn ok(&self) -> bool {
        matches!(self.result, CloseResult::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> AuditEntry {
        AuditEntry {
            schema_version: SCHEMA_VERSION,
            timestamp: String::from("2026-12-10T00:20:00+00:00"),
            kind: CloseKind::CloseApp,
            pid: 4120,
            name: String::from("slack.exe"),
            exe: String::from(r"C:\Program Files\slack.exe"),
            start_time: 134_409_475_230_000_000,
            result: CloseResult::MinimizedToTray,
            message: String::from("la app sigue viva en la bandeja"),
        }
    }

    #[test]
    fn the_entry_round_trips_with_flat_kinds() {
        let json = serde_json::to_string(&entry()).unwrap();
        assert!(json.contains("\"kind\":\"close_app\""));
        assert!(json.contains("\"result\":\"minimized_to_tray\""));
        let back: AuditEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back, entry());
        assert!(!back.ok());
    }

    #[test]
    fn a_service_stop_has_no_process_identity_and_round_trips() {
        let stopped = AuditEntry::service_stop(
            CloseKind::StopDocker,
            true,
            "Docker se detuvo",
            String::from("2026-12-12T10:00:00+00:00"),
        );
        assert_eq!((stopped.pid, stopped.start_time), (0, 0));
        assert!(stopped.exe.is_empty());
        assert_eq!(stopped.name, "Docker");
        assert!(stopped.ok());
        assert!(stopped.kind.is_service());
        assert!(!CloseKind::CloseApp.is_service());
        let json = serde_json::to_string(&stopped).unwrap();
        assert!(json.contains("\"kind\":\"stop_docker\""));
        let back: AuditEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back, stopped);

        let failed =
            AuditEntry::service_stop(CloseKind::StopWsl, false, "hay contenedores", String::new());
        assert_eq!(failed.name, "WSL2");
        assert!(!failed.ok());
    }

    #[test]
    fn only_a_closed_process_counts_as_done() {
        let mut done = entry();
        done.result = CloseResult::Closed;
        assert!(done.ok());
        done.result = CloseResult::NoWindow;
        assert!(!done.ok());
    }
}
