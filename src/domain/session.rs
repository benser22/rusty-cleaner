//! Session manifest: the reversible adjustments Rusty-Cleaner applied, in
//! enough detail to undo them (plan section 6.6). Pure data; persistence and
//! clocks live in `storage::sessions`.

use serde::{Deserialize, Serialize};

/// Manifest schema the app writes and accepts.
pub const SCHEMA_VERSION: u32 = 1;

/// Applied values of the efficiency action (the Task Manager one).
pub const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
pub const THROTTLING_CONTROL_ON: u32 = 1;
pub const THROTTLING_STATE_ON: u32 = 1;

/// Power throttling masks, as Windows reports them.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThrottlingState {
    pub control: u32,
    pub state: u32,
}

/// What happens to one adjustment when the app exits: process settings die
/// with their process, so nothing is forced on exit.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnAppExit {
    Restore,
    ExpiresWithProcess,
}

/// One reversible process adjustment: identity, previous state and applied
/// state. `exe` and `start_time` are part of the identity, so a reused PID is
/// never touched (S4).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProcessAdjust {
    pub pid: u32,
    pub name: String,
    pub exe: String,
    /// FILETIME (100 ns) of the process start, against PID reuse.
    pub start_time: u64,
    pub previous_priority: u32,
    pub applied_priority: u32,
    pub previous_throttling: ThrottlingState,
    pub applied_throttling: ThrottlingState,
    pub on_app_exit: OnAppExit,
}

/// Closed catalog of reversible changes. New kinds (power plan) append here
/// without breaking the schema; `kind` is the discriminator.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionChange {
    EfficiencyMode(ProcessAdjust),
    LowPriority(ProcessAdjust),
}

impl SessionChange {
    pub fn process(&self) -> &ProcessAdjust {
        match self {
            SessionChange::EfficiencyMode(adjust) | SessionChange::LowPriority(adjust) => adjust,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            SessionChange::EfficiencyMode(_) => "efficiency_mode",
            SessionChange::LowPriority(_) => "low_priority",
        }
    }
}

/// One session: what was applied, when, and how to undo it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SessionManifest {
    pub schema_version: u32,
    pub session_id: String,
    /// `custom` for a single action; presets arrive with the GUI.
    pub preset: String,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub changes: Vec<SessionChange>,
}

impl SessionManifest {
    /// True when the manifest stores an adjustment for that process.
    pub fn has_pid(&self, pid: u32) -> bool {
        self.changes
            .iter()
            .any(|change| change.process().pid == pid)
    }

    /// Rejects a manifest the restorer cannot trust. A corrupt or
    /// future-schema file is preserved on disk and never applied.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != SCHEMA_VERSION {
            return Err("versión de manifiesto no soportada");
        }
        if self.session_id.trim().is_empty() {
            return Err("manifiesto sin identificador de sesión");
        }
        if self.changes.is_empty() {
            return Err("manifiesto sin cambios");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adjust() -> ProcessAdjust {
        ProcessAdjust {
            pid: 4120,
            name: String::from("chrome.exe"),
            exe: String::from(r"C:\Program Files\chrome.exe"),
            start_time: 134_409_475_230_000_000,
            previous_priority: 32,
            applied_priority: BELOW_NORMAL_PRIORITY_CLASS,
            previous_throttling: ThrottlingState {
                control: 0,
                state: 0,
            },
            applied_throttling: ThrottlingState {
                control: THROTTLING_CONTROL_ON,
                state: THROTTLING_STATE_ON,
            },
            on_app_exit: OnAppExit::ExpiresWithProcess,
        }
    }

    #[test]
    fn manifest_round_trip_keeps_the_identity_and_states() {
        let manifest = SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: String::from("20261209-101403-7f3a"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-09T10:14:03-03:00"),
            expires_at: None,
            changes: vec![SessionChange::EfficiencyMode(adjust())],
        };
        let json = serde_json::to_string(&manifest).unwrap();
        let back: SessionManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, manifest);
        assert!(manifest.validate().is_ok());
        assert!(manifest.has_pid(4120));
        assert!(!manifest.has_pid(1));
    }

    #[test]
    fn the_kind_is_a_flat_discriminator() {
        let json = serde_json::to_string(&SessionChange::LowPriority(adjust())).unwrap();
        assert!(json.contains("\"kind\":\"low_priority\""));
        assert!(json.contains("\"previous_priority\":32"));
        assert!(!json.contains("expires_at"));
    }

    #[test]
    fn a_future_schema_is_rejected_but_parses() {
        let manifest = SessionManifest {
            schema_version: 2,
            session_id: String::from("x"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-09T10:14:03-03:00"),
            expires_at: None,
            changes: vec![SessionChange::LowPriority(adjust())],
        };
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn an_empty_manifest_is_not_restorable() {
        let manifest = SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: String::from("x"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-09T10:14:03-03:00"),
            expires_at: None,
            changes: Vec::new(),
        };
        assert!(manifest.validate().is_err());
    }
}
