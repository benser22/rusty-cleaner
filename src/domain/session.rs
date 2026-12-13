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

/// Built-in Balanced plan; offered by name when a previous plan is gone.
pub const BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";

/// True for an 8-4-4-4-12 hex GUID (braces tolerated, case-insensitive).
pub fn is_valid_guid(text: &str) -> bool {
    let text = text.trim().trim_matches(['{', '}']);
    let parts: Vec<&str> = text.split('-').collect();
    let widths = [8usize, 4, 4, 4, 12];
    parts.len() == widths.len()
        && parts
            .iter()
            .zip(widths)
            .all(|(part, width)| part.len() == width && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The GUID in canonical lowercase form (braces removed).
pub fn normalize_guid(text: &str) -> String {
    text.trim().trim_matches(['{', '}']).to_ascii_lowercase()
}

/// What happens to one adjustment when the app exits: process settings die
/// with their process, so nothing is forced on exit.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnAppExit {
    Restore,
    ExpiresWithProcess,
}

/// Built-in relief-session presets (plan 6.6). A preset only proposes
/// reversible, low-risk changes; nothing is applied without confirmation.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    /// Efficiency mode on the top background CPU consumers.
    Light,
    /// Efficiency on sync/chat/media apps plus the Balanced plan.
    Work,
    /// Efficiency on overlays/chat, idle dev services stopped, High
    /// performance on wall power.
    Game,
}

impl Preset {
    /// Parses the CLI/JSON token (`light`, `work`, `game`; Spanish
    /// synonyms accepted on the command line).
    pub fn parse(token: &str) -> Option<Preset> {
        match token.to_ascii_lowercase().as_str() {
            "light" | "ligero" => Some(Preset::Light),
            "work" | "trabajo" => Some(Preset::Work),
            "game" | "juego" => Some(Preset::Game),
            _ => None,
        }
    }

    /// Default duration of the preset in minutes.
    pub fn default_minutes(self) -> u64 {
        match self {
            Preset::Light => 30,
            Preset::Work => 60,
            Preset::Game => 120,
        }
    }

    /// Name shown to the user.
    pub fn label(self) -> &'static str {
        match self {
            Preset::Light => "Ligero",
            Preset::Work => "Trabajo",
            Preset::Game => "Juego",
        }
    }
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

/// One reversible power-plan change: GUIDs are the identity (plan 6.6).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PowerPlanAdjust {
    pub previous: String,
    pub applied: String,
    pub on_app_exit: OnAppExit,
}

/// Closed catalog of reversible changes. New kinds (power plan) append here
/// without breaking the schema; `kind` is the discriminator.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionChange {
    EfficiencyMode(ProcessAdjust),
    LowPriority(ProcessAdjust),
    PowerPlan(PowerPlanAdjust),
}

impl SessionChange {
    /// The process adjustment, when this change belongs to one process.
    pub fn process(&self) -> Option<&ProcessAdjust> {
        match self {
            SessionChange::EfficiencyMode(adjust) | SessionChange::LowPriority(adjust) => {
                Some(adjust)
            }
            SessionChange::PowerPlan(_) => None,
        }
    }

    /// Owning process id, when the change has one.
    pub fn pid(&self) -> Option<u32> {
        self.process().map(|adjust| adjust.pid)
    }

    pub fn kind(&self) -> &'static str {
        match self {
            SessionChange::EfficiencyMode(_) => "efficiency_mode",
            SessionChange::LowPriority(_) => "low_priority",
            SessionChange::PowerPlan(_) => "power_plan",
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
        self.changes.iter().any(|change| change.pid() == Some(pid))
    }

    /// True when the manifest stores a power-plan change.
    pub fn has_power_plan(&self) -> bool {
        self.changes
            .iter()
            .any(|change| matches!(change, SessionChange::PowerPlan(_)))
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
        for change in &self.changes {
            if let SessionChange::PowerPlan(adjust) = change {
                if !is_valid_guid(&adjust.previous) || !is_valid_guid(&adjust.applied) {
                    return Err("manifiesto con un GUID de plan no válido");
                }
            }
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

    fn power_manifest(previous: &str, applied: &str) -> SessionManifest {
        SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: String::from("20261210-101403-bbbb"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-10T10:14:03-03:00"),
            expires_at: None,
            changes: vec![SessionChange::PowerPlan(PowerPlanAdjust {
                previous: previous.into(),
                applied: applied.into(),
                on_app_exit: OnAppExit::Restore,
            })],
        }
    }

    #[test]
    fn a_power_plan_change_round_trips_flat_and_validates() {
        let other = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
        let manifest = power_manifest(BALANCED_GUID, other);
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(json.contains("\"kind\":\"power_plan\""));
        assert!(json.contains(&format!("\"previous\":\"{BALANCED_GUID}\"")));
        assert_eq!(
            serde_json::from_str::<SessionManifest>(&json).unwrap(),
            manifest
        );
        assert!(manifest.validate().is_ok());
        assert!(manifest.has_power_plan());
        assert!(!manifest.has_pid(4120));
        assert_eq!(manifest.changes[0].pid(), None);
    }

    #[test]
    fn a_power_plan_with_a_bad_guid_is_not_restorable() {
        let manifest = power_manifest("no-es-un-guid", BALANCED_GUID);
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn guid_validation_accepts_braces_and_uppercase() {
        assert!(is_valid_guid("8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C"));
        assert!(is_valid_guid("{8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c}"));
        assert!(!is_valid_guid("8c5e7fda-e8bf-4a96-9a85"));
        assert!(!is_valid_guid("zzzzzzzz-e8bf-4a96-9a85-a6e23a8c635c"));
        assert_eq!(
            normalize_guid(" {8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C} "),
            "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
        );
    }
}
