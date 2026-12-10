//! Session restore (plan sections 6.4 and 6.6): replay the recorded
//! adjustments in reverse order, revalidating identity, without overwriting a
//! state the user changed outside the app. Pure except for the injected port.

use crate::domain::session::{
    ProcessAdjust, SessionChange, SessionManifest, BELOW_NORMAL_PRIORITY_CLASS,
    THROTTLING_CONTROL_ON, THROTTLING_STATE_ON,
};
use crate::ports::actions::{ActionError, PriorState, ProcessControl, ProcessTarget};

/// Builds the manifest entry after an A1 adjustment was applied and verified.
pub fn change_from_adjust(
    target: &ProcessTarget,
    prior: &PriorState,
    ecoqos: bool,
) -> SessionChange {
    let applied_throttling = if ecoqos {
        crate::domain::session::ThrottlingState {
            control: THROTTLING_CONTROL_ON,
            state: THROTTLING_STATE_ON,
        }
    } else {
        crate::domain::session::ThrottlingState {
            control: prior.throttle_control,
            state: prior.throttle_state,
        }
    };
    let adjust = ProcessAdjust {
        pid: target.pid,
        name: target.name.clone(),
        exe: target.exe.clone(),
        start_time: target.start_time,
        previous_priority: prior.priority_class,
        applied_priority: BELOW_NORMAL_PRIORITY_CLASS,
        previous_throttling: crate::domain::session::ThrottlingState {
            control: prior.throttle_control,
            state: prior.throttle_state,
        },
        applied_throttling,
        on_app_exit: crate::domain::session::OnAppExit::ExpiresWithProcess,
    };
    if ecoqos {
        SessionChange::EfficiencyMode(adjust)
    } else {
        SessionChange::LowPriority(adjust)
    }
}

/// Previous state as the port needs it.
pub fn prior_state(adjust: &ProcessAdjust) -> PriorState {
    PriorState {
        priority_class: adjust.previous_priority,
        throttle_control: adjust.previous_throttling.control,
        throttle_state: adjust.previous_throttling.state,
    }
}

fn applied_state(adjust: &ProcessAdjust) -> PriorState {
    PriorState {
        priority_class: adjust.applied_priority,
        throttle_control: adjust.applied_throttling.control,
        throttle_state: adjust.applied_throttling.state,
    }
}

/// Result of one recorded change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeStatus {
    /// Previous state written back and verified.
    Restored,
    /// The process is gone: the adjustment expired with it, not an error.
    Expired,
    /// The user changed the state outside the app: it is not overwritten.
    ExternalChange,
    /// Something failed; the manifest stays for a retry.
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeReport {
    pub pid: u32,
    pub name: String,
    pub status: ChangeStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreReport {
    pub changes: Vec<ChangeReport>,
}

impl RestoreReport {
    pub fn restored(&self) -> usize {
        self.count(|status| matches!(status, ChangeStatus::Restored))
    }

    pub fn expired(&self) -> usize {
        self.count(|status| matches!(status, ChangeStatus::Expired))
    }

    pub fn external(&self) -> usize {
        self.count(|status| matches!(status, ChangeStatus::ExternalChange))
    }

    pub fn failed(&self) -> usize {
        self.count(|status| matches!(status, ChangeStatus::Failed(_)))
    }

    fn count(&self, wanted: impl Fn(&ChangeStatus) -> bool) -> usize {
        self.changes
            .iter()
            .filter(|change| wanted(&change.status))
            .count()
    }

    /// True when the manifest must stay on disk for another attempt.
    pub fn needs_retry(&self) -> bool {
        self.failed() > 0
    }

    /// One sentence for the CLI and the UI; details are listed separately.
    pub fn message(&self) -> String {
        let total = self.changes.len();
        format!(
            "{} de {} restaurados; {} caducados; {} cambiados por fuera; {} fallidos.",
            self.restored(),
            total,
            self.expired(),
            self.external(),
            self.failed()
        )
    }
}

/// Restores every change of the manifest in reverse order. Idempotent:
/// restoring an already restored state does nothing and is not an error.
pub fn restore(control: &dyn ProcessControl, manifest: &SessionManifest) -> RestoreReport {
    let mut report = RestoreReport::default();
    for change in manifest.changes.iter().rev() {
        report.changes.push(restore_change(control, change));
    }
    report
}

fn restore_change(control: &dyn ProcessControl, change: &SessionChange) -> ChangeReport {
    let adjust = change.process();
    let report = |status| ChangeReport {
        pid: adjust.pid,
        name: adjust.name.clone(),
        status,
    };

    let target = match control.target_state(adjust.pid) {
        Ok(target) => target,
        Err(ActionError::Expired) => return report(ChangeStatus::Expired),
        Err(error) => return report(ChangeStatus::Failed(error.to_string())),
    };
    if target.exe != adjust.exe || target.start_time != adjust.start_time {
        // The pid now runs another program: nothing of ours to undo.
        return report(ChangeStatus::Expired);
    }
    let current = match control.read_state(&target) {
        Ok(state) => state,
        Err(ActionError::Expired) => return report(ChangeStatus::Expired),
        Err(error) => return report(ChangeStatus::Failed(error.to_string())),
    };
    // Idempotent: the previous state is already back, nothing to do.
    if current == prior_state(adjust) {
        return report(ChangeStatus::Restored);
    }
    if current != applied_state(adjust) {
        // Changed outside the app: do not overwrite the user's choice.
        return report(ChangeStatus::ExternalChange);
    }
    match control.restore(&target, &prior_state(adjust)) {
        Ok(()) => match control.read_state(&target) {
            Ok(now) if now == prior_state(adjust) => report(ChangeStatus::Restored),
            Ok(_) => report(ChangeStatus::Failed(String::from(
                "no se pudo confirmar la restauración",
            ))),
            Err(ActionError::Expired) => report(ChangeStatus::Expired),
            Err(error) => report(ChangeStatus::Failed(error.to_string())),
        },
        Err(ActionError::Expired) => report(ChangeStatus::Expired),
        Err(error) => report(ChangeStatus::Failed(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct Slot {
        exe: String,
        start_time: u64,
        state: PriorState,
    }

    /// Stateful fake: the identity and priority live per PID so restore can
    /// be tested without Windows.
    struct FakeControl {
        slots: RefCell<HashMap<u32, Slot>>,
        restored: RefCell<Vec<u32>>,
        fail_restore: bool,
    }

    impl FakeControl {
        fn new(pids: &[(u32, PriorState)]) -> FakeControl {
            let slots = pids
                .iter()
                .map(|(pid, state)| {
                    (
                        *pid,
                        Slot {
                            exe: format!(r"C:\apps\app{pid}.exe"),
                            start_time: 1_000 + *pid as u64,
                            state: *state,
                        },
                    )
                })
                .collect();
            FakeControl {
                slots: RefCell::new(slots),
                restored: RefCell::new(Vec::new()),
                fail_restore: false,
            }
        }
    }

    impl ProcessControl for FakeControl {
        fn target_state(&self, pid: u32) -> Result<ProcessTarget, ActionError> {
            let slots = self.slots.borrow();
            let slot = slots.get(&pid).ok_or(ActionError::Expired)?;
            Ok(ProcessTarget {
                pid,
                name: format!("app{pid}.exe"),
                exe: slot.exe.clone(),
                start_time: slot.start_time,
                critical: false,
                foreground: false,
            })
        }

        fn read_state(&self, target: &ProcessTarget) -> Result<PriorState, ActionError> {
            self.slots
                .borrow()
                .get(&target.pid)
                .map(|slot| slot.state)
                .ok_or(ActionError::Expired)
        }

        fn apply_efficiency(&self, _target: &ProcessTarget) -> Result<(), ActionError> {
            Ok(())
        }

        fn apply_low_priority(&self, _target: &ProcessTarget) -> Result<(), ActionError> {
            Ok(())
        }

        fn restore(&self, target: &ProcessTarget, prior: &PriorState) -> Result<(), ActionError> {
            if self.fail_restore {
                return Err(ActionError::Denied);
            }
            let mut slots = self.slots.borrow_mut();
            let slot = slots.get_mut(&target.pid).ok_or(ActionError::Expired)?;
            slot.state = *prior;
            self.restored.borrow_mut().push(target.pid);
            Ok(())
        }

        fn verify_applied(
            &self,
            _target: &ProcessTarget,
            _ecoqos: bool,
        ) -> Result<bool, ActionError> {
            Ok(true)
        }
    }

    fn adjust(pid: u32, previous: u32, applied: u32) -> ProcessAdjust {
        ProcessAdjust {
            pid,
            name: format!("app{pid}.exe"),
            exe: format!(r"C:\apps\app{pid}.exe"),
            start_time: 1_000 + pid as u64,
            previous_priority: previous,
            applied_priority: applied,
            previous_throttling: crate::domain::session::ThrottlingState {
                control: 0,
                state: 0,
            },
            applied_throttling: crate::domain::session::ThrottlingState {
                control: THROTTLING_CONTROL_ON,
                state: THROTTLING_STATE_ON,
            },
            on_app_exit: crate::domain::session::OnAppExit::ExpiresWithProcess,
        }
    }

    fn manifest(changes: Vec<SessionChange>) -> SessionManifest {
        SessionManifest {
            schema_version: crate::domain::session::SCHEMA_VERSION,
            session_id: "20261209-101403-aaaa".into(),
            preset: "custom".into(),
            started_at: "2026-12-09T10:14:03-03:00".into(),
            expires_at: None,
            changes,
        }
    }

    fn applied() -> PriorState {
        PriorState {
            priority_class: BELOW_NORMAL_PRIORITY_CLASS,
            throttle_control: THROTTLING_CONTROL_ON,
            throttle_state: THROTTLING_STATE_ON,
        }
    }

    #[test]
    fn restores_in_reverse_order_and_verifies() {
        let a = adjust(10, 32, BELOW_NORMAL_PRIORITY_CLASS);
        let b = adjust(20, 32, BELOW_NORMAL_PRIORITY_CLASS);
        let control = FakeControl::new(&[(10, applied()), (20, applied())]);
        let report = restore(
            &control,
            &manifest(vec![
                SessionChange::EfficiencyMode(a),
                SessionChange::EfficiencyMode(b),
            ]),
        );
        assert_eq!(report.restored(), 2);
        assert_eq!(report.failed(), 0);
        assert_eq!(*control.restored.borrow(), vec![20, 10]);
    }

    #[test]
    fn an_expired_process_is_not_an_error() {
        let control = FakeControl::new(&[]);
        let report = restore(
            &control,
            &manifest(vec![SessionChange::EfficiencyMode(adjust(
                10,
                32,
                BELOW_NORMAL_PRIORITY_CLASS,
            ))]),
        );
        assert_eq!(report.expired(), 1);
        assert!(!report.needs_retry());
    }

    #[test]
    fn a_state_changed_outside_the_app_is_not_overwritten() {
        let user_state = PriorState {
            priority_class: 32_768,
            throttle_control: 0,
            throttle_state: 0,
        };
        let control = FakeControl::new(&[(10, user_state)]);
        let report = restore(
            &control,
            &manifest(vec![SessionChange::EfficiencyMode(adjust(
                10,
                32,
                BELOW_NORMAL_PRIORITY_CLASS,
            ))]),
        );
        assert_eq!(report.external(), 1);
        assert!(control.restored.borrow().is_empty());
        assert_eq!(
            control
                .read_state(&control.target_state(10).unwrap())
                .unwrap(),
            user_state
        );
    }

    #[test]
    fn an_already_restored_state_is_not_an_error() {
        let prior = PriorState {
            priority_class: 32,
            throttle_control: 0,
            throttle_state: 0,
        };
        let control = FakeControl::new(&[(10, prior)]);
        let report = restore(
            &control,
            &manifest(vec![SessionChange::EfficiencyMode(adjust(
                10,
                32,
                BELOW_NORMAL_PRIORITY_CLASS,
            ))]),
        );
        assert_eq!(report.restored(), 1);
        assert_eq!(report.failed(), 0);
        assert!(control.restored.borrow().is_empty());
    }

    #[test]
    fn a_failed_restore_keeps_the_manifest_for_retry() {
        let mut control = FakeControl::new(&[(10, applied())]);
        control.fail_restore = true;
        let report = restore(
            &control,
            &manifest(vec![SessionChange::EfficiencyMode(adjust(
                10,
                32,
                BELOW_NORMAL_PRIORITY_CLASS,
            ))]),
        );
        assert_eq!(report.failed(), 1);
        assert!(report.needs_retry());
    }

    #[test]
    fn the_change_keeps_identity_and_previous_state() {
        let target = ProcessTarget {
            pid: 10,
            name: "app10.exe".into(),
            exe: r"C:\apps\app10.exe".into(),
            start_time: 1_010,
            critical: false,
            foreground: false,
        };
        let prior = PriorState {
            priority_class: 32,
            throttle_control: 0,
            throttle_state: 0,
        };
        let change = change_from_adjust(&target, &prior, true);
        let stored = change.process();
        assert_eq!(stored.pid, 10);
        assert_eq!(stored.start_time, 1_010);
        assert_eq!(stored.previous_priority, 32);
        assert_eq!(stored.applied_priority, BELOW_NORMAL_PRIORITY_CLASS);
        assert_eq!(stored.applied_throttling.control, THROTTLING_CONTROL_ON);
        assert_eq!(prior_state(stored), prior);

        let priority_only = change_from_adjust(&target, &prior, false);
        assert_eq!(
            priority_only.process().applied_throttling,
            stored.previous_throttling
        );
    }
}
