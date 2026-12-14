//! Session restore (plan sections 6.4 and 6.6): replay the recorded
//! adjustments in reverse order, revalidating identity, without overwriting a
//! state the user changed outside the app. Pure except for the injected port.

use crate::domain::session::{
    normalize_guid, OnAppExit, PowerPlanAdjust, ProcessAdjust, SessionChange, SessionManifest,
    BALANCED_GUID, BELOW_NORMAL_PRIORITY_CLASS, THROTTLING_CONTROL_ON, THROTTLING_STATE_ON,
};
use crate::ports::actions::{
    ActionError, PowerPlanControl, PriorState, ProcessControl, ProcessTarget,
};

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

/// What is still pending on disk, counted by kind. Every manifest that
/// survived in `storage::sessions` at startup is pending: the previous
/// run ended (cleanly or abruptly) without restoring it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PendingSummary {
    pub sessions: usize,
    pub changes: usize,
    pub process_changes: usize,
    pub power_plans: usize,
}

pub fn pending_summary(manifests: &[SessionManifest]) -> PendingSummary {
    let mut summary = PendingSummary {
        sessions: manifests.len(),
        ..PendingSummary::default()
    };
    for manifest in manifests {
        for change in &manifest.changes {
            summary.changes += 1;
            match change {
                SessionChange::PowerPlan(_) => summary.power_plans += 1,
                SessionChange::EfficiencyMode(_) | SessionChange::LowPriority(_) => {
                    summary.process_changes += 1;
                }
            }
        }
    }
    summary
}

/// The interrupted-session notice (plan section 6.6): it reports pending
/// changes and states that nothing was restored on its own. `None` when
/// nothing is pending.
pub fn orphan_message(summary: &PendingSummary) -> Option<String> {
    if summary.changes == 0 {
        return None;
    }
    let heading = if summary.sessions == 1 {
        "Sesión interrumpida"
    } else {
        "Sesiones interrumpidas"
    };
    let verb = if summary.changes == 1 {
        "queda"
    } else {
        "quedan"
    };
    let noun = if summary.changes == 1 {
        "cambio"
    } else {
        "cambios"
    };
    let mut detail = String::new();
    if summary.process_changes > 0 || summary.power_plans > 0 {
        let mut parts = Vec::new();
        if summary.process_changes > 0 {
            parts.push(format!("{} de procesos", summary.process_changes));
        }
        if summary.power_plans > 0 {
            parts.push(format!("{} de plan de energía", summary.power_plans));
        }
        detail = format!(" ({})", parts.join("; "));
    }
    Some(format!(
        "{heading}: {verb} {} {noun} por restaurar{detail}. Nada se restauró solo: revísalos en «Sesión e historial».",
        summary.changes
    ))
}

/// Builds the manifest entry after a power-plan change was applied.
pub fn power_change(previous: &str, applied: &str) -> SessionChange {
    SessionChange::PowerPlan(PowerPlanAdjust {
        previous: normalize_guid(previous),
        applied: normalize_guid(applied),
        on_app_exit: OnAppExit::Restore,
    })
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
    /// `None` for the power plan, which belongs to no process.
    pub pid: Option<u32>,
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

/// Restores every change of the manifest in reverse order (processes
/// first, then the power plan, when the plan was recorded first).
/// Idempotent: restoring an already restored state does nothing and is
/// not an error.
pub fn restore(
    control: &dyn ProcessControl,
    power: &dyn PowerPlanControl,
    manifest: &SessionManifest,
) -> RestoreReport {
    let mut report = RestoreReport::default();
    for change in manifest.changes.iter().rev() {
        report.changes.push(restore_change(control, power, change));
    }
    report
}

/// Restores only the power-plan changes (plan section 6.6): when the app
/// exits, process adjustments stay until their process ends, so they are
/// neither touched nor reported here. Returns an empty report when the
/// manifest has no power change.
pub fn restore_power(power: &dyn PowerPlanControl, manifest: &SessionManifest) -> RestoreReport {
    let mut report = RestoreReport::default();
    for change in manifest.changes.iter().rev() {
        if let SessionChange::PowerPlan(adjust) = change {
            if adjust.on_app_exit == OnAppExit::Restore {
                report.changes.push(restore_power_plan(power, adjust));
            }
        }
    }
    report
}

fn restore_change(
    control: &dyn ProcessControl,
    power: &dyn PowerPlanControl,
    change: &SessionChange,
) -> ChangeReport {
    let adjust = match change {
        SessionChange::PowerPlan(adjust) => return restore_power_plan(power, adjust),
        SessionChange::EfficiencyMode(adjust) | SessionChange::LowPriority(adjust) => adjust,
    };
    let report = |status| ChangeReport {
        pid: Some(adjust.pid),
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

/// Restores the previous plan by GUID (plan section 6.6): idempotent,
/// never overwrites a plan the user changed outside the app, and never
/// invents a GUID when the previous plan is gone.
fn restore_power_plan(power: &dyn PowerPlanControl, adjust: &PowerPlanAdjust) -> ChangeReport {
    let previous = normalize_guid(&adjust.previous);
    let applied = normalize_guid(&adjust.applied);
    let report = |status| ChangeReport {
        pid: None,
        name: String::from("Plan de energía"),
        status,
    };
    let active = match power.active_plan() {
        Ok(plan) => normalize_guid(&plan.guid),
        Err(error) => return report(ChangeStatus::Failed(error.to_string())),
    };
    if active == previous {
        return report(ChangeStatus::Restored);
    }
    if active != applied {
        return report(ChangeStatus::ExternalChange);
    }
    match power.list_plans() {
        Ok(plans)
            if !plans
                .iter()
                .any(|plan| normalize_guid(&plan.guid) == previous) =>
        {
            return report(ChangeStatus::Failed(format!(
                "el plan previo ya no existe: elige Equilibrado ({BALANCED_GUID}) a mano"
            )));
        }
        Ok(_) => {}
        Err(error) => return report(ChangeStatus::Failed(error.to_string())),
    }
    if let Err(error) = power.set_active(&previous) {
        return report(ChangeStatus::Failed(error.to_string()));
    }
    match power.active_plan() {
        Ok(plan) if normalize_guid(&plan.guid) == previous => report(ChangeStatus::Restored),
        Ok(_) => report(ChangeStatus::Failed(String::from(
            "no se pudo confirmar la restauración del plan",
        ))),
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
                session_id: 1,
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

    /// Fake power-plan port for the session restore tests.
    struct FakePowerPlanControl {
        active: std::cell::RefCell<String>,
        plans: Vec<String>,
        set_calls: std::cell::Cell<u32>,
    }

    impl FakePowerPlanControl {
        fn new(active: &str, plans: &[&str]) -> Self {
            FakePowerPlanControl {
                active: std::cell::RefCell::new(active.into()),
                plans: plans.iter().map(|guid| (*guid).into()).collect(),
                set_calls: std::cell::Cell::new(0),
            }
        }
    }

    impl PowerPlanControl for FakePowerPlanControl {
        fn active_plan(&self) -> Result<crate::ports::actions::PowerPlanInfo, ActionError> {
            Ok(crate::ports::actions::PowerPlanInfo {
                guid: self.active.borrow().clone(),
                name: String::new(),
                active: true,
            })
        }

        fn list_plans(&self) -> Result<Vec<crate::ports::actions::PowerPlanInfo>, ActionError> {
            Ok(self
                .plans
                .iter()
                .map(|guid| crate::ports::actions::PowerPlanInfo {
                    guid: guid.clone(),
                    name: String::new(),
                    active: *guid == *self.active.borrow(),
                })
                .collect())
        }

        fn set_active(&self, guid: &str) -> Result<(), ActionError> {
            self.set_calls.set(self.set_calls.get() + 1);
            *self.active.borrow_mut() = guid.into();
            Ok(())
        }
    }

    const BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
    const HIGH_PERF: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
    const SAVER: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";

    /// Process-only restore with an inert power fake (existing tests).
    fn restore_default(control: &FakeControl, manifest: &SessionManifest) -> RestoreReport {
        let power = FakePowerPlanControl::new(BALANCED, &[BALANCED, HIGH_PERF]);
        restore(control, &power, manifest)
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
        let report = restore_default(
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
    fn twenty_sessions_restore_completely() {
        let states: Vec<(u32, PriorState)> = (0..20).map(|i| (100 + i, applied())).collect();
        let control = FakeControl::new(&states);
        for (round, pid) in (100..120).enumerate() {
            let mut session = manifest(vec![SessionChange::EfficiencyMode(adjust(
                pid,
                32,
                BELOW_NORMAL_PRIORITY_CLASS,
            ))]);
            session.session_id = format!("20261209-1014{round:02}-aaaa");
            let report = restore_default(&control, &session);
            assert_eq!(report.restored(), 1, "session {round}");
            assert_eq!(report.failed(), 0, "session {round}");
            assert!(!report.needs_retry(), "session {round}");
        }
        assert_eq!(control.restored.borrow().len(), 20);
    }

    #[test]
    fn an_expired_process_is_not_an_error() {
        let control = FakeControl::new(&[]);
        let report = restore_default(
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
        let report = restore_default(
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
        let report = restore_default(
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
        let report = restore_default(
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
    fn the_power_change_keeps_both_guids_lowercased() {
        let change = power_change(BALANCED, "8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C");
        assert_eq!(change.kind(), "power_plan");
        if let SessionChange::PowerPlan(adjust) = &change {
            assert_eq!(adjust.previous, BALANCED);
            assert_eq!(adjust.applied, HIGH_PERF);
        } else {
            panic!("expected a power plan change");
        }
    }

    #[test]
    fn power_plan_restores_by_guid_and_is_idempotent() {
        let control = FakeControl::new(&[]);
        let power = FakePowerPlanControl::new(HIGH_PERF, &[BALANCED, HIGH_PERF]);
        let manifest = manifest(vec![power_change(BALANCED, HIGH_PERF)]);
        let report = restore(&control, &power, &manifest);
        assert_eq!(report.restored(), 1);
        assert_eq!(*power.active.borrow(), BALANCED);
        assert_eq!(power.set_calls.get(), 1);
        assert_eq!(report.changes[0].pid, None);

        let again = restore(&control, &power, &manifest);
        assert_eq!(again.restored(), 1);
        assert_eq!(power.set_calls.get(), 1);
    }

    #[test]
    fn a_power_plan_changed_outside_the_app_is_not_overwritten() {
        let control = FakeControl::new(&[]);
        let power = FakePowerPlanControl::new(SAVER, &[BALANCED, HIGH_PERF, SAVER]);
        let report = restore(
            &control,
            &power,
            &manifest(vec![power_change(BALANCED, HIGH_PERF)]),
        );
        assert_eq!(report.external(), 1);
        assert_eq!(*power.active.borrow(), SAVER);
        assert_eq!(power.set_calls.get(), 0);
    }

    #[test]
    fn a_gone_previous_plan_fails_without_inventing_a_guid() {
        let control = FakeControl::new(&[]);
        let power = FakePowerPlanControl::new(HIGH_PERF, &[HIGH_PERF]);
        let report = restore(
            &control,
            &power,
            &manifest(vec![power_change(BALANCED, HIGH_PERF)]),
        );
        assert_eq!(report.failed(), 1);
        assert!(report.needs_retry());
        assert_eq!(*power.active.borrow(), HIGH_PERF);
        match &report.changes[0].status {
            ChangeStatus::Failed(reason) => assert!(reason.contains("Equilibrado"), "{reason}"),
            other => panic!("expected failure, got {other:?}"),
        }
    }

    #[test]
    fn a_mixed_manifest_restores_processes_before_the_power_plan() {
        let control = FakeControl::new(&[(10, applied())]);
        let power = FakePowerPlanControl::new(HIGH_PERF, &[BALANCED, HIGH_PERF]);
        let manifest = manifest(vec![
            power_change(BALANCED, HIGH_PERF),
            SessionChange::EfficiencyMode(adjust(10, 32, BELOW_NORMAL_PRIORITY_CLASS)),
        ]);
        let report = restore(&control, &power, &manifest);
        assert_eq!(report.restored(), 2);
        assert_eq!(report.changes[0].pid, Some(10));
        assert_eq!(report.changes[1].name, "Plan de energía");
    }

    #[test]
    fn exiting_restores_only_the_power_plan() {
        let control = FakeControl::new(&[(10, applied())]);
        let power = FakePowerPlanControl::new(HIGH_PERF, &[BALANCED, HIGH_PERF]);
        let manifest = manifest(vec![
            power_change(BALANCED, HIGH_PERF),
            SessionChange::EfficiencyMode(adjust(10, 32, BELOW_NORMAL_PRIORITY_CLASS)),
        ]);
        let report = restore_power(&power, &manifest);
        assert_eq!(report.restored(), 1);
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].pid, None);
        assert_eq!(*power.active.borrow(), BALANCED);
        // The process adjustment stays: it expires with its process.
        assert!(control.restored.borrow().is_empty());
    }

    #[test]
    fn a_manifest_without_a_power_change_restores_nothing_on_exit() {
        let power = FakePowerPlanControl::new(HIGH_PERF, &[BALANCED, HIGH_PERF]);
        let report = restore_power(
            &power,
            &manifest(vec![SessionChange::EfficiencyMode(adjust(
                10,
                32,
                BELOW_NORMAL_PRIORITY_CLASS,
            ))]),
        );
        assert!(report.changes.is_empty());
        assert_eq!(*power.active.borrow(), HIGH_PERF);
        assert_eq!(power.set_calls.get(), 0);
    }

    #[test]
    fn pending_summary_counts_sessions_and_changes_by_kind() {
        let manifests = vec![
            manifest(vec![
                power_change(BALANCED, HIGH_PERF),
                SessionChange::EfficiencyMode(adjust(10, 32, BELOW_NORMAL_PRIORITY_CLASS)),
            ]),
            manifest(vec![SessionChange::LowPriority(adjust(
                20,
                32,
                BELOW_NORMAL_PRIORITY_CLASS,
            ))]),
        ];
        let summary = pending_summary(&manifests);
        assert_eq!(summary.sessions, 2);
        assert_eq!(summary.changes, 3);
        assert_eq!(summary.process_changes, 2);
        assert_eq!(summary.power_plans, 1);
        assert_eq!(
            orphan_message(&summary).unwrap(),
            "Sesiones interrumpidas: quedan 3 cambios por restaurar (2 de procesos; 1 de plan de energía). Nada se restauró solo: revísalos en «Sesión e historial»."
        );
    }

    #[test]
    fn orphan_message_is_none_without_pending_changes() {
        assert_eq!(orphan_message(&PendingSummary::default()), None);
        assert_eq!(pending_summary(&[]), PendingSummary::default());
    }

    #[test]
    fn orphan_message_uses_the_singular_for_one_change() {
        let manifests = vec![manifest(vec![power_change(BALANCED, HIGH_PERF)])];
        let message = orphan_message(&pending_summary(&manifests)).unwrap();
        assert_eq!(
            message,
            "Sesión interrumpida: queda 1 cambio por restaurar (1 de plan de energía). Nada se restauró solo: revísalos en «Sesión e historial»."
        );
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
            session_id: 1,
        };
        let prior = PriorState {
            priority_class: 32,
            throttle_control: 0,
            throttle_state: 0,
        };
        let change = change_from_adjust(&target, &prior, true);
        let stored = change.process().unwrap();
        assert_eq!(stored.pid, 10);
        assert_eq!(stored.start_time, 1_010);
        assert_eq!(stored.previous_priority, 32);
        assert_eq!(stored.applied_priority, BELOW_NORMAL_PRIORITY_CLASS);
        assert_eq!(stored.applied_throttling.control, THROTTLING_CONTROL_ON);
        assert_eq!(prior_state(stored), prior);

        let priority_only = change_from_adjust(&target, &prior, false);
        assert_eq!(
            priority_only.process().unwrap().applied_throttling,
            stored.previous_throttling
        );
    }
}
