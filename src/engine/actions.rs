//! Action policy and execution (plan sections 6.2-6.4). The engine
//! validates against fresh state and runs exactly one operation; the
//! caller owns the confirmation and the reporting.

use crate::domain::audit::CloseResult;
use crate::domain::resources::ExternalContext;
use crate::ports::actions::{
    validate_stop, verify_stopped, ActionError, AppControl, ExternalControl, PowerPlanControl,
    PowerPlanInfo, PriorState, ProcessControl, ProcessTarget,
};
use std::time::Duration;

/// Outcome of one action: what happened, in the user's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    pub ok: bool,
    pub message: String,
}

/// Outcome of changing the active power plan (A2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerPlanOutcome {
    pub ok: bool,
    pub message: String,
    /// Plan active before the attempt, so the caller can open a session.
    pub previous: Option<PowerPlanInfo>,
    /// Normalized GUID asked for, once it was accepted as applicable.
    pub applied_guid: Option<String>,
    /// False when the asked plan was already active: no session opens.
    pub changed: bool,
}

/// Cambiar el plan de energía (A2): read before writing (S7), refuse a plan
/// that no longer exists instead of inventing a GUID (section 6.7), apply
/// once and verify by reading again.
pub fn set_power_plan(
    control: &dyn PowerPlanControl,
    target_guid: &str,
    confirmed: bool,
) -> PowerPlanOutcome {
    use crate::domain::session::{is_valid_guid, normalize_guid};
    let fail = |message: String, previous: Option<PowerPlanInfo>| PowerPlanOutcome {
        ok: false,
        message,
        previous,
        applied_guid: None,
        changed: false,
    };
    if !confirmed {
        return fail(ActionError::NotConfirmed.to_string(), None);
    }
    let target = normalize_guid(target_guid);
    if !is_valid_guid(&target) {
        return fail(format!("GUID de plan no válido: {target_guid}"), None);
    }
    let previous = match control.active_plan() {
        Ok(plan) => plan,
        Err(error) => return fail(error.to_string(), None),
    };
    if previous.guid == target {
        return PowerPlanOutcome {
            ok: true,
            message: String::from("ese plan ya está activo: no se hizo nada."),
            previous: Some(previous),
            applied_guid: Some(target),
            changed: false,
        };
    }
    match control.list_plans() {
        Ok(plans) if !plans.is_empty() && !plans.iter().any(|plan| plan.guid == target) => {
            return fail(
                String::from("ese plan ya no existe en este equipo: no se inventa un GUID."),
                Some(previous),
            );
        }
        Ok(_) => {}
        Err(error) => return fail(error.to_string(), Some(previous)),
    }
    if let Err(error) = control.set_active(&target) {
        return fail(error.to_string(), Some(previous));
    }
    match control.active_plan() {
        Ok(now) if now.guid == target => PowerPlanOutcome {
            ok: true,
            message: format!(
                "plan activo: {}. Cambia frecuencia, consumo y calor; no es un «boost». Se restaura desde la sesión.",
                if now.name.is_empty() { target.clone() } else { now.name.clone() }
            ),
            previous: Some(previous),
            applied_guid: Some(target),
            changed: true,
        },
        Ok(_) => {
            // Not confirmed: put the previous plan back before reporting.
            let _ = control.set_active(&previous.guid);
            fail(
                String::from("el cambio de plan no se confirmó; se restaura el previo"),
                Some(previous),
            )
        }
        Err(error) => fail(error.to_string(), Some(previous)),
    }
}

/// Detener WSL2: A2. Requires the external context seen by the
/// recommendation to still match (distros running, no containers), and an
/// explicit confirmation. One operation, verified afterwards.
pub fn stop_wsl(
    control: &dyn ExternalControl,
    seen: &ExternalContext,
    confirmed: bool,
) -> ActionOutcome {
    match run_stop(control, seen, confirmed, true) {
        Ok(()) => ActionOutcome {
            ok: true,
            message: String::from(
                "WSL2 detenido. Se cierran las terminales Linux; los archivos no se borran y vuelve al abrir una distro.",
            ),
        },
        Err(error) => ActionOutcome {
            ok: false,
            message: error.to_string(),
        },
    }
}

/// Detener Docker: A2. Same lifecycle; images and volumes persist.
pub fn stop_docker(
    control: &dyn ExternalControl,
    seen: &ExternalContext,
    confirmed: bool,
) -> ActionOutcome {
    match run_stop(control, seen, confirmed, false) {
        Ok(()) => ActionOutcome {
            ok: true,
            message: String::from(
                "Docker detenido. Se detienen los contenedores; las imágenes y volúmenes no se borran.",
            ),
        },
        Err(error) => ActionOutcome {
            ok: false,
            message: error.to_string(),
        },
    }
}

fn run_stop(
    control: &dyn ExternalControl,
    seen: &ExternalContext,
    confirmed: bool,
    wsl: bool,
) -> Result<(), ActionError> {
    validate_stop(seen, confirmed)?;
    // The state must still match what the recommendation saw: with
    // containers running, the stop is not offered (plan section 5.8).
    let containers_busy = seen
        .docker_running_containers
        .as_ref()
        .is_some_and(|containers| !containers.is_empty());
    if containers_busy {
        return Err(ActionError::Stale);
    }
    // Docker Desktop owns the WSL VM and starts it again right away; saying
    // so is clearer than reporting a stop that never sticks.
    if wsl && seen.docker_up == Some(true) {
        return Err(ActionError::Failed(String::from(
            "Docker Desktop está en marcha y volverá a iniciar WSL: detén Docker primero.",
        )));
    }
    if wsl {
        control.stop_wsl()?;
    } else {
        control.stop_docker()?;
    }
    // Verify: absent is success, unknown is accepted, alive is a failure.
    if !verify_stopped(control, wsl)? {
        return Err(ActionError::Failed(String::from(
            "el servicio sigue respondiendo después de la orden",
        )));
    }
    Ok(())
}

/// Process names the actions never touch (S2). Shared wording with the
/// advice suppressions of section 5.7.
pub const NEVER_TOUCH: &[&str] = &[
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "smss",
    "dwm",
    "svchost",
    "msmpeng",
    "securityhealthservice",
    "audiodg",
    "wudfhost",
    "fontdrvhost",
    "explorer",
    "rusty-cleaner",
];

/// Refuses a target the actions may never touch: the never list (S2),
/// critical processes (S2), executables under `%WINDIR%` (S2) and the own
/// process. The caller adds the foreground check (S3) because the engine
/// cannot observe the desktop.
pub fn reject_target(target: &ProcessTarget) -> Result<(), ActionError> {
    let windows_dir = std::env::var("WINDIR").ok();
    reject_target_in(target, windows_dir.as_deref())
}

/// Testable form of `reject_target`: the Windows directory is injected so
/// the policy does not depend on the machine running the tests.
fn reject_target_in(target: &ProcessTarget, windows_dir: Option<&str>) -> Result<(), ActionError> {
    let stem = target
        .name
        .strip_suffix(".exe")
        .unwrap_or(&target.name)
        .to_ascii_lowercase();
    if target.critical {
        return Err(ActionError::Critical);
    }
    if NEVER_TOUCH.contains(&stem.as_str()) {
        return Err(ActionError::SystemProcess);
    }
    if target.session_id == 0 {
        return Err(ActionError::SystemProcess);
    }
    if windows_dir.is_some_and(|root| {
        crate::engine::safety::path_under(
            std::path::Path::new(&target.exe),
            std::path::Path::new(root),
        )
    }) {
        return Err(ActionError::SystemProcess);
    }
    Ok(())
}

/// What an A1 adjustment leaves behind, in the user's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdjustOutcome {
    pub ok: bool,
    pub message: String,
    /// Previous state, so the caller can open a session and restore.
    pub prior: Option<PriorState>,
}

/// Modo eficiencia (A1): below-normal priority plus EcoQoS, the same
/// thing the Task Manager "Efficiency mode" does. Lifecycle of section
/// 6.4: revalidate (S4), read before writing (S7), apply, verify.
pub fn efficiency_mode(
    control: &dyn ProcessControl,
    seen: &ProcessTarget,
    confirmed: bool,
) -> AdjustOutcome {
    run_adjust(control, seen, confirmed, true)
}

/// Solo prioridad baja (A1): throttling untouched.
pub fn low_priority(
    control: &dyn ProcessControl,
    seen: &ProcessTarget,
    confirmed: bool,
) -> AdjustOutcome {
    run_adjust(control, seen, confirmed, false)
}

fn run_adjust(
    control: &dyn ProcessControl,
    seen: &ProcessTarget,
    confirmed: bool,
    ecoqos: bool,
) -> AdjustOutcome {
    let denied = || AdjustOutcome {
        ok: false,
        message: String::from("falta la confirmación del usuario"),
        prior: None,
    };
    if !confirmed {
        return denied();
    }
    if let Err(error) = reject_target(seen) {
        return AdjustOutcome {
            ok: false,
            message: error.to_string(),
            prior: None,
        };
    }
    // Fresh identity check (S4) and previous state (S7): if the previous
    // state cannot be read, nothing is applied.
    let fresh = match control.target_state(seen.pid) {
        Ok(fresh) => fresh,
        Err(ActionError::Denied) => {
            return AdjustOutcome {
                ok: false,
                message: ActionError::Denied.to_string(),
                prior: None,
            }
        }
        Err(ActionError::Expired) => {
            return AdjustOutcome {
                ok: false,
                message: String::from("la app se cerró. No se hizo nada."),
                prior: None,
            }
        }
        Err(error) => {
            return AdjustOutcome {
                ok: false,
                message: error.to_string(),
                prior: None,
            }
        }
    };
    if fresh.start_time != seen.start_time || fresh.exe != seen.exe {
        return AdjustOutcome {
            ok: false,
            message: ActionError::Reused.to_string(),
            prior: None,
        };
    }
    if fresh.critical {
        return AdjustOutcome {
            ok: false,
            message: String::from("es un proceso crítico: no se toca"),
            prior: None,
        };
    }
    if fresh.foreground {
        return AdjustOutcome {
            ok: false,
            message: ActionError::Foreground.to_string(),
            prior: None,
        };
    }
    let prior = match control.read_state(&fresh) {
        Ok(prior) => prior,
        Err(ActionError::Expired) => {
            return AdjustOutcome {
                ok: false,
                message: String::from("la app se cerró. No se hizo nada."),
                prior: None,
            }
        }
        Err(error) => {
            return AdjustOutcome {
                ok: false,
                message: error.to_string(),
                prior: None,
            }
        }
    };
    let applied = if ecoqos {
        control.apply_efficiency(&fresh)
    } else {
        control.apply_low_priority(&fresh)
    };
    if let Err(ActionError::Expired) = applied {
        return AdjustOutcome {
            ok: false,
            message: String::from("la app se cerró. No se hizo nada."),
            prior: None,
        };
    }
    if let Err(error) = applied {
        // A partial write (priority set, throttling denied) is rolled back
        // before reporting, so nothing is left half applied.
        let rolled_back = control.restore(&fresh, &prior).is_ok();
        return AdjustOutcome {
            ok: false,
            message: if rolled_back {
                format!("{error}. Se restauró el estado previo.")
            } else {
                format!("{error}. No se pudo restaurar el estado previo: usa «Restaurar ya».")
            },
            prior: Some(prior),
        };
    }
    let verified = match control.verify_applied(&fresh, ecoqos) {
        Ok(verified) => verified,
        Err(ActionError::Expired) => {
            // Applied and then gone: the adjustment dies with the process.
            return AdjustOutcome {
                ok: true,
                message: String::from(
                    "ajustado, y la app se cerró justo después: el ajuste caduca solo.",
                ),
                prior: Some(prior),
            };
        }
        Err(_) => false,
    };
    if !verified {
        let rolled_back = control.restore(&fresh, &prior).is_ok();
        return AdjustOutcome {
            ok: false,
            message: if rolled_back {
                String::from("el ajuste no se confirmó; se restauró el estado previo")
            } else {
                String::from("el ajuste no se confirmó y no se pudo restaurar; usa «Restaurar ya»")
            },
            prior: Some(prior),
        };
    }
    AdjustOutcome {
        ok: true,
        message: if ecoqos {
            String::from(
                "modo eficiencia aplicado: sigue vivo, con menos turnos de CPU y en núcleos eficientes. Se restaura desde la sesión.",
            )
        } else {
            String::from(
                "prioridad baja aplicada: sigue vivo, con menos turnos cuando hay competencia. Se restaura desde la sesión.",
            )
        },
        prior: Some(prior),
    }
}

/// Restore of one adjustment (section 6.4 step 8): idempotent; a process
/// that is already gone is reported as expired, not as a failure.
pub fn restore_adjustment(
    control: &dyn ProcessControl,
    target: &ProcessTarget,
    prior: &PriorState,
) -> AdjustOutcome {
    match control.restore(target, prior) {
        Ok(()) => match control.read_state(target) {
            Ok(now) if now == *prior => AdjustOutcome {
                ok: true,
                message: String::from("estado previo restaurado."),
                prior: Some(*prior),
            },
            Ok(_) => AdjustOutcome {
                ok: false,
                message: String::from("no se pudo confirmar la restauración."),
                prior: Some(*prior),
            },
            Err(ActionError::Expired) => AdjustOutcome {
                ok: true,
                message: String::from(
                    "el proceso ya no existe: el ajuste caducó con él. Nada que restaurar.",
                ),
                prior: Some(*prior),
            },
            Err(error) => AdjustOutcome {
                ok: false,
                message: error.to_string(),
                prior: Some(*prior),
            },
        },
        Err(ActionError::Expired) => AdjustOutcome {
            ok: true,
            message: String::from(
                "el proceso ya no existe: el ajuste caducó con él. Nada que restaurar.",
            ),
            prior: Some(*prior),
        },
        Err(error) => AdjustOutcome {
            ok: false,
            message: error.to_string(),
            prior: Some(*prior),
        },
    }
}

/// What a close left behind, plus the code the audit trail stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseOutcome {
    pub result: CloseResult,
    pub message: String,
}

impl CloseOutcome {
    /// True only when the process actually exited.
    pub fn ok(&self) -> bool {
        matches!(self.result, CloseResult::Closed)
    }
}

/// Maps a port failure to the history code the user will see.
fn close_error(error: ActionError) -> CloseOutcome {
    let result = match error {
        ActionError::Expired => CloseResult::Expired,
        ActionError::Denied => CloseResult::Denied,
        ActionError::Reused => CloseResult::Stale,
        ActionError::NotConfirmed
        | ActionError::Stale
        | ActionError::SystemProcess
        | ActionError::Critical
        | ActionError::Foreground => CloseResult::Refused,
        _ => CloseResult::Failed,
    };
    CloseOutcome {
        result,
        message: error.to_string(),
    }
}

/// Revalidates identity, criticality and focus right before closing (S2-S4).
fn revalidate_for_close(
    process: &dyn ProcessControl,
    seen: &ProcessTarget,
) -> Result<ProcessTarget, CloseOutcome> {
    let fresh = process.target_state(seen.pid).map_err(close_error)?;
    if fresh.start_time != seen.start_time || fresh.exe != seen.exe {
        return Err(close_error(ActionError::Reused));
    }
    reject_target(&fresh).map_err(close_error)?;
    if fresh.foreground {
        return Err(close_error(ActionError::Foreground));
    }
    Ok(fresh)
}

/// Cerrar app (A2): `WM_CLOSE` on every visible window, then up to ten
/// seconds of wait (S5). An app that only hides in the tray is reported as
/// such, never as closed.
pub fn close_app(
    process: &dyn ProcessControl,
    app: &dyn AppControl,
    seen: &ProcessTarget,
    confirmed: bool,
) -> CloseOutcome {
    if !confirmed {
        return close_error(ActionError::NotConfirmed);
    }
    let fresh = match revalidate_for_close(process, seen) {
        Ok(fresh) => fresh,
        Err(outcome) => return outcome,
    };
    let asked = match app.close_windows(&fresh) {
        Ok(asked) => asked,
        Err(error) => return close_error(error),
    };
    if asked == 0 {
        return CloseOutcome {
            result: CloseResult::NoWindow,
            message: String::from(
                "esta app no tiene ventana visible. Ciérrala desde la bandeja o usa el cierre forzado aparte.",
            ),
        };
    }
    match app.wait_for_exit(&fresh, Duration::from_secs(10)) {
        Ok(true) => CloseOutcome {
            result: CloseResult::Closed,
            message: String::from("app cerrada correctamente."),
        },
        Ok(false) => CloseOutcome {
            result: CloseResult::MinimizedToTray,
            message: String::from(
                "la app se minimizó a la bandeja: salió de la ventana, no del proceso. Sigue viva.",
            ),
        },
        Err(error) => close_error(error),
    }
}

/// Forzar cierre (A3): a separate step, only with its own confirmation.
/// No restoration: unsaved changes are lost.
pub fn force_close_app(
    process: &dyn ProcessControl,
    app: &dyn AppControl,
    seen: &ProcessTarget,
    confirmed: bool,
) -> CloseOutcome {
    if !confirmed {
        return close_error(ActionError::NotConfirmed);
    }
    let fresh = match revalidate_for_close(process, seen) {
        Ok(fresh) => fresh,
        Err(outcome) => return outcome,
    };
    match app.force_close(&fresh) {
        Ok(()) => {}
        Err(ActionError::Expired) => {
            return CloseOutcome {
                result: CloseResult::Closed,
                message: String::from("el proceso ya no existía: nada que forzar."),
            }
        }
        Err(error) => return close_error(error),
    }
    match app.wait_for_exit(&fresh, Duration::from_secs(2)) {
        Ok(true) => CloseOutcome {
            result: CloseResult::Closed,
            message: String::from(
                "app cerrada a la fuerza. Se pierden los cambios sin guardar; no hay restauración.",
            ),
        },
        Ok(false) => CloseOutcome {
            result: CloseResult::Failed,
            message: String::from("la orden de forzar se envió, pero el proceso sigue vivo."),
        },
        Err(error) => close_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct FakeControl {
        context: ExternalContext,
        stop_calls: std::cell::Cell<u32>,
        /// When true, the stop succeeds but the service keeps answering.
        stuck: bool,
    }

    impl FakeControl {
        fn new(context: ExternalContext) -> Self {
            FakeControl {
                context,
                stop_calls: std::cell::Cell::new(0),
                stuck: false,
            }
        }

        fn stuck(context: ExternalContext) -> Self {
            FakeControl {
                context,
                stop_calls: std::cell::Cell::new(0),
                stuck: true,
            }
        }
    }

    impl FakeControl {
        fn stopped_already(&self) -> bool {
            self.stop_calls.get() > 0
        }
    }

    impl ExternalControl for FakeControl {
        fn context(&self) -> ExternalContext {
            let mut context = self.context.clone();
            if self.stopped_already() {
                if self.stuck {
                    context.docker_up = Some(true);
                } else {
                    context.wsl_running_distros = Some(Vec::new());
                    context.docker_up = Some(false);
                }
            }
            context
        }

        fn stop_wsl(&self) -> Result<(), ActionError> {
            self.stop_calls.set(self.stop_calls.get() + 1);
            Ok(())
        }

        fn stop_docker(&self) -> Result<(), ActionError> {
            self.stop_calls.set(self.stop_calls.get() + 1);
            Ok(())
        }
    }

    fn running_distro() -> ExternalContext {
        ExternalContext {
            wsl_running_distros: Some(vec![String::from("Ubuntu")]),
            docker_running_containers: Some(Vec::new()),
            docker_up: Some(false),

            startup_apps: Vec::new(),

            pending_changes: 0,

            pending_since: None,
        }
    }

    /// Fake of the process port for the security matrix of section 10.4.
    struct FakeProcessControl {
        pid: u32,
        name: String,
        exe: String,
        start_time: u64,
        critical: bool,
        /// The target owns the foreground window.
        foreground: bool,
        /// The fresh target_state answers a different start time.
        reused: bool,
        /// The process is gone when opened.
        gone: bool,
        /// Windows denies the handle.
        denied: bool,
        prior: PriorState,
        /// verify_applied answers false.
        not_verified: bool,
        apply_calls: std::cell::Cell<u32>,
        restore_calls: std::cell::Cell<u32>,
    }

    impl FakeProcessControl {
        fn target() -> ProcessTarget {
            ProcessTarget {
                pid: 4120,
                name: String::from("chrome.exe"),
                exe: String::from(r"C:\Program Files\chrome.exe"),
                start_time: 134_409_475_230_000_000,
                critical: false,
                foreground: false,
                session_id: 1,
            }
        }

        fn fake() -> FakeProcessControl {
            FakeProcessControl {
                pid: 4120,
                name: String::from("chrome.exe"),
                exe: String::from(r"C:\Program Files\chrome.exe"),
                start_time: 134_409_475_230_000_000,
                critical: false,
                foreground: false,
                reused: false,
                gone: false,
                denied: false,
                prior: PriorState {
                    priority_class: 32,
                    throttle_control: 0,
                    throttle_state: 0,
                },
                not_verified: false,
                apply_calls: std::cell::Cell::new(0),
                restore_calls: std::cell::Cell::new(0),
            }
        }
    }

    impl ProcessControl for FakeProcessControl {
        fn target_state(&self, _pid: u32) -> Result<ProcessTarget, ActionError> {
            if self.gone {
                return Err(ActionError::Expired);
            }
            if self.denied {
                return Err(ActionError::Denied);
            }
            Ok(ProcessTarget {
                pid: self.pid,
                name: self.name.clone(),
                exe: self.exe.clone(),
                start_time: if self.reused {
                    self.start_time + 1
                } else {
                    self.start_time
                },
                critical: self.critical,
                foreground: self.foreground,
                session_id: 1,
            })
        }

        fn read_state(&self, _target: &ProcessTarget) -> Result<PriorState, ActionError> {
            if self.gone {
                return Err(ActionError::Expired);
            }
            if self.denied {
                return Err(ActionError::Denied);
            }
            Ok(self.prior)
        }

        fn apply_efficiency(&self, _target: &ProcessTarget) -> Result<(), ActionError> {
            self.apply_calls.set(self.apply_calls.get() + 1);
            if self.gone {
                return Err(ActionError::Expired);
            }
            Ok(())
        }

        fn apply_low_priority(&self, _target: &ProcessTarget) -> Result<(), ActionError> {
            self.apply_efficiency(_target)
        }

        fn restore(&self, _target: &ProcessTarget, _prior: &PriorState) -> Result<(), ActionError> {
            self.restore_calls.set(self.restore_calls.get() + 1);
            if self.gone {
                return Err(ActionError::Expired);
            }
            Ok(())
        }

        fn verify_applied(
            &self,
            _target: &ProcessTarget,
            _ecoqos: bool,
        ) -> Result<bool, ActionError> {
            Ok(!self.not_verified)
        }
    }

    /// Fake of the close port: no desktop involved.
    struct FakeAppControl {
        windows: usize,
        /// The process exits after the close or the force.
        exits: bool,
        force_denied: bool,
        close_calls: std::cell::Cell<u32>,
        force_calls: std::cell::Cell<u32>,
    }

    impl FakeAppControl {
        fn new(windows: usize, exits: bool) -> Self {
            FakeAppControl {
                windows,
                exits,
                force_denied: false,
                close_calls: std::cell::Cell::new(0),
                force_calls: std::cell::Cell::new(0),
            }
        }
    }

    impl AppControl for FakeAppControl {
        fn close_windows(&self, _target: &ProcessTarget) -> Result<usize, ActionError> {
            self.close_calls.set(self.close_calls.get() + 1);
            Ok(self.windows)
        }

        fn wait_for_exit(
            &self,
            _target: &ProcessTarget,
            _timeout: Duration,
        ) -> Result<bool, ActionError> {
            Ok(self.exits)
        }

        fn force_close(&self, _target: &ProcessTarget) -> Result<(), ActionError> {
            self.force_calls.set(self.force_calls.get() + 1);
            if self.force_denied {
                Err(ActionError::Denied)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn system_processes_are_never_touched() {
        let mut target = FakeProcessControl::target();
        target.name = String::from("svchost.exe");
        assert!(reject_target(&target).is_err());

        target.name = String::from("explorer.exe");
        assert!(reject_target(&target).is_err());

        target.name = String::from("chrome.exe");
        assert!(reject_target(&target).is_ok());

        target.critical = true;
        assert!(reject_target(&target).is_err());
    }

    #[test]
    fn session_zero_processes_are_refused() {
        let mut target = FakeProcessControl::target();
        target.session_id = 0;
        assert!(matches!(
            reject_target(&target),
            Err(ActionError::SystemProcess)
        ));
        target.session_id = 1;
        assert!(reject_target(&target).is_ok());
    }

    #[test]
    fn windows_binaries_are_refused_even_without_a_system_name() {
        let mut target = FakeProcessControl::target();
        target.name = String::from("cmd.exe");
        target.exe = String::from(r"C:\Windows\System32\cmd.exe");
        assert!(matches!(
            reject_target_in(&target, Some(r"C:\Windows")),
            Err(ActionError::SystemProcess)
        ));
        // Case and separators do not let a Windows binary slip through.
        assert!(matches!(
            reject_target_in(&target, Some(r"c:/WINDOWS")),
            Err(ActionError::SystemProcess)
        ));

        target.exe = String::from(r"C:\Program Files\cmd.exe");
        assert!(reject_target_in(&target, Some(r"C:\Windows")).is_ok());
        // Without a Windows directory the policy cannot check (non-Windows test host).
        assert!(reject_target_in(&target, None).is_ok());
    }

    #[test]
    fn efficiency_mode_runs_the_full_lifecycle() {
        let control = FakeProcessControl::fake();
        let seen = FakeProcessControl::target();
        let outcome = efficiency_mode(&control, &seen, true);
        assert!(outcome.ok, "{}", outcome.message);
        assert_eq!(control.apply_calls.get(), 1);
        assert!(outcome.prior.is_some());
    }

    #[test]
    fn efficiency_mode_needs_confirmation() {
        let control = FakeProcessControl::fake();
        let seen = FakeProcessControl::target();
        let outcome = efficiency_mode(&control, &seen, false);
        assert!(!outcome.ok);
        assert_eq!(control.apply_calls.get(), 0);
    }

    #[test]
    fn a_reused_pid_is_refused() {
        let mut control = FakeProcessControl::fake();
        control.reused = true;
        let seen = FakeProcessControl::target();
        let outcome = efficiency_mode(&control, &seen, true);
        assert!(!outcome.ok);
        assert_eq!(control.apply_calls.get(), 0);
    }

    #[test]
    fn a_gone_process_is_reported_without_red_alert() {
        let mut control = FakeProcessControl::fake();
        control.gone = true;
        let seen = FakeProcessControl::target();
        let outcome = efficiency_mode(&control, &seen, true);
        assert!(!outcome.ok);
        assert_eq!(control.apply_calls.get(), 0);
        assert_eq!(outcome.message, "la app se cerró. No se hizo nada.");
    }

    #[test]
    fn an_unreadable_previous_state_blocks_the_write() {
        let mut control = FakeProcessControl::fake();
        control.denied = true;
        let seen = FakeProcessControl::target();
        let outcome = efficiency_mode(&control, &seen, true);
        assert!(!outcome.ok);
        assert_eq!(control.apply_calls.get(), 0);
    }

    #[test]
    fn a_failed_verification_is_not_reported_as_success() {
        let mut control = FakeProcessControl::fake();
        control.not_verified = true;
        let seen = FakeProcessControl::target();
        let outcome = efficiency_mode(&control, &seen, true);
        assert!(!outcome.ok);
        assert_eq!(control.apply_calls.get(), 1);
    }

    #[test]
    fn restore_is_idempotent_and_expired_processes_are_not_errors() {
        let control = FakeProcessControl::fake();
        let target = FakeProcessControl::target();
        let first = restore_adjustment(&control, &target, &control.prior);
        assert!(first.ok);
        assert_eq!(control.restore_calls.get(), 1);
        let second = restore_adjustment(&control, &target, &control.prior);
        assert!(second.ok);
        assert_eq!(control.restore_calls.get(), 2);

        let mut gone = FakeProcessControl::fake();
        gone.gone = true;
        let outcome = restore_adjustment(&gone, &target, &gone.prior);
        assert!(outcome.ok, "{}", outcome.message);
    }

    #[test]
    fn low_priority_skips_the_throttling_semantics_but_uses_the_same_policy() {
        let control = FakeProcessControl::fake();
        let seen = FakeProcessControl::target();
        let outcome = low_priority(&control, &seen, false);
        assert!(!outcome.ok);
        assert_eq!(control.apply_calls.get(), 0);
    }

    #[test]
    fn stop_wsl_needs_confirmation() {
        let control = FakeControl::new(running_distro());
        let outcome = stop_wsl(&control, &running_distro(), false);
        assert!(!outcome.ok);
        assert_eq!(control.stop_calls.get(), 0);
    }

    #[test]
    fn stop_wsl_is_refused_while_docker_desktop_is_up() {
        let seen = ExternalContext {
            wsl_running_distros: Some(vec![String::from("Ubuntu")]),
            docker_running_containers: Some(Vec::new()),
            docker_up: Some(true),

            startup_apps: Vec::new(),

            pending_changes: 0,

            pending_since: None,
        };
        let control = FakeControl::new(seen.clone());
        let outcome = stop_wsl(&control, &seen, true);
        assert!(!outcome.ok);
        assert!(outcome.message.contains("Docker Desktop"));
        assert_eq!(control.stop_calls.get(), 0);
    }

    #[test]
    fn stop_wsl_runs_once_and_verifies() {
        let control = FakeControl::new(running_distro());
        let outcome = stop_wsl(&control, &running_distro(), true);
        assert!(outcome.ok, "{:?}", outcome.message);
        assert_eq!(control.stop_calls.get(), 1);
    }

    #[test]
    fn stop_is_refused_when_containers_were_seen_running() {
        let seen = ExternalContext {
            wsl_running_distros: Some(Vec::new()),
            docker_running_containers: Some(vec![String::from("postgres")]),
            docker_up: Some(true),

            startup_apps: Vec::new(),

            pending_changes: 0,

            pending_since: None,
        };
        let control = FakeControl::new(seen.clone());
        let outcome = stop_wsl(&control, &seen, true);
        assert!(!outcome.ok);
        assert_eq!(control.stop_calls.get(), 0);
    }

    #[test]
    fn stop_fails_when_the_service_keeps_answering() {
        let control = FakeControl::stuck(running_distro());
        let outcome = stop_wsl(&control, &running_distro(), true);
        assert!(!outcome.ok);
        assert_eq!(control.stop_calls.get(), 1);
    }

    #[test]
    fn stop_docker_follows_the_same_policy() {
        let context = ExternalContext {
            wsl_running_distros: Some(Vec::new()),
            docker_running_containers: Some(Vec::new()),
            docker_up: Some(true),

            startup_apps: Vec::new(),

            pending_changes: 0,

            pending_since: None,
        };
        let control = FakeControl::new(context.clone());
        let outcome = stop_docker(&control, &context, true);
        assert!(outcome.ok, "{:?}", outcome.message);

        let without_confirmation = stop_docker(&control, &context, false);
        assert!(!without_confirmation.ok);
    }

    #[test]
    fn close_needs_confirmation_and_does_nothing() {
        let process = FakeProcessControl::fake();
        let app = FakeAppControl::new(1, true);
        let outcome = close_app(&process, &app, &FakeProcessControl::target(), false);
        assert!(!outcome.ok());
        assert_eq!(app.close_calls.get(), 0);
    }

    #[test]
    fn close_without_a_visible_window_is_explained() {
        let process = FakeProcessControl::fake();
        let app = FakeAppControl::new(0, false);
        let outcome = close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::NoWindow);
        assert_eq!(app.close_calls.get(), 1);
        assert!(!outcome.ok());
    }

    #[test]
    fn a_tray_only_close_is_not_reported_as_closed() {
        let process = FakeProcessControl::fake();
        let app = FakeAppControl::new(2, false);
        let outcome = close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::MinimizedToTray);
        assert!(!outcome.ok());
    }

    #[test]
    fn close_reports_success_only_when_the_process_exits() {
        let process = FakeProcessControl::fake();
        let app = FakeAppControl::new(1, true);
        let outcome = close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Closed);
        assert!(outcome.ok());
    }

    #[test]
    fn close_refuses_the_foreground_process() {
        let mut process = FakeProcessControl::fake();
        process.foreground = true;
        let app = FakeAppControl::new(1, true);
        let outcome = close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Refused);
        assert_eq!(app.close_calls.get(), 0);
    }

    #[test]
    fn close_refuses_a_reused_pid_critical_target_and_system_name() {
        let mut reused = FakeProcessControl::fake();
        reused.reused = true;
        let app = FakeAppControl::new(1, true);
        let outcome = close_app(&reused, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Stale);
        assert_eq!(app.close_calls.get(), 0);

        let mut critical = FakeProcessControl::fake();
        critical.critical = true;
        let outcome = close_app(&critical, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Refused);
        assert_eq!(app.close_calls.get(), 0);

        let mut system = FakeProcessControl::fake();
        system.name = String::from("lsass.exe");
        let outcome = close_app(&system, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Refused);
        assert_eq!(app.close_calls.get(), 0);
    }

    #[test]
    fn close_maps_an_unreadable_target_to_denied() {
        let mut process = FakeProcessControl::fake();
        process.denied = true;
        let app = FakeAppControl::new(1, true);
        let outcome = close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Denied);
        assert_eq!(app.close_calls.get(), 0);
    }

    #[test]
    fn force_close_refuses_the_foreground_process() {
        let mut process = FakeProcessControl::fake();
        process.foreground = true;
        let app = FakeAppControl::new(1, true);
        let outcome = force_close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Refused);
        assert_eq!(app.force_calls.get(), 0);
    }

    #[test]
    fn efficiency_refuses_the_foreground_process() {
        let mut control = FakeProcessControl::fake();
        control.foreground = true;
        let seen = FakeProcessControl::target();
        let outcome = efficiency_mode(&control, &seen, true);
        assert!(!outcome.ok);
        assert_eq!(control.apply_calls.get(), 0);
    }

    #[test]
    fn force_close_is_a_separate_confirmed_step() {
        let process = FakeProcessControl::fake();
        let app = FakeAppControl::new(1, false);
        let outcome = force_close_app(&process, &app, &FakeProcessControl::target(), false);
        assert_eq!(outcome.result, CloseResult::Refused);
        assert_eq!(app.force_calls.get(), 0);
    }

    #[test]
    fn force_close_terminates_and_verifies() {
        let process = FakeProcessControl::fake();
        let app = FakeAppControl::new(1, true);
        let outcome = force_close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Closed);
        assert_eq!(app.force_calls.get(), 1);
    }

    #[test]
    fn force_close_reports_a_process_that_survives() {
        let process = FakeProcessControl::fake();
        let app = FakeAppControl::new(1, false);
        let outcome = force_close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Failed);
        assert!(!outcome.ok());
    }

    #[test]
    fn force_close_maps_a_denied_handle() {
        let process = FakeProcessControl::fake();
        let mut app = FakeAppControl::new(1, true);
        app.force_denied = true;
        let outcome = force_close_app(&process, &app, &FakeProcessControl::target(), true);
        assert_eq!(outcome.result, CloseResult::Denied);
    }

    /// Fake power-plan port: the active GUID lives in a cell so apply and
    /// verify can be tested without touching the real plan.
    struct FakePowerPlanControl {
        active: std::cell::RefCell<PowerPlanInfo>,
        plans: Vec<PowerPlanInfo>,
        set_calls: std::cell::Cell<u32>,
        /// `set_active` succeeds but the plan does not actually change.
        stuck: bool,
    }

    impl FakePowerPlanControl {
        fn new(active_guid: &str) -> Self {
            let info = |guid: &str| PowerPlanInfo {
                guid: guid.into(),
                name: String::new(),
                active: guid == active_guid,
            };
            FakePowerPlanControl {
                active: std::cell::RefCell::new(info(active_guid)),
                plans: vec![info(BALANCED), info(HIGH_PERF)],
                set_calls: std::cell::Cell::new(0),
                stuck: false,
            }
        }
    }

    impl PowerPlanControl for FakePowerPlanControl {
        fn active_plan(&self) -> Result<PowerPlanInfo, ActionError> {
            Ok(self.active.borrow().clone())
        }

        fn list_plans(&self) -> Result<Vec<PowerPlanInfo>, ActionError> {
            Ok(self.plans.clone())
        }

        fn set_active(&self, guid: &str) -> Result<(), ActionError> {
            self.set_calls.set(self.set_calls.get() + 1);
            if !self.stuck {
                self.active.borrow_mut().guid = guid.into();
            }
            Ok(())
        }
    }

    const BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
    const HIGH_PERF: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

    #[test]
    fn power_plan_needs_confirmation_and_a_valid_guid() {
        let control = FakePowerPlanControl::new(BALANCED);
        let denied = set_power_plan(&control, HIGH_PERF, false);
        assert!(!denied.ok);
        assert_eq!(control.set_calls.get(), 0);

        let invalid = set_power_plan(&control, "no-es-un-guid", true);
        assert!(!invalid.ok);
        assert_eq!(control.set_calls.get(), 0);
    }

    #[test]
    fn power_plan_applies_verifies_and_reports_the_previous_guid() {
        let control = FakePowerPlanControl::new(BALANCED);
        let outcome = set_power_plan(&control, HIGH_PERF, true);
        assert!(outcome.ok, "{}", outcome.message);
        assert!(outcome.changed);
        assert_eq!(outcome.applied_guid.as_deref(), Some(HIGH_PERF));
        assert_eq!(outcome.previous.unwrap().guid, BALANCED);
        assert_eq!(control.active.borrow().guid, HIGH_PERF);
    }

    #[test]
    fn an_already_active_plan_opens_no_session() {
        let control = FakePowerPlanControl::new(BALANCED);
        let outcome = set_power_plan(&control, BALANCED, true);
        assert!(outcome.ok);
        assert!(!outcome.changed);
        assert_eq!(control.set_calls.get(), 0);
    }

    #[test]
    fn a_missing_plan_is_refused_without_inventing_a_guid() {
        let control = FakePowerPlanControl::new(BALANCED);
        let outcome = set_power_plan(&control, "a1841308-3541-4fab-bc81-f71556f20b4a", true);
        assert!(!outcome.ok);
        assert_eq!(control.set_calls.get(), 0);
        assert_eq!(control.active.borrow().guid, BALANCED);
    }

    #[test]
    fn an_unconfirmed_change_rolls_back_to_the_previous_plan() {
        let mut control = FakePowerPlanControl::new(BALANCED);
        control.stuck = true;
        let outcome = set_power_plan(&control, HIGH_PERF, true);
        assert!(!outcome.ok);
        assert!(outcome.previous.is_some());
        // One apply attempt plus the rollback to the previous plan.
        assert_eq!(control.set_calls.get(), 2);
    }
}
