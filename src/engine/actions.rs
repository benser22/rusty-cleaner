//! Action policy and execution for the MVP stops (plan sections 6.4 and
//! 9, Fase 4). The engine validates against fresh state and runs exactly
//! one operation; the caller owns the confirmation and the reporting.

use crate::domain::resources::ExternalContext;
use crate::ports::actions::{validate_stop, verify_stopped, ActionError, ExternalControl};

/// Outcome of one action: what happened, in the user's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    pub ok: bool,
    pub message: String,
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
        }
    }

    #[test]
    fn stop_wsl_needs_confirmation() {
        let control = FakeControl::new(running_distro());
        let outcome = stop_wsl(&control, &running_distro(), false);
        assert!(!outcome.ok);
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
        };
        let control = FakeControl::new(context.clone());
        let outcome = stop_docker(&control, &context, true);
        assert!(outcome.ok, "{:?}", outcome.message);

        let without_confirmation = stop_docker(&control, &context, false);
        assert!(!without_confirmation.ok);
    }
}
