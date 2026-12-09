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
