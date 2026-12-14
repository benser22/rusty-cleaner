//! Exit notice (plan section 6.6): closing with a pending session lists
//! what would stay applied. Only the power plan returns on exit; process
//! adjustments expire with their process. Nothing is restored on its own.

use eframe::egui;

use crate::gui::state::{App, ExitChange};
use crate::gui::theme::{PANEL_BG, REVIEW_YELLOW};
use crate::gui::widgets;

use super::resources::session_change_label;

/// One line of the list: the process and its change, or the power plan.
fn change_line(change: &ExitChange) -> String {
    match change.pid {
        Some(pid) => format!(
            "{} (PID {pid}): {}",
            change.name,
            session_change_label(change.kind)
        ),
        None => String::from("Plan de energía: vuelve al que había antes de la sesión."),
    }
}

pub fn dialog(app: &mut App, ctx: &egui::Context) {
    let Some(notice) = app.exit_notice.clone() else {
        return;
    };
    let error = app.exit_error.clone();
    let read_only = app.elevated;
    let pending = app.exit_pending;
    let can_act = !pending && !app.busy;
    let mut quit = false;
    let mut cancel = false;

    egui::Window::new(egui::RichText::new("Salir con una sesión activa").strong())
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(460.0, 0.0))
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .frame(
            egui::Frame::default()
                .fill(PANEL_BG)
                .stroke(egui::Stroke::new(
                    2.0_f32,
                    egui::Color32::from_rgb(0x40, 0x40, 0x40),
                ))
                .inner_margin(10.0),
        )
        .show(ctx, |ui| {
            widgets::title_strip(ui, "Salir con una sesión activa");
            ui.add_space(8.0);
            ui.label(format!(
                "Quedan {} cambios guardados de {} sesión(es):",
                notice.changes.len(),
                notice.sessions
            ));
            ui.add_space(4.0);
            for change in &notice.changes {
                ui.label(format!("• {}", change_line(change)));
            }
            ui.add_space(8.0);
            if notice.power_plan && !read_only {
                ui.label(
                    "Al salir, el plan de energía vuelve al anterior: es lo único que se restaura.",
                );
            }
            if notice.processes > 0 {
                ui.label(format!(
                    "La prioridad y el EcoQoS de {} proceso(s) siguen aplicados hasta que cada proceso termine: caducan solos y no se tocan al salir.",
                    notice.processes
                ));
                ui.label("Para deshacerlo antes, usa «Restaurar…» en la pestaña Rendimiento.");
            }
            if read_only {
                ui.label(
                    egui::RichText::new("Modo administrador: nada se restaura al salir.")
                        .color(REVIEW_YELLOW),
                );
            }
            if let Some(error) = &error {
                ui.add_space(6.0);
                ui.label(egui::RichText::new(error).color(REVIEW_YELLOW));
            }
            if pending {
                ui.add_space(6.0);
                ui.label("Devolviendo el plan de energía…");
            }
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Salir", egui::vec2(100.0, 24.0), can_act) {
                    quit = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), can_act) {
                    cancel = true;
                }
            });
        });

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && can_act {
        cancel = true;
    }
    if quit {
        app.confirm_exit(ctx);
    } else if cancel {
        app.cancel_exit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::session::{
        OnAppExit, PowerPlanAdjust, ProcessAdjust, SessionChange, SessionManifest, ThrottlingState,
        BELOW_NORMAL_PRIORITY_CLASS, SCHEMA_VERSION,
    };
    use crate::gui::state::exit_notice;

    fn manifest(changes: Vec<SessionChange>) -> SessionManifest {
        SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: String::from("20261213-101403-aaaa"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-13T10:14:03-03:00"),
            expires_at: None,
            changes,
        }
    }

    fn adjust(pid: u32, name: &str) -> SessionChange {
        SessionChange::EfficiencyMode(ProcessAdjust {
            pid,
            name: name.into(),
            exe: format!(r"C:\apps\{name}"),
            start_time: 1_000 + pid as u64,
            previous_priority: 32,
            applied_priority: BELOW_NORMAL_PRIORITY_CLASS,
            previous_throttling: ThrottlingState {
                control: 0,
                state: 0,
            },
            applied_throttling: ThrottlingState {
                control: 1,
                state: 1,
            },
            on_app_exit: OnAppExit::ExpiresWithProcess,
        })
    }

    fn power() -> SessionChange {
        SessionChange::PowerPlan(PowerPlanAdjust {
            previous: String::from("381b4222-f694-41f0-9685-ff5bb260df2e"),
            applied: String::from("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"),
            on_app_exit: OnAppExit::Restore,
        })
    }

    #[test]
    fn the_notice_lists_every_change_and_splits_the_outcome() {
        let manifests = vec![
            manifest(vec![power(), adjust(10, "chrome.exe")]),
            manifest(vec![adjust(20, "code.exe")]),
        ];
        let notice = exit_notice(&manifests).unwrap();
        assert_eq!(notice.sessions, 2);
        assert_eq!(notice.changes.len(), 3);
        assert!(notice.power_plan);
        assert_eq!(notice.processes, 2);
        assert_eq!(notice.changes[0].pid, None);
        assert_eq!(notice.changes[1].pid, Some(10));
        assert_eq!(notice.changes[1].kind, "efficiency_mode");
    }

    #[test]
    fn a_close_without_a_session_has_no_notice() {
        assert!(exit_notice(&[]).is_none());
        assert!(exit_notice(&[manifest(Vec::new())]).is_none());
    }

    #[test]
    fn each_line_names_the_process_or_the_power_plan() {
        let notice = exit_notice(&[manifest(vec![power(), adjust(10, "chrome.exe")])]).unwrap();
        assert_eq!(
            change_line(&notice.changes[0]),
            "Plan de energía: vuelve al que había antes de la sesión."
        );
        assert_eq!(
            change_line(&notice.changes[1]),
            "chrome.exe (PID 10): modo eficiencia"
        );
    }
}
