//! Clean confirmation dialog: list, size and final decision.

use eframe::egui;

use crate::gui::state::App;
use crate::gui::theme::{self, PANEL_BG, SUNKEN_BG};
use crate::gui::widgets;
use crate::util;

pub fn dialog(app: &mut App, ctx: &egui::Context) {
    if !app.confirm_open {
        return;
    }
    let indices = app.selected_indices();
    let bytes = app.selected_bytes();
    let mut proceed: Option<Vec<usize>> = None;
    let mut open = app.confirm_open;
    let mut close = false;

    egui::Window::new(egui::RichText::new("Confirmar limpieza").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .frame(
            egui::Frame::default()
                .fill(PANEL_BG)
                .stroke(egui::Stroke::new(2.0_f32, egui::Color32::from_rgb(0x40, 0x40, 0x40)))
                .inner_margin(10.0),
        )
        .show(ctx, |ui| {
            theme::sunken(ui, SUNKEN_BG, false, |ui| {
                egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    for &i in &indices {
                        ui.label(format!("• {}", app.findings[i].path));
                    }
                });
            });
            ui.add_space(8.0);
            ui.label(format!(
                "Se moverán {} elemento(s) ({}) a la Papelera de reciclaje. No hay borrado permanente.",
                indices.len(),
                util::human(bytes)
            ));
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if widgets::button98(ui, "Mover a la Papelera", egui::vec2(160.0, 24.0), true) {
                    proceed = Some(indices.clone());
                    close = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    close = true;
                }
            });
        });
    app.confirm_open = open && !close;

    if let Some(indices) = proceed {
        app.start_clean(ctx, indices);
    }
}
