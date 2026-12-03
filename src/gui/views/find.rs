//! Find files view: folder, size and age filters.

use eframe::egui;

use crate::gui::state::App;
use crate::gui::theme;
use crate::gui::widgets;

pub fn controls(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::top("find_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(8.0),
        )
        .show(ctx, |ui| {
            ui.add_enabled_ui(!app.busy, |ui| {
                ui.horizontal(|ui| {
                    if widgets::button98(ui, "Buscar", egui::vec2(90.0, 24.0), true) {
                        app.start_find(ctx);
                    }
                    ui.separator();
                    ui.label("Carpeta:");
                    ui.add(egui::TextEdit::singleline(&mut app.find_path).desired_width(260.0));
                    ui.label("Tamaño ≥");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.find_min_size)
                            .desired_width(70.0)
                            .hint_text("500MB"),
                    );
                    ui.label("Antiguo ≥");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.find_age)
                            .desired_width(70.0)
                            .hint_text("180d"),
                    );
                });
            });
        });
}
