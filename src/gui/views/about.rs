//! About dialog: version, purpose and safety promises.

use eframe::egui;

use crate::gui::state::App;
use crate::gui::theme::{self, PANEL_BG, SUNKEN_BG};
use crate::gui::widgets;

pub fn dialog(app: &mut App, ctx: &egui::Context) {
    if !app.about_open {
        return;
    }
    let mut close = false;

    egui::Window::new(egui::RichText::new("Acerca de Rusty-Cleaner").strong())
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(420.0, 0.0))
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
            widgets::title_strip(ui, "Acerca de Rusty-Cleaner");
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(format!("Versión {}", env!("CARGO_PKG_VERSION"))).strong(),
            );
            ui.add_space(4.0);
            ui.label("Limpieza de basura en Windows, con la seguridad como diseño.");
            ui.add_space(8.0);
            theme::sunken(ui, SUNKEN_BG, false, |ui| {
                ui.vertical(|ui| {
                    ui.label("• El escaneo es 100 % de solo lectura.");
                    ui.label("• La limpieza va solo a la Papelera, con confirmación.");
                    ui.label("• La whitelist va por delante de cualquier regla.");
                    ui.label("• Los informes muestran cada hallazgo y su por qué.");
                });
            });
            ui.add_space(8.0);
            ui.label("Licencia: MIT. Hecho en Rust con estilo retro.");
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Cerrar", egui::vec2(0.0, 24.0), true) {
                    close = true;
                }
            });
        });

    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.about_open = false;
    }
}
