//! Whitelist view: paths never suggested and never cleaned.

use eframe::egui;

use crate::domain::rule;
use crate::gui::state::App;
use crate::gui::theme::{self, SUNKEN_BG};
use crate::gui::widgets;
use crate::ports::env;

pub fn bar(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::top("wl_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(8.0),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!app.busy, |ui| {
                    if widgets::button98(ui, "Añadir", egui::vec2(90.0, 24.0), true)
                        && !app.whitelist_input.trim().is_empty()
                    {
                        let vars = env::system_vars();
                        let expanded = rule::expand_path(&app.whitelist_input, &vars)
                            .display()
                            .to_string();
                        add_unique(app, expanded);
                    }
                    ui.separator();
                    if widgets::button98(ui, "Explorar…", egui::vec2(0.0, 24.0), true) {
                        if let Some(folder) = rfd::FileDialog::new()
                            .set_title("Elegir carpeta para la whitelist")
                            .pick_folder()
                        {
                            add_unique(app, folder.display().to_string());
                        }
                    }
                    ui.separator();
                    ui.label("Nueva ruta:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.whitelist_input)
                            .desired_width(340.0)
                            .hint_text("%USERPROFILE%\\.miapp o C:\\una\\carpeta"),
                    );
                });
            });
        });
}

fn add_unique(app: &mut App, path: String) {
    if !app
        .whitelist_paths
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&path))
    {
        app.whitelist_paths.push(path);
        app.whitelist_save();
    }
    app.whitelist_input.clear();
}

pub fn list(app: &mut App, ui: &mut egui::Ui) {
    if app.whitelist_paths.is_empty() {
        widgets::hint(
            ui,
            "La whitelist está vacía. Añade carpetas que nunca deban tocarse.",
        );
        return;
    }
    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            for index in 0..app.whitelist_paths.len() {
                ui.horizontal(|ui| {
                    ui.label(&app.whitelist_paths[index]);
                    if widgets::button98(ui, "Quitar", egui::vec2(0.0, 22.0), true) {
                        app.whitelist_paths.remove(index);
                        app.whitelist_save();
                    }
                });
            }
        });
    });
}
