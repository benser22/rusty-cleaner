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
        const ROW_H: f32 = 22.0;
        const BUTTON_W: f32 = 76.0;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Fixed-width path column, so every «Quitar» button
                // lines up in its own column at the right edge.
                let path_w = (ui.available_width() - BUTTON_W).max(120.0);
                let mut remove: Option<usize> = None;

                for (index, path) in app.whitelist_paths.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.allocate_ui_with_layout(
                            egui::vec2(path_w, ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                // Pin the column width: egui advances
                                // the cursor by the content size, and
                                // the paths differ per row.
                                ui.set_min_width(path_w);
                                ui.set_min_height(ROW_H);
                                // Truncated; egui shows the full path
                                // on hover.
                                ui.add(egui::Label::new(path).truncate());
                            },
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if widgets::button98(ui, "Quitar", egui::vec2(0.0, ROW_H), true) {
                                remove = Some(index);
                            }
                        });
                    });
                }

                // Removing inside the loop would shift the indices of
                // the rows below within the same frame.
                if let Some(index) = remove {
                    app.whitelist_paths.remove(index);
                    app.whitelist_save();
                }
            });
    });
}
