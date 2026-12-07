//! Apps tab: read-only inventory of the installed apps, the same data
//! the CLI's `apps` command prints. Nothing here modifies the system.

use eframe::egui;

use crate::domain::app::InstalledApp;
use crate::gui::state::App;
use crate::gui::theme::{self, SUNKEN_BG};
use crate::gui::widgets;

/// Runs the top bar: refresh button and the running-only filter.
pub fn bar(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::top("apps_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(8.0),
        )
        .show(ctx, |ui| {
            ui.add_enabled_ui(!app.busy, |ui| {
                ui.horizontal(|ui| {
                    if widgets::button98(ui, "Actualizar", egui::vec2(90.0, 24.0), true) {
                        app.start_apps(ctx);
                    }
                    // Disabled unless the system-actions manifest has
                    // a batch to replay.
                    let disable_restore = app.disable_pending == Some(true);
                    if widgets::button98_tooltip(
                        ui,
                        "Restaurar último",
                        egui::vec2(120.0, 24.0),
                        disable_restore,
                        if disable_restore {
                            "Deshace la última deshabilitación de entradas del sistema."
                        } else {
                            "No hay deshabilitaciones que restaurar."
                        },
                    ) {
                        app.start_restore(ctx);
                    }
                    ui.separator();
                    let mut only = app.apps_running_only;
                    if ui.checkbox(&mut only, "Solo en uso").changed() {
                        app.apps_running_only = only;
                        app.start_apps(ctx);
                    }
                });
            });
        });
}

/// The inventory table. First visit reads the inventory in the
/// background; later visits show the last result until refreshed.
pub fn list(app: &mut App, ui: &mut egui::Ui) {
    if app.busy && app.inventory.is_none() {
        widgets::hint(ui, "Leyendo el inventario de apps instaladas…");
        return;
    }
    let Some(inventory) = app.inventory.as_ref() else {
        widgets::hint(ui, "Pulsa «Actualizar» para leer el inventario de apps.");
        return;
    };
    if inventory.apps.is_empty() {
        widgets::hint(ui, "No hay apps que mostrar con este filtro.");
        return;
    }

    widgets::hint(
        ui,
        "Inventario de solo lectura: nada se modifica ni se limpia desde aquí.",
    );
    ui.add_space(8.0);
    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        const NAME_W: f32 = 240.0;
        const VERSION_W: f32 = 110.0;
        const RUNNING_W: f32 = 70.0;
        const SOURCES_W: f32 = 180.0;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let path_w = (ui.available_width()
                    - NAME_W
                    - VERSION_W
                    - RUNNING_W
                    - SOURCES_W
                    - 4.0 * 10.0)
                    .max(60.0);
                egui::Grid::new("apps_table")
                    .num_columns(5)
                    .spacing([10.0, 2.0])
                    .min_col_width(0.0)
                    .show(ui, |ui| {
                        header(ui, "Nombre", NAME_W);
                        header(ui, "Versión", VERSION_W);
                        header(ui, "En uso", RUNNING_W);
                        header(ui, "Fuentes", SOURCES_W);
                        header(ui, "Ruta", path_w);
                        ui.end_row();
                        for entry in &inventory.apps {
                            cell(ui, NAME_W, label(&entry.name));
                            cell(
                                ui,
                                VERSION_W,
                                label(entry.version.as_deref().unwrap_or("-")),
                            );
                            cell(
                                ui,
                                RUNNING_W,
                                label(if entry.running { "sí" } else { "no" }),
                            );
                            cell(ui, SOURCES_W, label(&sources_text(entry)));
                            cell(ui, path_w, label(&path_text(entry)));
                            ui.end_row();
                        }
                    });
            });
    });
}

fn label(text: &str) -> egui::Label {
    egui::Label::new(text).truncate()
}

/// One fixed-width, single-line cell.
fn cell(ui: &mut egui::Ui, width: f32, label: egui::Label) {
    ui.add_sized([width, 18.0], label);
}

/// One bold header cell, like the table headers of the scan view.
fn header(ui: &mut egui::Ui, text: &str, width: f32) {
    cell(
        ui,
        width,
        egui::Label::new(egui::RichText::new(text).strong()),
    );
}

fn sources_text(app: &InstalledApp) -> String {
    app.sources
        .iter()
        .map(|source| source.label())
        .collect::<Vec<_>>()
        .join(", ")
}

fn path_text(app: &InstalledApp) -> String {
    app.install_location
        .as_deref()
        .map(|path| path.display().to_string())
        .or_else(|| {
            app.executables
                .first()
                .map(|executable| executable.display().to_string())
        })
        .unwrap_or_else(|| "-".into())
}
