//! Apps tab: read-only inventory of the installed apps, the same data
//! the CLI's `apps` command prints. Nothing here modifies the system.

use eframe::egui;

use crate::domain::app::InstalledApp;
use crate::gui::state::{App, AppsSort};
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
        // Same wait animation as the scan, not a static hint.
        app.snake.show(ui);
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
        const ICON_W: f32 = 24.0;
        const NAME_W: f32 = 240.0;
        const VERSION_W: f32 = 110.0;
        const RUNNING_W: f32 = 70.0;
        const SOURCES_W: f32 = 180.0;
        const HEADER_H: f32 = widgets::HEADER_H;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let path_w = (ui.available_width()
                    - ICON_W
                    - NAME_W
                    - VERSION_W
                    - RUNNING_W
                    - SOURCES_W
                    - 5.0 * 10.0)
                    .max(60.0);
                let table_w = ui.available_width();

                // Dark gray band behind the header row, like the scan
                // table.
                let cursor = ui.cursor();
                ui.painter().rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cursor.left(), cursor.top()),
                        egui::pos2(cursor.left() + table_w, cursor.top() + HEADER_H),
                    ),
                    0.0,
                    widgets::HEADER_BG,
                );

                // Sortable headers: click toggles asc/desc; the
                // active column carries the direction arrow.
                let apps_arrow = |app: &App, key: AppsSort| {
                    (app.apps_sort == Some(key)).then_some(app.apps_sort_desc)
                };
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    // Invisible spacer square: the same gray as the
                    // band, it only reserves the icon column's width.
                    widgets::table_cell(ui, ICON_W, HEADER_H, |ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(20.0, 10.0), egui::Sense::hover());
                        ui.painter().rect_filled(rect, 0.0, widgets::HEADER_BG);
                    });
                    if widgets::table_header_cell(
                        ui,
                        NAME_W,
                        "Nombre",
                        true,
                        apps_arrow(app, AppsSort::Name),
                    ) {
                        app.toggle_apps_sort(AppsSort::Name);
                    }
                    if widgets::table_header_cell(
                        ui,
                        VERSION_W,
                        "Versión",
                        true,
                        apps_arrow(app, AppsSort::Version),
                    ) {
                        app.toggle_apps_sort(AppsSort::Version);
                    }
                    if widgets::table_header_cell(
                        ui,
                        RUNNING_W,
                        "En uso",
                        true,
                        apps_arrow(app, AppsSort::Running),
                    ) {
                        app.toggle_apps_sort(AppsSort::Running);
                    }
                    widgets::table_header_cell(ui, SOURCES_W, "Fuentes", false, None);
                    widgets::table_header_cell(ui, path_w, "Ruta", false, None);
                });

                for entry in app.sorted_apps() {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        widgets::table_cell(ui, ICON_W, 18.0, |ui| {
                            app_icon(ui);
                        });
                        widgets::table_cell(ui, NAME_W, 18.0, |ui| {
                            ui.add(label(&entry.name));
                        });
                        widgets::table_cell(ui, VERSION_W, 18.0, |ui| {
                            ui.add(label(entry.version.as_deref().unwrap_or("-")));
                        });
                        widgets::table_cell(ui, RUNNING_W, 18.0, |ui| {
                            ui.add(label(if entry.running { "sí" } else { "no" }));
                        });
                        widgets::table_cell(ui, SOURCES_W, 18.0, |ui| {
                            ui.add(label(&sources_text(entry)));
                        });
                        widgets::table_cell(ui, path_w, 18.0, |ui| {
                            ui.add(label(&path_text(entry)));
                        });
                    });
                }
            });
    });
}

/// Tiny hand-painted application icon: a mini window with a navy
/// title strip, so the first column reads like the other tables.
fn app_icon(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 18.0), egui::Sense::hover());
    let c = rect.center();
    let frame = egui::Rect::from_min_size(egui::pos2(c.x - 6.0, c.y - 6.0), egui::vec2(12.0, 12.0));
    let painter = ui.painter();
    painter.rect_filled(frame, 0.0, egui::Color32::WHITE);
    painter.rect_stroke(
        frame,
        0.0,
        egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(0x40, 0x40, 0x40)),
        egui::StrokeKind::Outside,
    );
    // Navy title strip, one pixel of body left below it.
    painter.rect_filled(
        egui::Rect::from_min_size(frame.left_top(), egui::vec2(12.0, 4.0)),
        0.0,
        theme::TITLE_BG,
    );
}

fn label(text: &str) -> egui::Label {
    egui::Label::new(text).truncate()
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
