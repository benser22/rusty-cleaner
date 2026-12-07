//! Apps tab: inventory of the installed apps, the same data the
//! CLI's `apps` command prints. Rows select; the selected app can
//! launch its own uninstaller, an external and irreversible action
//! the dialog must confirm first.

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
                    ui.separator();
                    if widgets::button98(
                        ui,
                        "Desinstalar…",
                        egui::vec2(110.0, widgets::BUTTON_H),
                        app.apps_selected.is_some(),
                    ) {
                        app.pending_uninstall = app.apps_selected;
                        app.apps_confirm_open = true;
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
        "Usa los iconos de la columna Acciones: se lanza el desinstalador oficial de la app o una búsqueda con su nombre completo. Nada se modifica por nuestra cuenta.",
    );
    ui.add_space(8.0);
    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        const ICON_W: f32 = 24.0;
        const NAME_W: f32 = 240.0;
        const VERSION_W: f32 = 110.0;
        const RUNNING_W: f32 = 70.0;
        const SOURCES_W: f32 = 180.0;
        const ACTIONS_W: f32 = 175.0;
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
                    - ACTIONS_W
                    - 6.0 * 10.0)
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
                    if widgets::table_header_cell(
                        ui,
                        path_w,
                        "Ruta",
                        true,
                        apps_arrow(app, AppsSort::Path),
                    ) {
                        app.toggle_apps_sort(AppsSort::Path);
                    }
                    widgets::table_header_cell(ui, ACTIONS_W, "Acciones", false, None);
                });

                let rows: Vec<(usize, crate::domain::app::InstalledApp)> = app
                    .sorted_apps()
                    .into_iter()
                    .map(|(index, entry)| (index, entry.clone()))
                    .collect();
                const ROW_H: f32 = 22.0;
                const SELECT_BG: egui::Color32 = egui::Color32::from_rgb(0xDD, 0xDD, 0xDD);

                for (index, entry) in rows {
                    let selected = app.apps_selected == Some(index);
                    // The whole row is one allocated area of exact
                    // height: the selection band paints first inside
                    // it, the cells go on top of it.
                    let row_ui = ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), ROW_H),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.spacing_mut().item_spacing.x = 10.0;
                            if selected {
                                let cursor = ui.cursor();
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_max(
                                        egui::pos2(cursor.left(), cursor.top()),
                                        egui::pos2(
                                            cursor.left() + ui.available_width(),
                                            cursor.top() + ROW_H,
                                        ),
                                    ),
                                    0.0,
                                    SELECT_BG,
                                );
                            }
                            widgets::table_cell(ui, ICON_W, ROW_H, |ui| {
                                app_icon(ui);
                        });
                        widgets::table_cell(ui, NAME_W, ROW_H, |ui| {
                            ui.add(label(&entry.name));
                        });
                        widgets::table_cell(ui, VERSION_W, ROW_H, |ui| {
                            ui.add(label(entry.version.as_deref().unwrap_or("-")));
                        });
                        widgets::table_cell(ui, RUNNING_W, ROW_H, |ui| {
                            ui.add(label(if entry.running { "sí" } else { "no" }));
                        });
                        widgets::table_cell(ui, SOURCES_W, ROW_H, |ui| {
                            ui.add(label(&sources_text(&entry)));
                        });
                        widgets::table_cell(ui, path_w, ROW_H, |ui| {
                            ui.add(label(&path_text(&entry)));
                        });
                        // Per-row actions as hand-painted icons, so
                        // the row keeps its height.
                        widgets::table_cell(ui, ACTIONS_W, ROW_H, |ui| {
                            ui.add_enabled_ui(!app.busy && selected, |ui| {
                                // Top-aligned: the centered chain pushed
                                // the icons two pixels below the row, past
                                // the selection band.
                                ui.with_layout(
                                    egui::Layout::left_to_right(egui::Align::TOP),
                                    |ui| {
                                    let uninstall_target =
                                        crate::ports::uninstall::target(&entry);
                                    let folder = entry
                                        .install_location
                                        .clone()
                                        .or_else(|| {
                                            entry.executables.first().and_then(|exe| {
                                                exe.parent().map(std::path::Path::to_path_buf)
                                            })
                                        })
                                        .filter(|path| path.is_dir());
                                    let (enabled, tooltip) = match &uninstall_target {
                                        Some(_) => (
                                            true,
                                            "Lanza el desinstalador oficial de la app (externo, irreversible).".to_string(),
                                        ),
                                        None if folder.is_some() => (
                                            true,
                                            "Esta app no expone desinstalador: abre su carpeta de instalación.".to_string(),
                                        ),
                                        None => (
                                            false,
                                            "No hay desinstalador ni carpeta conocida; usa la lupa para averiguar qué es.".to_string(),
                                        ),
                                    };
                                    if icon_button(
                                        ui,
                                        IconKind::Uninstall,
                                        enabled,
                                        &tooltip,
                                    ) {
                                        match &uninstall_target {
                                            Some(_) => {
                                                app.pending_uninstall = Some(index);
                                                app.apps_confirm_open = true;
                                            }
                                            // Read-only escape hatch: see
                                            // what the app actually is.
                                            None => {
                                                if let Some(path) = folder.clone() {
                                                    std::thread::spawn(move || {
                                                        let _ =
                                                            crate::ports::uninstall::open_folder(&path);
                                                    });
                                                }
                                            }
                                        }
                                    }
                                    if icon_button(
                                        ui,
                                        IconKind::Search,
                                        selected,
                                        "Busca el nombre completo de la app en Google.",
                                    ) {
                                        let name = entry.name.clone();
                                        std::thread::spawn(move || {
                                            let _ = crate::ports::uninstall::open_search(&name);
                                        });
                                    }
                                    });
                            });
                        });
                    });

                    // Clicking the row (not the buttons) selects it;
                    // the selection drives the bar's Desinstalar.
                    let row_rect = row_ui.response.rect;
                    let actions_left = row_rect.right() - ACTIONS_W;
                    let hit_rect = egui::Rect::from_min_max(
                        egui::pos2(row_rect.left(), row_rect.top()),
                        egui::pos2(actions_left, row_rect.bottom()),
                    );
                    let response = ui.interact(
                        hit_rect,
                        ui.id().with(("apps-row", index)),
                        egui::Sense::click(),
                    );
                    if response.clicked() {
                        app.apps_selected = if selected { None } else { Some(index) };
                    }
                    if response.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }
            });
    });
}

/// Tiny hand-painted application icon: a mini window with a navy
/// title strip, so the first column reads like the other tables.
fn app_icon(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 22.0), egui::Sense::hover());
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
    painter.rect_filled(
        egui::Rect::from_min_size(frame.left_top(), egui::vec2(12.0, 4.0)),
        0.0,
        theme::TITLE_BG,
    );
}

/// The two row actions, drawn as Win98-style mini icons.
enum IconKind {
    /// Launch the app's own uninstaller.
    Uninstall,
    /// Open a web search for the app name.
    Search,
}

/// One hand-painted 18px icon button; nothing here changes the row
/// height. Returns true when clicked.
fn icon_button(ui: &mut egui::Ui, kind: IconKind, enabled: bool, tooltip: &str) -> bool {
    let size = egui::vec2(22.0, 22.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let ink = if enabled {
        theme::TEXT
    } else {
        theme::DISABLED
    };
    let face = if enabled && response.hovered() {
        theme::LIGHT_FACE
    } else {
        theme::PANEL_BG
    };
    if enabled {
        widgets::paint98_box(ui, rect, response.is_pointer_button_down_on(), face);
    }
    let painter = ui.painter();
    let c = rect.center();
    match kind {
        IconKind::Uninstall => {
            // A package box with a cross: take the app away.
            let box_rect = egui::Rect::from_min_max(
                egui::pos2(c.x - 7.0, c.y - 6.0),
                egui::pos2(c.x + 7.0, c.y + 6.0),
            );
            painter.rect_stroke(
                box_rect,
                0.0,
                egui::Stroke::new(1.0_f32, ink),
                egui::StrokeKind::Inside,
            );
            painter.line_segment(
                [
                    egui::pos2(box_rect.left(), c.y - 1.0),
                    egui::pos2(box_rect.right(), c.y - 1.0),
                ],
                egui::Stroke::new(1.0_f32, ink),
            );
            painter.line_segment(
                [
                    egui::pos2(c.x - 3.0, c.y + 2.0),
                    egui::pos2(c.x + 3.0, c.y + 2.0),
                ],
                egui::Stroke::new(1.0_f32, ink),
            );
        }
        IconKind::Search => {
            // Magnifying glass: circle plus handle.
            painter.circle_stroke(
                egui::pos2(c.x - 1.5, c.y - 1.5),
                4.0,
                egui::Stroke::new(1.5_f32, ink),
            );
            painter.line_segment(
                [
                    egui::pos2(c.x + 1.5, c.y + 1.5),
                    egui::pos2(c.x + 6.0, c.y + 6.0),
                ],
                egui::Stroke::new(2.0_f32, ink),
            );
        }
    }
    let clicked = enabled && response.clicked();
    response.on_hover_text(tooltip.to_string());
    clicked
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

/// Confirm before launching one app's own uninstaller: an external
/// program outside rusty-cleaner's control, and not reversible.
pub fn confirm_dialog_public(app: &mut App, ctx: &egui::Context) {
    if !app.apps_confirm_open {
        return;
    }
    let entry = app.pending_uninstall.and_then(|index| {
        app.inventory
            .as_ref()
            .and_then(|inventory| inventory.apps.get(index).cloned())
    });
    let Some(entry) = entry else {
        app.apps_confirm_open = false;
        return;
    };

    let mut open = app.apps_confirm_open;
    let mut closed = false;
    let mut proceed = false;
    egui::Window::new(egui::RichText::new("Desinstalar app").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(460.0, 0.0))
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .stroke(egui::Stroke::new(
                    2.0_f32,
                    egui::Color32::from_rgb(0x40, 0x40, 0x40),
                ))
                .inner_margin(10.0),
        )
        .show(ctx, |ui| {
            widgets::title_strip(ui, "Desinstalar app");
            ui.add_space(8.0);
            ui.label(format!(
                "Se lanzará el desinstalador oficial de «{}».",
                entry.name
            ));
            ui.add_space(4.0);
            ui.label(
                "El desinstalador es un programa externo: rusty-cleaner no controla lo que hace y no hay Papelera para esta acción. Se puede cancelar en su propia ventana.",
            );
            if entry.running {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("La app está en uso: el desinstalador puede pedirte cerrarla primero.")
                        .strong()
                        .color(theme::DANGER),
                );
            }
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let has_target = crate::ports::uninstall::target(&entry).is_some();
                if widgets::button98(ui, "Desinstalar", egui::vec2(110.0, widgets::BUTTON_H), has_target)
                {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, widgets::BUTTON_H), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    app.apps_confirm_open = open && !proceed && !closed;

    if proceed {
        if let Some(index) = app.pending_uninstall {
            app.start_uninstall(ctx, index);
        }
    }
}
