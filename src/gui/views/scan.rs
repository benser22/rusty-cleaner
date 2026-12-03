//! Scan view: category checkboxes, action bar, app selector and
//! findings table grouped with the yellow «revisar» chip.

use eframe::egui;

use crate::domain::rule::Category;
use crate::gui::state::App;
use crate::gui::theme::{self, DANGER, SUNKEN_BG, TEXT};

use crate::gui::widgets;

/// Yellow of the «revisar» chip (classic Win98 warning tone).
const REVIEW_YELLOW: egui::Color32 = egui::Color32::from_rgb(0xB8, 0x86, 0x00);

pub fn toolbar(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::top("scan_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(8.0),
        )
        .show(ctx, |ui| {
            ui.add_enabled_ui(!app.busy, |ui| {
                ui.horizontal(|ui| {
                    if widgets::button98(ui, "Escanear", egui::vec2(90.0, 24.0), true) {
                        app.start_scan(ctx);
                    }
                    ui.separator();
                    ui.label("Categorías:");
                    for category in [
                        Category::Temp,
                        Category::BrowserCache,
                        Category::DevCache,
                        Category::AppCache,
                        Category::AppLeftover,
                    ] {
                        let label = crate::presentation::labels::category_label(Some(category));
                        let mut on = app.categories.contains(&category);
                        if ui.checkbox(&mut on, label).changed() {
                            if on {
                                app.categories.insert(category);
                            } else {
                                app.categories.remove(&category);
                            }
                        }
                    }
                });
            });
        });
}

pub fn findings(app: &mut App, ui: &mut egui::Ui) {
    if app.busy && app.findings.is_empty() {
        widgets::hint(ui, "Trabajando…");
        return;
    }
    if app.findings.is_empty() {
        widgets::hint(ui, "Marca categorías y pulsa «Escanear» para analizarlas.");
        return;
    }

    actions_row(app, ui);
    ui.add_space(8.0);
    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        const ROW_H: f32 = 20.0;
        const CHECK_W: f32 = 24.0;
        const CATEGORY_W: f32 = 140.0;
        const KIND_W: f32 = 70.0;
        const SIZE_W: f32 = 80.0;
        const MODIFIED_W: f32 = 115.0;
        const CHIP_W: f32 = 130.0;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Manual rows instead of a Grid: a row that is
                // checked gets a light gray band painted before its
                // cells.
                let path_w = (ui.available_width()
                    - CHECK_W
                    - CATEGORY_W
                    - KIND_W
                    - SIZE_W
                    - MODIFIED_W
                    - CHIP_W)
                    .max(120.0);

                ui.spacing_mut().item_spacing.x = 10.0;
                ui.horizontal(|ui| {
                    header_cell(ui, CHECK_W, "✔");
                    header_cell(ui, CATEGORY_W, "Categoría");
                    header_cell(ui, KIND_W, "Tipo");
                    header_cell(ui, SIZE_W, "Tamaño");
                    header_cell(ui, MODIFIED_W, "Modificado");
                    header_cell(ui, path_w, "Ruta");
                    header_cell(ui, CHIP_W, "Aviso");
                });

                for i in 0..app.findings.len() {
                    let cursor = ui.cursor();
                    let row_rect = egui::Rect::from_min_max(
                        egui::pos2(cursor.left(), cursor.top()),
                        egui::pos2(cursor.left() + ui.available_width(), cursor.top() + ROW_H),
                    );
                    if app.checked[i] {
                        ui.painter().rect_filled(row_rect, 0.0, theme::LIGHT_FACE);
                    }

                    let finding = &app.findings[i];
                    let row_ui = ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        cell(ui, CHECK_W, ROW_H, |ui| {
                            ui.checkbox(&mut app.checked[i], "");
                        });
                        cell(ui, CATEGORY_W, ROW_H, |ui| {
                            ui.label(crate::presentation::labels::category_label(
                                finding.category,
                            ));
                        });
                        cell(ui, KIND_W, ROW_H, |ui| {
                            ui.label(crate::presentation::labels::kind_label(finding.kind));
                        });
                        cell(ui, SIZE_W, ROW_H, |ui| {
                            ui.label(crate::util::human(finding.size_bytes));
                        });
                        cell(ui, MODIFIED_W, ROW_H, |ui| {
                            ui.label(crate::presentation::labels::modified_label(
                                finding.modified,
                            ));
                        });
                        cell(ui, path_w, ROW_H, |ui| {
                            // Truncated; egui shows the full path on hover.
                            ui.add(egui::Label::new(&finding.path).truncate());
                        });
                        cell(ui, CHIP_W, ROW_H, |ui| {
                            if finding.review {
                                ui.label(
                                    egui::RichText::new("Grande (> 2 GB)").color(REVIEW_YELLOW),
                                )
                                .on_hover_text(REVIEW_EXPLANATION);
                            }
                        });
                    });

                    // The whole row toggles the checkbox. Registered
                    // after the cells so it is on top, but starting
                    // right of the checkbox cell, which keeps owning
                    // its own clicks.
                    let row_rect = row_ui.response.rect;
                    let hit_rect = egui::Rect::from_min_max(
                        egui::pos2(row_rect.left() + CHECK_W, row_rect.top()),
                        egui::pos2(row_rect.right(), row_rect.bottom()),
                    );
                    let row = ui.interact(
                        hit_rect,
                        egui::Id::new(("finding-row", i)),
                        egui::Sense::click(),
                    );
                    if row.clicked() {
                        app.checked[i] = !app.checked[i];
                    }
                    if row.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }
            });
    });
}

/// What the «Grande» chip means, shown as a tooltip in the GUI.
const REVIEW_EXPLANATION: &str = "La carpeta supera 2 GB. Se lista para que tú decidas: nunca se marca sola. Revisa su contenido antes de limpiarla.";

/// One fixed-width, left-aligned table cell of one row height.
fn cell(ui: &mut egui::Ui, width: f32, height: f32, content: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            // egui advances the cursor by the content size, not by the
            // requested width; pin the cell to its full width so every
            // column starts exactly where the header does.
            ui.set_min_width(width);
            ui.set_min_height(height);
            content(ui);
        },
    );
}

fn header_cell(ui: &mut egui::Ui, width: f32, text: &str) {
    cell(ui, width, 20.0, |ui| {
        ui.label(egui::RichText::new(text).strong());
    });
}

fn actions_row(app: &mut App, ui: &mut egui::Ui) {
    ui.add_enabled_ui(!app.busy, |ui| {
        ui.horizontal(|ui| {
            let n = app.selected_indices().len();
            let warn_color = if n > 0 { DANGER } else { TEXT };
            if widgets::button98_colored(
                ui,
                &format!("Limpiar seleccionados ({n})…"),
                egui::vec2(220.0, 24.0),
                n > 0,
                warn_color,
            ) {
                app.confirm_open = true;
            }
            if widgets::button98(ui, "Marcar todo", egui::vec2(0.0, 24.0), true) {
                app.checked = vec![true; app.findings.len()];
            }
            if widgets::button98(ui, "Desmarcar todo", egui::vec2(0.0, 24.0), true) {
                app.checked = vec![false; app.findings.len()];
            }
        });
    });
}
