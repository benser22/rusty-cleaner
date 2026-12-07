//! Analysis tab: large and old files in the user profile. A
//! read-only listing; cleaning reuses the reversible Recycle Bin
//! flow.

use eframe::egui;

use crate::gui::state::{AnalysisMode, AnalysisSort, App};
use crate::gui::theme::SUNKEN_BG;
use crate::gui::{theme, widgets};

pub fn bar(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::top("an_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(8.0),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!app.busy, |ui| {
                    ui.label("Buscar:");
                    mode_combo(app, ui);
                    if widgets::button98(ui, "Analizar", egui::vec2(100.0, 24.0), true) {
                        app.start_analysis(ctx);
                    }
                    ui.separator();
                    match app.analysis_mode {
                        AnalysisMode::LargeOld => {
                            ui.label("En la carpeta de usuario. Grandes ≥");
                            size_combo(app, ui);
                            ui.label("· Viejos ≥");
                            age_combo(app, ui);
                            ui.label("y 100 MiB.");
                        }
                        AnalysisMode::Duplicates => {
                            ui.label(
                                "En la carpeta de usuario. Copias exactas, comparadas por hash SHA-256.",
                            );
                        }
                    }
                });
            });
        });
}

/// What to look for: large/old files or exact duplicates.
fn mode_combo(app: &mut App, ui: &mut egui::Ui) {
    let selected = match app.analysis_mode {
        AnalysisMode::LargeOld => "Grandes y viejos",
        AnalysisMode::Duplicates => "Duplicados",
    };
    widgets::combo98(ui, "an_mode", 130.0, selected, |ui| {
        ui.selectable_value(
            &mut app.analysis_mode,
            AnalysisMode::LargeOld,
            "Grandes y viejos",
        );
        ui.selectable_value(
            &mut app.analysis_mode,
            AnalysisMode::Duplicates,
            "Duplicados",
        );
    });
}

/// Threshold selector for the «Grande» tag.
fn size_combo(app: &mut App, ui: &mut egui::Ui) {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    let current = app.analysis_limits.large_min;
    let options = [
        (GIB, "1 GiB"),
        (500 * MIB, "500 MiB"),
        (100 * MIB, "100 MiB"),
    ];
    let selected = options
        .iter()
        .find(|(value, _)| *value == current)
        .map(|(_, text)| *text)
        .unwrap_or("1 GiB");
    widgets::combo98(ui, "an_large", 90.0, selected, |ui| {
        for (value, text) in options {
            ui.selectable_value(&mut app.analysis_limits.large_min, value, text);
        }
    });
}

/// Threshold selector for the «Viejo» tag.
fn age_combo(app: &mut App, ui: &mut egui::Ui) {
    const DAY: u64 = 24 * 60 * 60;
    let current = app.analysis_limits.old_age;
    let options = [
        (365 * DAY, "1 año"),
        (180 * DAY, "6 meses"),
        (90 * DAY, "3 meses"),
    ];
    let selected = options
        .iter()
        .find(|(value, _)| *value == current)
        .map(|(_, text)| *text)
        .unwrap_or("1 año");
    widgets::combo98(ui, "an_age", 90.0, selected, |ui| {
        for (value, text) in options {
            ui.selectable_value(&mut app.analysis_limits.old_age, value, text);
        }
    });
}

pub fn list(app: &mut App, ui: &mut egui::Ui) {
    if app.busy {
        // Every background action gets the snake, even with stale
        // results on screen: the table hides while we work.
        app.snake.show(ui);
        return;
    }
    if app.analysis.is_empty() {
        widgets::hint(
            ui,
            "Nada supera los criterios elegidos: ajusta el modo y pulsa «Analizar».",
        );
        return;
    }

    selected_row(app, ui);
    ui.add_space(8.0);
    table(app, ui);
}

fn selected_row(app: &mut App, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        let n = app
            .analysis_checked
            .iter()
            .filter(|checked| **checked)
            .count();
        let bytes: u64 = app
            .analysis
            .iter()
            .zip(&app.analysis_checked)
            .filter(|(_, checked)| **checked)
            .map(|(finding, _)| finding.size_bytes)
            .sum();
        ui.add_enabled_ui(!app.busy, |ui| {
            let warn_color = if n > 0 { theme::DANGER } else { theme::TEXT };
            if widgets::button98_colored(
                ui,
                &format!("Limpiar seleccionados ({n})…"),
                egui::vec2(220.0, 24.0),
                n > 0,
                warn_color,
            ) {
                app.analysis_confirm_open = true;
            }
            if widgets::button98(ui, "Marcar todo", egui::vec2(0.0, 24.0), true) {
                app.analysis_checked = vec![true; app.analysis.len()];
            }
            if app.analysis_mode == AnalysisMode::Duplicates
                && widgets::button98(ui, "Marcar copias extra", egui::vec2(0.0, 24.0), true)
            {
                // Keep one copy per group; the rest get checked.
                app.mark_extra_copies();
            }
            if widgets::button98(ui, "Desmarcar todo", egui::vec2(0.0, 24.0), true) {
                app.analysis_checked = vec![false; app.analysis.len()];
            }
            // Short on purpose: the line shares the row with the
            // buttons.
            ui.label(format!("Selección: {} ({}).", n, crate::util::human(bytes)));
            if app.analysis_mode == AnalysisMode::Duplicates && app.dup_wasted > 0 {
                ui.label(
                    egui::RichText::new(format!(
                        "{} grupos · {} recuperables.",
                        app.dup_groups.len(),
                        crate::util::human(app.dup_wasted)
                    ))
                    .strong(),
                );
            }
        });
    });
}

/// Confirm before moving analysis items to the Recycle Bin.
pub fn confirm_dialog_public(app: &mut App, ctx: &egui::Context) {
    if !app.analysis_confirm_open {
        return;
    }
    let mut open = app.analysis_confirm_open;
    let mut closed = false;
    let mut proceed = false;
    egui::Window::new(egui::RichText::new("Confirmar limpieza").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(440.0, 0.0))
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
            widgets::title_strip(ui, "Confirmar limpieza");
            ui.add_space(8.0);
            let selected = app
                .analysis
                .iter()
                .zip(&app.analysis_checked)
                .filter(|(_, checked)| **checked)
                .count();
            let bytes: u64 = app
                .analysis
                .iter()
                .zip(&app.analysis_checked)
                .filter(|(_, checked)| **checked)
                .map(|(finding, _)| finding.size_bytes)
                .sum();
            ui.label(format!(
                "Se moverán {selected} elemento(s) ({}) a la Papelera. Se puede restaurar con «Restaurar última limpieza».",
                crate::util::human(bytes)
            ));
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Limpiar", egui::vec2(100.0, 24.0), selected > 0) {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    app.analysis_confirm_open = open && !proceed && !closed;

    if proceed {
        app.start_analysis_clean(ctx);
    }
}

fn table(app: &mut App, ui: &mut egui::Ui) {
    const ROW_H: f32 = 20.0;
    const CHECK_W: f32 = 24.0;
    const TAG_W: f32 = 70.0;
    const SIZE_W: f32 = 80.0;
    const MODIFIED_W: f32 = 115.0;

    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let table_w = ui.available_width();

                // Dark gray band behind the header row, like the
                // scan table.
                let cursor = ui.cursor();
                ui.painter().rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cursor.left(), cursor.top()),
                        egui::pos2(cursor.left() + table_w, cursor.top() + widgets::HEADER_H),
                    ),
                    0.0,
                    widgets::HEADER_BG,
                );

                // Sortable headers: click toggles asc/desc; the
                // active column carries the direction arrow.
                let an_arrow = |app: &App, key: AnalysisSort| {
                    (app.analysis_sort == Some(key)).then_some(app.analysis_sort_desc)
                };
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    widgets::table_header_cell(ui, CHECK_W, "", false, None);
                    if widgets::table_header_cell(
                        ui,
                        TAG_W,
                        "Tipo",
                        true,
                        an_arrow(app, AnalysisSort::Tag),
                    ) {
                        app.toggle_analysis_sort(AnalysisSort::Tag);
                    }
                    if widgets::table_header_cell(
                        ui,
                        SIZE_W,
                        "Tamaño",
                        true,
                        an_arrow(app, AnalysisSort::Size),
                    ) {
                        app.toggle_analysis_sort(AnalysisSort::Size);
                    }
                    if widgets::table_header_cell(
                        ui,
                        MODIFIED_W,
                        "Modificado",
                        true,
                        an_arrow(app, AnalysisSort::Modified),
                    ) {
                        app.toggle_analysis_sort(AnalysisSort::Modified);
                    }
                    if widgets::table_header_cell(
                        ui,
                        ui.available_width() - CHECK_W - TAG_W - SIZE_W - MODIFIED_W - 4.0 * 10.0,
                        "Ruta",
                        true,
                        an_arrow(app, AnalysisSort::Path),
                    ) {
                        app.toggle_analysis_sort(AnalysisSort::Path);
                    }
                });

                // Display order follows the active sort; the checked
                // vector stays parallel to the unsorted list.
                let order = app.analysis_order();
                let analysis = app.analysis.clone();
                let checked = app.analysis_checked.clone();
                for index in order {
                    let finding = &analysis[index];
                    let row_ui = ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        widgets::table_cell(ui, CHECK_W, ROW_H, |ui| {
                            let mut on = checked[index];
                            if ui.checkbox(&mut on, "").changed() {
                                app.analysis_checked[index] = on;
                            }
                        });
                        widgets::table_cell(ui, TAG_W, ROW_H, |ui| {
                            let (tag, color) = match app.dup_group_of[index] {
                                Some(group) => {
                                    let members = app.dup_groups[group].len();
                                    let copy = app.dup_groups[group]
                                        .iter()
                                        .position(|&i| i == index)
                                        .map(|position| position + 1)
                                        .unwrap_or(0);
                                    (format!("Duplicado {copy}/{members}"), theme::REVIEW_YELLOW)
                                }
                                None if finding.review => {
                                    ("Grande".to_owned(), theme::REVIEW_YELLOW)
                                }
                                None => ("Viejo".to_owned(), theme::TEXT),
                            };
                            ui.label(egui::RichText::new(tag).strong().color(color));
                        });
                        widgets::table_cell(ui, SIZE_W, ROW_H, |ui| {
                            ui.label(crate::util::human(finding.size_bytes));
                        });
                        widgets::table_cell(ui, MODIFIED_W, ROW_H, |ui| {
                            ui.label(crate::presentation::labels::modified_label(
                                finding.modified,
                            ));
                        });
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(egui::Label::new(&finding.path).truncate());
                        });
                    });

                    // The whole row toggles its checkbox, like the
                    // scan table.
                    let row_rect = row_ui.response.rect;
                    let hit_rect = egui::Rect::from_min_max(
                        egui::pos2(row_rect.left() + CHECK_W, row_rect.top()),
                        egui::pos2(row_rect.right(), row_rect.bottom()),
                    );
                    let row = ui.interact(
                        hit_rect,
                        egui::Id::new(("analysis-row", index)),
                        egui::Sense::click(),
                    );
                    if row.clicked() {
                        app.analysis_checked[index] = !app.analysis_checked[index];
                    }
                }
            });
    });
}
