//! Scan view: category checkboxes, action bar, app selector and
//! findings table grouped with the yellow «revisar» chip.

use eframe::egui;

use crate::domain::assessment::Recommendation;
use crate::domain::finding::{Finding, Kind};
use crate::domain::report::ReportSummary;
use crate::domain::rule::Category;
use crate::gui::state::{App, ConfirmKind, SortKey};
use crate::gui::theme::{self, DANGER, SUNKEN_BG, TEXT};
use crate::storage::decision_history::Decision;

use crate::gui::widgets;

/// Yellow of the «revisar» badge (classic Win98 warning tone).
const REVIEW_YELLOW: egui::Color32 = egui::Color32::from_rgb(0xB8, 0x86, 0x00);

/// Dark gray of the header band, with white text over it.
const HEADER_BG: egui::Color32 = egui::Color32::from_rgb(0x60, 0x60, 0x60);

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
                    // Without categories there is nothing to scan.
                    let has_categories = !app.categories.is_empty();
                    if widgets::button98(ui, "Escanear", egui::vec2(90.0, 24.0), has_categories) {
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
                        Category::System,
                    ] {
                        let label = crate::presentation::labels::category_label(Some(category));
                        // The system category only scans with admin
                        // rights: the checkbox stays out of reach
                        // until the opt-in admin mode is on.
                        let enabled = category != Category::System || app.elevated;
                        let mut on = app.categories.contains(&category);
                        let checkbox = ui.add_enabled(
                            enabled,
                            egui::Checkbox::new(&mut on, label),
                        );
                        if !enabled && checkbox.hovered() {
                            checkbox.clone().on_hover_text(
                                "Requiere el modo administrador: pulsa «Modo admin…» para activarlo (UAC).",
                            );
                        }
                        if checkbox.changed() {
                            if on {
                                app.categories.insert(category);
                            } else {
                                app.categories.remove(&category);
                            }
                        }
                    }
                    // Opt-in admin mode: one explicit button, UAC is
                    // the confirmation. Hidden once elevated.
                    if !app.elevated && widgets::button98(ui, "Modo admin…", egui::vec2(90.0, 20.0), !app.busy) {
                        app.start_elevate(ctx);
                    }
                });
            });
        });
}

pub fn findings(app: &mut App, ui: &mut egui::Ui) {
    if app.busy && app.findings.is_empty() {
        // Scanning: the snake carries the wait inside the results
        // area, leaving the toolbar and the status bar in place.
        app.snake.show(ui);
        return;
    }
    if app.findings.is_empty() {
        widgets::hint(ui, "Marca categorías y pulsa «Escanear» para analizarlas.");
        return;
    }

    suggestions_row(app, ui);
    actions_row(app, ui);
    if let Some(note) = recommended_note(app) {
        widgets::hint(ui, &note);
    }
    ui.add_space(8.0);
    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        const ROW_H: f32 = 20.0;
        const CHECK_W: f32 = 24.0;
        const RECOMMENDATION_W: f32 = 90.0;
        const CATEGORY_W: f32 = 140.0;
        const KIND_W: f32 = 130.0;
        const SIZE_W: f32 = 80.0;
        const MODIFIED_W: f32 = 115.0;
        const COPY_W: f32 = 90.0;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Manual rows instead of a Grid: a row that is
                // checked gets a light gray band painted before its
                // cells.
                // The gaps between columns must come out of the path
                // column: forgetting them made every band and cell
                // overflow the viewport by their total width.
                let path_w = (ui.available_width()
                    - CHECK_W
                    - RECOMMENDATION_W
                    - CATEGORY_W
                    - KIND_W
                    - SIZE_W
                    - MODIFIED_W
                    - COPY_W
                    - 7.0 * 10.0)
                    .max(30.0);
                // Exact span of the table: the header band and the
                // selected-row bands end at the same x, instead of
                // each trusting the scroll viewport's available width.
                let table_w = CHECK_W
                    + RECOMMENDATION_W
                    + CATEGORY_W
                    + KIND_W
                    + SIZE_W
                    + MODIFIED_W
                    + path_w
                    + COPY_W
                    + 7.0 * 10.0;

                ui.spacing_mut().item_spacing.x = 10.0;

                // Dark gray band behind the header row, painted
                // before the labels so it sits underneath.
                let cursor = ui.cursor();
                ui.painter().rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cursor.left(), cursor.top()),
                        egui::pos2(cursor.left() + table_w, cursor.top() + HEADER_H),
                    ),
                    0.0,
                    HEADER_BG,
                );

                // Sortable headers: click toggles asc/desc, and the
                // active column carries the direction arrow.
                let arrow =
                    |app: &App, key: SortKey| (app.sort_key == Some(key)).then_some(app.sort_desc);
                ui.horizontal(|ui| {
                    header_cell(ui, CHECK_W, "✔", None);
                    header_cell(ui, RECOMMENDATION_W, "Recomendación", None);
                    if header_cell(
                        ui,
                        CATEGORY_W,
                        "Categoría",
                        Some((SortKey::Category, arrow(app, SortKey::Category))),
                    ) {
                        app.toggle_sort(SortKey::Category);
                    }
                    if header_cell(
                        ui,
                        KIND_W,
                        "Tipo",
                        Some((SortKey::Kind, arrow(app, SortKey::Kind))),
                    ) {
                        app.toggle_sort(SortKey::Kind);
                    }
                    if header_cell(
                        ui,
                        SIZE_W,
                        "Tamaño",
                        Some((SortKey::Size, arrow(app, SortKey::Size))),
                    ) {
                        app.toggle_sort(SortKey::Size);
                    }
                    if header_cell(
                        ui,
                        MODIFIED_W,
                        "Modificado",
                        Some((SortKey::Modified, arrow(app, SortKey::Modified))),
                    ) {
                        app.toggle_sort(SortKey::Modified);
                    }
                    if header_cell(
                        ui,
                        path_w,
                        "Ruta",
                        Some((SortKey::Path, arrow(app, SortKey::Path))),
                    ) {
                        app.toggle_sort(SortKey::Path);
                    }
                    header_cell(ui, COPY_W, "Acciones", None);
                });

                // Rows follow the active sort (`order[row]` maps to
                // the findings index). Cloned: row actions mutate the
                // app while the loop runs.
                let order = app.order.clone();
                for &i in &order {
                    let cursor = ui.cursor();
                    let row_rect = egui::Rect::from_min_max(
                        egui::pos2(cursor.left(), cursor.top()),
                        egui::pos2(cursor.left() + table_w, cursor.top() + ROW_H),
                    );
                    if app.checked[i] {
                        ui.painter().rect_filled(row_rect, 0.0, theme::LIGHT_FACE);
                    }

                    let selectable = app.findings[i].is_selectable();
                    // Cloned: row actions mutate the app inside the
                    // closure while the row renders.
                    let finding = app.findings[i].clone();
                    let row_path = finding.path.clone();
                    let row_ui = ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        cell(ui, CHECK_W, ROW_H, |ui| {
                            let checkbox = ui.add_enabled(
                                selectable,
                                egui::Checkbox::new(&mut app.checked[i], ""),
                            );
                            if checkbox.changed() && !app.checked[i] {
                                app.record_decision(&row_path, Decision::Keep);
                            }
                        });
                        cell(ui, RECOMMENDATION_W, ROW_H, |ui| {
                            recommendation_label(ui, &finding);
                        });
                        cell(ui, CATEGORY_W, ROW_H, |ui| {
                            ui.label(crate::presentation::labels::category_label(
                                finding.category,
                            ));
                        });
                        cell(ui, KIND_W, ROW_H, |ui| {
                            // Same pattern as the path column: a
                            // truncated label is left-aligned and can
                            // never push the rest of the row out of
                            // alignment.
                            ui.add(
                                egui::Label::new(crate::presentation::labels::kind_label(
                                    finding.kind,
                                ))
                                .truncate(),
                            );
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
                        cell(ui, COPY_W, ROW_H, |ui| {
                            // The actions cell: the disable button for
                            // system entries comes first, then the copy
                            // icon; the review badge goes at the end.
                            ui.with_layout(
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    if finding.kind == Kind::Registry {
                                        // System entries are not trash:
                                        // their reversible disable has
                                        // its own confirm.
                                        if widgets::button98(
                                            ui,
                                            "off",
                                            egui::vec2(24.0, 16.0),
                                            !app.busy,
                                        ) {
                                            app.confirm_kind = ConfirmKind::Disable;
                                            app.pending_disable = Some(i);
                                            app.confirm_open = true;
                                        }
                                    }
                                    if copy_button98(ui, &finding.path) {
                                        app.status = format!("Ruta copiada: {}", finding.path);
                                    }
                                    if finding.review {
                                        review_badge(ui);
                                    }
                                },
                            );
                        });
                    });

                    // The whole row toggles the checkbox. Registered
                    // after the cells so it is on top, but starting
                    // right of the checkbox cell (which keeps owning
                    // its own clicks) and ending before the copy
                    // button, which owns its column's clicks.
                    let row_rect = row_ui.response.rect;
                    let hit_rect = egui::Rect::from_min_max(
                        egui::pos2(row_rect.left() + CHECK_W, row_rect.top()),
                        egui::pos2(row_rect.right() - COPY_W, row_rect.bottom()),
                    );
                    let row = ui.interact(
                        hit_rect,
                        egui::Id::new(("finding-row", i)),
                        egui::Sense::click(),
                    );
                    if row.clicked() && selectable {
                        app.checked[i] = !app.checked[i];
                        if !app.checked[i] {
                            app.record_decision(&row_path, Decision::Keep);
                        }
                    }
                    if row.hovered() {
                        app.detail = Some(i);
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }
            });
    });
    detail_panel(app, ui);
}

/// Recommendation word with its colour and a tooltip that explains the
/// decision: what is lost, how it comes back and the reasons.
fn recommendation_label(ui: &mut egui::Ui, finding: &Finding) {
    let (text, color) = match finding.recommendation() {
        Recommendation::Safe => ("Seguro", egui::Color32::from_rgb(0x00, 0x78, 0x00)),
        Recommendation::Review => ("Revisar", REVIEW_YELLOW),
        Recommendation::Keep => ("Conservar", DANGER),
    };
    ui.label(egui::RichText::new(text).strong().color(color))
        .on_hover_text(recommendation_hover(finding));
}

/// Multi-line tooltip: value, what-if, regeneration and reasons.
fn recommendation_hover(finding: &Finding) -> String {
    let Some(assessment) = &finding.assessment else {
        return "Informe antiguo sin evaluación: se trata como Revisar. No se marca solo.".into();
    };
    let mut text = format!(
        "Valor: {}.\nSi lo borras: {}",
        crate::presentation::labels::value_label(assessment.value),
        assessment.what_if
    );
    if let Some(regenerate) = &assessment.regenerate {
        text.push_str(&format!("\nVuelve: {regenerate}."));
    }
    if let Some(command) = &assessment.native_command {
        text.push_str(&format!("\nComando nativo: {command}"));
    }
    for reason in &assessment.reasons {
        text.push_str(&format!("\n• {}", reason.detail));
    }
    text
}

/// Bottom panel with the full assessment of the row under the pointer.
fn detail_panel(app: &App, ui: &mut egui::Ui) {
    let Some(index) = app.detail.filter(|index| *index < app.findings.len()) else {
        return;
    };
    let finding = &app.findings[index];
    ui.add_space(8.0);
    theme::sunken(ui, SUNKEN_BG, false, |ui| {
        ui.label(
            egui::RichText::new(format!(
                "{} · {} · {}",
                crate::presentation::labels::recommendation_label(Some(finding.recommendation())),
                crate::presentation::labels::category_label(finding.category),
                crate::util::human(finding.size_bytes)
            ))
            .strong(),
        );
        if let Some(assessment) = &finding.assessment {
            ui.label(&assessment.what_if);
            if let Some(regenerate) = &assessment.regenerate {
                ui.label(format!("Vuelve: {regenerate}."));
            }
            for reason in &assessment.reasons {
                ui.label(format!("• {}", reason.detail));
            }
        } else {
            ui.label("Informe antiguo sin evaluación: se trata como Revisar.");
        }
    });
}

/// What the «Grande» badge means, shown as a tooltip in the GUI.
const REVIEW_EXPLANATION: &str = "La carpeta supera 2 GB. Se lista para que tú decidas: nunca se marca sola. Revisa su contenido antes de limpiarla.";

/// Small yellow badge marking a «revisar» finding (> 2 GB) beside
/// the copy button, so the warning survives the chip's removal.
fn review_badge(ui: &mut egui::Ui) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
    response.on_hover_text(REVIEW_EXPLANATION.to_string());
    ui.painter().rect_filled(rect, 2.0, REVIEW_YELLOW);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "!",
        egui::FontId::proportional(10.0),
        egui::Color32::BLACK,
    );
}

/// Small icon button that copies a path to the clipboard: two
/// overlapping sheets, hand-painted. Returns true when clicked.
fn copy_button98(ui: &mut egui::Ui, path: &str) -> bool {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24.0, 18.0), egui::Sense::click());
    let ink = if response.hovered() {
        TEXT
    } else {
        egui::Color32::from_rgb(0x50, 0x50, 0x50)
    };
    let paper = if response.hovered() {
        egui::Color32::WHITE
    } else {
        theme::LIGHT_FACE
    };
    let painter = ui.painter();
    // Pressed: the icon sinks one pixel down-right and springs back
    // on release, like a real button.
    let rect = if response.is_pointer_button_down_on() {
        rect.translate(egui::vec2(1.0, 1.0))
    } else {
        rect
    };
    // Back sheet: same size as the front one, offset 4px up-right,
    // so it peeks as a thin L-shaped edge, not as a second square.
    let back = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 4.0, rect.top()),
        egui::vec2(11.0, 13.0),
    );
    painter.rect_filled(back, 0.0, paper);
    painter.rect_stroke(
        back,
        0.0,
        egui::Stroke::new(1.0_f32, ink),
        egui::StrokeKind::Outside,
    );
    // Front sheet, down-left, overlapping most of the back one.
    let front = egui::Rect::from_min_size(
        egui::pos2(rect.left(), rect.bottom() - 14.0),
        egui::vec2(11.0, 13.0),
    );
    painter.rect_filled(front, 0.0, paper);
    painter.rect_stroke(
        front,
        0.0,
        egui::Stroke::new(1.0_f32, ink),
        egui::StrokeKind::Outside,
    );
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if response.clicked() {
        ui.ctx().copy_text(path.to_string());
        true
    } else {
        false
    }
}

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

/// Height of the table header band.
const HEADER_H: f32 = 22.0;

/// One header cell. `sort` makes it clickable and, when the column
/// is the active sort, shows the direction arrow. Returns true when
/// clicked.
fn header_cell(
    ui: &mut egui::Ui,
    width: f32,
    text: &str,
    sort: Option<(SortKey, Option<bool>)>,
) -> bool {
    let mut clicked = false;
    cell(ui, width, HEADER_H, |ui| {
        ui.label(
            egui::RichText::new(text)
                .strong()
                .color(egui::Color32::WHITE),
        );
        // The direction marker is a hand-painted triangle, not a
        // glyph: the default font renders ▲/▼ as an empty box.
        if let Some((_, Some(desc))) = sort {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(9.0, HEADER_H), egui::Sense::hover());
            let c = rect.center();
            let tip = if desc { c.y - 2.0 } else { c.y + 2.0 };
            let base = if desc { c.y + 2.0 } else { c.y - 2.0 };
            ui.painter().add(egui::Shape::convex_polygon(
                vec![
                    egui::pos2(c.x, tip),
                    egui::pos2(c.x - 4.0, base),
                    egui::pos2(c.x + 4.0, base),
                ],
                egui::Color32::WHITE,
                egui::Stroke::NONE,
            ));
        }
        if let Some((key, _)) = sort {
            let response = ui.interact(
                ui.max_rect(),
                egui::Id::new(("sort-header", key)),
                egui::Sense::click(),
            );
            clicked = response.clicked();
            if response.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
        }
    });
    clicked
}

/// Explains what the recommended selection moves and how much remains in
/// `Review`. Large caches (pnpm, Playwright) land here: the user must see
/// that «Marcar seguros» frees little. Space is only freed once the
/// Recycle Bin is emptied, so the note says "moves", not "frees".
fn recommended_note(app: &App) -> Option<String> {
    let summary = ReportSummary::from_findings(&app.findings);
    if summary.review.count == 0 {
        return None;
    }
    Some(format!(
        "Marcar seguros mueve {} a la Papelera. Quedan {} elemento(s) en Revisar que suman {}. No se marcan solos. El espacio se libera al vaciar la Papelera.",
        crate::util::human(summary.safe.bytes),
        summary.review.count,
        crate::util::human(summary.review.bytes),
    ))
}

/// Whitelist suggestions learned from the decision history: shown
/// once per scan, with an explicit add/forget choice each.
fn suggestions_row(app: &mut App, ui: &mut egui::Ui) {
    if app.busy || app.wl_suggestions.is_empty() {
        return;
    }
    ui.add_enabled_ui(!app.busy, |ui| {
        for path in app.wl_suggestions.clone() {
            ui.horizontal(|ui| {
                widgets::hint(
                    ui,
                    "Llevas varias veces conservando esta ruta; ¿añadirla a la whitelist?",
                );
                if widgets::button98(ui, "Añadir a whitelist", egui::vec2(0.0, 20.0), true) {
                    app.accept_suggestion(&path);
                }
                if widgets::button98(ui, "Olvidar", egui::vec2(0.0, 20.0), true) {
                    app.forget_suggestion(&path);
                }
                ui.label(path.clone());
            });
        }
    });
}

fn actions_row(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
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
                // The kind field keeps the last dialog used; reset it
                // or the empty-trash modal would leak in here.
                app.confirm_kind = ConfirmKind::Clean;
                app.confirm_open = true;
            }
            if widgets::button98(ui, "Marcar seguros", egui::vec2(0.0, 24.0), true) {
                app.select_safe();
            }
            if widgets::button98(ui, "Desmarcar todo", egui::vec2(0.0, 24.0), true) {
                app.checked = vec![false; app.findings.len()];
            }
            // Disabled unless items of the last batch are still in
            // the Recycle Bin: a manifest batch whose items are gone
            // would only produce failures.
            let restorable = app.clean_restorable.unwrap_or(0);
            let restore_enabled = restorable > 0;
            let tooltip = if restore_enabled {
                format!(
                    "{restorable} elemento(s) de la última limpieza siguen en la Papelera; pulsa para devolverlos a su sitio."
                )
            } else {
                "Nada restaurable: la última limpieza ya no está en la Papelera (se vació o se restauró a mano).".to_string()
            };
            if widgets::button98_tooltip(
                ui,
                "Restaurar última limpieza",
                egui::vec2(0.0, 24.0),
                restore_enabled,
                &tooltip,
            ) {
                app.start_restore_clean(&ctx);
            }
        });
    });
}
