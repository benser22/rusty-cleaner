//! Scan view: action bar, app selector and findings table.

use eframe::egui;

use crate::gui::state::{App, Tab};
use crate::gui::theme::{self, DANGER, SUNKEN_BG, TEXT};
use crate::gui::widgets;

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
                    ui.label("App:");
                    let current = app.selected_app.clone().unwrap_or_else(|| "todas".into());
                    let (toggled, rect, btn_hovered) =
                        widgets::combo_button98(ui, &current, app.combo_open);
                    if toggled {
                        app.combo_open = !app.combo_open;
                    }
                    if app.combo_open {
                        combo_popup(app, ctx, rect, btn_hovered);
                    }
                });
            });
        });
}

/// Win98 dropdown for the app selector.
pub(super) fn combo_popup(
    app: &mut App,
    ctx: &egui::Context,
    btn_rect: egui::Rect,
    btn_hovered: bool,
) {
    let mut changed = false;
    let mut closed = false;

    let area = egui::Area::new(egui::Id::new("app_combo_popup"))
        .order(egui::Order::Foreground)
        .fixed_pos(egui::pos2(btn_rect.left(), btn_rect.bottom() + 1.0));
    let popup_hovered = area
        .show(ctx, |ui| {
            theme::sunken(ui, SUNKEN_BG, false, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                // fixed width: without it, egui stretches the free area
                let row_width = btn_rect.width().max(160.0) - 22.0;
                ui.set_min_width(row_width);
                let mut options: Vec<Option<String>> = vec![None];
                options.extend(app.apps.iter().cloned().map(Some));
                for option in options {
                    let label = option.clone().unwrap_or_else(|| "todas".into());
                    let selected = option == app.selected_app;
                    if widgets::combo_row(ui, row_width, &label, selected) {
                        app.selected_app = option.clone();
                        changed = true;
                    }
                }
            });
        })
        .response
        .hovered();

    let any_click = ctx.input(|i| i.pointer.any_click());
    let pointer = ctx.input(|i| i.pointer.latest_pos());
    let inside_btn = pointer.map(|p| btn_rect.contains(p)).unwrap_or(false);
    if any_click && !popup_hovered && !btn_hovered && !inside_btn {
        closed = true;
    }

    if changed || closed {
        app.combo_open = false;
    }
}

pub fn findings(app: &mut App, ui: &mut egui::Ui) {
    if app.busy && app.findings.is_empty() {
        widgets::hint(ui, "Trabajando…");
        return;
    }
    if app.findings.is_empty() {
        widgets::hint(
            ui,
            match app.tab {
                Tab::Scan => "Pulsa «Escanear» para analizar las ubicaciones del catálogo.",
                _ => "Elige carpeta, filtros opcionales y pulsa «Buscar».",
            },
        );
        return;
    }

    actions_row(app, ui);
    ui.add_space(8.0);
    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("tabla")
                .spacing([10.0, 3.0])
                .show(ui, |ui| {
                    ui.strong("✔");
                    ui.strong("Origen");
                    ui.strong("Tipo");
                    ui.strong("Tamaño");
                    ui.strong("Modificado");
                    ui.strong("Ruta");
                    ui.end_row();
                    for i in 0..app.findings.len() {
                        ui.checkbox(&mut app.checked[i], "");
                        ui.label(&app.findings[i].rule_id);
                        ui.label(kind_label(app.findings[i].kind));
                        ui.label(crate::util::human(app.findings[i].size_bytes));
                        ui.label(modified_label(app.findings[i].modified));
                        ui.label(&app.findings[i].path);
                        ui.end_row();
                    }
                });
        });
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

fn kind_label(kind: crate::domain::finding::Kind) -> &'static str {
    match kind {
        crate::domain::finding::Kind::Directory => "carpeta",
        crate::domain::finding::Kind::File => "archivo",
    }
}

fn modified_label(modified: Option<std::time::SystemTime>) -> String {
    modified
        .map(|t| {
            let dt: chrono::DateTime<chrono::Local> = t.into();
            dt.format("%Y-%m-%d %H:%M").to_string()
        })
        .unwrap_or_else(|| "-".into())
}
