//! Clean confirmation dialog: editable list, size and final decision.
//! The checkboxes here write straight to the main selection, so the
//! user can trim the list before moving anything.

use eframe::egui;

use crate::domain::assessment::Recommendation;
use crate::domain::finding::Finding;
use crate::gui::state::{App, ConfirmKind};
use crate::gui::theme::{self, DANGER, PANEL_BG, SUNKEN_BG};
use crate::gui::widgets;
use crate::util;

/// Confirm dialog for one reversible system disable: backup, manifest
/// and a single target, never auto-selected.
fn disable_dialog(app: &mut App, ctx: &egui::Context) {
    let mut proceed = false;
    let mut open = app.confirm_open;
    let mut closed = false;
    let Some(index) = app.pending_disable else {
        app.confirm_open = false;
        return;
    };
    let finding = app.findings.get(index).cloned();

    egui::Window::new(egui::RichText::new("Confirmar deshabilitación").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(440.0, 0.0))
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
            widgets::title_strip(ui, "Confirmar deshabilitación");
            ui.add_space(8.0);
            ui.label(
                "Se deshabilitará la entrada del sistema. Antes se crea un backup: archivo .reg, copia en la carpeta de backups o estado previo del servicio. La acción queda en el manifiesto y «Restaurar último» la deshace.",
            );
            ui.add_space(6.0);
            ui.label(
                "Si estás en modo administrador también se crea un punto de restauración de Windows antes de tocar nada.",
            );
            ui.add_space(8.0);
            if let Some(finding) = &finding {
                theme::sunken(ui, SUNKEN_BG, false, |ui| {
                    ui.add(egui::Label::new(&finding.path).truncate());
                });
            }
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Deshabilitar", egui::vec2(110.0, 24.0), finding.is_some()) {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    app.confirm_open = open && !proceed && !closed;

    if proceed {
        let index = app.pending_disable.take().unwrap_or(usize::MAX);
        app.start_disable(ctx, index);
    }
}

/// Confirm dialog for emptying the Recycle Bin: the one irreversible
/// action, so the copy is explicit and the button is danger-colored.
fn empty_trash_dialog(app: &mut App, ctx: &egui::Context) {
    let mut proceed = false;
    let mut open = app.confirm_open;
    let mut closed = false;

    egui::Window::new(egui::RichText::new("Vaciar Papelera").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(440.0, 0.0))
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
            widgets::title_strip(ui, "Vaciar Papelera");
            ui.add_space(8.0);
            ui.label(
                "Se vaciará la Papelera de reciclaje de TODAS las unidades. Esto es permanente: nada de lo que haya ahí se podrá recuperar, ni con «Restaurar última limpieza».",
            );
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98_colored(
                    ui,
                    "Vaciar para siempre",
                    egui::vec2(140.0, 24.0),
                    true,
                    DANGER,
                ) {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    app.confirm_open = open && !proceed && !closed;

    if proceed {
        app.start_empty_trash(ctx);
    }
}

pub fn dialog(app: &mut App, ctx: &egui::Context) {
    if !app.confirm_open {
        return;
    }
    if app.confirm_kind == ConfirmKind::Disable {
        disable_dialog(app, ctx);
        return;
    }
    if app.confirm_kind == ConfirmKind::EmptyTrash {
        empty_trash_dialog(app, ctx);
        return;
    }
    let mut proceed = false;
    let mut open = app.confirm_open;
    let mut closed = false;

    egui::Window::new(egui::RichText::new("Confirmar limpieza").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(440.0, 0.0))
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
            // Retro title bar: navy strip with the dialog name.
            widgets::title_strip(ui, "Confirmar limpieza");
            ui.add_space(8.0);

            let selected = app.selected_indices();
            let bytes = app.selected_bytes();
            let review = selected
                .iter()
                .filter(|&&index| {
                    app.findings
                        .get(index)
                        .is_some_and(|f| f.recommendation() == Recommendation::Review)
                })
                .count();
            let items = if selected.len() == 1 {
                "elemento"
            } else {
                "elementos"
            };
            ui.label(format!(
                "Se moverán {} {items} ({}) a la Papelera de reciclaje. No hay borrado permanente.",
                selected.len(),
                util::human(bytes)
            ));
            if review > 0 {
                ui.label(
                    egui::RichText::new(format!(
                        "{review} elemento(s) están en «Revisar»: comprueba su ruta antes de continuar."
                    ))
                    .color(DANGER)
                    .strong(),
                );
            }
            ui.add_space(8.0);

            theme::sunken(ui, SUNKEN_BG, false, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height(220.0)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for index in &selected {
                            ui.horizontal(|ui| {
                                // The dialog edits the main selection.
                                let selectable =
                                    app.findings.get(*index).is_some_and(Finding::is_selectable);
                                ui.add_enabled(
                                    selectable,
                                    egui::Checkbox::new(&mut app.checked[*index], ""),
                                );
                                ui.add(
                                    egui::Label::new(format!(
                                        "{} · {}",
                                        crate::presentation::labels::recommendation_label(
                                            app.findings.get(*index).map(Finding::recommendation)
                                        ),
                                        app.findings[*index].path
                                    ))
                                    .truncate(),
                                );
                            });
                        }
                    });
            });
            ui.add_space(8.0);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98_colored(
                    ui,
                    "Mover a la Papelera",
                    egui::vec2(150.0, 24.0),
                    !selected.is_empty(),
                    DANGER,
                ) {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    // Escape or the window's X cancel the operation.
    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    app.confirm_open = open && !proceed && !closed;

    if proceed {
        let indices = app.selected_indices();
        app.start_clean(ctx, indices);
    }
}
