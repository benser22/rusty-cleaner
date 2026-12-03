//! Clean confirmation dialog: editable list, size and final decision.
//! The checkboxes here write straight to the main selection, so the
//! user can trim the list before moving anything.

use eframe::egui;

use crate::gui::state::App;
use crate::gui::theme::{self, DANGER, PANEL_BG, SUNKEN_BG};
use crate::gui::widgets;
use crate::util;

pub fn dialog(app: &mut App, ctx: &egui::Context) {
    if !app.confirm_open {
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
                                ui.checkbox(&mut app.checked[*index], "");
                                ui.add(egui::Label::new(&app.findings[*index].path).truncate());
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
