//! GUI views: each screen lives in its own file; this module hosts
//! the shared pieces (tabs, results container, status
//! state and HTML export).

pub mod about;
pub mod analysis;
pub mod apps;
pub mod confirm;
pub mod exit;
pub mod resources;
pub mod scan;
pub mod titlebar;
pub mod whitelist;

use eframe::egui;

use crate::domain::finding::Finding;
use crate::gui::state::{App, ConfirmKind, Tab};
use crate::gui::theme::{self, PANEL_BG};
use crate::gui::widgets;

pub fn tabs(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::top("tabs")
        .frame(
            egui::Frame::default()
                .fill(PANEL_BG)
                .inner_margin(egui::Margin {
                    left: 8,
                    right: 8,
                    top: 6,
                    bottom: 2,
                }),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (tab, label) in [
                    (Tab::Scan, "Escáner"),
                    (Tab::Analyze, "Análisis"),
                    (Tab::Resources, "Rendimiento"),
                    (Tab::Apps, "Apps"),
                    (Tab::Whitelist, "Whitelist"),
                ] {
                    let selected = app.tab == tab;
                    let face = if selected {
                        theme::LIGHT_FACE
                    } else {
                        theme::WIN_BG
                    };
                    if widgets::button98_face(
                        ui,
                        label,
                        egui::vec2(120.0, 24.0),
                        true,
                        face,
                        theme::TEXT,
                    ) {
                        app.tab = tab;
                        let was_resources = app.tab == Tab::Resources;
                        app.status = match tab {
                            Tab::Scan => "Solo lectura: escanear no modifica nada.".into(),
                            Tab::Analyze => "Solo lectura: el análisis no modifica nada.".into(),
                            Tab::Resources => {
                                "Solo lectura: el rendimiento no modifica nada.".into()
                            }
                            Tab::Apps => "Solo lectura: el inventario no modifica nada.".into(),
                            Tab::Whitelist => {
                                "Estas rutas nunca se sugerirán ni se limpiarán.".into()
                            }
                        };
                        // The sampler runs fast while this tab is on
                        // screen and slows down elsewhere (§5.3).
                        if tab == Tab::Resources {
                            app.ensure_resources_sampler();
                        } else if was_resources {
                            app.leave_resources();
                        }
                        if tab == Tab::Apps && app.inventory.is_none() && !app.busy {
                            app.start_apps(ctx);
                        }
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::button98(ui, "Acerca de…", egui::vec2(0.0, 24.0), true) {
                        app.about_open = true;
                    }
                    // The bin summary drives the button: disabled when
                    // the bin is empty, so the permanent action is only
                    // offered when there is something to lose.
                    let (bin_enabled, tooltip) = match app.bin_status {
                        Some((items, bytes)) if items > 0 => {
                            let noun = if items == 1 { "elemento" } else { "elementos" };
                            (
                                true,
                                format!(
                                    "La Papelera tiene {items} {noun} ({}). Vaciarla es permanente.",
                                    crate::util::human(bytes)
                                ),
                            )
                        }
                        Some(_) => (
                            false,
                            "La Papelera está vacía. Nada que vaciar.".to_string(),
                        ),
                        None => (
                            false,
                            "Consultando la Papelera de reciclaje…".to_string(),
                        ),
                    };
                    if widgets::button98_tooltip(
                        ui,
                        "Vaciar Papelera",
                        egui::vec2(0.0, 24.0),
                        bin_enabled,
                        &tooltip,
                    ) {
                        app.confirm_kind = ConfirmKind::EmptyTrash;
                        app.confirm_open = true;
                    }
                });
            });
            ui.add_space(4.0);
        });
}

pub fn results(app: &mut App, ctx: &egui::Context) {
    egui::CentralPanel::default()
        .frame(
            egui::Frame::default()
                .fill(PANEL_BG)
                .inner_margin(egui::Margin::same(8))
                .outer_margin(egui::Margin {
                    left: 0,
                    right: 0,
                    top: 0,
                    bottom: 0,
                }),
        )
        .show(ctx, |ui| match app.tab {
            Tab::Analyze => analysis::list(app, ui),
            Tab::Resources => resources::list(app, ui),
            Tab::Whitelist => whitelist::list(app, ui),
            Tab::Apps => {
                apps::list(app, ui);
            }
            _ => scan::findings(app, ui),
        });
}

pub fn status_bar(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::bottom("status")
        // egui keeps each panel's height from the previous frame
        // (`PanelState`); during the minimized frames the wrapped
        // status text lays out at a tiny width and the stored height
        // balloons, covering the table after a restore. A fixed
        // height sidesteps that entirely: the panel is always tall
        // enough for the wrapped two-line status text, whatever the
        // stored state says. Always one row: the text truncates
        // instead of wrapping, so the height never changes.
        .exact_height(40.0)
        .frame(egui::Frame::default().fill(PANEL_BG).inner_margin(4.0))
        .show(ctx, |ui| {
            // Sunken double bevel with the minimum vertical padding:
            // the box fills the bar and the text row sits centered,
            // one line or two.
            egui::Frame::default()
                .fill(PANEL_BG)
                .stroke(egui::Stroke::new(1.0_f32, theme::BEVEL_DARK))
                .inner_margin(egui::Margin {
                    left: 4,
                    right: 4,
                    top: 2,
                    bottom: 2,
                })
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::Frame::default()
                        .stroke(egui::Stroke::new(1.0_f32, theme::BEVEL_LIGHT))
                        .inner_margin(egui::Margin {
                            left: 6,
                            right: 6,
                            top: 2,
                            bottom: 2,
                        })
                        .show(ui, |ui| {
                            ui.set_min_height(ui.available_height());
                            status_row(app, ui);
                        });
                });
        });
}

/// The footer's content: the «Informe HTML» button on the right and
/// the wrapped status text on the remaining width.
fn status_row(app: &mut App, ui: &mut egui::Ui) {
    // Right-to-left: the button takes the right edge first and the
    // status text gets the remaining width. Always one row: long
    // text truncates with an ellipsis and shows in full on hover.
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        let has_results = match app.tab {
            Tab::Whitelist | Tab::Apps | Tab::Resources => false,
            Tab::Scan => !app.findings.is_empty(),
            Tab::Analyze => !app.analysis.is_empty(),
        };
        if has_results
            && !app.busy
            && widgets::button98_sized(
                ui,
                "Informe HTML…",
                egui::vec2(0.0, 20.0),
                true,
                theme::WIN_BG,
                theme::TEXT,
                theme::BODY_FONT - 1.0,
            )
        {
            save_html(&app.findings, &app.warnings);
        }
        // Reopen the warnings modal without repeating the clean.
        if !app.busy
            && !app.warnings.is_empty()
            && widgets::button98_sized(
                ui,
                &format!("Avisos ({})…", app.warnings.len()),
                egui::vec2(0.0, 20.0),
                true,
                theme::WIN_BG,
                theme::DANGER,
                theme::BODY_FONT - 1.0,
            )
        {
            app.errors_open = true;
        }
        // Nested left-to-right scope: everything left of the
        // button, starting at the left margin.
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            if let Some(selection) = app.selection_line() {
                ui.add(egui::Label::new(egui::RichText::new(selection).strong()).truncate());
            }
            // egui already shows the full text on hover when a
            // truncated label is elided; adding our own here would
            // stack a second tooltip.
            ui.add(egui::Label::new(app.status_line()).truncate());
            // While a worker runs, the remaining width hosts the
            // progress bar: marquee during the scan, a per-item
            // fraction during the clean.
            if app.busy {
                ui.add_space(6.0);
                let remaining = ui.available_width();
                if remaining > 120.0 {
                    let fraction = app
                        .progress
                        .and_then(|(done, total)| (total > 0).then(|| done as f32 / total as f32));
                    widgets::progress_bar98(ui, remaining, 16.0, fraction);
                }
            }
        });
    });
}
/// Modal listing the warnings of the last scan and the per-path
/// reasons of the last clean, with the frequent causes spelled out.
/// Auto-opens after a clean with errors; reopenable from the footer.
pub fn warnings_dialog(app: &mut App, ctx: &egui::Context) {
    if !app.errors_open {
        return;
    }
    let mut open = true;
    let mut closed = false;

    egui::Window::new("Avisos")
        .open(&mut open)
        .collapsible(false)
        .title_bar(false)
        .min_width(520.0)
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
            widgets::title_strip(ui, "Avisos");
            ui.add_space(8.0);

            if app.warnings.is_empty() {
                ui.label("No hay avisos registrados.");
            } else {
                theme::sunken(ui, theme::SUNKEN_BG, false, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .max_height(260.0)
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            for warning in &app.warnings {
                                ui.horizontal(|ui| {
                                    ui.label("•");
                                    // Truncate alone: egui already shows
                                    // the full line on hover when elided.
                                    ui.add(
                                        egui::Label::new(warning.as_str())
                                            .wrap_mode(egui::TextWrapMode::Truncate),
                                    );
                                });
                            }
                        });
                });
            }
            ui.add_space(8.0);

            // The reasons behind a «0 movido(s), N error(es)» outcome.
            ui.label(egui::RichText::new("Causas frecuentes:").strong());
            ui.label(
                "• En uso: un programa tiene abierto el archivo o la carpeta \
                 (por ejemplo el navegador con su caché). Ciérralo y vuelve a limpiar.",
            );
            ui.label("• Permisos: la ruta necesita privilegios que el proceso no tiene.");
            ui.label(
                "• Cambió mientras limpiábamos: ya no existe, es un enlace o la \
                 whitelist lo protege (se omite por diseño, no es un fallo).",
            );
            ui.add_space(8.0);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Entendido", egui::vec2(110.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    app.errors_open = open && !closed;
}

/// Saves the HTML report wherever the user chooses.
fn save_html(findings: &[Finding], warnings: &[String]) {
    let Some(path) = rfd::FileDialog::new()
        .set_title("Guardar informe HTML")
        .add_filter("Informe HTML", &["html"])
        .set_file_name("informe.html")
        .save_file()
    else {
        return;
    };
    let html = crate::presentation::html::html(findings, warnings);
    if let Err(e) = std::fs::write(&path, &html) {
        eprintln!("error: no se pudo escribir {}: {e}", path.display());
    }
}
