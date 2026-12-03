//! GUI views: each screen lives in its own file; this module hosts
//! the shared pieces (tabs, results container, status
//! state and HTML export).

pub mod confirm;
pub mod deep;
pub mod find;
pub mod scan;
pub mod whitelist;

use eframe::egui;

use crate::domain::finding::Finding;
use crate::gui::state::{App, Tab};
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
                    (Tab::Scan, "Escanear"),
                    (Tab::Deep, "Huérfanos"),
                    (Tab::Find, "Buscar archivos"),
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
                        app.status = match tab {
                            Tab::Scan => "Solo lectura: escanear no modifica nada.".into(),
                            Tab::Deep => {
                                "Solo lectura: huérfanos por huellas; nada se limpia.".into()
                            }
                            Tab::Find => {
                                "Búsqueda de solo lectura en la carpeta que elijas.".into()
                            }
                            Tab::Whitelist => {
                                "Estas rutas nunca se sugerirán ni se limpiarán.".into()
                            }
                        };
                    }
                }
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
            Tab::Whitelist => whitelist::list(app, ui),
            Tab::Deep => deep::findings(app, ui),
            _ => scan::findings(app, ui),
        });
}

pub fn status_bar(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::bottom("status")
        .frame(egui::Frame::default().fill(PANEL_BG).inner_margin(4.0))
        .show(ctx, |ui| {
            ui.add_space(2.0);
            theme::sunken(ui, PANEL_BG, true, |ui| {
                ui.horizontal(|ui| {
                    ui.label(&app.status);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let has_results = match app.tab {
                            Tab::Whitelist => false,
                            Tab::Deep => !app.deep_findings.is_empty(),
                            Tab::Scan | Tab::Find => !app.findings.is_empty(),
                        };
                        if has_results
                            && !app.busy
                            && widgets::button98(ui, "Informe HTML…", egui::vec2(0.0, 22.0), true)
                        {
                            if app.tab == Tab::Deep {
                                save_html_deep(&app.deep_findings, &app.warnings);
                            } else {
                                save_html(&app.findings, &app.warnings);
                            }
                        }
                    });
                });
            });
        });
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

/// Saves the deep-mode HTML report (read-only).
fn save_html_deep(findings: &[crate::engine::deep::DeepFinding], warnings: &[String]) {
    let Some(path) = rfd::FileDialog::new()
        .set_title("Guardar informe profundo (HTML)")
        .add_filter("Informe HTML", &["html"])
        .set_file_name("informe-profundo.html")
        .save_file()
    else {
        return;
    };
    let html = crate::presentation::html::html_deep(findings, warnings);
    if let Err(e) = std::fs::write(&path, &html) {
        eprintln!("error: no se pudo escribir {}: {e}", path.display());
    }
}
