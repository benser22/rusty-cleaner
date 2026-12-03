//! Orphans view: deep scan by footprint, read-only.

use eframe::egui;

use crate::engine::deep::DeepFinding;
use crate::gui::state::App;
use crate::gui::theme::{self, DANGER, SUNKEN_BG};
use crate::gui::widgets;

pub fn toolbar(app: &mut App, ctx: &egui::Context) {
    egui::TopBottomPanel::top("deep_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(8.0),
        )
        .show(ctx, |ui| {
            ui.add_enabled_ui(!app.busy, |ui| {
                ui.horizontal(|ui| {
                    if widgets::button98(ui, "Escanear profundo", egui::vec2(150.0, 24.0), true) {
                        app.start_deep_scan(ctx);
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
                        super::scan::combo_popup(app, ctx, rect, btn_hovered);
                    }
                });
            });
        });
}

pub fn findings(app: &mut App, ui: &mut egui::Ui) {
    if app.busy && app.deep_findings.is_empty() {
        widgets::hint(ui, "Trabajando…");
        return;
    }
    if app.deep_findings.is_empty() {
        widgets::hint(
            ui,
            "Pulsa «Escanear profundo» para buscar restos por huellas. Solo lectura: nunca se limpia.",
        );
        return;
    }

    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        ui.label(
            egui::RichText::new(
                "Solo lectura: este informe no permite limpiar. Contrasta la evidencia antes de borrar nada a mano.",
            )
            .color(DANGER),
        );
    });
    ui.add_space(8.0);
    theme::sunken(ui, SUNKEN_BG, true, |ui| {
        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("tabla_profunda")
                .spacing([10.0, 3.0])
                .show(ui, |ui| {
                    ui.strong("Estado");
                    ui.strong("Confianza");
                    ui.strong("Regla");
                    ui.strong("Tipo");
                    ui.strong("Tamaño");
                    ui.strong("Modificado");
                    ui.strong("Evidencia");
                    ui.strong("Ruta");
                    ui.end_row();
                    for finding in &app.deep_findings {
                        ui.label(crate::presentation::labels::deep_status_label(
                            finding.status,
                        ));
                        ui.label(crate::presentation::labels::deep_confidence_label(
                            finding.confidence,
                        ));
                        ui.label(&finding.rule_id);
                        ui.label(crate::presentation::labels::kind_label(finding.kind));
                        ui.label(crate::util::human(finding.size_bytes));
                        ui.label(crate::presentation::labels::modified_label(
                            finding.modified,
                        ));
                        ui.label(evidence_summary(finding))
                            .on_hover_text(evidence_signals(finding));
                        ui.label(&finding.path);
                        ui.end_row();
                    }
                });
        });
    });
}

fn evidence_summary(finding: &DeepFinding) -> String {
    format!(
        "{} ({} testigo(s))",
        finding.evidence.summary, finding.evidence.witnesses
    )
}

fn evidence_signals(finding: &DeepFinding) -> String {
    finding
        .evidence
        .signals
        .iter()
        .map(|signal| format!("{}: {}", signal.code, signal.detail))
        .collect::<Vec<_>>()
        .join("\n")
}
