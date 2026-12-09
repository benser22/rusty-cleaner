//! Rendimiento tab: live, read-only view of memory, pressure and the
//! consumers. The sampler thread updates the shared state; this view
//! only paints. No action runs from here yet (plan section 9, Fase 3).

use eframe::egui;

use crate::domain::resources::{Pressure, PressureLevel};
use crate::gui::state::resources::ResourcesLive;
use crate::gui::state::App;
use crate::gui::{theme, widgets};

/// Thin bar: the sampling cadence and the read-only promise.
pub fn bar(app: &mut App, ctx: &egui::Context) {
    app.ensure_resources_sampler();
    egui::TopBottomPanel::top("res_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(8.0),
        )
        .show(ctx, |ui| {
            ui.label("Muestreo cada 2 s. Solo lectura: esta pestaña no modifica nada.");
        });
}

/// Central view: pressure chip, memory bars, consumers and recommendations.
pub fn list(app: &mut App, ui: &mut egui::Ui) {
    let live = app.resources.read();
    if let Some(error) = &live.error {
        widgets::hint(ui, error);
        return;
    }
    ui.add_space(4.0);
    chip_and_bars(ui, &live);
    ui.add_space(8.0);
    consumers_table(&live, ui);
    ui.add_space(8.0);
    recommendations(&live, ui);
}

fn chip_and_bars(ui: &mut egui::Ui, live: &ResourcesLive) {
    ui.horizontal(|ui| {
        // Pressure chip: word + symbol, color is never the only signal.
        match live.pressure {
            None => {
                let fraction = (live.samples as f32 / 5.0).clamp(0.0, 1.0);
                ui.label("Midiendo…");
                widgets::progress_bar98(ui, 120.0, 14.0, Some(fraction));
            }
            Some(pressure) => {
                let (label, symbol, color) = chip_face(pressure);
                ui.label(
                    egui::RichText::new(format!("{symbol} {label}"))
                        .strong()
                        .color(color),
                );
                ui.label(format!("presión {}/100", pressure.score));
                if pressure.estimated {
                    ui.label("(estimada: sin datos de paginación)");
                }
            }
        }
    });
    ui.add_space(4.0);
    if let Some(snapshot) = &live.snapshot {
        if let Some(memory) = &snapshot.memory {
            let used = memory.used_bytes();
            let total = memory.total_bytes;
            meter(
                ui,
                "Memoria en uso",
                used,
                total,
                &crate::util::human(used),
                &crate::util::human(total),
            );
            if let (Some(commit), Some(limit)) = (memory.commit_bytes, memory.commit_limit_bytes) {
                meter(
                    ui,
                    "Compromiso",
                    commit,
                    limit,
                    &crate::util::human(commit),
                    &crate::util::human(limit),
                );
            }
        }
        if let Some(cpu) = &snapshot.cpu {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("CPU").strong());
                let fraction = cpu.global_percent / 100.0;
                widgets::progress_bar98(ui, 200.0, 16.0, Some(fraction.clamp(0.0, 1.0)));
                ui.label(format!("{:.1} % de 100 %", cpu.global_percent));
            });
        }
    }
}

fn chip_face(pressure: Pressure) -> (&'static str, &'static str, egui::Color32) {
    match pressure.level {
        PressureLevel::Relaxed => ("Holgado", "●", theme::TEXT),
        PressureLevel::Watch => ("Atención", "▲", theme::REVIEW_YELLOW),
        PressureLevel::High => ("Alta", "▲▲", theme::REVIEW_YELLOW),
        PressureLevel::Critical => ("Crítica", "■", theme::DANGER),
    }
}

fn meter(ui: &mut egui::Ui, label: &str, used: u64, total: u64, used_text: &str, total_text: &str) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(label).strong());
        let fraction = if total > 0 {
            used as f32 / total as f32
        } else {
            0.0
        };
        widgets::progress_bar98(ui, 200.0, 16.0, Some(fraction.clamp(0.0, 1.0)));
        ui.label(format!("{} de {}", used_text, total_text));
    });
}

fn consumers_table(live: &ResourcesLive, ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("Mayores consumidores").strong());
    let Some(snapshot) = &live.snapshot else {
        return;
    };
    let groups = crate::engine::monitor::top_groups(&snapshot.processes, 10);
    if groups.is_empty() {
        widgets::hint(ui, "La lista de procesos llegó vacía; reintentando.");
        return;
    }
    theme::sunken(ui, theme::SUNKEN_BG, true, |ui| {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .max_height(220.0)
            .show(ui, |ui| {
                for (width, title) in [
                    (210.0, "Nombre"),
                    (80.0, "Procesos"),
                    (90.0, "Memoria"),
                    (90.0, "CPU"),
                    (70.0, "Ventana"),
                ] {
                    widgets::table_header_cell(ui, width, title, false, None);
                }
                for group in groups {
                    ui.horizontal(|ui| {
                        widgets::table_cell(ui, 210.0, 18.0, |ui| {
                            ui.add(
                                egui::Label::new(group.name.as_str())
                                    .wrap_mode(egui::TextWrapMode::Truncate),
                            );
                        });
                        widgets::table_cell(ui, 80.0, 18.0, |ui| {
                            ui.label(group.processes.to_string());
                        });
                        widgets::table_cell(ui, 90.0, 18.0, |ui| {
                            ui.label(crate::util::human(group.working_set));
                        });
                        widgets::table_cell(ui, 90.0, 18.0, |ui| {
                            ui.label(format!("{:.1} %", group.cpu_percent));
                        });
                        widgets::table_cell(ui, 70.0, 18.0, |ui| {
                            ui.label(if group.has_window { "sí" } else { "—" });
                        });
                    });
                }
            });
    });
}

fn recommendations(live: &ResourcesLive, ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("Recomendaciones").strong());
    if live.insights.is_empty() {
        widgets::hint(ui, "Sin lecturas suficientes todavía.");
        return;
    }
    for insight in &live.insights {
        if insight.code == crate::domain::resources::InsightCode::AllClear {
            widgets::hint(ui, &insight.title);
            continue;
        }
        ui.horizontal(|ui| {
            ui.label(format!("• {}", insight.title));
            match &insight.action {
                Some(action) => {
                    let text = action_label(action.kind);
                    widgets::button98_tooltip(
                        ui,
                        text,
                        egui::vec2(150.0, 22.0),
                        false,
                        "Disponible en una versión próxima; esta pestaña no ejecuta acciones.",
                    );
                }
                None => {
                    ui.label("(solo explicación)");
                }
            }
        });
    }
}

fn action_label(kind: crate::domain::resources::ActionKind) -> &'static str {
    use crate::domain::resources::ActionKind::*;
    match kind {
        Inspect => "Ver detalle…",
        StopWsl => "Detener WSL2…",
        StopDocker => "Detener Docker…",
        CloseApp => "Cerrar app…",
        StopProcess => "Detener proceso…",
        EfficiencyMode => "Modo eficiencia…",
        LowPriority => "Prioridad baja…",
        RestartExplorer => "Reiniciar Explorer…",
        RestoreSession => "Restaurar sesión…",
    }
}
