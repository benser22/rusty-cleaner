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
    consumers_table(app, &live, ui);
    ui.add_space(8.0);
    recommendations(app, &live, ui);
    ui.add_space(8.0);
    sessions_and_history(&live, ui);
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

/// Consumers table with a frozen order while the user reads: once frozen,
/// rows keep their place and only the values refresh; a button reorders.
/// Clicking a row opens the group detail modal.
fn consumers_table(app: &mut App, live: &ResourcesLive, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Mayores consumidores").strong());
        if widgets::button98(
            ui,
            "Ordenar ahora",
            egui::vec2(110.0, 20.0),
            live.snapshot.is_some(),
        ) {
            app.resources_order = None;
        }
    });
    let Some(snapshot) = &live.snapshot else {
        return;
    };
    let groups = crate::engine::monitor::top_groups(&snapshot.processes, 10);
    if groups.is_empty() {
        widgets::hint(ui, "La lista de procesos llegó vacía; reintentando.");
        return;
    }
    // Freeze: keep names that still exist in place, append new ones.
    let order = match &app.resources_order {
        Some(order) => {
            let mut frozen: Vec<String> = order
                .iter()
                .filter(|name| groups.iter().any(|g| g.name == **name))
                .cloned()
                .collect();
            for group in &groups {
                if !frozen.contains(&group.name) {
                    frozen.push(group.name.clone());
                }
            }
            frozen
        }
        None => {
            let order: Vec<String> = groups.iter().map(|g| g.name.clone()).collect();
            app.resources_order = Some(order.clone());
            order
        }
    };
    let mut ordered: Vec<&crate::domain::resources::ProcessGroup> = Vec::new();
    for name in &order {
        if let Some(group) = groups.iter().find(|g| &g.name == name) {
            ordered.push(group);
        }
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
                for group in ordered {
                    let selected = app.resources_selected.as_deref() == Some(group.name.as_str());
                    let response = ui
                        .scope(|ui| {
                            ui.horizontal(|ui| {
                                if selected {
                                    ui.visuals_mut().selection.bg_fill =
                                        egui::Color32::from_rgb(0x00, 0x00, 0x80);
                                }
                                ui.set_min_width(540.0);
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
                        })
                        .response;
                    if response.interact(egui::Sense::click()).clicked() {
                        app.resources_selected = Some(group.name.clone());
                        app.resources_group_detail = Some(group.name.clone());
                    }
                    if selected {
                        ui.painter().rect_filled(
                            response.rect,
                            0.0,
                            egui::Color32::from_rgb(0x00, 0x00, 0x80),
                        );
                    }
                }
            });
    });
}

fn recommendations(app: &mut App, live: &ResourcesLive, ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("Recomendaciones").strong());
    if live.insights.is_empty() {
        widgets::hint(ui, "Sin lecturas suficientes todavía.");
        return;
    }
    for (index, insight) in live.insights.iter().enumerate() {
        if insight.code == crate::domain::resources::InsightCode::AllClear {
            widgets::hint(ui, &insight.title);
            continue;
        }
        ui.horizontal(|ui| {
            ui.label(format!("• {}", insight.title));
            if widgets::button98(ui, "Detalle…", egui::vec2(90.0, 22.0), true) {
                app.resources_detail = Some(index);
            }
        });
    }
}

/// Read-only session and history panel: stored reversible sessions and the
/// latest closes. No action runs from here yet (Fase 3); restoring from
/// the GUI arrives in Fase 4, after G3.
fn sessions_and_history(live: &ResourcesLive, ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("Sesión e historial").strong());
    if let Some(message) = &live.interrupted {
        ui.label(egui::RichText::new(message).color(theme::REVIEW_YELLOW));
    }
    if live.sessions.is_empty() && live.audit.is_empty() {
        widgets::hint(ui, "Sin sesiones ni cierres registrados todavía.");
        return;
    }
    if !live.sessions.is_empty() {
        ui.label("Sesiones guardadas:");
        for session in &live.sessions {
            ui.label(format!("• {} — {}", session.session_id, session.started_at));
            for change in &session.changes {
                match change.pid {
                    Some(pid) => {
                        ui.label(format!(
                            "    {} (PID {}): {}",
                            change.name,
                            pid,
                            session_change_label(change.kind)
                        ));
                    }
                    None => {
                        ui.label(format!(
                            "    {}: {} ({})",
                            change.name,
                            session_change_label(change.kind),
                            change.detail
                        ));
                    }
                }
            }
        }
    }
    if !live.audit.is_empty() {
        ui.label("Últimos cierres:");
        for entry in &live.audit {
            ui.label(format!(
                "• {} (PID {}): {} — {}",
                entry.name,
                entry.pid,
                close_kind_label(entry.kind),
                close_result_label(entry.result)
            ));
            if !entry.message.trim().is_empty() {
                ui.label(format!("    {}", entry.message));
            }
        }
    }
    widgets::hint(
        ui,
        "Solo lectura por ahora: restaurar una sesión llega en la fase 4.",
    );
}

fn session_change_label(kind: &str) -> &'static str {
    match kind {
        "efficiency_mode" => "modo eficiencia",
        "low_priority" => "prioridad baja",
        "power_plan" => "plan de energía",
        _ => "ajuste reversible",
    }
}

fn close_kind_label(kind: crate::domain::audit::CloseKind) -> &'static str {
    match kind {
        crate::domain::audit::CloseKind::CloseApp => "cierre amable",
        crate::domain::audit::CloseKind::ForceClose => "cierre forzado",
    }
}

fn close_result_label(result: crate::domain::audit::CloseResult) -> &'static str {
    use crate::domain::audit::CloseResult::*;
    match result {
        Closed => "cerrada",
        MinimizedToTray => "quedó en la bandeja",
        NoWindow => "sin ventana visible",
        Refused => "rechazado",
        Stale => "cambió de estado; sin cambios",
        Denied => "acceso denegado; sin cambios",
        Expired => "ya no existía",
        Failed => "sigue en ejecución",
    }
}

/// Evidence modal of one recommendation (plan section 7.7): what it saw,
/// what would happen if acted upon. Nothing executes from this dialog.
pub fn detail_dialog(app: &mut App, ctx: &egui::Context) {
    if app.resources_detail.is_none() {
        return;
    }
    let live = app.resources.read();
    let Some(index) = app.resources_detail else {
        return;
    };
    let Some(insight) = live.insights.get(index) else {
        app.resources_detail = None;
        return;
    };
    let mut open = true;
    let mut closed = false;
    egui::Window::new("Detalle de la recomendación")
        .open(&mut open)
        .collapsible(false)
        .title_bar(false)
        .min_width(480.0)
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
            widgets::title_strip(ui, "Detalle");
            ui.add_space(8.0);
            ui.label(egui::RichText::new(&insight.title).strong());
            ui.add_space(6.0);
            ui.label("Evidencia:");
            theme::sunken(ui, theme::SUNKEN_BG, true, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height(180.0)
                    .show(ui, |ui| {
                        if let Ok(pretty) = serde_json::to_string_pretty(&insight.evidence) {
                            ui.add(egui::Label::new(egui::RichText::new(pretty).monospace()));
                        }
                    });
            });
            ui.add_space(6.0);
            ui.label(what_if(&insight.code));
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Entendido", egui::vec2(110.0, 24.0), true) {
                    closed = true;
                }
            });
        });
    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if closed || !open {
        app.resources_detail = None;
    }
}

/// What would happen if the offered action ran (plan section 5.8, one
/// sentence). No button executes here yet (Fase 3).
fn what_if(code: &crate::domain::resources::InsightCode) -> &'static str {
    use crate::domain::resources::InsightCode::*;
    match code {
        PressureCommit | PressurePaging => {
            "El detalle abriría la tabla de consumidores para revisar los tres mayores."
        }
        WslIdle => {
            "Ejecutaría «wsl --shutdown»: se cierran las terminales Linux; los archivos no se borran y WSL2 vuelve al abrir una distro."
        }
        DockerIdle => {
            "Ejecutaría «docker desktop stop»: se detienen los contenedores; imágenes y volúmenes no se borran."
        }
        BrowserBackground => {
            "Abriría los procesos del navegador para revisarlos o cerrarlos uno a uno."
        }
        ElectronIdle => {
            "Cerraría la ventana de la app; si queda en la bandeja, ofrecería salir desde ella."
        }
        DevServerIdle => {
            "Detendría ese proceso concreto; los archivos no se tocan."
        }
        ExplorerBloat => {
            "Reiniciaría Explorer: Windows lo relanza solo y se cierran las ventanas de carpetas."
        }
        BackgroundCpuHog => {
            "Aplicaría el modo eficiencia al proceso: sigue vivo, con menos turnos de CPU."
        }
        ForegroundStarved => {
            "Pondría el mayor consumidor de fondo en prioridad baja; se restaura al terminar."
        }
        PossibleLeak => {
            "Mostraría la curva de crecimiento para decidir reiniciar o reportar."
        }
        StartupHeavy => {
            "Abriría el detalle con el consumo; quitarlo del arranque se hace en la pantalla de arranque."
        }
        SessionPending => {
            "Restauraría la sesión anterior; el botón llega a esta pestaña en la fase 4."
        }
        WindowsScan | IndexerBusy => {
            "Es temporal: esperar. No se desactiva ningún servicio."
        }
        SamplingDenied => {
            "Se explica y se continúa con el resto; nada se toca."
        }
        AllClear => "",
        Unknown => "",
    }
}

/// Group detail modal (Fase 3): members as seen by the sampler plus the
/// recent curve of the group. Nothing executes from this dialog.
pub fn group_detail_dialog(app: &mut App, ctx: &egui::Context) {
    let Some(name) = app.resources_group_detail.clone() else {
        return;
    };
    let live = app.resources.read();
    let Some(snapshot) = &live.snapshot else {
        app.resources_group_detail = None;
        return;
    };
    let members: Vec<&crate::domain::resources::ProcessFacts> = snapshot
        .processes
        .iter()
        .filter(|p| crate::domain::resources::group_key(p) == name)
        .collect();
    let mut open = true;
    let mut closed = false;
    egui::Window::new(format!("Detalle de {name}"))
        .open(&mut open)
        .collapsible(false)
        .title_bar(false)
        .min_width(560.0)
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
            widgets::title_strip(ui, "Detalle");
            ui.add_space(8.0);
            ui.label(egui::RichText::new(&name).strong());
            ui.add_space(6.0);
            // Recent curve of the group from the sampler history.
            let trend = crate::engine::monitor::group_trend(&live.history, &name);
            if trend.verdict != crate::domain::resources::TrendVerdict::Unknown {
                ui.label(format!(
                    "Últimos {} min: {} en total ({:.0} %), pendiente {:.1} MB/min",
                    trend.window_min,
                    if trend.verdict == crate::domain::resources::TrendVerdict::Rising {
                        "crece"
                    } else {
                        "estable"
                    },
                    trend.growth_pct,
                    trend.slope_mb_per_min
                ));
            } else {
                ui.label("Observando todavía: la curva aparece a los 10 minutos.");
            }
            ui.add_space(6.0);
            ui.label("Procesos del grupo:");
            theme::sunken(ui, theme::SUNKEN_BG, true, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height(200.0)
                    .show(ui, |ui| {
                        for (width, title) in [
                            (60.0, "PID"),
                            (160.0, "Nombre"),
                            (90.0, "Memoria"),
                            (80.0, "CPU"),
                            (90.0, "Ventana"),
                        ] {
                            widgets::table_header_cell(ui, width, title, false, None);
                        }
                        for member in &members {
                            ui.horizontal(|ui| {
                                widgets::table_cell(ui, 60.0, 18.0, |ui| {
                                    ui.label(member.pid.to_string());
                                });
                                widgets::table_cell(ui, 160.0, 18.0, |ui| {
                                    ui.add(
                                        egui::Label::new(member.name.as_str())
                                            .wrap_mode(egui::TextWrapMode::Truncate),
                                    );
                                });
                                widgets::table_cell(ui, 90.0, 18.0, |ui| {
                                    ui.label(crate::util::human(member.working_set));
                                });
                                widgets::table_cell(ui, 80.0, 18.0, |ui| {
                                    ui.label(format!("{:.1} %", member.cpu_percent));
                                });
                                widgets::table_cell(ui, 90.0, 18.0, |ui| {
                                    ui.label(if member.has_window { "sí" } else { "—" });
                                });
                            });
                        }
                    });
            });
            ui.add_space(6.0);
            ui.label(
                "Sin acciones desde aquí todavía: las sugerencias siguen en la lista superior.",
            );
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Cerrar", egui::vec2(110.0, 24.0), true) {
                    closed = true;
                }
            });
        });
    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if closed || !open {
        app.resources_group_detail = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::audit::{CloseKind, CloseResult};

    #[test]
    fn session_change_labels_name_each_kind() {
        assert_eq!(session_change_label("efficiency_mode"), "modo eficiencia");
        assert_eq!(session_change_label("low_priority"), "prioridad baja");
        assert_eq!(session_change_label("power_plan"), "plan de energía");
        assert_eq!(session_change_label("otro"), "ajuste reversible");
    }

    #[test]
    fn close_labels_cover_graceful_forced_and_outcomes() {
        assert_eq!(close_kind_label(CloseKind::CloseApp), "cierre amable");
        assert_eq!(close_kind_label(CloseKind::ForceClose), "cierre forzado");
        assert_eq!(close_result_label(CloseResult::Closed), "cerrada");
        assert_eq!(
            close_result_label(CloseResult::MinimizedToTray),
            "quedó en la bandeja"
        );
        assert_eq!(
            close_result_label(CloseResult::Denied),
            "acceso denegado; sin cambios"
        );
    }
}
