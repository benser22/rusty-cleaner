//! Rendimiento tab: live, read-only view of memory, pressure and the
//! consumers. The sampler thread updates the shared state; this view
//! only paints. Anything that changes the system opens a confirmation
//! dialog first.

use eframe::egui;

use crate::domain::resources::{Pressure, PressureLevel};
use crate::gui::state::resources::{ResourcesLive, SessionSummary};
use crate::gui::state::{App, ClosePrompt, StopTarget};
use crate::gui::{theme, widgets};

/// Thin bar: the sampling cadence and the read-only promise.
pub fn bar(app: &mut App, ctx: &egui::Context) {
    app.ensure_resources_sampler();
    egui::TopBottomPanel::top("res_bar")
        .frame(
            egui::Frame::default()
                .fill(theme::PANEL_BG)
                .inner_margin(egui::Margin {
                    left: 8,
                    right: 8,
                    top: 4,
                    bottom: 4,
                }),
        )
        .show(ctx, |ui| {
            ui.label("Muestreo cada 2 s aquí y cada 5 s en las otras pestañas. Nada se modifica sin tu confirmación.");
        });
}

/// Central view: state, consumers, recommendations and session history.
/// The whole tab scrolls as one area, so nothing is ever cut at the
/// minimum window height or under scaling.
pub fn list(app: &mut App, ui: &mut egui::Ui) {
    let live = app.resources.read();
    if let Some(error) = &live.error {
        widgets::hint(ui, error);
        return;
    }
    egui::ScrollArea::vertical()
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.add_space(6.0);
            ui.label(egui::RichText::new("Estado").strong());
            ui.add_space(2.0);
            if app.elevated {
                widgets::hint(
                    ui,
                    "Modo administrador: esta pestaña es de solo lectura. Abre la app sin elevar para actuar.",
                );
                ui.add_space(8.0);
            }
            estado_panel(ui, &live);
            ui.add_space(12.0);
            recommendations(app, &live, ui);
            ui.add_space(12.0);
            consumers_table(app, &live, ui);
            ui.add_space(8.0);
            sessions_and_history(app, &live, ui);
            ui.add_space(8.0);
            exclusions_panel(app, ui);
            ui.add_space(12.0);
        });
}

/// Spanish decimal comma for the numbers this tab paints.
fn es_human(bytes: u64) -> String {
    crate::util::human(bytes).replace('.', ",")
}

fn es_number(value: f32) -> String {
    format!("{value:.1}").replace('.', ",")
}

/// State panel: one plain-language word, then the three meters.
fn estado_panel(ui: &mut egui::Ui, live: &ResourcesLive) {
    theme::sunken(ui, theme::PANEL_BG, true, |ui| {
        match live.pressure {
            None => {
                let fraction = (live.samples as f32 / 5.0).clamp(0.0, 1.0);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Midiendo").strong());
                    widgets::progress_bar98(ui, 160.0, 14.0, Some(fraction));
                    ui.label("juntando las primeras lecturas…");
                });
            }
            Some(pressure) => {
                let (label, color) = chip_face(pressure);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(label).strong().size(16.0).color(color));
                    ui.label(format!("presión {} de 100", pressure.score));
                    if pressure.estimated {
                        ui.label("(estimada: sin datos de paginación)");
                    }
                });
                ui.label(level_hint(pressure.level));
            }
        }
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
                    &es_human(used),
                    &es_human(total),
                );
                if let (Some(commit), Some(limit)) =
                    (memory.commit_bytes, memory.commit_limit_bytes)
                {
                    meter(
                        ui,
                        "Compromiso",
                        commit,
                        limit,
                        &es_human(commit),
                        &es_human(limit),
                    );
                }
            }
            if let Some(cpu) = &snapshot.cpu {
                ui.horizontal(|ui| {
                    widgets::table_cell(ui, 120.0, 16.0, |ui| {
                        ui.label(egui::RichText::new("CPU").strong());
                    });
                    let fraction = cpu.global_percent / 100.0;
                    let bar_w = (ui.available_width() - 200.0).clamp(180.0, 560.0);
                    widgets::progress_bar98(ui, bar_w, 14.0, Some(fraction.clamp(0.0, 1.0)));
                    ui.label(format!("{} %", es_number(cpu.global_percent)));
                });
            }
        }
    });
}

fn chip_face(pressure: Pressure) -> (&'static str, egui::Color32) {
    match pressure.level {
        PressureLevel::Relaxed => ("Holgado", theme::TEXT),
        PressureLevel::Watch => ("Atención", theme::REVIEW_YELLOW),
        PressureLevel::High => ("Alta", theme::REVIEW_YELLOW),
        PressureLevel::Critical => ("Crítica", theme::DANGER),
    }
}

/// One plain sentence under the pressure chip: what the level means for
/// the user, so a number never works as an alarm by itself.
fn level_hint(level: PressureLevel) -> &'static str {
    match level {
        PressureLevel::Relaxed => "Todo en orden. La memoria en uso incluye la caché de Windows.",
        PressureLevel::Watch => "Hay poca holgura, pero no hace falta actuar todavía.",
        PressureLevel::High => "La memoria va justa. Mira las recomendaciones.",
        PressureLevel::Critical => "El equipo está paginando mucho. Cerrar apps pesadas ayuda.",
    }
}

fn confidence_label(confidence: crate::domain::assessment::Confidence) -> &'static str {
    use crate::domain::assessment::Confidence;
    match confidence {
        Confidence::High => "alta",
        Confidence::Medium => "media",
        Confidence::Low => "baja",
    }
}

/// Button a recommendation offers in its own row.
enum InlineAction {
    Stop(StopTarget),
    Close { pid: u32, name: String },
}

/// The one action of a recommendation that this tab can run. It always
/// opens a confirmation dialog; nothing runs from the row itself.
fn insight_action(
    live: &ResourcesLive,
    insight: &crate::domain::resources::Insight,
) -> Option<InlineAction> {
    use crate::domain::resources::ActionKind;
    match insight.action.as_ref().map(|action| action.kind)? {
        ActionKind::StopWsl => Some(InlineAction::Stop(StopTarget::Wsl)),
        ActionKind::StopDocker => Some(InlineAction::Stop(StopTarget::Docker)),
        ActionKind::CloseApp => insight
            .evidence
            .get("name")
            .and_then(|value| value.as_str())
            .and_then(|name| close_target(live, name))
            .map(|(pid, name)| InlineAction::Close { pid, name }),
        _ => None,
    }
}

fn meter(ui: &mut egui::Ui, label: &str, used: u64, total: u64, used_text: &str, total_text: &str) {
    ui.horizontal(|ui| {
        widgets::table_cell(ui, 120.0, 16.0, |ui| {
            ui.label(egui::RichText::new(label).strong());
        });
        let fraction = if total > 0 {
            used as f32 / total as f32
        } else {
            0.0
        };
        // The bar stretches with the window instead of stranding a
        // white void at the right of the panel.
        let bar_w = (ui.available_width() - 340.0).clamp(180.0, 560.0);
        widgets::progress_bar98(ui, bar_w, 14.0, Some(fraction.clamp(0.0, 1.0)));
        let percent = if total > 0 {
            (used * 100).div_ceil(total)
        } else {
            0
        };
        ui.label(format!("{} de {} ({percent} %)", used_text, total_text));
    });
}

/// Group names ordered by a header column (house table convention:
/// click sets ascending, a second click flips). Name breaks ties.
fn sorted_group_names(
    groups: &[crate::domain::resources::ProcessGroup],
    key: crate::gui::state::ResourcesSort,
    desc: bool,
) -> Vec<String> {
    use crate::gui::state::ResourcesSort;
    let mut sorted: Vec<&crate::domain::resources::ProcessGroup> = groups.iter().collect();
    sorted.sort_by(|a, b| {
        let primary = match key {
            ResourcesSort::Name => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase()),
            ResourcesSort::Processes => a.processes.cmp(&b.processes),
            ResourcesSort::Memory => a.working_set.cmp(&b.working_set),
            ResourcesSort::Cpu => a
                .cpu_percent
                .partial_cmp(&b.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal),
            ResourcesSort::Window => a.has_window.cmp(&b.has_window),
        };
        let primary = if desc { primary.reverse() } else { primary };
        primary.then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    sorted.iter().map(|group| group.name.clone()).collect()
}

/// Consumers table with a frozen order while the user reads: once frozen,
/// rows keep their place and only the values refresh; a button or a
/// header click reorders. Clicking a row opens the group detail modal.
fn consumers_table(app: &mut App, live: &ResourcesLive, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Mayores consumidores").strong());
        if widgets::button98(
            ui,
            "Por memoria",
            egui::vec2(110.0, 20.0),
            live.snapshot.is_some(),
        ) {
            app.resources_order = None;
            app.resources_sort = None;
        }
        ui.label("(pulsa una cabecera para ordenar; el orden queda fijo mientras lees)");
    });
    let Some(snapshot) = &live.snapshot else {
        return;
    };
    let groups = crate::engine::monitor::top_groups(&snapshot.processes, 10);
    if groups.is_empty() {
        widgets::hint(ui, "La lista de procesos llegó vacía; reintentando.");
        return;
    }
    // Ten rows fit flat; the tab scrolls as a whole, so this table
    // needs no inner scroll area (which left a blank sunken box).
    theme::sunken(ui, theme::PANEL_BG, true, |ui| {
        use crate::gui::state::ResourcesSort;
        // Columns stretch to the panel width: at a maximized window the
        // old fixed widths stranded a white void on the right.
        let extra = (ui.available_width() - 960.0).max(0.0);
        let name_w = 520.0 + extra * 0.65;
        let mem_w = 130.0 + extra * 0.35;
        let columns = [
            (name_w, "Nombre", Some(ResourcesSort::Name)),
            (100.0, "Procesos", Some(ResourcesSort::Processes)),
            (mem_w, "Memoria", Some(ResourcesSort::Memory)),
            (110.0, "CPU", Some(ResourcesSort::Cpu)),
            (100.0, "Ventana", Some(ResourcesSort::Window)),
        ];
        let table_w: f32 = columns.iter().map(|(width, _, _)| width).sum();
        // Dark band behind the header, like every other tab's table.
        let cursor = ui.cursor();
        ui.painter().rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(cursor.left(), cursor.top()),
                egui::pos2(cursor.left() + table_w, cursor.top() + widgets::HEADER_H),
            ),
            0.0,
            widgets::HEADER_BG,
        );
        ui.horizontal(|ui| {
            for (width, title, key) in columns {
                let Some(key) = key else {
                    widgets::table_header_cell(ui, width, title, false, None);
                    continue;
                };
                let arrow = (app.resources_sort == Some(key)).then_some(app.resources_sort_desc);
                if widgets::table_header_cell(ui, width, title, true, arrow) {
                    let desc = app.toggle_resources_sort(key);
                    app.resources_order = Some(sorted_group_names(&groups, key, desc));
                }
            }
        });
        // Freeze: keep names that still exist in place, append new ones.
        // Computed after the header, so a click applies in the same frame.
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
        let ordered: Vec<&crate::domain::resources::ProcessGroup> = order
            .iter()
            .filter_map(|name| groups.iter().find(|g| &g.name == name))
            .collect();
        for group in ordered {
            let selected = app.resources_selected.as_deref() == Some(group.name.as_str());
            // Selection painted before the row, so the text stays on top.
            if selected {
                let cursor = ui.cursor();
                ui.painter().rect_filled(
                    egui::Rect::from_min_size(cursor.left_top(), egui::vec2(table_w, 18.0)),
                    0.0,
                    egui::Color32::from_rgb(0x00, 0x00, 0x80),
                );
            }
            let response = ui
                .horizontal(|ui| {
                    widgets::table_cell(ui, name_w, 18.0, |ui| {
                        ui.add(
                            egui::Label::new(egui::RichText::new(group.name.as_str()).color(
                                if selected {
                                    egui::Color32::WHITE
                                } else {
                                    theme::TEXT
                                },
                            ))
                            .wrap_mode(egui::TextWrapMode::Truncate),
                        );
                    });
                    for (value, width) in [
                        (group.processes.to_string(), 100.0),
                        (es_human(group.working_set), mem_w),
                        (format!("{} %", es_number(group.cpu_percent)), 110.0),
                        (if group.has_window { "sí" } else { "—" }.to_string(), 100.0),
                    ] {
                        widgets::table_cell(ui, width, 18.0, |ui| {
                            ui.label(egui::RichText::new(value).color(if selected {
                                egui::Color32::WHITE
                            } else {
                                theme::TEXT
                            }));
                        });
                    }
                })
                .response;
            if response.interact(egui::Sense::click()).clicked() {
                app.resources_selected = Some(group.name.clone());
                app.resources_group_detail = Some(group.name.clone());
            }
        }
    });
}

// Drawing a button is a side effect: it must not move into a match guard,
// so the lint that suggests collapsing the arm does not apply here.
#[allow(clippy::collapsible_match)]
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
        let action = insight_action(live, insight);
        theme::sunken(ui, theme::PANEL_BG, true, |ui| {
            ui.add(egui::Label::new(insight.title.as_str()).wrap_mode(egui::TextWrapMode::Wrap));
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Confianza {}",
                        confidence_label(insight.confidence)
                    ))
                    .small(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    match &action {
                        Some(InlineAction::Stop(target)) => {
                            if widgets::button98(
                                ui,
                                &format!("Detener {}…", target.label()),
                                egui::vec2(140.0, 22.0),
                                app.resources_can_act(),
                            ) {
                                app.resources_stop_confirm = Some(*target);
                            }
                        }
                        Some(InlineAction::Close { pid, name }) => {
                            if widgets::button98(
                                ui,
                                "Cerrar app…",
                                egui::vec2(110.0, 22.0),
                                app.resources_can_act(),
                            ) {
                                app.resources_close_confirm = Some(ClosePrompt {
                                    name: name.clone(),
                                    pid: *pid,
                                });
                            }
                        }
                        None => {}
                    }
                    if widgets::button98(ui, "Detalle…", egui::vec2(90.0, 22.0), true) {
                        app.resources_detail = Some(index);
                    }
                });
            });
        });
        ui.add_space(4.0);
    }
}

/// Session and history panel: stored reversible sessions and the latest
/// closes. Restoring asks for confirmation first and then replays the
/// manifest in reverse; nothing else runs from here.
fn sessions_and_history(app: &mut App, live: &ResourcesLive, ui: &mut egui::Ui) {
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
            ui.horizontal(|ui| {
                ui.label(format!("• {} — {}", session.session_id, session.started_at));
                if widgets::button98(
                    ui,
                    "Restaurar…",
                    egui::vec2(100.0, 22.0),
                    app.resources_can_act(),
                ) {
                    app.resources_restore_confirm = Some(session.session_id.clone());
                }
            });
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
        ui.horizontal(|ui| {
            ui.label("Últimas acciones (7 días):");
            let label = if app.resources_clear_armed {
                "¿Seguro? Borrar"
            } else {
                "Borrar historial"
            };
            if widgets::button98(ui, label, egui::vec2(140.0, 20.0), !app.busy) {
                if app.resources_clear_armed {
                    app.clear_resources_history();
                } else {
                    app.resources_clear_armed = true;
                }
            }
        });
        for entry in &live.audit {
            ui.horizontal(|ui| {
                ui.label(history_line(entry));
                if reopenable(entry)
                    && !is_running(live, &entry.name)
                    && widgets::button98(
                        ui,
                        "Reabrir…",
                        egui::vec2(90.0, 20.0),
                        app.resources_can_act(),
                    )
                {
                    app.reopen_app(&entry.name, &entry.exe);
                }
            });
            if !entry.message.trim().is_empty() {
                ui.label(format!("    {}", entry.message));
            }
        }
    }
    widgets::hint(
        ui,
        "Restaurar deshace solo estos cambios. Si un proceso ya no existe, caduca sin error; un estado cambiado por fuera no se pisa.",
    );
}

/// Panel of user exclusions: apps and executable paths the advice rules
/// must ignore. The sampler re-reads the file every tick, so saving here
/// is enough for the change to take effect.
fn exclusions_panel(app: &mut App, ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("Exclusiones").strong());
    let mut exclusions = crate::storage::exclusions::default_path()
        .map(|path| crate::storage::exclusions::load_from(&path))
        .unwrap_or_default();
    let mut removed: Option<String> = None;
    if exclusions.apps.is_empty() && exclusions.exes.is_empty() {
        widgets::hint(
            ui,
            "Sin exclusiones: todas las apps generan recomendaciones.",
        );
    } else {
        for app_name in &exclusions.apps {
            ui.horizontal(|ui| {
                ui.label(format!("• {} (nombre)", app_name));
                if widgets::button98(ui, "Quitar", egui::vec2(80.0, 20.0), true) {
                    removed = Some(app_name.clone());
                }
            });
        }
        for exe in &exclusions.exes {
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(format!("• {} (ruta)", exe)).truncate());
                if widgets::button98(ui, "Quitar", egui::vec2(80.0, 20.0), true) {
                    removed = Some(exe.clone());
                }
            });
        }
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let text = app.resources_exclusion_input.trim().to_string();
        if widgets::button98(ui, "Añadir", egui::vec2(80.0, 24.0), !text.is_empty()) {
            crate::storage::exclusions::add_entry(&mut exclusions, &text);
            app.resources_exclusion_input.clear();
            save_exclusions(&exclusions);
        }
        ui.add(
            egui::TextEdit::singleline(&mut app.resources_exclusion_input)
                .desired_width(300.0)
                .hint_text("app.exe o C:\\ruta\\app.exe"),
        );
    });
    if let Some(entry) = removed {
        crate::storage::exclusions::remove_entry(&mut exclusions, &entry);
        save_exclusions(&exclusions);
    }
    widgets::hint(
        ui,
        "Las exclusiones no generan recomendaciones; nunca bloquean acciones del sistema.",
    );
}

fn save_exclusions(exclusions: &crate::engine::advice::Exclusions) {
    if let Ok(path) = crate::storage::exclusions::default_path() {
        if let Err(error) = crate::storage::exclusions::save_to(&path, exclusions) {
            eprintln!("aviso: no se pudo guardar exclusions.json: {error}");
        }
    }
}

/// Exclusion entry for a group: the exe path when any member exposes it,
/// otherwise the bare process name.
fn exclusion_entry_for(members: &[&crate::domain::resources::ProcessFacts]) -> Option<String> {
    members
        .iter()
        .find_map(|member| member.exe.as_ref().map(|path| path.display().to_string()))
        .or_else(|| members.first().map(|member| member.name.clone()))
}

/// Lines of the restore confirmation: one per stored change.
fn restore_plan_lines(session: &SessionSummary) -> Vec<String> {
    session
        .changes
        .iter()
        .map(|change| match change.pid {
            Some(pid) => format!(
                "{} (PID {}): {}",
                change.name,
                pid,
                session_change_label(change.kind)
            ),
            None if change.detail.is_empty() => {
                format!("{}: {}", change.name, session_change_label(change.kind))
            }
            None => format!(
                "{}: {} ({})",
                change.name,
                session_change_label(change.kind),
                change.detail
            ),
        })
        .collect()
}

/// Confirmation modal for restoring one stored session (Fase 4). The
/// engine revalidates every change; an expired process is not an error
/// and a state changed outside the app is never overwritten.
pub fn restore_dialog(app: &mut App, ctx: &egui::Context) {
    let Some(session_id) = app.resources_restore_confirm.clone() else {
        return;
    };
    let live = app.resources.read();
    let Some(session) = live
        .sessions
        .iter()
        .find(|session| session.session_id == session_id)
        .cloned()
    else {
        app.resources_restore_confirm = None;
        return;
    };

    let mut proceed = false;
    let mut open = true;
    let mut closed = false;
    egui::Window::new(egui::RichText::new("Restaurar sesión").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(460.0, 0.0))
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
            widgets::title_strip(ui, "Restaurar sesión");
            ui.add_space(8.0);
            ui.label(format!(
                "Se desharán {} cambio(s) de la sesión {}.",
                session.changes.len(),
                session.session_id
            ));
            ui.add_space(6.0);
            theme::sunken(ui, theme::SUNKEN_BG, false, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height(200.0)
                    .show(ui, |ui| {
                        for line in restore_plan_lines(&session) {
                            ui.add(egui::Label::new(line).truncate());
                        }
                    });
            });
            ui.add_space(8.0);
            ui.label(
                "Si un proceso ya no existe, su cambio caduca sin error. Si cambiaste algo por fuera, no se pisa. La sesión se borra solo si todo se pudo restaurar.",
            );
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Restaurar ahora", egui::vec2(130.0, 24.0), true) {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if closed {
        app.resources_restore_confirm = None;
        return;
    }
    if proceed {
        app.start_restore_session(ctx, session.session_id.clone());
    } else if !open {
        app.resources_restore_confirm = None;
    }
}

pub(crate) fn session_change_label(kind: &str) -> &'static str {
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
        crate::domain::audit::CloseKind::StopWsl => "detener WSL2",
        crate::domain::audit::CloseKind::StopDocker => "detener Docker",
    }
}

/// One history row: apps show their PID, services (WSL2, Docker) do not.
fn history_line(entry: &crate::domain::audit::AuditEntry) -> String {
    use crate::domain::audit::CloseResult;
    if entry.kind.is_service() {
        let result = if entry.result == CloseResult::Closed {
            "detenido"
        } else {
            close_result_label(entry.result)
        };
        return format!(
            "• {}: {} — {}",
            entry.name,
            close_kind_label(entry.kind),
            result
        );
    }
    format!(
        "• {} (PID {}): {} — {}",
        entry.name,
        entry.pid,
        close_kind_label(entry.kind),
        close_result_label(entry.result)
    )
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

/// An app can be reopened when the close really ended its process, the
/// audit trail kept the executable path and nothing with that name runs
/// now (reopening would start a second copy). A tray-only close left the
/// process alive, so there is nothing to reopen.
fn reopenable(entry: &crate::domain::audit::AuditEntry) -> bool {
    entry.result == crate::domain::audit::CloseResult::Closed && !entry.exe.trim().is_empty()
}

/// True when a process with this name is running in the last snapshot.
fn is_running(live: &ResourcesLive, name: &str) -> bool {
    live.snapshot.as_ref().is_some_and(|snapshot| {
        snapshot
            .processes
            .iter()
            .any(|process| process.name.eq_ignore_ascii_case(name))
    })
}

/// PID to offer for a graceful close: the process with a window and the
/// largest memory. Foreground, critical and unreadable processes are
/// skipped (S2-S4); the port revalidates everything again.
fn close_target(live: &ResourcesLive, name: &str) -> Option<(u32, String)> {
    let snapshot = live.snapshot.as_ref()?;
    snapshot
        .processes
        .iter()
        .filter(|process| {
            process.name.eq_ignore_ascii_case(name)
                && !process.is_foreground
                && !process.critical
                && !process.access_denied
        })
        .max_by_key(|process| {
            (
                process.has_window,
                process.private_bytes.unwrap_or(process.working_set),
            )
        })
        .map(|process| (process.pid, process.name.clone()))
}

/// Member of a group to ask for a graceful close: a visible window first,
/// then memory; foreground, critical and denied members are skipped.
fn close_candidate(members: &[&crate::domain::resources::ProcessFacts]) -> Option<(u32, String)> {
    members
        .iter()
        .filter(|member| !member.is_foreground && !member.critical && !member.access_denied)
        .max_by_key(|member| {
            (
                member.has_window,
                member.private_bytes.unwrap_or(member.working_set),
            )
        })
        .map(|member| (member.pid, member.name.clone()))
}

/// Confirmation modal for closing one app (plan section 7.7): four fixed
/// rows plus the evidence. Nothing is forced from here.
pub fn close_dialog(app: &mut App, ctx: &egui::Context) {
    let Some(prompt) = app.resources_close_confirm.clone() else {
        return;
    };
    let live = app.resources.read();
    let memory = live
        .snapshot
        .as_ref()
        .and_then(|snapshot| snapshot.processes.iter().find(|p| p.pid == prompt.pid))
        .map(|process| process.working_set);

    let mut proceed = false;
    let mut open = true;
    let mut closed = false;
    egui::Window::new(egui::RichText::new("Cerrar app").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(460.0, 0.0))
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
            widgets::title_strip(ui, "Cerrar app");
            ui.add_space(8.0);
            ui.label(egui::RichText::new(format!("{} (PID {})", prompt.name, prompt.pid)).strong());
            ui.add_space(6.0);
            for (title, text) in [
                (
                    "Qué hace",
                    "Pide cerrar a cada ventana visible y espera hasta 10 s.",
                ),
                (
                    "Qué no hace",
                    "No fuerza el cierre, no borra archivos y no toca el primer plano.",
                ),
                (
                    "Qué se pierde",
                    "Lo que no hayas guardado; si la app pregunta, guarda antes de continuar.",
                ),
                (
                    "Cómo vuelve",
                    "Se reabre a mano; no se restaura el estado del documento.",
                ),
            ] {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(format!("{title}:")).strong());
                    ui.label(text);
                });
            }
            ui.add_space(6.0);
            let evidence = match memory {
                Some(bytes) => {
                    format!("Evidencia: {} en memoria ahora.", crate::util::human(bytes))
                }
                None => String::from("Evidencia: la app ya no está en la última lectura."),
            };
            ui.label(evidence);
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(ui, "Cerrar app", egui::vec2(110.0, 24.0), true) {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if closed {
        app.resources_close_confirm = None;
        return;
    }
    if proceed {
        app.start_close_app(ctx, prompt);
    } else if !open {
        app.resources_close_confirm = None;
    }
}

/// Confirmation modal for stopping WSL2 or Docker (A2, plan section 7.7):
/// four fixed rows. The worker reads the state again before it runs and
/// refuses if containers appeared since the recommendation.
pub fn stop_dialog(app: &mut App, ctx: &egui::Context) {
    let Some(target) = app.resources_stop_confirm else {
        return;
    };
    let (command, loses, keeps, returns) = match target {
        StopTarget::Wsl => (
            "wsl --shutdown",
            "Las terminales Linux y los procesos en curso dentro de WSL2. Si Docker Desktop usa WSL2, también se detiene.",
            "Tus archivos y las distros instaladas.",
            "WSL2 arranca de nuevo al abrir una distro.",
        ),
        StopTarget::Docker => (
            "docker desktop stop",
            "Los contenedores en ejecución (ahora no hay ninguno).",
            "Imágenes, volúmenes y configuración.",
            "Con «docker desktop start» o abriendo Docker Desktop.",
        ),
    };

    let mut proceed = false;
    let mut open = true;
    let mut closed = false;
    egui::Window::new(egui::RichText::new("Detener servicio").strong())
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(460.0, 0.0))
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
            widgets::title_strip(ui, "Detener servicio");
            ui.add_space(8.0);
            ui.label(egui::RichText::new(format!("{} — «{command}»", target.label())).strong());
            ui.add_space(6.0);
            for (title, text) in [
                (
                    "Qué hace",
                    "Ejecuta ese comando y comprueba después que el servicio ya no responde.",
                ),
                ("Qué se pierde", loses),
                ("Qué no cambia", keeps),
                ("Cómo vuelve", returns),
            ] {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(format!("{title}:")).strong());
                    ui.label(text);
                });
            }
            ui.add_space(6.0);
            ui.label("Si aparecen contenedores antes de ejecutar, no se detiene nada.");
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button98(
                    ui,
                    &format!("Detener {}", target.label()),
                    egui::vec2(130.0, 24.0),
                    true,
                ) {
                    proceed = true;
                }
                if widgets::button98(ui, "Cancelar", egui::vec2(0.0, 24.0), true) {
                    closed = true;
                }
            });
        });

    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if closed {
        app.resources_stop_confirm = None;
        return;
    }
    if proceed {
        app.start_stop_service(ctx, target);
    } else if !open {
        app.resources_stop_confirm = None;
    }
}

/// Evidence modal of one recommendation (plan section 7.7): what it saw,
/// what would happen if acted upon. Only closing an app has a button; the
/// rest stays read-only for now.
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
    let close = match insight.action.as_ref().map(|action| action.kind) {
        Some(crate::domain::resources::ActionKind::CloseApp) => insight
            .evidence
            .get("name")
            .and_then(|value| value.as_str())
            .and_then(|name| close_target(&live, name)),
        _ => None,
    };
    let stop = match insight.action.as_ref().map(|action| action.kind) {
        Some(crate::domain::resources::ActionKind::StopWsl) => Some(StopTarget::Wsl),
        Some(crate::domain::resources::ActionKind::StopDocker) => Some(StopTarget::Docker),
        _ => None,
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
            ui.label("Datos medidos (detalle técnico):");
            theme::sunken(ui, theme::PANEL_BG, true, |ui| {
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
                if let Some((pid, name)) = close.clone() {
                    if widgets::button98(
                        ui,
                        "Cerrar app…",
                        egui::vec2(120.0, 24.0),
                        app.resources_can_act(),
                    ) {
                        app.resources_close_confirm = Some(ClosePrompt { name, pid });
                        app.resources_detail = None;
                    }
                }
                if let Some(target) = stop {
                    if widgets::button98(
                        ui,
                        &format!("Detener {}…", target.label()),
                        egui::vec2(140.0, 24.0),
                        app.resources_can_act(),
                    ) {
                        app.resources_stop_confirm = Some(target);
                        app.resources_detail = None;
                    }
                }
            });
        });
    closed |= ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if closed || !open {
        app.resources_detail = None;
    }
}

/// What would happen if the offered action ran (plan section 5.8, one
/// sentence). Buttons that run something ask for confirmation first.
fn what_if(code: &crate::domain::resources::InsightCode) -> &'static str {
    use crate::domain::resources::InsightCode::*;
    match code {
        PressureCommit | PressurePaging => {
            "El detalle abriría la tabla de consumidores para revisar los tres mayores."
        }
        WslIdle => {
            "«Detener WSL2…» ejecuta «wsl --shutdown» tras pedir confirmación: se cierran las terminales Linux; los archivos no se borran y WSL2 vuelve al abrir una distro."
        }
        DockerIdle => {
            "«Detener Docker…» ejecuta «docker desktop stop» tras pedir confirmación: se detienen los contenedores; imágenes y volúmenes no se borran."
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
            "Restaura la sesión anterior desde el panel «Sesión e historial», con confirmación."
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
        .resizable(false)
        .title_bar(false)
        .default_width(520.0)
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
            theme::sunken(ui, theme::PANEL_BG, true, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height(200.0)
                    .show(ui, |ui| {
                        let columns = [
                            (60.0, "PID"),
                            (170.0, "Nombre"),
                            (100.0, "Memoria"),
                            (80.0, "CPU"),
                            (90.0, "Ventana"),
                        ];
                        let table_w: f32 = columns.iter().map(|(width, _)| width).sum();
                        let cursor = ui.cursor();
                        ui.painter().rect_filled(
                            egui::Rect::from_min_max(
                                egui::pos2(cursor.left(), cursor.top()),
                                egui::pos2(
                                    cursor.left() + table_w,
                                    cursor.top() + widgets::HEADER_H,
                                ),
                            ),
                            0.0,
                            widgets::HEADER_BG,
                        );
                        ui.horizontal(|ui| {
                            for (width, title) in columns {
                                widgets::table_header_cell(ui, width, title, false, None);
                            }
                        });
                        for member in &members {
                            ui.horizontal(|ui| {
                                widgets::table_cell(ui, 60.0, 18.0, |ui| {
                                    ui.label(member.pid.to_string());
                                });
                                widgets::table_cell(ui, 170.0, 18.0, |ui| {
                                    ui.add(
                                        egui::Label::new(member.name.as_str())
                                            .wrap_mode(egui::TextWrapMode::Truncate),
                                    );
                                });
                                widgets::table_cell(ui, 100.0, 18.0, |ui| {
                                    ui.label(es_human(member.working_set));
                                });
                                widgets::table_cell(ui, 80.0, 18.0, |ui| {
                                    ui.label(format!("{} %", es_number(member.cpu_percent)));
                                });
                                widgets::table_cell(ui, 90.0, 18.0, |ui| {
                                    ui.label(if member.has_window { "sí" } else { "—" });
                                });
                            });
                        }
                    });
            });
            ui.add_space(6.0);
            let entry = exclusion_entry_for(&members);
            ui.horizontal(|ui| {
                if let Some(entry) = &entry {
                    if widgets::button98(ui, "Excluir esta app", egui::vec2(130.0, 22.0), true) {
                        let mut exclusions = crate::storage::exclusions::default_path()
                            .map(|path| crate::storage::exclusions::load_from(&path))
                            .unwrap_or_default();
                        crate::storage::exclusions::add_entry(&mut exclusions, entry);
                        save_exclusions(&exclusions);
                    }
                    ui.label(format!("Se dejará de recomendar: {entry}"));
                }
            });
            ui.add_space(6.0);
            let close = close_candidate(&members);
            ui.horizontal(|ui| {
                if let Some((pid, close_name)) = &close {
                    if widgets::button98(
                        ui,
                        "Cerrar app…",
                        egui::vec2(110.0, 22.0),
                        app.resources_can_act(),
                    ) {
                        app.resources_close_confirm = Some(ClosePrompt {
                            name: close_name.clone(),
                            pid: *pid,
                        });
                        app.resources_group_detail = None;
                    }
                    ui.label("Pedirá cerrar a las ventanas visibles del grupo; nada se fuerza.");
                } else {
                    ui.label(
                        "Sin objetivo de cierre: el proceso está protegido o cambió de estado.",
                    );
                }
            });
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
    use crate::gui::state::resources::SessionChangeSummary;

    #[test]
    fn exclusion_entry_prefers_the_path_and_falls_back_to_the_name() {
        let with_exe = process(1, 100, true, false, false);
        let bare = crate::domain::resources::ProcessFacts {
            exe: None,
            ..process(2, 100, false, false, false)
        };
        assert_eq!(
            exclusion_entry_for(&[&with_exe]),
            Some(String::from(r"C:\Apps\slack.exe"))
        );
        assert_eq!(
            exclusion_entry_for(&[&bare]),
            Some(String::from("slack.exe"))
        );
    }

    #[test]
    fn reopenable_needs_a_real_outcome_and_a_path() {
        let entry = |result, exe: &str| crate::domain::audit::AuditEntry {
            schema_version: 1,
            timestamp: String::new(),
            kind: CloseKind::CloseApp,
            pid: 1,
            name: String::from("slack.exe"),
            exe: String::from(exe),
            start_time: 1,
            result,
            message: String::new(),
        };
        use crate::domain::audit::CloseResult::*;
        assert!(reopenable(&entry(Closed, r"C:\Apps\slack.exe")));
        // The process kept running in the tray: nothing was closed.
        assert!(!reopenable(&entry(MinimizedToTray, r"C:\Apps\slack.exe")));
        assert!(!reopenable(&entry(Closed, "   ")));
        assert!(!reopenable(&entry(Denied, r"C:\Apps\slack.exe")));
        assert!(!reopenable(&entry(Failed, r"C:\Apps\slack.exe")));
    }

    #[test]
    fn numbers_use_the_spanish_decimal_comma() {
        assert_eq!(es_human(9 << 30), "9,0 GB");
        assert_eq!(es_number(1.25), "1,2");
        assert_eq!(es_number(0.0), "0,0");
    }

    #[test]
    fn state_words_match_the_cli_glossary() {
        use crate::domain::resources::PressureLevel;
        let word = |level| {
            chip_face(Pressure {
                score: 0,
                level,
                confidence: crate::domain::assessment::Confidence::High,
                commit_util: 0.0,
                avail_util: 0.0,
                paging_util: None,
                estimated: false,
            })
            .0
        };
        assert_eq!(word(PressureLevel::Relaxed), "Holgado");
        assert_eq!(word(PressureLevel::Watch), "Atención");
        assert_eq!(word(PressureLevel::High), "Alta");
        assert_eq!(word(PressureLevel::Critical), "Crítica");
    }

    #[test]
    fn header_sort_orders_by_each_column_with_name_tiebreak() {
        use crate::domain::resources::ProcessGroup;
        use crate::gui::state::ResourcesSort;
        let group = |name: &str, processes: u32, mb: u64, cpu: f32, window: bool| ProcessGroup {
            name: name.into(),
            exe: None,
            processes,
            working_set: mb << 20,
            private_bytes: None,
            cpu_percent: cpu,
            has_window: window,
            all_critical: false,
        };
        let groups = vec![
            group("beta.exe", 2, 900, 5.0, false),
            group("Alpha.exe", 9, 100, 5.0, true),
            group("gamma.exe", 5, 500, 9.0, false),
        ];
        assert_eq!(
            sorted_group_names(&groups, ResourcesSort::Name, false),
            vec!["Alpha.exe", "beta.exe", "gamma.exe"]
        );
        assert_eq!(
            sorted_group_names(&groups, ResourcesSort::Memory, true),
            vec!["beta.exe", "gamma.exe", "Alpha.exe"]
        );
        // CPU tie at 5,0 %: the name decides, ascending even when the
        // column itself is descending.
        assert_eq!(
            sorted_group_names(&groups, ResourcesSort::Cpu, true),
            vec!["gamma.exe", "Alpha.exe", "beta.exe"]
        );
        assert_eq!(
            sorted_group_names(&groups, ResourcesSort::Processes, false),
            vec!["beta.exe", "gamma.exe", "Alpha.exe"]
        );
        assert_eq!(
            sorted_group_names(&groups, ResourcesSort::Window, false),
            vec!["beta.exe", "gamma.exe", "Alpha.exe"]
        );
    }

    #[test]
    fn session_change_labels_name_each_kind() {
        assert_eq!(session_change_label("efficiency_mode"), "modo eficiencia");
        assert_eq!(session_change_label("low_priority"), "prioridad baja");
        assert_eq!(session_change_label("power_plan"), "plan de energía");
        assert_eq!(session_change_label("otro"), "ajuste reversible");
    }

    #[test]
    fn history_rows_show_the_pid_only_for_apps() {
        use crate::domain::audit::AuditEntry;
        let stop = AuditEntry::service_stop(CloseKind::StopWsl, true, "", String::new());
        assert_eq!(history_line(&stop), "• WSL2: detener WSL2 — detenido");
        let refused = AuditEntry::service_stop(CloseKind::StopDocker, false, "", String::new());
        assert_eq!(
            history_line(&refused),
            "• Docker: detener Docker — sigue en ejecución"
        );
        assert!(!reopenable(&stop));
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

    #[test]
    fn restore_plan_lists_every_change_with_its_identity() {
        let session = SessionSummary {
            session_id: String::from("20261210-101403-aaaa"),
            started_at: String::from("2026-12-10T10:14:03-03:00"),
            preset: String::from("custom"),
            changes: vec![
                SessionChangeSummary {
                    pid: Some(4120),
                    name: String::from("slack.exe"),
                    kind: "efficiency_mode",
                    detail: String::new(),
                },
                SessionChangeSummary {
                    pid: None,
                    name: String::from("Plan de energía"),
                    kind: "power_plan",
                    detail: String::from("alto rendimiento → equilibrado"),
                },
            ],
        };
        let lines = restore_plan_lines(&session);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "slack.exe (PID 4120): modo eficiencia");
        assert_eq!(
            lines[1],
            "Plan de energía: plan de energía (alto rendimiento → equilibrado)"
        );
    }

    fn process(
        pid: u32,
        mb: u64,
        window: bool,
        foreground: bool,
        critical: bool,
    ) -> crate::domain::resources::ProcessFacts {
        crate::domain::resources::ProcessFacts {
            pid,
            name: String::from("slack.exe"),
            exe: Some(std::path::PathBuf::from(r"C:\Apps\slack.exe")),
            working_set: mb << 20,
            private_bytes: Some(mb << 20),
            cpu_percent: 0.0,
            start_time: 1,
            session_id: Some(1),
            has_window: window,
            is_foreground: foreground,
            critical,
            access_denied: false,
        }
    }

    #[test]
    fn close_candidate_prefers_a_window_and_skips_protected_members() {
        let members = [
            process(1, 900, false, false, false),
            process(2, 700, true, true, false),
            process(3, 500, true, false, false),
            process(4, 1200, false, false, true),
        ];
        let refs: Vec<&crate::domain::resources::ProcessFacts> = members.iter().collect();
        assert_eq!(close_candidate(&refs), Some((3, String::from("slack.exe"))));
    }

    #[test]
    fn close_target_prefers_a_windowed_process_and_skips_protected_ones() {
        let live = ResourcesLive {
            snapshot: Some(crate::domain::resources::Snapshot {
                tick_ms: 1,
                memory: None,
                cpu: None,
                processes: vec![
                    process(1, 900, true, true, false),
                    process(2, 700, false, false, false),
                    process(3, 500, true, false, false),
                    process(4, 1200, true, false, true),
                ],
            }),
            ..ResourcesLive::default()
        };
        assert_eq!(
            close_target(&live, "SLACK.EXE"),
            Some((3, String::from("slack.exe")))
        );
        assert_eq!(close_target(&live, "discord.exe"), None);
    }
}
