//! `resources status`: read-only live view of memory, pressure and the
//! processes that consume the most. It observes, it never acts.
//!
//! The level shown follows the tracker rules: it needs five samples before
//! the first reading and five sustained points to move (plan section 5.2).

use std::io::Write;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::domain::audit::{
    AuditEntry, CloseKind, CloseResult, SCHEMA_VERSION as AUDIT_SCHEMA_VERSION,
};
use crate::domain::resources::{Pressure, PressureLevel, ProcessGroup, Snapshot};
use crate::domain::session::{Preset, SessionManifest, SCHEMA_VERSION};
use crate::engine::monitor;
use crate::ports::system::{SystemError, SystemProbe, WindowsProbe};
use crate::storage::audit as audit_store;
use crate::storage::sessions as session_store;

pub struct StatusOptions {
    /// Seconds between samples.
    pub interval: u64,
    /// Number of samples to take; 0 keeps sampling until interrupted.
    pub samples: u32,
    pub json: bool,
}

#[derive(Serialize)]
struct StatusReport {
    schema_version: u32,
    tool: &'static str,
    generated_at: String,
    interval_seconds: u64,
    estimated_level: bool,
    memory: Option<crate::domain::resources::MemoryFacts>,
    cpu: Option<crate::domain::resources::CpuFacts>,
    pressure: Option<Pressure>,
    top: Vec<TopGroup>,
}

#[derive(Serialize)]
struct TopGroup {
    name: String,
    processes: u32,
    working_set_mb: f64,
    private_mb: Option<f64>,
    has_window: bool,
}

fn gb(bytes: u64) -> f64 {
    bytes as f64 / (1u64 << 30) as f64
}

fn es_number(value: f64) -> String {
    format!("{value:.1}").replace('.', ",")
}

fn level_label(level: PressureLevel) -> &'static str {
    match level {
        PressureLevel::Relaxed => "Holgado",
        PressureLevel::Watch => "Atención",
        PressureLevel::High => "Alta",
        PressureLevel::Critical => "Crítica",
    }
}

pub fn run_status(options: &StatusOptions) -> i32 {
    let mut probe = match WindowsProbe::new() {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("no se pudo leer el estado del sistema: {error}");
            return 1;
        }
    };
    let mut tracker = crate::domain::resources::PressureTracker::default();
    let start = Instant::now();
    let mut taken = 0u32;
    loop {
        let memory = match probe.memory() {
            Ok(memory) => Some(memory),
            Err(error) => {
                eprintln!("aviso: no se pudo leer la memoria: {error}");
                None
            }
        };
        // sysinfo computes CPU usage between refreshes: call it every tick
        // so deltas span the real interval, and discard the first reading
        // (plan section 8.6 discards the opening samples too).
        let cpu = if taken == 0 {
            probe.cpu().ok();
            None
        } else {
            probe.cpu().ok()
        };
        let processes = match probe.processes() {
            Ok(processes) if !processes.is_empty() => processes,
            Ok(_) => {
                eprintln!("aviso: la lista de procesos llegó vacía");
                Vec::new()
            }
            Err(SystemError::Denied) => {
                eprintln!("aviso: algunos procesos están protegidos y no se pueden leer. El resto funciona igual.");
                Vec::new()
            }
            Err(error) => {
                eprintln!("aviso: no se pudo leer los procesos: {error}");
                Vec::new()
            }
        };
        let shown = tracker.push(memory.as_ref().and_then(monitor::pressure));
        let snapshot =
            monitor::snapshot(start.elapsed().as_millis() as u64, memory, cpu, processes);
        if options.json {
            print_json_line(&snapshot, shown, options);
        } else {
            print_table_line(&snapshot, shown);
        }
        let _ = std::io::stdout().flush();
        taken += 1;
        if options.samples > 0 && taken >= options.samples {
            break;
        }
        std::thread::sleep(Duration::from_secs(options.interval.max(1)));
    }
    0
}

fn top_of(snapshot: &Snapshot, limit: usize) -> Vec<TopGroup> {
    monitor::top_groups(&snapshot.processes, limit)
        .into_iter()
        .map(|group: ProcessGroup| TopGroup {
            name: group.name,
            processes: group.processes,
            working_set_mb: (group.working_set as f64 / (1u64 << 20) as f64 * 10.0).round() / 10.0,
            private_mb: group
                .private_bytes
                .map(|b| (b as f64 / (1u64 << 20) as f64 * 10.0).round() / 10.0),
            has_window: group.has_window,
        })
        .collect()
}

fn print_json_line(snapshot: &Snapshot, shown: Option<Pressure>, options: &StatusOptions) {
    let report = StatusReport {
        schema_version: 1,
        tool: "rusty-cleaner",
        generated_at: chrono::Utc::now().to_rfc3339(),
        interval_seconds: options.interval,
        estimated_level: shown.map(|p| p.estimated).unwrap_or(true),
        memory: snapshot.memory.clone(),
        cpu: snapshot.cpu.clone(),
        pressure: shown,
        top: top_of(snapshot, 10),
    };
    println!("{}", serde_json::to_string(&report).unwrap_or_default());
}

fn print_table_line(snapshot: &Snapshot, shown: Option<Pressure>) {
    if let Some(memory) = &snapshot.memory {
        println!(
            "Memoria en uso: {} GB de {} GB · disponible {} GB",
            es_number(gb(memory.used_bytes())),
            es_number(gb(memory.total_bytes)),
            es_number(memory.available_gb())
        );
        if let (Some(commit), Some(limit)) = (memory.commit_bytes, memory.commit_limit_bytes) {
            println!(
                "Comprometida: {} GB (límite {} GB)",
                es_number(gb(commit)),
                es_number(gb(limit))
            );
        }
    }
    if let Some(cpu) = &snapshot.cpu {
        println!("CPU: {} %", es_number(cpu.global_percent as f64));
    }
    match shown {
        None => println!("Presión: Midiendo…"),
        Some(pressure) => {
            let origin = if pressure.estimated {
                "estimada (sin datos de paginación)"
            } else {
                "medida"
            };
            println!(
                "Presión: {} ({}/100) · {}",
                level_label(pressure.level),
                pressure.score,
                origin
            );
        }
    }
    let top = top_of(snapshot, 10);
    if !top.is_empty() {
        println!("Mayores consumidores (memoria en uso):");
        for group in top {
            println!(
                "  {:<24} {} MB{}{}",
                truncate(&group.name, 24),
                es_number(group.working_set_mb),
                if group.processes > 1 {
                    format!(" · {} procesos", group.processes)
                } else {
                    String::new()
                },
                if group.has_window { " · ventana" } else { "" }
            );
        }
    }
    println!();
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        text.chars().take(max - 1).collect::<String>() + "…"
    }
}

pub struct ProcessesOptions {
    /// Sort key of the rows.
    pub sort: crate::domain::resources::ProcessSort,
    /// Rows to show.
    pub limit: u16,
    pub json: bool,
}

#[derive(Serialize)]
struct ProcessReport {
    schema_version: u32,
    tool: &'static str,
    generated_at: String,
    sort: &'static str,
    processes: Vec<ProcessRow>,
}

#[derive(Serialize)]
struct ProcessRow {
    pid: u32,
    name: String,
    working_set_mb: f64,
    private_mb: Option<f64>,
    cpu_percent: f64,
    has_window: bool,
}

/// One-shot read-only listing (plan section 7.12). CPU needs a short warm-up
/// so sysinfo has a delta window for `cpu_percent`.
pub fn run_processes(options: &ProcessesOptions) -> i32 {
    let mut probe = match WindowsProbe::new() {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("no se pudo leer el estado del sistema: {error}");
            return 1;
        }
    };
    // Warm-up refresh so the CPU share covers a real interval.
    probe.processes().ok();
    std::thread::sleep(Duration::from_millis(400));
    let processes = match probe.processes() {
        Ok(processes) => processes,
        Err(SystemError::Denied) => {
            eprintln!("aviso: algunos procesos están protegidos y no se pueden leer. El resto funciona igual.");
            Vec::new()
        }
        Err(error) => {
            eprintln!("aviso: no se pudo leer los procesos: {error}");
            return 1;
        }
    };
    let rows = monitor::sorted_processes(&processes, options.sort, options.limit.max(1) as usize);
    if options.json {
        let report = ProcessReport {
            schema_version: 1,
            tool: "rusty-cleaner",
            generated_at: chrono::Utc::now().to_rfc3339(),
            sort: match options.sort {
                crate::domain::resources::ProcessSort::Memory => "memory",
                crate::domain::resources::ProcessSort::Cpu => "cpu",
            },
            processes: rows
                .iter()
                .map(|p| ProcessRow {
                    pid: p.pid,
                    name: p.name.clone(),
                    working_set_mb: mb(p.working_set),
                    private_mb: p.private_bytes.map(mb),
                    cpu_percent: p.cpu_percent as f64,
                    has_window: p.has_window,
                })
                .collect(),
        };
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        let key = match options.sort {
            crate::domain::resources::ProcessSort::Memory => "memoria en uso",
            crate::domain::resources::ProcessSort::Cpu => "CPU",
        };
        println!(
            "Procesos ({}, {} primeros de {}):",
            key,
            rows.len(),
            processes.len()
        );
        println!(
            "{:>7}  {:<24} {:>10} {:>10} {:>6}  Ruta",
            "PID", "Nombre", "Memoria MB", "CPU %", "Ventana"
        );
        for p in rows {
            println!(
                "{:>7}  {:<24} {:>10} {:>10} {:>6}  {}",
                p.pid,
                truncate(&p.name, 24),
                es_number(mb(p.working_set)),
                es_number(p.cpu_percent as f64),
                if p.has_window { "sí" } else { "no" },
                p.exe
                    .as_ref()
                    .map(|e| truncate(&e.to_string_lossy(), 40))
                    .unwrap_or_default(),
            );
        }
    }
    let _ = std::io::stdout().flush();
    0
}

pub struct EfficiencyOptions {
    pub pid: u32,
    pub priority_only: bool,
    pub restore: bool,
    pub yes: bool,
    pub json: bool,
}

/// Modo eficiencia / prioridad baja (A1): without `--yes`, only the plan
/// is printed (S1); with it, the engine revalidates (S4), reads the
/// previous state (S7), applies and verifies (plan section 6.4).
pub fn run_efficiency(options: &EfficiencyOptions) -> i32 {
    if refuse_when_elevated(options.yes) {
        return 1;
    }
    use crate::ports::actions::ProcessControl as _;
    let control = crate::ports::actions::WindowsProcessControl;
    // Restore reads the manifest, not the live process: a PID that already
    // exited must still be restorable (it reports the change as expired).
    if options.restore {
        return restore_efficiency(&control, options);
    }
    let target = control.target_state(options.pid);
    let target = match target {
        Ok(target) => target,
        Err(error) => {
            println!("{}", error);
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    if !options.yes {
        println!("Plan de la acción (nada cambiado; usa --yes para ejecutar):");
        if options.priority_only {
            println!(
                "  Aplica prioridad BELOW_NORMAL a {} (PID {}).",
                target.name, target.pid
            );
            println!("  Qué cambia: menos turnos de CPU cuando hay competencia.");
            println!("  Qué no cambia: el throttling; el proceso sigue vivo.");
        } else {
            println!(
                "  Aplica modo eficiencia a {} (PID {}):",
                target.name, target.pid
            );
            println!("  Prioridad BELOW_NORMAL + EcoQoS (lo mismo que el «Modo Eficiencia» del administrador de tareas).");
            println!("  Qué cambia: menos turnos de CPU y núcleos eficientes; la tarea de fondo tarda más.");
            println!("  Qué no cambia: el proceso sigue vivo; nada se cierra ni se borra.");
        }
        println!("  Cómo vuelve: la sesión guarda el estado previo y lo restaura al terminar o con «Restaurar ya».");
        println!();
        let _ = std::io::stdout().flush();
        return 0;
    }
    let mut outcome = if options.priority_only {
        crate::engine::actions::low_priority(&control, &target, true)
    } else {
        crate::engine::actions::efficiency_mode(&control, &target, true)
    };
    let mut session_id: Option<String> = None;
    if outcome.ok {
        if let Some(prior) = outcome.prior {
            let saved = session_store::default_dir().and_then(|dir| {
                let manifest = SessionManifest {
                    schema_version: SCHEMA_VERSION,
                    session_id: session_store::new_session_id(),
                    preset: String::from("custom"),
                    started_at: chrono::Local::now().to_rfc3339(),
                    expires_at: None,
                    changes: vec![crate::engine::session::change_from_adjust(
                        &target,
                        &prior,
                        !options.priority_only,
                    )],
                };
                session_store::save(&dir, &manifest).map_err(|error| {
                    crate::error::CleanerError::Config(format!(
                        "no se pudo guardar el manifiesto: {error}"
                    ))
                })?;
                Ok(manifest.session_id)
            });
            match saved {
                Ok(id) => session_id = Some(id),
                Err(error) => {
                    // An adjustment without its manifest cannot be restored:
                    // undo it before reporting the failure.
                    let rollback =
                        crate::engine::actions::restore_adjustment(&control, &target, &prior);
                    outcome.ok = false;
                    outcome.message = format!("{error}. {}", rollback.message);
                }
            }
        }
    }
    if options.json {
        #[derive(serde::Serialize)]
        struct EfficiencyReport {
            schema_version: u32,
            tool: &'static str,
            generated_at: String,
            action: &'static str,
            ok: bool,
            message: String,
            previous_priority: Option<u32>,
            session_id: Option<String>,
        }
        let report = EfficiencyReport {
            schema_version: 1,
            tool: "rusty-cleaner",
            generated_at: chrono::Utc::now().to_rfc3339(),
            action: if options.priority_only {
                "low_priority"
            } else {
                "efficiency_mode"
            },
            ok: outcome.ok,
            message: outcome.message.clone(),
            previous_priority: outcome.prior.map(|prior| prior.priority_class),
            session_id,
        };
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        println!("{}", outcome.message);
        if let Some(id) = &session_id {
            println!(
                "Sesión {id}: restaura con `rusty-cleaner resources efficiency {} --restore --yes`.",
                options.pid
            );
        }
    }
    let _ = std::io::stdout().flush();
    if outcome.ok {
        0
    } else {
        1
    }
}

pub struct PowerPlanOptions {
    pub guid: Option<String>,
    pub list: bool,
    pub restore: bool,
    pub yes: bool,
    pub json: bool,
}

#[derive(Serialize)]
struct PowerReport {
    schema_version: u32,
    tool: &'static str,
    generated_at: String,
    action: &'static str,
    ok: bool,
    message: String,
    previous_guid: Option<String>,
    applied_guid: Option<String>,
    session_id: Option<String>,
}

fn print_power_json(
    ok: bool,
    message: &str,
    previous_guid: Option<String>,
    applied_guid: Option<String>,
    session_id: Option<String>,
) {
    let report = PowerReport {
        schema_version: 1,
        tool: "rusty-cleaner",
        generated_at: chrono::Utc::now().to_rfc3339(),
        action: "power_plan",
        ok,
        message: message.to_owned(),
        previous_guid,
        applied_guid,
        session_id,
    };
    println!("{}", serde_json::to_string(&report).unwrap_or_default());
}

/// Plan de energía (A2): `--list` only reads; without `--yes` only the plan
/// is printed (S1); with it, the previous GUID is recorded in a session
/// before anything changes (S7/S10) and verified afterwards.
pub fn run_power_plan(options: &PowerPlanOptions) -> i32 {
    if refuse_when_elevated(options.yes) {
        return 1;
    }
    use crate::domain::session::normalize_guid;
    use crate::ports::actions::PowerPlanControl as _;
    let control = crate::ports::actions::WindowsPowerPlanControl;
    if options.list {
        return list_power_plans(&control, options);
    }
    if options.restore {
        return restore_power_plan(&control, options);
    }
    let Some(guid) = &options.guid else {
        let message =
            String::from("falta el GUID del plan: usa `--list` para ver los de este equipo.");
        if options.json {
            print_power_json(false, &message, None, None, None);
        } else {
            println!("{message}");
        }
        let _ = std::io::stdout().flush();
        return 1;
    };
    let target = normalize_guid(guid);
    let active = match control.active_plan() {
        Ok(plan) => plan,
        Err(error) => {
            if options.json {
                print_power_json(false, &error.to_string(), None, None, None);
            } else {
                println!("{error}");
            }
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let plans = control.list_plans().unwrap_or_default();
    let target_name = plans
        .iter()
        .find(|plan| plan.guid == target)
        .map(|plan| plan.name.clone())
        .filter(|name| !name.is_empty());
    let label = |name: &Option<String>, guid: &str| match name {
        Some(name) => format!("{name} ({guid})"),
        None => guid.to_owned(),
    };
    if !options.yes {
        println!("Plan de la acción (nada cambiado; usa --yes para ejecutar):");
        println!("  Ejecuta «powercfg /setactive {target}».");
        println!(
            "  Ahora: {}.",
            label(
                &Some(active.name.clone()).filter(|name| !name.is_empty()),
                &active.guid
            )
        );
        println!("  Nuevo: {}.", label(&target_name, &target));
        println!("  Qué cambia: frecuencia, consumo y calor del equipo.");
        println!("  Qué no cambia: no es un «boost»; nada se cierra ni se borra.");
        println!("  Cómo vuelve: la sesión guarda el GUID previo; restaura con `rusty-cleaner resources power-plan --restore --yes`.");
        if active.guid == target {
            println!("  Ese plan ya está activo: con --yes no se haría nada.");
        }
        println!();
        let _ = std::io::stdout().flush();
        return 0;
    }
    let mut outcome = crate::engine::actions::set_power_plan(&control, &target, true);
    let mut session_id: Option<String> = None;
    if outcome.ok && outcome.changed {
        if let (Some(previous), Some(applied)) =
            (outcome.previous.clone(), outcome.applied_guid.clone())
        {
            let saved = session_store::default_dir().and_then(|dir| {
                let manifest = SessionManifest {
                    schema_version: SCHEMA_VERSION,
                    session_id: session_store::new_session_id(),
                    preset: String::from("custom"),
                    started_at: chrono::Local::now().to_rfc3339(),
                    expires_at: None,
                    changes: vec![crate::engine::session::power_change(
                        &previous.guid,
                        &applied,
                    )],
                };
                session_store::save(&dir, &manifest).map_err(|error| {
                    crate::error::CleanerError::Config(format!(
                        "no se pudo guardar el manifiesto: {error}"
                    ))
                })?;
                Ok(manifest.session_id)
            });
            match saved {
                Ok(id) => session_id = Some(id),
                Err(error) => {
                    // A plan change without its manifest cannot be restored.
                    let rollback = control
                        .set_active(&previous.guid)
                        .map(|()| String::from("el plan previo ya volvió."))
                        .unwrap_or_else(|rollback_error| {
                            format!("tampoco se pudo volver al plan previo: {rollback_error}")
                        });
                    outcome.ok = false;
                    outcome.message = format!("{error}. {rollback}");
                }
            }
        }
    }
    if options.json {
        print_power_json(
            outcome.ok,
            &outcome.message,
            outcome.previous.map(|plan| plan.guid),
            outcome.applied_guid,
            session_id,
        );
    } else {
        println!("{}", outcome.message);
        if let Some(id) = &session_id {
            println!(
                "Sesión {id}: restaura con `rusty-cleaner resources power-plan --restore --yes`."
            );
        }
    }
    let _ = std::io::stdout().flush();
    if outcome.ok {
        0
    } else {
        1
    }
}

fn list_power_plans(
    control: &crate::ports::actions::WindowsPowerPlanControl,
    options: &PowerPlanOptions,
) -> i32 {
    use crate::ports::actions::PowerPlanControl as _;
    let plans = match control.list_plans() {
        Ok(plans) => plans,
        Err(error) => {
            println!("{error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    if options.json {
        #[derive(Serialize)]
        struct PlanJson {
            guid: String,
            name: String,
            active: bool,
        }
        #[derive(Serialize)]
        struct ListReport {
            schema_version: u32,
            tool: &'static str,
            generated_at: String,
            action: &'static str,
            ok: bool,
            plans: Vec<PlanJson>,
        }
        let report = ListReport {
            schema_version: 1,
            tool: "rusty-cleaner",
            generated_at: chrono::Utc::now().to_rfc3339(),
            action: "list_power_plans",
            ok: true,
            plans: plans
                .into_iter()
                .map(|plan| PlanJson {
                    guid: plan.guid,
                    name: plan.name,
                    active: plan.active,
                })
                .collect(),
        };
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        println!("Planes de energía de este equipo (* = activo):");
        for plan in &plans {
            let mark = if plan.active { "*" } else { " " };
            if plan.name.is_empty() {
                println!("  {mark} {}", plan.guid);
            } else {
                println!("  {mark} {}  ({})", plan.guid, plan.name);
            }
        }
    }
    let _ = std::io::stdout().flush();
    0
}

/// Restores the newest session that recorded a power-plan change. Restoring
/// a mixed manifest also restores its process adjustments, in reverse.
/// Prints what restoring a manifest would do (S1: plan before `--yes`).
fn print_restore_plan(manifest: &SessionManifest, footer: &str) {
    println!("Plan de restauración (nada cambiado; usa --yes para ejecutar):");
    for change in manifest.changes.iter().rev() {
        match change.process() {
            Some(adjust) => println!(
                "  {} (PID {}): devuelve prioridad {} y throttling {}/{}.",
                adjust.name,
                adjust.pid,
                adjust.previous_priority,
                adjust.previous_throttling.control,
                adjust.previous_throttling.state
            ),
            None => {
                if let crate::domain::session::SessionChange::PowerPlan(adjust) = change {
                    println!(
                        "  Plan de energía: devuelve el GUID {} (ahora {}).",
                        adjust.previous, adjust.applied
                    );
                }
            }
        }
    }
    println!("  {footer}");
    println!();
}

/// Restores one manifest: preview without `--yes`, otherwise the engine
/// replays it in reverse and the manifest leaves disk only when nothing
/// needs a retry.
fn run_manifest_restore(
    manifest: &SessionManifest,
    path: &std::path::Path,
    yes: bool,
    json: bool,
    footer: &str,
    process: &dyn crate::ports::actions::ProcessControl,
    power: &dyn crate::ports::actions::PowerPlanControl,
) -> i32 {
    if !yes {
        print_restore_plan(manifest, footer);
        let _ = std::io::stdout().flush();
        return 0;
    }
    let report = crate::engine::session::restore(process, power, manifest);
    if !json {
        println!("{}", report.message());
        for change in &report.changes {
            match change.pid {
                Some(pid) => println!(
                    "  {} (PID {}): {}",
                    change.name,
                    pid,
                    change_label(&change.status)
                ),
                None => println!("  {}: {}", change.name, change_label(&change.status)),
            }
        }
    }
    let removed = if report.needs_retry() {
        Ok(())
    } else {
        session_store::remove(path)
    };
    if let Err(error) = &removed {
        println!("aviso: no se pudo borrar {}: {error}", path.display());
    }
    if json {
        print_restore_json(&restore_report_json(manifest, &report));
    }
    let _ = std::io::stdout().flush();
    if report.needs_retry() || removed.is_err() {
        1
    } else {
        0
    }
}

fn restore_power_plan(
    control: &crate::ports::actions::WindowsPowerPlanControl,
    options: &PowerPlanOptions,
) -> i32 {
    let dir = match session_store::default_dir() {
        Ok(dir) => dir,
        Err(error) => {
            println!("{error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let found = match session_store::for_power_plan(&dir) {
        Ok(found) => found,
        Err(error) => {
            println!("no se pudieron leer las sesiones: {error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let Some((path, manifest)) = found.into_iter().next() else {
        let message = String::from("No hay cambios de plan de energía en las sesiones guardadas.");
        if options.json {
            print_restore_json(&manifestless_report(&message));
        } else {
            println!("{message}");
        }
        let _ = std::io::stdout().flush();
        return 0;
    };
    let process = crate::ports::actions::WindowsProcessControl;
    run_manifest_restore(
        &manifest,
        &path,
        options.yes,
        options.json,
        "Si el plan cambió por fuera de la app, no se pisa.",
        &process,
        control,
    )
}

/// Restores the newest session manifest that holds an adjustment for the
/// PID. Without `--yes` it only prints the plan (S1); a manifest that fails
/// to restore stays on disk for a retry.
fn restore_efficiency(
    control: &crate::ports::actions::WindowsProcessControl,
    options: &EfficiencyOptions,
) -> i32 {
    let dir = match session_store::default_dir() {
        Ok(dir) => dir,
        Err(error) => {
            println!("{error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let found = match session_store::for_pid(&dir, options.pid) {
        Ok(found) => found,
        Err(error) => {
            println!("no se pudieron leer las sesiones: {error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let Some((path, manifest)) = found.into_iter().next() else {
        let message = format!("No hay ajustes de sesión para el PID {}.", options.pid);
        if options.json {
            print_restore_json(&manifestless_report(&message));
        } else {
            println!("{message}");
        }
        let _ = std::io::stdout().flush();
        return 0;
    };
    let power = crate::ports::actions::WindowsPowerPlanControl;
    run_manifest_restore(
        &manifest,
        &path,
        options.yes,
        options.json,
        "Si un proceso ya no existe, caduca sin error y sin tocarse.",
        control,
        &power,
    )
}

fn change_label(status: &crate::engine::session::ChangeStatus) -> String {
    use crate::engine::session::ChangeStatus;
    match status {
        ChangeStatus::Restored => String::from("restaurado"),
        ChangeStatus::Expired => String::from("caducado (el proceso ya no existe)"),
        ChangeStatus::ExternalChange => String::from("cambiado por fuera: no se pisa"),
        ChangeStatus::Failed(reason) => format!("falló: {reason}"),
    }
}

fn status_code(status: &crate::engine::session::ChangeStatus) -> &'static str {
    use crate::engine::session::ChangeStatus;
    match status {
        ChangeStatus::Restored => "restored",
        ChangeStatus::Expired => "expired",
        ChangeStatus::ExternalChange => "external_change",
        ChangeStatus::Failed(_) => "failed",
    }
}

#[derive(serde::Serialize)]
struct RestoreStatusJson {
    pid: Option<u32>,
    name: String,
    status: &'static str,
    reason: Option<String>,
}

#[derive(serde::Serialize)]
struct RestoreReportJson {
    schema_version: u32,
    tool: &'static str,
    generated_at: String,
    action: &'static str,
    ok: bool,
    session_id: Option<String>,
    message: String,
    restored: usize,
    expired: usize,
    external_changes: usize,
    failed: usize,
    changes: Vec<RestoreStatusJson>,
}

fn manifestless_report(message: &str) -> RestoreReportJson {
    RestoreReportJson {
        schema_version: 1,
        tool: "rusty-cleaner",
        generated_at: chrono::Utc::now().to_rfc3339(),
        action: "restore",
        ok: true,
        session_id: None,
        message: message.to_owned(),
        restored: 0,
        expired: 0,
        external_changes: 0,
        failed: 0,
        changes: Vec::new(),
    }
}

fn restore_report_json(
    manifest: &SessionManifest,
    report: &crate::engine::session::RestoreReport,
) -> RestoreReportJson {
    RestoreReportJson {
        schema_version: 1,
        tool: "rusty-cleaner",
        generated_at: chrono::Utc::now().to_rfc3339(),
        action: "restore",
        ok: !report.needs_retry(),
        session_id: Some(manifest.session_id.clone()),
        message: report.message(),
        restored: report.restored(),
        expired: report.expired(),
        external_changes: report.external(),
        failed: report.failed(),
        changes: report
            .changes
            .iter()
            .map(|change| RestoreStatusJson {
                pid: change.pid,
                name: change.name.clone(),
                status: status_code(&change.status),
                reason: match &change.status {
                    crate::engine::session::ChangeStatus::Failed(reason) => Some(reason.clone()),
                    _ => None,
                },
            })
            .collect(),
    }
}

fn print_restore_json(report: &RestoreReportJson) {
    println!("{}", serde_json::to_string(report).unwrap_or_default());
}

pub struct SessionListOptions {
    pub json: bool,
}

pub struct SessionPreviewOptions {
    pub preset: String,
    pub minutes: Option<u64>,
    pub json: bool,
}

/// Human-readable lines of a preset proposal (pure, so the CLI and the
/// tests agree on the wording).
fn preview_lines(plan: &crate::engine::presets::SessionPlan) -> Vec<String> {
    let mut lines = vec![format!(
        "Preset {} ({} min): nada se aplica todavía.",
        plan.preset.label(),
        plan.minutes
    )];
    if plan.efficiency.is_empty() {
        lines.push(String::from(
            "· Modo eficiencia: no hay candidatos ahora mismo.",
        ));
    } else {
        let targets: Vec<String> = plan
            .efficiency
            .iter()
            .map(|target| format!("{} (PID {})", target.name, target.pid))
            .collect();
        lines.push(format!("· Modo eficiencia en: {}.", targets.join(", ")));
    }
    if let Some(guid) = &plan.power_plan {
        lines.push(format!("· Plan de energía: {}.", power_plan_label(guid)));
    }
    if plan.stop_docker || plan.stop_wsl {
        let services: Vec<&str> = [("Docker", plan.stop_docker), ("WSL", plan.stop_wsl)]
            .into_iter()
            .filter(|(_, yes)| *yes)
            .map(|(name, _)| name)
            .collect();
        lines.push(format!(
            "· Se detendrán si siguen activos: {}.",
            services.join(" y ")
        ));
    }
    lines.push(String::from(
        "Para iniciar la sesión: resources session start (con --yes tras revisar).",
    ));
    lines
}

fn power_plan_label(guid: &str) -> &str {
    match guid {
        crate::engine::presets::BALANCED_GUID => "Equilibrado",
        crate::engine::presets::HIGH_PERFORMANCE_GUID => "Alto rendimiento",
        other => other,
    }
}

/// Preset preview (read-only): shows what the session would propose for
/// the current state of the machine. It never applies anything.
pub fn run_session_preview(options: &SessionPreviewOptions) -> i32 {
    let Some(preset) = Preset::parse(&options.preset) else {
        eprintln!("preset no reconocido: usa light, work o game.");
        return 2;
    };
    let minutes = options.minutes.unwrap_or(preset.default_minutes());
    if !(15..=240).contains(&minutes) {
        eprintln!("los minutos deben estar entre 15 y 240.");
        return 2;
    }
    let mut probe = match WindowsProbe::new() {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("no se pudo leer el estado del sistema: {error}");
            return 1;
        }
    };
    // Warm-up so the CPU share covers a real interval.
    let _ = probe.processes();
    let _ = probe.cpu();
    std::thread::sleep(Duration::from_millis(800));

    let memory = probe.memory().ok();
    let cpu = probe.cpu().ok();
    let processes = probe.processes().unwrap_or_default();
    let snapshot = monitor::snapshot(0, memory, cpu, processes);
    let mut external = crate::ports::system::read_external_context();
    let exclusions = crate::storage::exclusions::default_path()
        .map(|path| crate::storage::exclusions::load_from(&path))
        .unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let plan =
        crate::engine::presets::plan(preset, minutes, &snapshot, &exclusions, &external, now);
    external.pending_changes = 0;

    if options.json {
        println!("{}", serde_json::to_string(&plan).unwrap_or_default());
    } else {
        for line in preview_lines(&plan) {
            println!("{line}");
        }
    }
    let _ = std::io::stdout().flush();
    0
}

fn session_kind_label(kind: &str) -> &'static str {
    match kind {
        "efficiency_mode" => "modo eficiencia",
        "low_priority" => "prioridad baja",
        "power_plan" => "plan de energía",
        _ => "ajuste reversible",
    }
}

/// Text lines of the pending-session list, newest first.
fn session_list_lines(manifests: &[SessionManifest]) -> Vec<String> {
    if manifests.is_empty() {
        return vec![String::from("Sin sesiones pendientes.")];
    }
    let mut lines = Vec::new();
    let mut changes = 0usize;
    for manifest in manifests.iter().rev() {
        lines.push(format!(
            "Sesión {} — {} ({}):",
            manifest.session_id, manifest.started_at, manifest.preset
        ));
        for change in &manifest.changes {
            changes += 1;
            match change.process() {
                Some(adjust) => lines.push(format!(
                    "  {} (PID {}): {}",
                    adjust.name,
                    adjust.pid,
                    session_kind_label(change.kind())
                )),
                None => {
                    if let crate::domain::session::SessionChange::PowerPlan(adjust) = change {
                        lines.push(format!(
                            "  Plan de energía: {} → {}",
                            adjust.previous, adjust.applied
                        ));
                    }
                }
            }
        }
    }
    let session_noun = if manifests.len() == 1 {
        "sesión"
    } else {
        "sesiones"
    };
    let change_noun = if changes == 1 { "cambio" } else { "cambios" };
    lines.push(format!(
        "{} {}, {} {change_noun} sin restaurar.",
        manifests.len(),
        session_noun,
        changes
    ));
    lines
}

/// `resources session list`: read-only inventory of the stored session
/// manifests that were never restored. Restoring stays in the
/// efficiency/power-plan commands until the GUI session lands.
pub fn run_session_list(options: &SessionListOptions) -> i32 {
    let dir = match session_store::default_dir() {
        Ok(dir) => dir,
        Err(error) => {
            println!("{error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let manifests = session_store::pending(&dir);
    if options.json {
        let summary = crate::engine::session::pending_summary(&manifests);
        let sessions: Vec<serde_json::Value> = manifests
            .iter()
            .rev()
            .map(|manifest| {
                let changes: Vec<serde_json::Value> = manifest
                    .changes
                    .iter()
                    .map(|change| match change.process() {
                        Some(adjust) => serde_json::json!({
                            "kind": change.kind(),
                            "pid": adjust.pid,
                            "name": adjust.name,
                            "exe": adjust.exe,
                        }),
                        None => match change {
                            crate::domain::session::SessionChange::PowerPlan(adjust) => {
                                serde_json::json!({
                                    "kind": change.kind(),
                                    "previous": adjust.previous,
                                    "applied": adjust.applied,
                                })
                            }
                            _ => serde_json::json!({ "kind": change.kind() }),
                        },
                    })
                    .collect();
                serde_json::json!({
                    "session_id": manifest.session_id,
                    "started_at": manifest.started_at,
                    "preset": manifest.preset,
                    "changes": changes,
                })
            })
            .collect();
        let report = serde_json::json!({
            "schema_version": 1,
            "tool": "rusty-cleaner",
            "generated_at": chrono::Utc::now().to_rfc3339(),
            "action": "list_sessions",
            "ok": true,
            "pending_sessions": summary.sessions,
            "pending_changes": summary.changes,
            "sessions": sessions,
        });
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        for line in session_list_lines(&manifests) {
            println!("{line}");
        }
    }
    let _ = std::io::stdout().flush();
    0
}

pub struct SessionRestoreOptions {
    pub id: Option<String>,
    pub yes: bool,
    pub json: bool,
}

/// `resources session restore [ID]`: restores one pending session (the
/// newest when no id is given) through the same engine path as the
/// per-action restores. Without `--yes` it only prints the plan (S1).
pub fn run_session_restore(options: &SessionRestoreOptions) -> i32 {
    if refuse_when_elevated(options.yes) {
        return 1;
    }
    let dir = match session_store::default_dir() {
        Ok(dir) => dir,
        Err(error) => {
            println!("{error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let found = match &options.id {
        Some(id) => session_store::find_by_id(&dir, id),
        None => session_store::load_all(&dir).into_iter().last(),
    };
    let Some((path, manifest)) = found else {
        let message = match &options.id {
            Some(id) => format!("No hay una sesión pendiente con id {id}."),
            None => String::from("Sin sesiones pendientes."),
        };
        if options.json {
            print_restore_json(&manifestless_report(&message));
        } else {
            println!("{message}");
        }
        let _ = std::io::stdout().flush();
        return 0;
    };
    let process = crate::ports::actions::WindowsProcessControl;
    let power = crate::ports::actions::WindowsPowerPlanControl;
    run_manifest_restore(
        &manifest,
        &path,
        options.yes,
        options.json,
        "Si un proceso ya no existe, caduca sin error; si el plan cambió por fuera, no se pisa.",
        &process,
        &power,
    )
}

pub struct AdviseOptions {
    pub json: bool,
}

pub struct StopOptions {
    pub target: crate::cli::args::StopTargetArg,
    pub yes: bool,
    pub json: bool,
}

/// Detener WSL2/Docker: the MVP A2 actions (plan section 9). Without
/// `--yes`, only the plan is printed and nothing changes; with it, the
/// engine validates against fresh state and runs one operation.
pub fn run_stop(options: &StopOptions) -> i32 {
    if refuse_when_elevated(options.yes) {
        return 1;
    }
    use crate::cli::args::StopTargetArg;
    use crate::ports::actions::ExternalControl as _;
    let control = crate::ports::actions::WindowsControl;
    let seen = control.context();
    let confirmed = options.yes;
    let outcome = match options.target {
        StopTargetArg::Wsl => crate::engine::actions::stop_wsl(&control, &seen, confirmed),
        StopTargetArg::Docker => crate::engine::actions::stop_docker(&control, &seen, confirmed),
    };
    // Only a confirmed run is recorded: a preview changes nothing.
    let audit_warning = if confirmed {
        let kind = match options.target {
            StopTargetArg::Wsl => CloseKind::StopWsl,
            StopTargetArg::Docker => CloseKind::StopDocker,
        };
        let entry = AuditEntry::service_stop(
            kind,
            outcome.ok,
            &outcome.message,
            chrono::Utc::now().to_rfc3339(),
        );
        match audit_store::default_path() {
            Ok(path) => audit_store::append(&path, &entry)
                .err()
                .map(|error| error.to_string()),
            Err(error) => Some(error.to_string()),
        }
    } else {
        None
    };
    if let Some(warning) = &audit_warning {
        eprintln!("Aviso: no se pudo escribir el historial: {warning}");
    }
    if options.json {
        #[derive(serde::Serialize)]
        struct StopReport {
            schema_version: u32,
            tool: &'static str,
            generated_at: String,
            action: &'static str,
            ok: bool,
            message: String,
        }
        let action = match options.target {
            StopTargetArg::Wsl => "stop_wsl",
            StopTargetArg::Docker => "stop_docker",
        };
        let report = StopReport {
            schema_version: 1,
            tool: "rusty-cleaner",
            generated_at: chrono::Utc::now().to_rfc3339(),
            action,
            ok: outcome.ok,
            message: outcome.message.clone(),
        };
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        if !confirmed {
            println!("Plan de la acción (nada cambiado; usa --yes para ejecutar):");
            match options.target {
                StopTargetArg::Wsl => {
                    println!("  Ejecuta «wsl --shutdown».");
                    println!("  Qué se pierde: las terminales Linux y los procesos en curso.");
                    println!("  Qué no cambia: tus archivos; WSL2 vuelve al abrir una distro.");
                }
                StopTargetArg::Docker => {
                    println!("  Ejecuta «docker desktop stop».");
                    println!("  Qué se pierde: los contenedores en ejecución.");
                    println!("  Qué no cambia: imágenes y volúmenes; Docker vuelve con «docker desktop start».");
                }
            }
            let containers = seen.docker_running_containers.unwrap_or_default();
            if !containers.is_empty() {
                println!("  Contenedores en ejecución: {}", containers.join(", "));
            }
            println!();
        }
        println!("{}", outcome.message);
    }
    let _ = std::io::stdout().flush();
    if outcome.ok {
        0
    } else {
        1
    }
}

/// Read-only recommendations (plan section 5.6). One snapshot, the pure
/// rules of `engine::advice`, the user exclusions and the external context.
/// It observes, it never acts.
pub fn run_advise(options: &AdviseOptions) -> i32 {
    let mut probe = match WindowsProbe::new() {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("no se pudo leer el estado del sistema: {error}");
            return 1;
        }
    };
    // Warm-up so the CPU share covers a real interval.
    let _ = probe.processes();
    let _ = probe.cpu();
    std::thread::sleep(Duration::from_millis(800));

    let memory = probe.memory().ok();
    let cpu = probe.cpu().ok();
    let processes = probe.processes().unwrap_or_default();
    let snapshot = monitor::snapshot(0, memory, cpu, processes);
    let pressure = snapshot.memory.as_ref().and_then(monitor::pressure);
    let mut external = crate::ports::system::read_external_context();
    // Pending sessions are not the probe's business: read their manifests.
    if let Ok(dir) = session_store::default_dir() {
        let pending = session_store::pending(&dir);
        external.pending_changes = crate::engine::session::pending_summary(&pending).changes;
        external.pending_since = pending.last().map(|m| m.started_at.clone());
    }
    let exclusions = crate::storage::exclusions::default_path()
        .map(|path| crate::storage::exclusions::load_from(&path))
        .unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let insights =
        crate::engine::advice::evaluate(&snapshot, pressure, &exclusions, &external, &[], now);

    if options.json {
        #[derive(Serialize)]
        struct AdviseReport {
            schema_version: u32,
            tool: &'static str,
            generated_at: String,
            insights: Vec<crate::domain::resources::Insight>,
        }
        let report = AdviseReport {
            schema_version: 1,
            tool: "rusty-cleaner",
            generated_at: chrono::Utc::now().to_rfc3339(),
            insights: insights.clone(),
        };
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else if insights.is_empty() {
        println!("No hay lecturas suficientes todavía; reintenta en unos segundos.");
    } else {
        for insight in &insights {
            println!("· {}", insight.title);
            if let Some(action) = &insight.action {
                println!("  Acción disponible (riesgo {}).", risk_label(action.risk));
            }
        }
    }
    if !options.json {
        println!(
            "Nota: la CLI toma una sola lectura. Las recomendaciones de «inactivo» (WSL2, Docker, Electron, servidores de desarrollo) necesitan observación continua: usa la pestaña Rendimiento."
        );
    }
    let _ = std::io::stdout().flush();
    0
}

/// Plan S9, CLI side: from an elevated console a confirmed change could
/// reach processes the normal user cannot touch, and anything it launches
/// would run elevated. Previews (no `--yes`) are always allowed. Returns
/// true, after saying why, when the change must not run.
fn refuse_when_elevated(confirmed: bool) -> bool {
    if confirmed && crate::ports::elevation::is_elevated() {
        eprintln!(
            "Consola con permisos de administrador: esta herramienta no cambia nada desde ahí. Abre una consola normal y repite el comando."
        );
        return true;
    }
    false
}

pub struct CloseOptions {
    pub pid: u32,
    pub yes: bool,
    pub json: bool,
}

pub struct HistoryOptions {
    pub limit: usize,
    pub json: bool,
}

/// Cerrar app (A2). Without `--yes` it only prints the plan (S1); with it,
/// the engine revalidates, sends `WM_CLOSE` and waits. Every executed attempt
/// is appended to the audit trail, closed or not.
pub fn run_close(options: &CloseOptions) -> i32 {
    run_close_with(options, false)
}

/// Forzar cierre (A3): a separate command, never chained after `close`.
pub fn run_force_close(options: &CloseOptions) -> i32 {
    run_close_with(options, true)
}

fn run_close_with(options: &CloseOptions, force: bool) -> i32 {
    if refuse_when_elevated(options.yes) {
        return 1;
    }
    use crate::ports::actions::{ProcessControl as _, WindowsAppControl, WindowsProcessControl};

    let process = WindowsProcessControl;
    let app = WindowsAppControl;
    let seen = match process.target_state(options.pid) {
        Ok(target) => target,
        Err(error) => {
            println!("{error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    if !options.yes {
        println!("Plan de la acción (nada cambiado; usa --yes para ejecutar):");
        if force {
            println!("  Fuerza el cierre de {} (PID {}).", seen.name, seen.pid);
            println!("  Qué pierde: los cambios sin guardar de esa app NO se pueden recuperar.");
            println!(
                "  Cómo vuelve: no vuelve; se reabre a mano y el trabajo sin guardar se perdió."
            );
            println!(
                "  Solo debe usarse si el cierre amable ya falló o la app quedó en la bandeja."
            );
        } else {
            println!("  Cierra {} (PID {}).", seen.name, seen.pid);
            println!("  Cómo: pide cerrar a cada ventana visible y espera hasta 10 s.");
            println!("  Qué puede pasar: la app muestra su diálogo de guardar (es lo esperado).");
            println!("  Si solo se oculta en la bandeja, se informa y no se fuerza el cierre.");
            println!("  Cómo vuelve: se reabre a mano; no se restaura el estado del documento.");
        }
        println!();
        let _ = std::io::stdout().flush();
        return 0;
    }

    let outcome = if force {
        crate::engine::actions::force_close_app(&process, &app, &seen, true)
    } else {
        crate::engine::actions::close_app(&process, &app, &seen, true)
    };
    let kind = if force {
        CloseKind::ForceClose
    } else {
        CloseKind::CloseApp
    };
    let entry = AuditEntry {
        schema_version: AUDIT_SCHEMA_VERSION,
        timestamp: chrono::Utc::now().to_rfc3339(),
        kind,
        pid: seen.pid,
        name: seen.name.clone(),
        exe: seen.exe.clone(),
        start_time: seen.start_time,
        result: outcome.result,
        message: outcome.message.clone(),
    };
    let message = match audit_store::default_path() {
        Ok(path) => match audit_store::append(&path, &entry) {
            Ok(()) => outcome.message.clone(),
            Err(error) => format!("{} (aviso: {error})", outcome.message),
        },
        Err(error) => format!("{} (aviso: {error})", outcome.message),
    };

    if options.json {
        #[derive(serde::Serialize)]
        struct CloseReport {
            schema_version: u32,
            tool: &'static str,
            generated_at: String,
            action: &'static str,
            ok: bool,
            result: CloseResult,
            pid: u32,
            name: String,
            message: String,
        }
        let report = CloseReport {
            schema_version: 1,
            tool: "rusty-cleaner",
            generated_at: chrono::Utc::now().to_rfc3339(),
            action: if force { "force_close" } else { "close_app" },
            ok: outcome.ok(),
            result: outcome.result,
            pid: seen.pid,
            name: seen.name.clone(),
            message,
        };
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        println!("{message}");
    }
    let _ = std::io::stdout().flush();
    if outcome.ok() {
        0
    } else {
        1
    }
}

/// Read-only audit trail, newest first (S10).
pub fn run_history(options: &HistoryOptions) -> i32 {
    let path = match audit_store::default_path() {
        Ok(path) => path,
        Err(error) => {
            println!("{error}");
            let _ = std::io::stdout().flush();
            return 1;
        }
    };
    let entries = audit_store::load_recent(&path, options.limit);
    if options.json {
        #[derive(serde::Serialize)]
        struct HistoryReport<'a> {
            schema_version: u32,
            tool: &'static str,
            generated_at: String,
            entries: &'a [AuditEntry],
        }
        let report = HistoryReport {
            schema_version: 1,
            tool: "rusty-cleaner",
            generated_at: chrono::Utc::now().to_rfc3339(),
            entries: &entries,
        };
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else if entries.is_empty() {
        println!("No hay acciones registradas todavía.");
    } else {
        for entry in &entries {
            let who = if entry.kind.is_service() {
                entry.name.clone()
            } else {
                format!("{} (PID {})", entry.name, entry.pid)
            };
            let result = if entry.kind.is_service() && entry.result == CloseResult::Closed {
                "detenido"
            } else {
                close_result_label(entry.result)
            };
            println!(
                "{} · {} · {} → {}",
                entry.timestamp,
                match entry.kind {
                    CloseKind::CloseApp => "cerrar",
                    CloseKind::ForceClose => "forzar",
                    CloseKind::StopWsl | CloseKind::StopDocker => "detener",
                },
                who,
                result
            );
        }
    }
    let _ = std::io::stdout().flush();
    0
}

fn close_result_label(result: CloseResult) -> &'static str {
    match result {
        CloseResult::Closed => "cerrada",
        CloseResult::MinimizedToTray => "en la bandeja",
        CloseResult::NoWindow => "sin ventana visible",
        CloseResult::Refused => "no permitida",
        CloseResult::Stale => "el estado cambió",
        CloseResult::Denied => "acceso denegado",
        CloseResult::Expired => "ya no existía",
        CloseResult::Failed => "falló",
    }
}

fn risk_label(risk: crate::domain::resources::ActionRisk) -> &'static str {
    match risk {
        crate::domain::resources::ActionRisk::A1 => "a1",
        crate::domain::resources::ActionRisk::A2 => "a2",
        crate::domain::resources::ActionRisk::A3 => "a3",
    }
}

fn mb(bytes: u64) -> f64 {
    (bytes as f64 / (1u64 << 20) as f64 * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spanish_labels_match_the_visible_texts_glossary() {
        assert_eq!(level_label(PressureLevel::Relaxed), "Holgado");
        assert_eq!(level_label(PressureLevel::Watch), "Atención");
        assert_eq!(level_label(PressureLevel::High), "Alta");
        assert_eq!(level_label(PressureLevel::Critical), "Crítica");
    }

    #[test]
    fn previews_are_never_refused_when_elevated() {
        assert!(!refuse_when_elevated(false));
    }

    #[test]
    fn spanish_number_uses_a_decimal_comma() {
        assert_eq!(es_number(1.5), "1,5");
        assert_eq!(es_number(0.0), "0,0");
    }

    #[test]
    fn truncate_shortens_long_names_without_data_loss_of_the_dots() {
        let name = "un-nombre-de-proceso-demasiado-largo.exe";
        let cut = truncate(name, 24);
        assert!(cut.chars().count() <= 24);
        assert!(cut.ends_with('…'));
        assert_eq!(truncate("corto", 24), "corto");
    }

    #[test]
    fn preview_lines_describe_targets_power_and_services() {
        let plan = crate::engine::presets::SessionPlan {
            preset: Preset::Game,
            minutes: 120,
            efficiency: vec![crate::engine::presets::PlanTarget {
                pid: 7,
                name: String::from("discord.exe"),
                start_time: 1,
            }],
            power_plan: Some(String::from(crate::engine::presets::HIGH_PERFORMANCE_GUID)),
            stop_docker: true,
            stop_wsl: false,
        };
        let lines = preview_lines(&plan);
        assert_eq!(lines[0], "Preset Juego (120 min): nada se aplica todavía.");
        assert!(lines[1].contains("discord.exe (PID 7)"));
        assert!(lines[2].contains("Plan de energía: Alto rendimiento"));
        assert!(lines[3].contains("Docker") && !lines[3].contains("WSL"));
    }

    #[test]
    fn preview_lines_survive_an_empty_proposal() {
        let plan = crate::engine::presets::SessionPlan {
            preset: Preset::Light,
            minutes: 30,
            efficiency: Vec::new(),
            power_plan: None,
            stop_docker: false,
            stop_wsl: false,
        };
        let lines = preview_lines(&plan);
        assert!(lines[1].contains("no hay candidatos"));
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn session_list_lines_report_empty_and_pending_sessions() {
        assert_eq!(session_list_lines(&[]), vec!["Sin sesiones pendientes."]);

        use crate::domain::session::{
            OnAppExit, PowerPlanAdjust, ProcessAdjust, SessionChange, ThrottlingState,
            BALANCED_GUID, BELOW_NORMAL_PRIORITY_CLASS,
        };
        let adjust = ProcessAdjust {
            pid: 4120,
            name: String::from("slack.exe"),
            exe: String::from(r"C:\Program Files\slack.exe"),
            start_time: 134_409_475_230_000_000,
            previous_priority: 32,
            applied_priority: BELOW_NORMAL_PRIORITY_CLASS,
            previous_throttling: ThrottlingState {
                control: 0,
                state: 0,
            },
            applied_throttling: ThrottlingState {
                control: 1,
                state: 1,
            },
            on_app_exit: OnAppExit::ExpiresWithProcess,
        };
        let manifest = SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: String::from("20261210-101403-aaaa"),
            preset: String::from("custom"),
            started_at: String::from("2026-12-10T10:14:03-03:00"),
            expires_at: None,
            changes: vec![
                SessionChange::EfficiencyMode(adjust),
                SessionChange::PowerPlan(PowerPlanAdjust {
                    previous: BALANCED_GUID.into(),
                    applied: "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".into(),
                    on_app_exit: OnAppExit::Restore,
                }),
            ],
        };
        let lines = session_list_lines(&[manifest]);
        assert!(
            lines[0].starts_with("Sesión 20261210-101403-aaaa"),
            "{:?}",
            lines
        );
        assert_eq!(lines[1], "  slack.exe (PID 4120): modo eficiencia");
        assert!(
            lines[2].starts_with("  Plan de energía: 381b4222"),
            "{:?}",
            lines
        );
        assert_eq!(lines[3], "1 sesión, 2 cambios sin restaurar.");
        assert_eq!(session_kind_label("power_plan"), "plan de energía");
        assert_eq!(session_kind_label("otro"), "ajuste reversible");
    }
}
