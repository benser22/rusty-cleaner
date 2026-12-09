//! `resources status`: read-only live view of memory, pressure and the
//! processes that consume the most. It observes, it never acts.
//!
//! The level shown follows the tracker rules: it needs five samples before
//! the first reading and five sustained points to move (plan section 5.2).

use std::io::Write;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::domain::resources::{Pressure, PressureLevel, ProcessGroup, Snapshot};
use crate::engine::monitor;
use crate::ports::system::{SystemError, SystemProbe, WindowsProbe};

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
}
