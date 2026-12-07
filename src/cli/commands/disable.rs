//! `rusty-cleaner disable --from report.json`: reversible disable of
//! system entries (Run values, Startup files, tasks, services, orphan
//! uninstall entries). Every action is backed up and recorded in the
//! manifest; `restore` undoes the last batch.

use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::domain::finding::Finding;
use crate::engine::disable;
use crate::storage::{report_io, system_actions};
use crate::util;

/// Runs the interactive disable flow. Returns the process exit code.
pub fn run(from: &Path) -> i32 {
    let findings = match report_io::load_report(from) {
        Ok(findings) => findings,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let candidates: Vec<&Finding> = findings
        .iter()
        .filter(|finding| disable::action_kind(finding).is_some())
        .collect();
    if candidates.is_empty() {
        println!("El informe no tiene entradas del sistema deshabilitables.");
        return 1;
    }

    println!("Entradas del sistema deshabilitables (todo es reversible):");
    for (index, finding) in candidates.iter().enumerate() {
        println!("  {:>3}. {} — {}", index + 1, finding.app, finding.path);
    }

    let Some(selected) = ask_selection(candidates.len()) else {
        println!("Cancelado. No se ha deshabilitado nada.");
        return 0;
    };
    let chosen: Vec<Finding> = selected
        .iter()
        .filter_map(|&i| candidates.get(i).cloned().cloned())
        .collect();

    let manifest = match system_actions::default_path() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("error: no se pudo resolver el manifiesto: {e}");
            return 1;
        }
    };

    println!(
        "Se deshabilitarán {} entrada(s). Cada una crea un backup antes de tocar nada.",
        chosen.len()
    );
    if !confirm("¿Confirmar?") {
        println!("Cancelado. No se ha deshabilitado nada.");
        return 0;
    }

    // Safety net before touching the system: one restore point, so
    // even a bad .reg replay can be rolled back.
    if crate::ports::elevation::is_elevated() {
        match crate::ports::restore_point::create("rusty-cleaner: antes de deshabilitar entradas") {
            Ok(()) => println!("Punto de restauración creado."),
            Err(error) => eprintln!("aviso: {error}"),
        }
    }

    let (done, failed) = disable::disable_all(&chosen, &manifest);
    for outcome in &done {
        let backup = outcome
            .backup
            .as_deref()
            .map(|path| format!(" (backup: {})", util_human_dir(path)))
            .unwrap_or_default();
        println!("deshabilitado: {}{backup}", outcome.target);
    }
    for outcome in &failed {
        eprintln!(
            "aviso: {}: {}",
            outcome.target,
            outcome.error.clone().unwrap_or_default()
        );
    }

    let needs_admin = failed
        .iter()
        .any(|outcome| is_access_denied(outcome.error.as_deref().unwrap_or("")));
    if needs_admin {
        eprintln!("aviso: hay elementos que requieren permisos de administrador; vuelve a ejecutar elevado.");
    }

    if done.is_empty() {
        1
    } else {
        println!("Todo quedó en el manifiesto; `rusty-cleaner restore` lo deshace.");
        0
    }
}

/// Restores the last batch from the manifest.
pub fn run_restore() -> i32 {
    let manifest = match system_actions::default_path() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("error: no se pudo resolver el manifiesto: {e}");
            return 1;
        }
    };
    match disable::restore_last(&manifest) {
        Ok(outcomes) => {
            for outcome in &outcomes {
                match &outcome.error {
                    Some(error) => eprintln!("aviso: {}: {error}", outcome.target),
                    None => println!("restaurado: {}", outcome.target),
                }
            }
            if outcomes.iter().all(|outcome| outcome.error.is_none()) {
                println!("Restauración completa.");
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Human size of the backup file, or its path when not measurable.
fn util_human_dir(path: &Path) -> String {
    match std::fs::metadata(path) {
        Ok(meta) => format!("{} — {}", util::human(meta.len()), path.display()),
        Err(_) => path.display().to_string(),
    }
}

fn is_access_denied(error: &str) -> bool {
    error.to_lowercase().contains("denied")
        || error.contains("acceso denegado")
        || error.contains("Acceso denegado")
}

fn ask_selection(total: usize) -> Option<Vec<usize>> {
    println!(
        "\nEntradas a deshabilitar: números separados por coma (ej. 1,3), 'todo' o Enter para cancelar:"
    );
    let answer = read_line()?;
    let answer_lower = answer.to_lowercase();

    if answer_lower.is_empty() || answer_lower == "n" || answer_lower == "no" {
        return None;
    }
    if answer_lower == "t" || answer_lower == "todo" || answer_lower == "todos" {
        return Some((0..total).collect());
    }

    let mut indices = Vec::new();
    for token in answer.split(',') {
        match token.trim().parse::<usize>() {
            Ok(n) if n >= 1 && n <= total && !indices.contains(&(n - 1)) => indices.push(n - 1),
            _ => {
                eprintln!("aviso: '{token}' no es un número válido, se ignora");
            }
        }
    }
    if indices.is_empty() {
        return None;
    }
    Some(indices)
}

fn confirm(question: &str) -> bool {
    print!("{question} [s/N] ");
    let _ = io::stdout().flush();
    matches!(
        read_line().as_deref(),
        Some("s") | Some("S") | Some("si") | Some("sí")
    )
}

fn read_line() -> Option<String> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).ok()?;
    let trimmed = line.trim().to_string();
    Some(trimmed)
}
