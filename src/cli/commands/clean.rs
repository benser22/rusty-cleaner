//! `rusty-cleaner clean --from report.json`: interactive clean flow.
//! Selection, confirmation and logging; the actual move goes through
//! `engine::cleaner` and the Recycle Bin port.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use crate::domain::cleaning::{CleanLog, MoveResult};
use crate::engine::{cleaner, safety};
use crate::ports::env;
use crate::ports::trash::SystemTrash;
use crate::presentation::table;
use crate::storage::{report_io, whitelist};
use crate::util;

/// Runs the whole flow. Returns the process exit code.
pub fn run(from: &Path, log_path: Option<PathBuf>) -> i32 {
    let findings = match report_io::load_report(from) {
        Ok(findings) => findings,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let vars = env::system_vars();
    let roots = match env::clean_roots(
        &vars,
        crate::ports::registry::steam_install_root().as_deref(),
    ) {
        Ok(roots) => roots,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let forbidden = safety::blocked_roots(&vars);

    let whitelisted = whitelist::load_from(&whitelist::default_path().unwrap_or_default());
    let (valid, rejected) = cleaner::revalidate(&findings, &roots, &forbidden, &whitelisted);
    for result in &rejected {
        eprintln!(
            "omitido: {} ({})",
            result.path,
            result.error.clone().unwrap_or_default()
        );
    }
    if valid.is_empty() {
        eprintln!("Nada válido para limpiar. No se ha movido nada.");
        return 1;
    }

    println!("Vista previa de elementos elegibles:");
    table::print_table(&valid, "");

    let Some(selected) = ask_selection(valid.len()) else {
        println!("Cancelado. No se ha movido nada.");
        return 0;
    };

    let chosen: Vec<_> = selected
        .iter()
        .filter_map(|&i| valid.get(i).cloned())
        .collect();
    let bytes: u64 = chosen.iter().map(|f| f.size_bytes).sum();
    println!(
        "Se moverán {} elemento(s) ({}) a la Papelera de reciclaje.",
        chosen.len(),
        util::human(bytes)
    );
    if !confirm("¿Confirmar?") {
        println!("Cancelado. No se ha movido nada.");
        return 0;
    }

    let (moved_paths, moved_bytes, errors) = cleaner::move_to_trash(&chosen, &SystemTrash);
    if !moved_paths.is_empty() {
        crate::engine::restore_clean::record(&from.display().to_string(), &moved_paths);
        // Decision history: these were chosen to be cleaned.
        let mut history = crate::storage::decision_history::default_path()
            .map(|path| crate::storage::decision_history::load_from(&path))
            .unwrap_or_default();
        for path in &moved_paths {
            history.record(path, crate::storage::decision_history::Decision::Clean);
        }
        if let Ok(disk) = crate::storage::decision_history::default_path() {
            let _ = crate::storage::decision_history::save_to(&disk, &history);
        }
    }
    let mut results: Vec<MoveResult> = moved_paths
        .iter()
        .map(|path| MoveResult {
            path: path.clone(),
            status: "moved".into(),
            error: None,
        })
        .collect();
    results.extend(errors);
    for path in &moved_paths {
        println!("movido: {path}");
    }

    let log = CleanLog {
        schema_version: 1,
        from: from.display().to_string(),
        moved_bytes,
        results,
    };

    let log_path = log_path.unwrap_or_else(|| report_io::default_log_path(from));
    match report_io::write_log(&log, &log_path) {
        Ok(path) => {
            println!("Registro en {}", path.display());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn read_line() -> Option<String> {
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(line.trim().to_string()),
        Err(_) => None,
    }
}

/// Interactive selection. Returns None when the user cancels.
fn ask_selection(total: usize) -> Option<Vec<usize>> {
    println!(
        "\nElementos a mover: números separados por coma (ej. 1,3), 'todo' o Enter para cancelar:"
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
