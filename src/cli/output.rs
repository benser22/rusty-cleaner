//! CLI report output: table, JSON (stdout or file) and HTML.

use std::path::PathBuf;

use crate::cli::args::Format;
use crate::domain::finding::Finding;
use crate::domain::report::{DeepReport, ScanReport};
use crate::engine::deep::DeepFinding;
use crate::presentation::{html, table};

const READ_ONLY_FOOTER: &str = "Modo solo lectura. Nada ha sido modificado.";

/// Emits a classic-mode report in the requested format.
pub fn emit(findings: &[Finding], warnings: &[String], format: Format, output: Option<PathBuf>) {
    match format {
        Format::Table => table::print_table(findings, READ_ONLY_FOOTER),
        Format::Json => write_or_print_json(
            &ScanReport {
                schema_version: 1,
                tool: env!("CARGO_PKG_VERSION").into(),
                generated_at: chrono::Local::now().to_rfc3339(),
                findings: findings.to_vec(),
                warnings: warnings.to_vec(),
            },
            output,
        ),
        Format::Html => write_html(|| html::html(findings, warnings), output),
    }
}

/// Emits a deep-mode report in the requested format.
pub fn emit_deep(
    findings: &[DeepFinding],
    warnings: &[String],
    format: Format,
    output: Option<PathBuf>,
) {
    let footer = "Modo solo lectura (profundo). Nada ha sido modificado ni puede limpiarse desde este informe.";
    match format {
        Format::Table => table::print_deep_table(findings, footer),
        Format::Json => write_or_print_json(
            &DeepReport {
                schema_version: 2,
                mode: "deep".into(),
                tool: env!("CARGO_PKG_VERSION").into(),
                generated_at: chrono::Local::now().to_rfc3339(),
                findings: findings.to_vec(),
                warnings: warnings.to_vec(),
            },
            output,
        ),
        Format::Html => write_html(|| html::html_deep(findings, warnings), output),
    }
}

fn write_or_print_json<T: serde::Serialize>(report: &T, output: Option<PathBuf>) {
    let json = serde_json::to_string_pretty(report).expect("el informe siempre es serializable");
    match output {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, format!("{json}\n")) {
                eprintln!("No se pudo escribir {}: {e}", path.display());
                std::process::exit(1);
            }
            eprintln!("Informe escrito en {}", path.display());
        }
        None => println!("{json}"),
    }
}

fn write_html<F: FnOnce() -> String>(render: F, output: Option<PathBuf>) {
    let Some(path) = output else {
        eprintln!("error: --format html requiere --output");
        std::process::exit(2);
    };
    let content = render();
    if let Err(e) = std::fs::write(&path, content) {
        eprintln!("No se pudo escribir {}: {e}", path.display());
        std::process::exit(1);
    }
    eprintln!("Informe escrito en {}", path.display());
}
