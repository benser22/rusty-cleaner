//! CLI report output: table, JSON (stdout or file) and HTML.

use std::path::PathBuf;

use crate::cli::args::Format;
use crate::domain::finding::Finding;
use crate::domain::report::ScanReport;
use crate::presentation::{html, table};

const READ_ONLY_FOOTER: &str = "Modo solo lectura. Nada ha sido modificado.";

/// Emits a classic-mode report in the requested format.
pub fn emit(
    findings: &[Finding],
    warnings: &[String],
    format: Format,
    output: Option<PathBuf>,
    explain: bool,
) {
    match format {
        Format::Table => {
            if explain {
                table::print_explained_table(findings, READ_ONLY_FOOTER);
            } else {
                table::print_table(findings, READ_ONLY_FOOTER);
            }
        }
        Format::Json => write_or_print_json(
            &ScanReport::new(
                env!("CARGO_PKG_VERSION").into(),
                chrono::Local::now().to_rfc3339(),
                findings.to_vec(),
                warnings.to_vec(),
            ),
            output,
        ),
        Format::Html => write_html(|| html::html(findings, warnings), output),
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
