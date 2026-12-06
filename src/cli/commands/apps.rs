//! `apps`: read-only inventory of installed applications.
//!
//! It does not clean. It is the base that later discovery rules use to tell
//! a live app from a leftover.

use std::fs;
use std::path::PathBuf;

use serde::Serialize;

use crate::cli::args::AppsFormat;
use crate::domain::app::InstalledApp;
use crate::engine::inventory::{self, Inventory};
use crate::ports::env;

pub struct Options {
    pub format: AppsFormat,
    pub output: Option<PathBuf>,
    pub running: bool,
}

#[derive(Serialize)]
struct AppsReport<'a> {
    schema_version: u32,
    tool: &'static str,
    generated_at: String,
    apps: &'a [InstalledApp],
    warnings: &'a [String],
}

pub fn run(options: Options) -> i32 {
    let vars = env::system_vars();
    let mut inventory = inventory::collect(&vars);
    if options.running {
        inventory.apps.retain(|app| app.running);
    }

    for warning in &inventory.warnings {
        eprintln!("aviso: {warning}");
    }

    let text = match options.format {
        AppsFormat::Json => json(&inventory),
        AppsFormat::Table => table(&inventory),
    };
    match options.output {
        Some(path) => {
            if let Err(error) = fs::write(&path, text) {
                eprintln!("no se pudo escribir {}: {error}", path.display());
                return 1;
            }
        }
        None => print!("{text}"),
    }
    0
}

fn json(inventory: &Inventory) -> String {
    let report = AppsReport {
        schema_version: 2,
        tool: env!("CARGO_PKG_VERSION"),
        generated_at: chrono::Local::now().to_rfc3339(),
        apps: &inventory.apps,
        warnings: &inventory.warnings,
    };
    match serde_json::to_string_pretty(&report) {
        Ok(text) => format!("{text}\n"),
        Err(error) => {
            eprintln!("no se pudo serializar el inventario: {error}");
            String::new()
        }
    }
}

fn table(inventory: &Inventory) -> String {
    let mut text = String::new();
    text.push_str(&format!(
        "APLICACIONES INSTALADAS ({})\n\n",
        inventory.apps.len()
    ));
    text.push_str(&format!(
        "{:<40} {:<16} {:<8} {:<26} {}\n",
        "NOMBRE", "VERSION", "EN USO", "FUENTES", "RUTA"
    ));
    for app in &inventory.apps {
        let version = app.version.as_deref().unwrap_or("-");
        let sources = app
            .sources
            .iter()
            .map(|source| source.label())
            .collect::<Vec<_>>()
            .join(", ");
        let location = app
            .install_location
            .as_deref()
            .map(|path| path.display().to_string())
            .or_else(|| {
                app.executables
                    .first()
                    .map(|path| path.display().to_string())
            })
            .unwrap_or_else(|| "-".into());
        text.push_str(&format!(
            "{:<40} {:<16} {:<8} {:<26} {}\n",
            app.name,
            version,
            if app.running { "sí" } else { "no" },
            sources,
            location
        ));
    }
    let running = inventory.apps.iter().filter(|app| app.running).count();
    text.push_str(&format!(
        "\nTotales: {} app(s); {running} en uso.\nSolo lectura. Nada ha sido modificado.\n",
        inventory.apps.len()
    ));
    text
}
