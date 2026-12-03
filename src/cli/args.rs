//! CLI definition with clap. No logic: the types describe the
//! commands and their arguments.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "rusty-cleaner",
    version,
    about = "Detecta restos y archivos prescindibles. Por defecto solo analiza y reporta."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Sends the chosen items of a previous report to the Recycle Bin
    Clean {
        /// JSON report produced by scan
        #[arg(long)]
        from: PathBuf,
        /// Clean log path (defaults to next to the report)
        #[arg(long)]
        log: Option<PathBuf>,
    },
    /// Find large or old files under a chosen path (report only)
    Find {
        /// Folder or file to scan
        #[arg(long)]
        path: PathBuf,
        /// Only files modified more than this ago (e.g. 180d, 2w, 1y)
        #[arg(long)]
        older_than: Option<String>,
        /// Only files of this size or larger (e.g. 500MB, 1GB)
        #[arg(long)]
        min_size: Option<String>,
        #[arg(long, value_enum, default_value_t = Format::Table)]
        format: Format,
        /// Report output file (JSON or HTML)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Paths to exclude from the report (repeatable)
        #[arg(long = "exclude", value_name = "RUTA")]
        excludes: Vec<String>,
    },
    /// Paths that are never suggested (priority over any rule)
    Whitelist {
        #[command(subcommand)]
        action: WlAction,
    },
    /// Read-only scan of known locations
    Scan {
        /// Catalog application (e.g. "cursor"). If absent, scans all.
        #[arg(long)]
        app: Option<String>,
        #[arg(long, value_enum, default_value_t = Format::Table)]
        format: Format,
        /// Report output file (JSON or HTML)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Paths to exclude from the report (repeatable). Neither scanned nor listed.
        #[arg(long = "exclude", value_name = "RUTA")]
        excludes: Vec<String>,
        /// Enables deep footprint analysis (read-only, not cleanable)
        #[arg(long)]
        deep: bool,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum Format {
    Table,
    Json,
    Html,
}

#[derive(Subcommand, Debug)]
pub enum WlAction {
    /// Add a path (supports %VAR%)
    Add { path: String },
    /// List saved paths
    List,
    /// Remove a saved path
    Remove { path: String },
}
