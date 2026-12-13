//! CLI definition with clap. No logic: the types describe the
//! commands and their arguments.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

use crate::domain::assessment::Recommendation;
use crate::domain::rule::Category;

/// Trash category selectable on the command line.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
#[value(rename_all = "kebab-case")]
pub enum CategoryArg {
    /// User temporaries (%TEMP% and friends)
    Temp,
    /// Browser caches (Chrome, Edge, Firefox…)
    BrowserCache,
    /// Development tool caches (npm, cargo, Go…)
    DevCache,
    /// App caches, dumps and old logs
    AppCache,
    /// Leftovers of uninstalled apps (deep footprint analysis)
    AppLeftover,
    /// Fixed system locations (admin mode only)
    System,
}

impl CategoryArg {
    /// The domain category it maps to.
    pub fn category(self) -> Category {
        match self {
            CategoryArg::Temp => Category::Temp,
            CategoryArg::BrowserCache => Category::BrowserCache,
            CategoryArg::DevCache => Category::DevCache,
            CategoryArg::AppCache => Category::AppCache,
            CategoryArg::AppLeftover => Category::AppLeftover,
            CategoryArg::System => Category::System,
        }
    }

    /// Every selectable category, in catalog order.
    pub fn all() -> Vec<CategoryArg> {
        vec![
            CategoryArg::Temp,
            CategoryArg::BrowserCache,
            CategoryArg::DevCache,
            CategoryArg::AppCache,
            CategoryArg::AppLeftover,
            CategoryArg::System,
        ]
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
#[value(rename_all = "kebab-case")]
pub enum RecommendationArg {
    /// Safe to clean: preselected
    Safe,
    /// Needs a review before cleaning
    Review,
    /// Protected: never cleaned
    Keep,
}

impl RecommendationArg {
    pub fn recommendation(self) -> Recommendation {
        match self {
            RecommendationArg::Safe => Recommendation::Safe,
            RecommendationArg::Review => Recommendation::Review,
            RecommendationArg::Keep => Recommendation::Keep,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "Rusty-Cleaner",
    version,
    about = "Detecta restos y archivos prescindibles. Por defecto solo analiza y reporta."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    /// GUI-only marker: set by the admin-mode relaunch so the
    /// elevated instance preselects the System category. Hidden from
    /// help; the CLI dispatch ignores it.
    #[arg(long, hide = true)]
    pub admin: bool,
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
    /// Reversibly disables system entries of a report (backup included)
    Disable {
        /// JSON report produced by scan
        #[arg(long)]
        from: PathBuf,
    },
    /// Restores the last batch of disabled system entries
    Restore,
    /// Moves the last cleaned batch back from the Recycle Bin
    RestoreClean,
    /// Empties the Recycle Bin of every drive (irreversible)
    EmptyTrash,
    /// Read-only inventory of installed applications
    Apps {
        #[arg(long, value_enum, default_value_t = AppsFormat::Table)]
        format: AppsFormat,
        /// Report output file (JSON or table)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Only list apps with a running process
        #[arg(long)]
        running: bool,
    },
    /// Paths that are never suggested (priority over any rule)
    Whitelist {
        #[command(subcommand)]
        action: WlAction,
    },
    /// Read-only scan of known locations and chosen categories
    Scan {
        /// Catalog application (e.g. "cursor"); only applies to restos
        #[arg(long)]
        app: Option<String>,
        /// Trash categories to scan (repeatable; default: all)
        #[arg(long, value_enum, value_name = "CATEGORIA")]
        category: Vec<CategoryArg>,
        #[arg(long, value_enum, default_value_t = Format::Table)]
        format: Format,
        /// Report output file (JSON or HTML)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Paths to exclude from the report (repeatable). Neither scanned nor listed.
        #[arg(long = "exclude", value_name = "RUTA")]
        excludes: Vec<String>,
        /// Alias of `--category app-leftover` (kept for compatibility)
        #[arg(long)]
        deep: bool,
        /// Only list findings with this recommendation
        #[arg(long, value_enum, value_name = "RECOMENDACION")]
        recommendation: Option<RecommendationArg>,
        /// Print the reasons, value and what-if of every finding
        #[arg(long)]
        explain: bool,
    },
    /// Read-only view of memory, pressure and consumers
    Resources {
        #[command(subcommand)]
        action: ResourcesAction,
    },
    /// Read-only scan that explains every recommendation
    Explain {
        /// Catalog application (e.g. "cursor"); only applies to restos
        #[arg(long)]
        app: Option<String>,
        /// Trash categories to scan (repeatable; default: all)
        #[arg(long, value_enum, value_name = "CATEGORIA")]
        category: Vec<CategoryArg>,
        /// Alias of `--category app-leftover` (kept for compatibility)
        #[arg(long)]
        deep: bool,
    },
}

/// Service a `resources stop` may target.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
#[value(rename_all = "kebab-case")]
pub enum StopTargetArg {
    /// WSL2 and all its running distros
    Wsl,
    /// Docker Desktop engine
    Docker,
}

/// Sort key of `resources processes`.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
#[value(rename_all = "kebab-case")]
pub enum ProcessSortArg {
    /// Working set, descending (default)
    Memory,
    /// CPU share, descending
    Cpu,
}

impl ProcessSortArg {
    pub fn sort(self) -> crate::domain::resources::ProcessSort {
        match self {
            ProcessSortArg::Memory => crate::domain::resources::ProcessSort::Memory,
            ProcessSortArg::Cpu => crate::domain::resources::ProcessSort::Cpu,
        }
    }
}

/// Subcommands of `resources session`; listing is read-only.
#[derive(Subcommand, Debug)]
pub enum SessionAction {
    /// Shows what a preset would change, without touching anything
    /// (read-only; the session starts only with `start --yes`)
    Preview {
        /// Preset token: light, work or game (ligero, trabajo, juego)
        #[arg(value_name = "PRESET")]
        preset: String,
        /// Duration override in minutes (15–240)
        #[arg(long)]
        minutes: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Pending sessions with their recorded changes
    List {
        #[arg(long)]
        json: bool,
    },
    /// Restore a pending session, newest first when no id is given
    /// (A1/A2 changes: needs --yes after seeing the plan)
    Restore {
        /// Session id from `resources session list`
        #[arg(value_name = "ID")]
        id: Option<String>,
        /// Confirm the action (without it, only the plan is printed)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands of `resources`; the read-only ones never ask for confirmation.
#[derive(Subcommand, Debug)]
pub enum ResourcesAction {
    /// Current recommendations (read-only, never asks for confirmation)
    Advise {
        #[arg(long)]
        json: bool,
    },
    /// Stop a service (A2: needs --yes after seeing the plan)
    Stop {
        /// Which service
        #[arg(value_enum, value_name = "SERVICIO")]
        target: StopTargetArg,
        /// Confirm the action (without it, only the plan is printed)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Efficiency mode or only low priority on one process (A1: needs
    /// --yes after seeing the plan); --restore undoes it
    Efficiency {
        /// Process id (see `resources processes`)
        #[arg(value_name = "PID")]
        pid: u32,
        /// Only below-normal priority, throttling untouched
        #[arg(long)]
        priority_only: bool,
        /// Restore the previous priority and throttling
        #[arg(long)]
        restore: bool,
        /// Confirm the action (without it, only the plan is printed)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Change the active power plan (A2: needs --yes after seeing the
    /// plan); --list only reads, --restore undoes the newest session
    PowerPlan {
        /// GUID of the plan to activate (see --list)
        #[arg(value_name = "GUID")]
        guid: Option<String>,
        /// List the plans of this machine (read-only)
        #[arg(long)]
        list: bool,
        /// Restore the previous plan recorded in a session
        #[arg(long)]
        restore: bool,
        /// Confirm the action (without it, only the plan is printed)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Close an app gracefully (A2: needs --yes after seeing the plan)
    Close {
        /// Process id (see `resources processes`)
        #[arg(value_name = "PID")]
        pid: u32,
        /// Confirm the action (without it, only the plan is printed)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Force-close an app (A3: only after a graceful close failed, and with
    /// its own confirmation)
    ForceClose {
        /// Process id (see `resources processes`)
        #[arg(value_name = "PID")]
        pid: u32,
        /// Accept that unsaved changes are lost (the explicit checkbox)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Read-only audit trail of close operations
    History {
        /// Entries to show, newest first
        #[arg(long, default_value_t = 20, value_name = "N")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Read-only list of pending sessions (manifests not yet restored)
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Read-only list of running processes by memory or CPU
    Processes {
        /// Sort key
        #[arg(long, value_enum, default_value_t = ProcessSortArg::Memory, value_name = "ORDEN")]
        sort: ProcessSortArg,
        /// Rows to show
        #[arg(long, default_value_t = 15, value_name = "N")]
        limit: u16,
        #[arg(long)]
        json: bool,
    },
    /// Snapshot of memory, pressure and top consumers
    Status {
        /// Seconds between samples
        #[arg(long, default_value_t = 2)]
        interval: u64,
        /// Samples to take (0 = run until Ctrl+C)
        #[arg(long, default_value_t = 0)]
        samples: u32,
        #[arg(long)]
        json: bool,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum Format {
    Table,
    Json,
    Html,
}

/// Formats allowed by the `apps` inventory. HTML is not defined yet.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum AppsFormat {
    Table,
    Json,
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
